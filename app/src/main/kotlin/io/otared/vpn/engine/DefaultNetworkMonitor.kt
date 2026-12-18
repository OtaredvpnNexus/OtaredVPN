package io.otared.vpn.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.otared.vpn.OtaredApplication

/**
 * Tracks the system default network so the engine can rebind sockets when the
 * device switches between Wi-Fi and mobile data.
 */
object DefaultNetworkMonitor {

    @Volatile private var started = false
    private var connectivity: ConnectivityManager? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    // v2.0.0 COMPLETE WI-FI COMPATIBILITY:
    // Dedicated physical-network callback (NET_CAPABILITY_INTERNET + NET_CAPABILITY_NOT_VPN)
    // tracks Wi-Fi ↔ Mobile Data switches, router disconnects, and IP/DNS changes
    // EVEN WHILE the Android VPN network is active (when registerDefaultNetworkCallback
    // points at the VPN itself).
    private var physicalCallback: ConnectivityManager.NetworkCallback? = null
    private var interfaceListener: InterfaceUpdateListener? = null
    private val trackedPhysical = java.util.concurrent.ConcurrentHashMap<Network, Pair<LinkProperties?, NetworkCapabilities?>>()

    @Volatile var currentNetwork: Network? = null
        private set

    @Volatile var currentLinkProperties: LinkProperties? = null
        private set

    @Volatile var currentCapabilities: NetworkCapabilities? = null
        private set

    fun setDefaultInterfaceListener(listener: InterfaceUpdateListener?) {
        interfaceListener = listener
    }

    fun start() {
        if (started) return
        val cm = appContext.getSystemService(ConnectivityManager::class.java)
        connectivity = cm
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // v147: a VPN network (our own tun) must never become the
                // tracked default — that stale tun0 LinkProperties is what the
                // code146 log rode into the SO_BINDTODEVICE bind (handshakes
                // looped into the tunnel and died).
                if (isVpnNetwork(network)) return
                currentNetwork = network
                notifyInterface(network)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                if (isVpnNetwork(network)) return
                if (currentNetwork == network) {
                    currentLinkProperties = linkProperties
                    notifyInterface(network)
                }
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                if (isVpnNetwork(network)) return
                if (currentNetwork == network) {
                    currentCapabilities = capabilities
                    notifyInterface(network)
                }
            }

            override fun onLost(network: Network) {
                if (currentNetwork == network) {
                    currentNetwork = null
                    currentLinkProperties = null
                    currentCapabilities = null
                    interfaceListener?.updateDefaultInterface("", -1, false, false)
                }
            }
        }
        callback = cb
        runCatching { cm.registerDefaultNetworkCallback(cb) }
        val physCb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (isVpnNetwork(network)) return
                val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
                val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                trackedPhysical[network] = lp to caps
                recomputeBestPhysical(cm)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                if (isVpnNetwork(network)) return
                val caps = trackedPhysical[network]?.second ?: runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                trackedPhysical[network] = linkProperties to caps
                recomputeBestPhysical(cm)
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                if (isVpnNetwork(network)) return
                val lp = trackedPhysical[network]?.first ?: runCatching { cm.getLinkProperties(network) }.getOrNull()
                trackedPhysical[network] = lp to capabilities
                recomputeBestPhysical(cm)
            }

            override fun onLost(network: Network) {
                trackedPhysical.remove(network)
                recomputeBestPhysical(cm)
            }
        }
        physicalCallback = physCb
        runCatching {
            val req = android.net.NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(req, physCb)
        }
        started = true
    }

    /**
     * Picks the best live physical network (Wi-Fi/Ethernet preferred over cellular
     * when validated, active non-VPN default always highest priority) and pushes
     * updated interface/index/DNS-invalidation when the physical uplink changes.
     */
    private fun recomputeBestPhysical(cm: ConnectivityManager) {
        val activeNonVpn = cm.activeNetwork?.takeIf { !isVpnNetwork(it) }
        val best = trackedPhysical.entries
            .filter { (net, pair) ->
                !isVpnNetwork(net) && !pair.first?.interfaceName.isNullOrBlank()
            }
            .maxByOrNull { (net, pair) -> scorePhysical(net, pair.second, activeNonVpn) }
        if (best != null) {
            currentNetwork = best.key
            currentLinkProperties = best.value.first
            currentCapabilities = best.value.second
            notifyInterface(best.key)
        } else if (currentNetwork != null && isVpnNetwork(currentNetwork!!)) {
            currentNetwork = null
            currentLinkProperties = null
            currentCapabilities = null
            interfaceListener?.updateDefaultInterface("", -1, false, false)
        }
    }

    internal fun scorePhysical(
        net: Network,
        caps: NetworkCapabilities?,
        activeNonVpn: Network?,
    ): Int {
        if (caps == null) return -1
        var score = 0
        if (net == activeNonVpn) score += 100
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 40
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) score += 20
        when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> score += 15
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> score += 12
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> score += 8
        }
        return score
    }

    fun stop() {
        if (!started) return
        callback?.let { runCatching { connectivity?.unregisterNetworkCallback(it) } }
        physicalCallback?.let { runCatching { connectivity?.unregisterNetworkCallback(it) } }
        callback = null
        physicalCallback = null
        trackedPhysical.clear()
        started = false
        lastNotifiedInterface = null
    }

    /** Last default interface name that was reported, to suppress duplicate resets. */
    @Volatile private var lastNotifiedInterface: String? = null

    private fun notifyInterface(network: Network) {
        val lp = currentLinkProperties
        val name = lp?.interfaceName ?: ""
        // v156 (Dec 17 Android 16 fix): resolve the REAL positive interface index
        // via NetworkInterface.getByName(name)?.index (POSIX if_nametoindex — no
        // /sys/class/net read, no SELinux sysfs_net denial). Sending -1 caused
        // libbox's default-interface finder to fail ("missing default interface").
        val index = if (name.isNotBlank()) resolveInterfaceIndex(name) ?: -1 else -1
        val expensive = currentCapabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        interfaceListener?.updateDefaultInterface(name, index, expensive, false)
        // CRITICAL (crash fix): resetNetwork may only fire on an actual default
        // interface change. Android fires registration callbacks immediately and
        // repeatedly for the SAME network; every duplicate call raced the daemon's
        // Box.Start and crashed the process (NetworkManager nil deref).
        if (name == lastNotifiedInterface && name.isNotEmpty()) return
        val firstReport = lastNotifiedInterface == null
        lastNotifiedInterface = name
        if (firstReport) return // startup snapshot — never rebind the engine for it
        onNetworkChanged?.invoke()
        onNetworkChangedSecondary?.invoke()
    }

    /** Set by the VPN service while connected; invoked on every default-network change. */
    @Volatile var onNetworkChanged: (() -> Unit)? = null

    /**
     * Secondary slot used by the WireGuard engine: on a real default-network
     * change the protected socket must re-bind to the new network, otherwise
     * the tunnel keeps retrying on the dead path until handshake timeout.
     * Shares the same dedup gating as the primary slot.
     */
    @Volatile var onNetworkChangedSecondary: (() -> Unit)? = null

    private fun isVpnNetwork(network: Network): Boolean = runCatching {
        activeCm()?.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }.getOrDefault(false)

    /**
     * v148 CODE147-LOG FIX: the WG endpoint socket has NO protect() fallback
     * (sing-box's wireguard endpoint binds raw — the platform protect callback
     * never sees it, the v109 history proves it), so SO_BINDTODEVICE via
     * [physicalInterfaceName] is the ONLY thing steering the handshake out of
     * our own tunnel. The resolver used to depend on the started monitor's
     * `connectivity` handle — on a cold first connect (monitor starts only in
     * the service, AFTER the WG engine bakes the bind pre-service) it returned
     * null, the bind stayed blank, and the handshake looped into our own tun
     * and died. Self-fetch the ConnectivityManager: the physical resolver now
     * works in every start shape.
     */
    private fun activeCm(): ConnectivityManager? =
        connectivity ?: appContext.getSystemService(ConnectivityManager::class.java)

    /** Live lookup of the PHYSICAL default network (Wi-Fi / cellular / ethernet), VPN excluded. */
    private fun physicalLinkProperties(): LinkProperties? {
        val cm = activeCm() ?: return null
        return runCatching {
            val activeNonVpn = cm.activeNetwork?.takeIf { !isVpnNetwork(it) }
            @Suppress("DEPRECATION")
            val candidates = buildList {
                activeNonVpn?.let { add(it) }
                cm.allNetworks.forEach { if (!contains(it)) add(it) }
            }
            var bestLp: LinkProperties? = null
            var bestScore = Int.MIN_VALUE
            for (n in candidates) {
                if (isVpnNetwork(n)) continue
                val caps = cm.getNetworkCapabilities(n) ?: continue
                val physical = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                if (!physical) continue
                val lp = cm.getLinkProperties(n) ?: continue
                if (lp.interfaceName.isNullOrBlank()) continue
                val s = scorePhysical(n, caps, activeNonVpn)
                if (s > bestScore) {
                    bestScore = s
                    bestLp = lp
                }
            }
            bestLp
        }.getOrDefault(null)
    }

    private fun usableCachedLp(): LinkProperties? {
        // capture the name into a val: a getter call cannot be smart-cast by
        // isNullOrBlank()'s contract
        val name = currentLinkProperties?.interfaceName ?: return null
        if (name.isBlank() || name.startsWith("tun") || name.startsWith("ppp")) return null
        return currentLinkProperties
    }

    fun currentInterfaceName(): String? = usableCachedLp()?.interfaceName ?: physicalLinkProperties()?.interfaceName

    /**
     * v156 (Dec 17 Android 16 SELinux fix): resolves the interface index using
     * [java.net.NetworkInterface.getByName] (if_nametoindex syscall), which works
     * across Android 9–16 without touching SELinux-restricted `/sys/class/net`.
     */
    internal fun resolveInterfaceIndex(name: String): Int? {
        if (name.isBlank()) return null
        return runCatching {
            java.net.NetworkInterface.getByName(name)?.index?.takeIf { it > 0 }
        }.getOrNull()
    }

    fun currentInterfaceIndex(): Int? {
        val name = currentInterfaceName() ?: return null
        return resolveInterfaceIndex(name)
    }

    /** v147: explicit physical-only name for socket binds — NEVER a VPN interface. */
    fun physicalInterfaceName(): String? = physicalLinkProperties()?.interfaceName

    fun currentNetworkIsExpensive(): Boolean =
        currentCapabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false

    private val appContext: Context get() = OtaredApplication.instance
}
