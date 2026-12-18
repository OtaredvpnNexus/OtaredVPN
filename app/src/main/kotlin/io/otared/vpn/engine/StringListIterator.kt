package io.otared.vpn.engine

import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.StringIterator

/** Simple StringIterator for the gomobile boundary. */
class StringListIterator(private val items: List<String>) : StringIterator {
    private val iter = items.iterator()
    override fun hasNext(): Boolean = iter.hasNext()
    override fun next(): String = iter.next()
    override fun len(): Int = items.size
}

/** Last interface-set summary journaled (dedupe across frequent re-enumerations). */
private var lastLoggedSet: String? = null

/** Empty network interface list (libbox falls back to its own detection). */
class EmptyInterfacesIterator : NetworkInterfaceIterator {
    override fun hasNext(): Boolean = false
    override fun next(): NetworkInterface = NetworkInterface()
}

/**
 * Enumerates the device's real network interfaces for the engine (SFA-style).
 * libbox builds its default-interface finder from this list — an empty list
 * leaves the engine without a usable default interface record after every
 * network event ("find updated interface" errors, lost rebinding).
 *
 * v2.4.4: libbox re-enumerates every few seconds, so per-interface journaling
 * flooded the engine log (~22 lines per enumeration). Only a CHANGE of the
 * interface set and build failures are journaled now — enough forensics at
 * a fraction of the noise.
 */
class SystemInterfacesIterator(private val context: android.content.Context) : NetworkInterfaceIterator {
    private val tag = "iface"

    /**
     * v156 (Dec 17 Android 16 SELinux fix):
     * On Android 10+ (SDK 29+), prefer ConnectivityManager (LinkProperties +
     * NetworkCapabilities) to enumerate active interfaces with real MTU, CIDR
     * addresses, DNS servers, metered status, and POSIX if_nametoindex index —
     * avoiding unnecessary netlink_route_socket bind() dumps from
     * NetworkInterface.getNetworkInterfaces() (b/155595000). Falls back to
     * Java NetworkInterface enumeration on Android 9 or when CM returns empty.
     */
    private val builtInterfaces: List<NetworkInterface> = buildInterfaceList()
    private var position = 0

    init {
        val summary = builtInterfaces.joinToString(",") { "${it.name}#${it.index}" }
        if (lastLoggedSet != summary) {
            lastLoggedSet = summary
            EngineLog.step(context, "$tag: enumerated ${builtInterfaces.size} interfaces ($summary)")
        }
    }

    override fun hasNext(): Boolean = position < builtInterfaces.size

    override fun next(): NetworkInterface = builtInterfaces[position++]

    private fun buildInterfaceList(): List<NetworkInterface> {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            val fromCm = buildFromConnectivityManager()
            if (fromCm.isNotEmpty()) return fromCm
        }
        val raw = runCatching {
            java.net.NetworkInterface.getNetworkInterfaces()?.toList() ?: emptyList()
        }.getOrDefault(emptyList())
        return raw.mapNotNull { nif ->
            runCatching { buildFromJava(nif) }
                .onFailure { EngineLog.step(context, "$tag: build ${nif.name} FAIL: ${it.message}") }
                .getOrNull()
        }
    }

    private fun buildFromConnectivityManager(): List<NetworkInterface> = runCatching {
        val cm = context.getSystemService(android.net.ConnectivityManager::class.java) ?: return emptyList()
        val seen = LinkedHashSet<String>()
        val result = mutableListOf<NetworkInterface>()
        val networks = buildList {
            cm.activeNetwork?.let { add(it) }
            @Suppress("DEPRECATION")
            cm.allNetworks.forEach { if (!contains(it)) add(it) }
        }
        for (net in networks) {
            val lp = cm.getLinkProperties(net) ?: continue
            val ifName = lp.interfaceName?.takeIf { it.isNotBlank() } ?: continue
            if (!seen.add(ifName)) continue
            val caps = cm.getNetworkCapabilities(net)
            val idx = DefaultNetworkMonitor.resolveInterfaceIndex(ifName) ?: 0
            val cidrs = lp.linkAddresses.mapNotNull { la ->
                la.address?.hostAddress?.let { host ->
                    "${host.substringBefore('%')}/${la.prefixLength}"
                }
            }
            val dnsList = lp.dnsServers.mapNotNull { it.hostAddress?.substringBefore('%') }
            val gwList = lp.routes.mapNotNull { it.gateway?.hostAddress?.substringBefore('%') }.distinct()
            val isMetered = caps?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
            val ifType = when {
                caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) == true -> Libbox.InterfaceTypeWIFI
                caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) == true -> Libbox.InterfaceTypeCellular
                caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) == true -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }
            var f = 0x1 // IFF_UP
            if (ifName == "lo") f = f or 0x8 // IFF_LOOPBACK
            if (caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true ||
                ifName.startsWith("tun") || ifName.startsWith("rmnet")
            ) {
                f = f or 0x10 // IFF_POINTOPOINT
            }
            result += NetworkInterface().apply {
                name = ifName
                index = idx
                mtu = lp.mtu.takeIf { it > 0 } ?: 1500
                flags = f
                type = ifType
                addresses = StringListIterator(cidrs)
                dnsServer = StringListIterator(dnsList)
                gateway = StringListIterator(gwList)
                metered = isMetered
            }
        }
        result
    }.getOrDefault(emptyList())

    private fun buildFromJava(nif: java.net.NetworkInterface): NetworkInterface {
        return NetworkInterface().apply {
            name = nif.name
            index = nif.index
            mtu = runCatching { nif.mtu }.getOrDefault(1500)
            flags = flagsOf(nif)
            type = typeOf(nif)
            // sing-box parses these with netip.MustParsePrefix — "addr/prefix" CIDR form.
            // Strip IPv6 zone ("%wlan0") before handing the prefix over.
            addresses = StringListIterator(
                nif.interfaceAddresses.mapNotNull { ia ->
                    ia.address?.hostAddress?.let { host ->
                        "${host.substringBefore('%')}/${ia.networkPrefixLength}"
                    }
                }
            )
            dnsServer = StringListIterator(emptyList())
            gateway = StringListIterator(emptyList())
            metered = false
        }
    }

    private fun flagsOf(nif: java.net.NetworkInterface): Int {
        var f = 0
        if (runCatching { nif.isUp }.getOrDefault(false)) f = f or 0x1        // IFF_UP
        if (runCatching { nif.isLoopback }.getOrDefault(false)) f = f or 0x8  // IFF_LOOPBACK
        if (runCatching { nif.isPointToPoint }.getOrDefault(false)) f = f or 0x10 // IFF_POINTOPOINT
        if (runCatching { nif.supportsMulticast() }.getOrDefault(false)) f = f or 0x40 // IFF_MULTICAST
        return f
    }

    private fun typeOf(nif: java.net.NetworkInterface): Int = when {
        runCatching { nif.isLoopback }.getOrDefault(false) -> Libbox.InterfaceTypeOther
        runCatching { nif.isPointToPoint }.getOrDefault(false) -> Libbox.InterfaceTypeCellular
        nif.name.startsWith("wlan") -> Libbox.InterfaceTypeWIFI
        nif.name.startsWith("eth") || nif.name.startsWith("usb") -> Libbox.InterfaceTypeEthernet
        else -> Libbox.InterfaceTypeOther
    }
}
