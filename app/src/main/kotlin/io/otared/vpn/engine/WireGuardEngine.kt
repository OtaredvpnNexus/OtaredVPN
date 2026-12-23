package io.otared.vpn.engine

import android.content.Context
import android.net.TrafficStats
import android.net.VpnService
import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.parser.WireguardConfParser
import io.otared.core.net.ConnectTimelineHub
import io.otared.core.util.SessionClock
import io.otared.vpn.OtaredApplication
import io.otared.vpn.R
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.SecurityEventLog
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.data.WgTunnel
import io.otared.vpn.engine.trade.TradeModeEngine
import io.otared.core.diagnostics.ImportDiagnostics
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock

/**
 * WireGuard connection lifecycle.
 *
 * v2.4.3 — CORE MODE: WireGuard no longer runs on wireguard-android's
 * GoBackend (libwg-go.so). The device report showed a native SIGSEGV inside
 * libwg-go.so: this app shipped TWO Go runtimes in one process (libbox.so from
 * sing-box AND libwg-go.so from wireguard-android) — an unsupported gomobile
 * combination whose runtime symbol interposition segfaults under load
 * (golang/go#21586). WireGuard now runs as a sing-box `wireguard` ENDPOINT
 * through the SAME OtaredVpnService used by server profiles: one Go runtime,
 * one TUN, one verification path (the service's real egress probe gates
 * CONNECTED exactly like profiles). libwg-go.so is excluded from packaging.
 *
 * CONNECTED is reported ONLY after the service verified real egress through
 * the tunnel — never on interface-up alone.
 */
enum class WgState {
    DISCONNECTED, PREPARING, CONNECTING, ESTABLISHING_TUNNEL, VERIFYING_CONNECTION,
    CONNECTED, RECONNECTING, DISCONNECTING, ERROR,
}

/** OpenVPN states that hold, acquire, or are tearing down the TUN — arbitration set. */
internal val ACTIVE_OVPN_STATES: Set<OvpnState> = setOf(
    OvpnState.PREPARING, OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL,
    OvpnState.VERIFYING_CONNECTION, OvpnState.CONNECTED, OvpnState.DISCONNECTING,
)

object WireGuardEngine {

    data class WgStats(
        val rxBytes: Long = 0,
        val txBytes: Long = 0,
        val connectedAt: Long = 0,
        val lastHandshakeAt: Long = 0,
    )

    // v2.9.20: observable — the WG screen previously mirrored this in a local
    // remember{} that reset on every tab switch, so isEngaged went false while
    // the session was still live and the disconnect button became a silent
    // no-op ("disconnect doesn't work in the WireGuard tab" — v2.9.19 report).
    private val _activeTunnelId = MutableStateFlow<Long?>(null)
    val activeTunnelId: StateFlow<Long?> = _activeTunnelId

    /** True while THIS engine owns the sing-box service (core-mode session). */
    @Volatile private var coreSession = false

    /** True when the service reached STARTED at least once in this session. */
    @Volatile private var everStarted = false

    /** True while a user-initiated disconnect is in flight (suppresses reconnect mapping). */
    @Volatile private var disconnecting = false
    /** Phase 1 cancel guard: bumped on every connect/disconnect to abort superseded PREPARING work. */
    private val connectSeq = java.util.concurrent.atomic.AtomicLong(0L)
    @Volatile private var connectJob: Job? = null
    private var statsJob: Job? = null

    /**
     * Per-UID kernel counters snapshot taken at CONNECTED — session volume is
     * the delta from that moment (same honest approach as OpenVpnEngine).
     * For WireGuard this measures the encapsulated UDP traffic to the peer,
     * which includes the small WireGuard protocol overhead.
     */
    private var baseRx = TrafficStats.UNSUPPORTED.toLong()
    private var baseTx = TrafficStats.UNSUPPORTED.toLong()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _state = MutableStateFlow(WgState.DISCONNECTED)
    val state: StateFlow<WgState> = _state

    private val _stats = MutableStateFlow(WgStats())
    val stats: StateFlow<WgStats> = _stats

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError

    /** Kept for API compatibility — the GoBackend it used to initialize is gone. */
    fun init(context: Context) {
        ImportDiagnostics.record(
            ImportDiagnostics.Severity.DEBUG, "ENGINE", "ENGINE", "WireGuard",
            "core-mode engine ready (no libwg-go — wireguard runs inside sing-box)",
        )
    }

    fun isPermissionGranted(context: Context): Boolean = VpnService.prepare(context) == null

    /** Display-safe tunnel label for logs/notifications (never config contents). */
    private fun label(tunnel: WgTunnel): String {
        val raw = tunnel.name.ifBlank { "wg-${tunnel.id}" }
        return raw.take(48)
    }

    /**
     * Cleans names that came from file imports (uri.lastPathSegment can be
     * "raw:/storage/.../file" on some providers) into a display name.
     */
    fun displayName(tunnel: WgTunnel): String =
        tunnel.name.substringAfterLast('/').substringBeforeLast('.').ifBlank { "wg-${tunnel.id}" }

    fun connect(context: Context, tunnel: WgTunnel, allowWhileReconnecting: Boolean = false) {
        // code154-license RESTORATION: engine-level gate mirroring the
        // service-level check (the code154 log shows the service refusing
        // with `license: LOCKED — engine start refused` while the engine
        // state machine already armed PREPARING). Fails honestly BEFORE any
        // state change — the UI can never show a connecting session that the
        // service will refuse.
        if (!io.otared.vpn.license.LicenseGate.isUnlocked()) {
            EngineLog.step(context, "license: LOCKED — wg engine start refused")
            _lastError.value = "license locked — activate the app first"
            return
        }
        // v153.4: the AUTO-RECONNECT path re-drives this same proven flow so
        // every retry gets FRESH DNS resolution + endpoint injection + a
        // rebuilt config — restarting the service with the stale pre-built
        // JSON kept hitting a dead endpoint after a carrier re-assignment or
        // a changed DNS record. RECONNECTING is then an allowed entry state;
        // every other busy state still returns.
        if (_state.value == WgState.PREPARING || _state.value == WgState.CONNECTING ||
            _state.value == WgState.ESTABLISHING_TUNNEL || _state.value == WgState.VERIFYING_CONNECTION ||
            _state.value == WgState.CONNECTED ||
            (_state.value == WgState.RECONNECTING && !allowWhileReconnecting)
        ) return
        _lastError.value = null
        disconnecting = false
        val mySeq = connectSeq.incrementAndGet()
        io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("wg connect#$mySeq")
        _state.value = WgState.PREPARING
        EngineLog.step(OtaredApplication.instance, "wg-core: connect requested (session=$mySeq, tunnel=${label(tunnel)})")
        ConnectTimelineHub.session.mark("wg_connect_requested")
        connectJob?.cancel()
        connectJob = scope.launch {
            if (disconnecting || connectSeq.get() != mySeq) return@launch
            // v2.1.0 CENTRALIZED SINGLE-TUN ARBITRATION: serialize through
            // ConnectionCoordinator.arbitrationMutex and join any in-flight
            // OpenVPN teardown via awaitStopped() so WireGuard NEVER races a
            // dying :openvpn process or active sing-box session (Code 157 fix).
            ConnectionCoordinator.arbitrationMutex.withLock {
                if (disconnecting || connectSeq.get() != mySeq) return@withLock
                if (OpenVpnEngine.state.value in ACTIVE_OVPN_STATES) {
                    if (OpenVpnEngine.state.value != OvpnState.DISCONNECTING) {
                        EngineLog.step(OtaredApplication.instance, "wg-core: OpenVPN session active — stopping it first (central arbitration)")
                        runCatching { OpenVpnEngine.disconnect() }
                    } else {
                        EngineLog.step(OtaredApplication.instance, "wg-core: awaiting in-flight OpenVPN disconnect (central arbitration)")
                    }
                }
                runCatching { OpenVpnEngine.awaitStopped("wg-core arbitration") }
                if (disconnecting || connectSeq.get() != mySeq) return@withLock
                if (EngineController.serviceStatus.value != ServiceStatus.STOPPED) {
                    EngineLog.step(OtaredApplication.instance, "wg-core: a sing-box session holds the TUN — stopping it first (central arbitration)")
                    runCatching { OtaredVpnService.stop(OtaredApplication.instance) }
                    val svcDeadline = System.currentTimeMillis() + 5_000
                    while (System.currentTimeMillis() < svcDeadline &&
                        EngineController.serviceStatus.value != ServiceStatus.STOPPED
                    ) delay(50)
                }
            }
            if (disconnecting || connectSeq.get() != mySeq) return@launch
            // v113 STAGE TIMING (brief item 6): every connect stage is timed so
            // the exported log shows exactly where the connect time goes.
            val stageT0 = System.currentTimeMillis()
            var parseMs = 0L; var resolveMs = 0L; var buildMs = 0L
            // PARSE: the core parser (same one that builds WG subscription profiles)
            val serverConfig = try {
                WireguardConfParser.parse(tunnel.configText)
            } catch (e: Exception) {
                EngineLog.step(OtaredApplication.instance, "wg-core: config parse FAILED: ${e.message?.take(80)}")
                _state.value = WgState.ERROR
                _lastError.value = e.message ?: "invalid WireGuard configuration"
                ImportDiagnostics.error("ENGINE", "WireGuard", "parse", e, configId = tunnel.id.toString())
                ConnectionHistory.record("WIREGUARD", tunnel.name, "ERROR", _lastError.value ?: "")
                return@launch
            }
            parseMs = System.currentTimeMillis() - stageT0
            EngineLog.step(OtaredApplication.instance, "wg-core: config parsed ok")
            ImportDiagnostics.success("ENGINE", "WireGuard", "configuration parsed", tunnel.id.toString(), 0)
            val wg = serverConfig.proxy as? io.otared.core.model.ProxyConfig.Wireguard
            if (wg == null) {
                EngineLog.step(OtaredApplication.instance, "wg-core: not a WireGuard profile — refusing to start")
                _state.value = WgState.ERROR
                _lastError.value = "not a WireGuard configuration"
                ConnectionHistory.record("WIREGUARD", tunnel.name, "ERROR", _lastError.value ?: "")
                return@launch
            }
            EngineLog.step(
                OtaredApplication.instance,
                "wg-core: peer=${wg.peerEndpoint} " +
                    "allowedIps=${wg.allowedIps.ifEmpty { listOf("0.0.0.0/0 (default)") }.joinToString(",")}",
            )
            EngineLog.step(
                OtaredApplication.instance,
                "wg-core: keys fp priv=${keyFp(wg.privateKey)} peer=${keyFp(wg.peerPublicKey)} " +
                    "psk=${wg.preSharedKey?.let { keyFp(it) } ?: "none"} (masked)",
            )
            // v107: TUNNEL IDENTITY FINGERPRINT — one stable number over the
            // WHOLE WG identity as imported (peer public key + endpoint +
            // PSK presence + private key), computed BEFORE the endpoint-IP
            // injection so it never drifts with DNS. Why: a WireGuard server
            // answers by PEER KEY ONLY — it cannot tell which app sent the
            // packet. So "the old app connects, this app gets silence" can
            // only mean the two apps hold DIFFERENT tunnel identities, or the
            // peer state changed provider-side between the two handshakes.
            // Re-importing the exact file the other app connects with and
            // comparing this fp settles it on the device in one connect.
            EngineLog.step(
                OtaredApplication.instance,
                "wg-core: tunnel identity fp=" + keyFp(
                    wg.peerPublicKey + "|" + wg.peerEndpoint.trim() + "|" +
                        (wg.preSharedKey?.takeIf { it.isNotBlank() }?.let { "psk" } ?: "nopsk") + "|" + wg.privateKey,
                ) + " (stable over peer key+endpoint+psk+private key — same fp = same tunnel data)",
            )

            // ===== 2.9.9-PARITY RESTORATION (v105, user order) =====
            // The post-2.9.9 connect-path additions — the v92 physical-network
            // endpoint resolution/injection and the WgHandshakeProbe preflight
            // — are REMOVED from the hot path. The 2.9.9-era flow is exactly:
            // parse → build → hand the config to the shared sing-box service
            // → egress-gated CONNECTED → auto-reconnect. The endpoint goes
            // into the config AS-IS (domain or IP); sing-box resolves it
            // internally, exactly like the version the user verified working.
            //
            // v106 EVIDENCE-DRIVEN AMENDMENT: the code105 device log
            // (17:19:57) proved the ONE 2.9.9 assumption that cannot hold on
            // this network — with a DOMAIN endpoint, sing-box resolves it
            // INSIDE the tunnel bootstrap, whose DNS is 8.8.8.8:53 UDP, a
            // path this network silently drops (core log: "outbound packet
            // connection to 8.8.8.8:53" after 6-8s, then "lookup failed for
            // s97dl.andromobile.online: context deadline exceeded" →
            // "failed to send handshake initiation: no known endpoint for
            // peer" — the handshake NEVER left the phone). So the endpoint
            // is resolved HERE, on the physical network, BEFORE any tunnel
            // exists: carrier DnsResolver first (domestic DNS answers this
            // domain), raw A-queries to public resolvers as backup,
            // poisoned/private records dropped, and the winning IP injected
            // into the config. If nothing resolves, the domain rides the
            // config untouched (the honest failure path stays). The
            // handshake probe stays DELETED — this is resolution only.
            runCatching {
                val original = wg.peerEndpoint.trim()
                val host = if (original.startsWith("[")) {
                    original.substringAfter('[').substringBefore(']')
                } else original.substringBeforeLast(':')
                val port = if (original.startsWith("[")) {
                    original.substringAfter("]:").toIntOrNull()
                } else original.substringAfterLast(':').toIntOrNull()
                val isIpLiteral = Regex("^(\\d{1,3}\\.){3}\\d{1,3}$").containsMatchIn(host) || host.contains(':')
                if (isIpLiteral || host.isBlank() || port == null) {
                    EngineLog.step(
                        OtaredApplication.instance,
                        "wg-core: endpoint $original is an IP literal — no resolution needed",
                    )
                } else {
                    // v113: the three DNS legs race on a bounded pool (was
                    // serial: blocked system resolver + 2×2.5s public queries
                    // could burn ~8s before the tunnel build even started).
                    val resolveT0 = System.currentTimeMillis()
                    val (carrier, public) = io.otared.vpn.data.ServerAddressResolver
                        .resolveWgDetailedConcurrent(OtaredApplication.instance, host)
                    resolveMs = System.currentTimeMillis() - resolveT0
                    val carrierOk = carrier.filter { io.otared.vpn.data.ServerAddressResolver.isRoutableIpv4(it) }
                    val publicOk = public.filter { io.otared.vpn.data.ServerAddressResolver.isRoutableIpv4(it) }
                    val dropped = (carrier + public).filter { !io.otared.vpn.data.ServerAddressResolver.isRoutableIpv4(it) }
                    EngineLog.step(
                        OtaredApplication.instance,
                        "wg-core: physical-network resolve of $host — carrier=[${carrier.joinToString(", ")}] " +
                            "public(1.1.1.1/8.8.8.8)=[${public.joinToString(", ")}]" +
                            (if (dropped.isNotEmpty()) " — DROPPED poisoned/private: ${dropped.joinToString(", ")}" else ""),
                    )
                    val overlap = carrierOk.intersect(publicOk.toSet()).toList()
                    if (overlap.isEmpty() && carrierOk.isNotEmpty() && publicOk.isNotEmpty()) {
                        EngineLog.step(
                            OtaredApplication.instance,
                            "wg-core: DNS DIVERGENCE — carrier and public resolvers answer different IPs for $host " +
                                "(poisoning signature); preferring the carrier answer (domestic DNS, correct for this domain)",
                        )
                    }
                    val chosen = when {
                        overlap.isNotEmpty() -> overlap
                        carrierOk.isNotEmpty() -> carrierOk
                        publicOk.isNotEmpty() -> publicOk
                        else -> io.otared.vpn.data.ServerAddressResolver
                            .resolveBlocking(OtaredApplication.instance, host).orEmpty()
                    }
                    if (chosen.isEmpty()) {
                        EngineLog.step(
                            OtaredApplication.instance,
                            "wg-core: $host resolved to NOTHING usable on the physical network — the domain rides the config (the egress verdict will name the consequence)",
                        )
                    } else {
                        val old = wg.peerEndpoint
                        wg.peerEndpoint = "${chosen.first()}:$port"
                        EngineLog.step(
                            OtaredApplication.instance,
                            "wg-core: endpoint INJECTED — $old → ${wg.peerEndpoint} (handshakes fly to this exact IP; candidates: ${chosen.joinToString(", ")})",
                        )
                    }
                }
            }.onFailure { e ->
                EngineLog.step(OtaredApplication.instance, "wg-core: endpoint resolution skipped: ${e.message?.take(80)}")
            }

            // ===== VERIFIED-ERA CONNECT PATH (restored, a57a24e) =====
            // This is the code shape whose sessions the user verified working
            // on the device: parse -> build the config -> hand it to the
            // shared sing-box service -> done. The endpoint host goes into the
            // config AS-IS (the engine resolved it internally back then);
            // NO pre-dialing, NO handshake probes, NO endpoint rotation, NO
            // bind_interface, NO ICMP pings. The service's real egress gate
            // (master rule: CONNECTED only with actual tunnel traffic) decides
            // the outcome honestly, exactly like the approved version.
            // v104 CODE100 PARITY: the settings are the verified-era shape —
            // v110: the TUN MTU now goes through effectiveMtu's WG cap (1420).
            // The code109 device log rode tun-mtu=9000 raw: TCP inside the
            // tunnel negotiated ~9KB segments, each becoming a fragmented
            // outer UDP datagram (handshake-sized packets are small, so the
            // handshake ANSWERED while the data plane stayed at zero return
            // bytes). 1420 is the official WireGuard app's effective default
            // and the parser-level cap this builder already documents.
            // coreLogFile stays wired (pure diagnostic).
            val physicalIface = io.otared.vpn.engine.DefaultNetworkMonitor.physicalInterfaceName()
            val physicalIfIndex = physicalIface?.let {
                io.otared.vpn.engine.DefaultNetworkMonitor.resolveInterfaceIndex(it)
            }
            val settings = EngineSettings(
                mtu = EngineSettings.effectiveMtu(isWireguard = true, SettingsRepository.tunMtu),
                coreLogFile = java.io.File(OtaredApplication.instance.filesDir, "core.log").absolutePath,
                tunStack = SettingsRepository.tunStack,
                dnsStrategy = SettingsRepository.dnsStrategy,
                remoteDns = SettingsRepository.remoteDns,
                directDns = SettingsRepository.directDns,
                blockAds = SettingsRepository.blockAds,
                bypassLan = SettingsRepository.bypassLan,
                clashApiEnabled = true,
                // v156 ROOT-CAUSE FIX (Dec 17 Android 16 device log):
                // Do NOT set `bind_interface` on non-root Android. In sing-box's
                // common/dialer/default.go, a non-empty `bind_interface` executes
                // SO_BINDTODEVICE (requires CAP_NET_RAW -> EPERM in untrusted_app)
                // AND skips the `else if` branch that calls AutoDetectInterfaceControl
                // (VpnService.protect(fd)). That is why both Dec 17 WG sessions logged
                // ZERO protect() calls and failed every handshake. Omitting
                // bind_interface while supplying the real positive ifindex via
                // DefaultNetworkMonitor lets libbox invoke VpnService.protect(fd)
                // (with Network.bindSocket physical-network fallback) on Android 9–16.
                bindInterfaceName = "",
            )
            EngineLog.step(
                OtaredApplication.instance,
                "wg-core: endpoint socket uses VpnService.protect(fd) via auto_detect_interface " +
                    "(physical=${physicalIface ?: "unknown"}, ifindex=${physicalIfIndex ?: -1}, bind_interface=omitted, v156)",
            )
            val json = try {
                SingBoxConfigBuilder.build(serverConfig, settings).toString()
            } catch (e: Exception) {
                EngineLog.step(OtaredApplication.instance, "wg-core: config build FAIL: ${e.message?.take(80)}")
                _state.value = WgState.ERROR
                _lastError.value = e.message ?: "wireguard config build failed"
                ImportDiagnostics.error("ENGINE", "WireGuard", "BUILD", e, configId = tunnel.id.toString())
                ConnectionHistory.record("WIREGUARD", tunnel.name, "ERROR", _lastError.value ?: "")
                return@launch
            }
            buildMs = System.currentTimeMillis() - stageT0 - parseMs - resolveMs
            // v112: log the RESOLVED tun mtu (settings.mtu — WG forces 1420),
            // not the raw global setting (9000) — the old line suggested a
            // 9000-byte TUN that never existed (openTun logged 1420).
            EngineLog.step(OtaredApplication.instance, "wg-core: sing-box config built (${json.length} bytes, tun-mtu=${settings.mtu})")
            // v115 (brief item 6): on-device PROOF of the TUN inbound address
            // normalization — the code114 device log still showed
            // "need one more IPv4 address in first prefix for system stack",
            // so the next log must state EXACTLY what the tun-in received.
            // The builder widens a /32 (or bare) IPv4 to /30 and a /128 IPv6
            // to /126; the IP itself — the inner packet source the server's
            // cryptokey routing accepts — is never touched, and the wireguard
            // ENDPOINT keeps the profile's own values.
            runCatching {
                val wgProxy = serverConfig.proxy as? io.otared.core.model.ProxyConfig.Wireguard
                val tunAddrs = wgProxy?.addresses.orEmpty()
                    .joinToString(", ") { io.otared.core.builder.SingBoxConfigBuilder.normalizeTunPrefix(it) }
                EngineLog.step(
                    OtaredApplication.instance,
                    "wg-core: tun inbound address=[$tunAddrs] (v115 — /32 widened to /30 for the sing-tun system stack; endpoint keeps profile values)",
                )
            }
            // v113 STAGE TIMING — per-stage connect cost, visible in every log.
            EngineLog.step(
                OtaredApplication.instance,
                "wg-core: stage timing — parse ${parseMs}ms, resolve ${resolveMs}ms, build ${buildMs}ms, " +
                    "pre-service total ${System.currentTimeMillis() - stageT0}ms (v113)",
            )

            // v2.9.20: parse→build key round-trip (read-only diagnostic). A
            // builder that drops or re-encodes a key produces a handshake the
            // server silently ignores — catch it here, never on the wire.
            runCatching {
                val root = kotlinx.serialization.json.Json.parseToJsonElement(json) as kotlinx.serialization.json.JsonObject
                val ep = (root["endpoints"] as? kotlinx.serialization.json.JsonArray)?.firstOrNull() as? kotlinx.serialization.json.JsonObject
                val priv = (ep?.get("private_key") as? kotlinx.serialization.json.JsonPrimitive)?.content
                val peerPub = ((ep?.get("peers") as? kotlinx.serialization.json.JsonArray)?.firstOrNull()
                    as? kotlinx.serialization.json.JsonObject)?.get("public_key") as? kotlinx.serialization.json.JsonPrimitive
                val ok = priv == wg.privateKey && peerPub?.content == wg.peerPublicKey
                EngineLog.step(
                    OtaredApplication.instance,
                    if (ok) "wg-core: key round-trip OK — parsed keys survive into the built config"
                    else "wg-core: key round-trip FAIL — the built config lost/altered a key",
                )
            }

            if (disconnecting || connectSeq.get() != mySeq) {
                EngineLog.step(OtaredApplication.instance, "wg-core: connect cancelled before service start — aborting")
                return@launch
            }
            _activeTunnelId.value = tunnel.id
            coreSession = true
            everStarted = false
            disconnecting = false
            _stats.value = WgStats()
            OtaredVpnService.pendingWgConfig = json to label(tunnel)
            SettingsRepository.startedByUser = true
            EngineController.startedByUser = true
            DefaultNetworkMonitor.start()
            _state.value = WgState.CONNECTING
            OtaredVpnService.start(context)
            EngineLog.step(OtaredApplication.instance, "wg-core: service start requested")
            // further state transitions arrive through the serviceStatus observer
        }
    }

    /**
     * v2.9.20: 8-hex-char SHA-256 prefix of a key — diagnostic fingerprint
     * that never exposes key material (safe to share in exported logs).
     */
    private fun keyFp(key: String): String = runCatching {
        java.security.MessageDigest.getInstance("SHA-256")
            .digest(key.toByteArray())
            .take(4)
            .joinToString("") { "%02x".format(it) }
    }.getOrDefault("??")

    init {
        // Maps the shared sing-box service status onto WireGuard states while a
        // core-mode session is active. The service itself verifies REAL egress
        // before reporting STARTED — that is the handshake-equivalent gate.
        scope.launch {
            EngineController.serviceStatus.collect { st ->
                if (!coreSession) return@collect
                when (st) {
                    ServiceStatus.STARTING ->
                        if (_state.value != WgState.CONNECTING && _state.value != WgState.VERIFYING_CONNECTION &&
                            _state.value != WgState.CONNECTED
                        ) _state.value = WgState.CONNECTING
                    ServiceStatus.VERIFYING -> _state.value = WgState.VERIFYING_CONNECTION
                    ServiceStatus.STARTED -> {
                        everStarted = true
                        if (_state.value != WgState.CONNECTED) {
                            _state.value = WgState.CONNECTED
                            ConnectTimelineHub.session.mark("wg_connected")
                            _stats.value = WgStats(connectedAt = SessionClock.now())
                            startStatsPolling()
                            TradeModeEngine.onTunnelConnected(OtaredApplication.instance)
                            ConnectionHistory.record("WIREGUARD", _activeTunnelId.value?.let {
                                io.otared.vpn.data.WgTunnelRepository.get(it)?.name
                            } ?: "wireguard", "CONNECT")
                            EngineLog.step(OtaredApplication.instance, "wg-core: egress verified — CONNECTED")
                        }
                    }
                    ServiceStatus.STOPPED -> {
                        if (disconnecting) {
                            // user-initiated disconnect completed
                            finishSession()
                            _state.value = WgState.DISCONNECTED
                        } else if (everStarted && SettingsRepository.startedByUser && SettingsRepository.autoReconnect) {
                            // unexpected drop — the service auto-reconnects with the
                            // pending WG config; keep the session alive visually
                            finishStats()
                            _state.value = WgState.RECONNECTING
                        } else {
                            val failed = !everStarted
                            finishSession()
                            if (failed) {
                                _lastError.value = OtaredApplication.instance.getString(
                                    R.string.wg_err_generic, "endpoint unreachable or config invalid",
                                )
                                ConnectionHistory.record("WIREGUARD", _activeTunnelId.value?.let {
                                    io.otared.vpn.data.WgTunnelRepository.get(it)?.name
                                } ?: "wireguard", "ERROR", _lastError.value ?: "")
                            }
                            _state.value = if (failed) WgState.ERROR else WgState.DISCONNECTED
                            SecurityEventLog.shared(OtaredApplication.instance).record(
                                "TUNNEL_DOWN",
                                if (failed) "WireGuard tunnel failed to start"
                                else "WireGuard tunnel stopped",
                            )
                        }
                    }
                    else -> {}
                }
            }
        }
    }

    fun disconnect(tunnel: WgTunnel) {
        val disconnectReqAt = android.os.SystemClock.elapsedRealtime()
        EngineLog.step(OtaredApplication.instance, "wg-core: disconnect requested (state=${_state.value}, t=$disconnectReqAt)")
        if (_state.value == WgState.DISCONNECTED || _state.value == WgState.DISCONNECTING) return
        connectSeq.incrementAndGet()
        connectJob?.cancel()
        connectJob = null
        io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("wg user disconnect")
        _state.value = WgState.DISCONNECTING
        val st = _stats.value
        val duration = if (st.connectedAt > 0) SessionClock.since(st.connectedAt) else 0
        ConnectionHistory.record(
            "WIREGUARD", tunnel.name, "DISCONNECT", durationMs = duration, rx = st.rxBytes, tx = st.txBytes,
        )
        disconnecting = true
        SettingsRepository.startedByUser = false
        EngineController.startedByUser = false
        OtaredVpnService.pendingWgConfig = null
        OtaredVpnService.stop(OtaredApplication.instance)
        // v156 instant cancel fix: whenever the shared service is STILL STOPPED
        // (e.g., disconnect pressed during PREPARING or early CONNECTING before
        // onStartCommand ran), no STOPPED transition will arrive from serviceStatus
        // — finalize immediately so the UI never hangs in DISCONNECTING.
        if (EngineController.serviceStatus.value == ServiceStatus.STOPPED) {
            finishSession()
            _state.value = WgState.DISCONNECTED
            EngineLog.step(
                OtaredApplication.instance,
                "wg-core: disconnect finalized immediately (${android.os.SystemClock.elapsedRealtime() - disconnectReqAt}ms — service was not running)",
            )
        }
    }

    /** Called by the service when auto-reconnect gives up on a core-mode session. */
    fun onReconnectGiveUp() {
        if (!coreSession) return
        EngineLog.step(OtaredApplication.instance, "wg-core: auto-reconnect gave up")
        finishSession()
        _lastError.value = "connection lost — auto-reconnect gave up"
        _state.value = WgState.ERROR
    }

    /** Consistency check for screens: core-mode truth lives in the service status. */
    fun refreshState() {
        if (!coreSession) return
        if (EngineController.serviceStatus.value == ServiceStatus.STOPPED &&
            _state.value in listOf(
                WgState.CONNECTED, WgState.CONNECTING, WgState.VERIFYING_CONNECTION,
                WgState.ESTABLISHING_TUNNEL, WgState.RECONNECTING,
            ) && !disconnecting && !(SettingsRepository.startedByUser && SettingsRepository.autoReconnect)
        ) {
            finishSession()
            _state.value = WgState.DISCONNECTED
        }
    }

    /** Releases everything owned by this session (the state value is set by the caller). */
    private fun finishSession() {
        SessionRestore.clear(OtaredApplication.instance) // v2.9.22-stable (69): deliberate end
        coreSession = false
        everStarted = false
        disconnecting = false
        _activeTunnelId.value = null
        finishStats()
        // stop the monitor only when no other engine needs it
        if (EngineController.serviceStatus.value != ServiceStatus.STARTED &&
            EngineController.serviceStatus.value != ServiceStatus.STARTING
        ) {
            runCatching { DefaultNetworkMonitor.stop() }
        }
    }

    private fun finishStats() {
        statsJob?.cancel()
        statsJob = null
        baseRx = TrafficStats.UNSUPPORTED.toLong()
        baseTx = TrafficStats.UNSUPPORTED.toLong()
        _stats.value = WgStats()
    }

    /**
     * Real session volume from kernel per-UID counters (delta since CONNECTED).
     * If the kernel does not support per-UID counters on this device the volume
     * stays at zero and the reason is logged once — never simulated numbers.
     */
    private fun startStatsPolling() {
        statsJob?.cancel()
        statsJob = scope.launch {
            baseRx = TrafficStats.getUidRxBytes(android.os.Process.myUid())
            baseTx = TrafficStats.getUidTxBytes(android.os.Process.myUid())
            if (baseRx == TrafficStats.UNSUPPORTED.toLong() || baseTx == TrafficStats.UNSUPPORTED.toLong()) {
                EngineLog.step(OtaredApplication.instance, "wg-core: per-UID traffic counters unsupported — volume stays 0")
                return@launch
            }
            var lastRx = -1L
            var lastTx = -1L
            while (isActive && _state.value == WgState.CONNECTED) {
                val rx = TrafficStats.getUidRxBytes(android.os.Process.myUid())
                val tx = TrafficStats.getUidTxBytes(android.os.Process.myUid())
                if (rx != TrafficStats.UNSUPPORTED.toLong() && tx != TrafficStats.UNSUPPORTED.toLong()) {
                    val deltaRx = (rx - baseRx).coerceAtLeast(0)
                    val deltaTx = (tx - baseTx).coerceAtLeast(0)
                    if (deltaRx != lastRx || deltaTx != lastTx) {
                        lastRx = deltaRx
                        lastTx = deltaTx
                        _stats.value = _stats.value.copy(
                            rxBytes = deltaRx,
                            txBytes = deltaTx,
                        )
                    }
                }
                val interactive = runCatching { OtaredApplication.instance.powerManager.isInteractive }.getOrDefault(true)
                delay(if (interactive) 1_500L else 10_000L)
            }
        }
    }
}
