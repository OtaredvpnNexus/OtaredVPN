package io.otared.vpn.engine.trade

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import io.otared.core.model.ConfigType
import io.otared.core.model.Security
import io.otared.core.model.Transport
import io.otared.core.trade.LatencyWindow
import io.otared.core.trade.ThroughputMath
import io.otared.core.trade.TradingAppSuggestions
import io.otared.core.trade.WsUpgradeVerdict
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.SecurityEventLog
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.data.TradeModeRepository
import io.otared.vpn.traffic.TrafficAnalyzer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.SocketFactory
import java.util.Base64

/**
 * v2.8.0 Trading Mode optimizations — every value comes from a REAL network
 * interaction or a REAL engine/system state; nothing is simulated. Features:
 *
 *  11. WebSocket Optimization  — real HTTP-upgrade probe of the ACTIVE
 *      config's WebSocket path (timings + verdict + alerts), periodic only
 *      while the user enables the toggle.
 *  12. TCP Optimization        — the tcp_fast_open dialer flag flows from
 *      SettingsRepository into EngineSettings (builder), applied on the next
 *      connect/reload; latency is read from the live quality monitor.
 *  13. Secure DNS Routing      — surfaces the real tunnel-vs-physical
 *      resolver state (verification, never a silent change).
 *  14. Network Switching Protection — surfaces the real current transport
 *      and the last recorded handover event (the protection itself already
 *      lives in DefaultNetworkMonitor + handoverGuard).
 *  15. Trading App Split Tunneling — writes the SAME engine per-app keys the
 *      Settings editor uses (include-mode quick set for trading apps).
 *  16. Trading Connection Diagnostics — one-shot real pass: latency/jitter/
 *      loss samples, exit IPs, tunnel-vs-physical DNS, download and upload
 *      throughput over the tunnel (Cloudflare speed endpoints).
 */
object TradingOptimizations {

    // ---------------- Feature 11: WebSocket probe ----------------

    data class WsProbeState(
        val ranAt: Long = 0,
        val verdict: String = "skipped",     // UPGRADED | SERVER_RESPONDS | UNREACHABLE | skipped
        val statusCode: String = "",
        val tcpMs: Long? = null,
        val tlsMs: Long? = null,
        val httpMs: Long? = null,
        val target: String = "",
        val detail: String = "",
    )

    private val _wsProbe = MutableStateFlow(WsProbeState())
    val wsProbe: StateFlow<WsProbeState> = _wsProbe

    @Volatile private var wsProbeRunning = false

    suspend fun runWsProbe(context: Context): WsProbeState = withContext(Dispatchers.IO) {
        val app = context.applicationContext
        if (wsProbeRunning) return@withContext _wsProbe.value
        wsProbeRunning = true
        try {
            val config = ProfileRepository.selectedProfile()?.serverConfig
            if (config == null) {
                return@withContext publish(WsProbeState(ranAt = now(), verdict = "skipped", detail = "no active profile"))
            }
            val wsLike = config.stream.transport == Transport.WS || config.stream.transport == Transport.HTTPUPGRADE
            val proxyFamily = config.type in setOf(ConfigType.VLESS, ConfigType.VMESS, ConfigType.TROJAN, ConfigType.SHADOWSOCKS)
            if (!wsLike || !proxyFamily) {
                return@withContext publish(
                    WsProbeState(ranAt = now(), verdict = "skipped", target = config.server,
                        detail = "active config is ${config.type.displayName}/${config.stream.transport.value} — probe applies to WebSocket transports"),
                )
            }
            val host = config.stream.wsHost ?: config.server
            val port = config.port
            val path = config.stream.wsPath ?: "/"
            val needTls = config.stream.security != Security.NONE
            val sni = config.stream.sni ?: host

            var tcpMs: Long? = null
            var tlsMs: Long? = null
            var httpMs: Long? = null
            var statusLine: String? = null
            var failure: String? = null

            try {
                val t0 = System.nanoTime()
                val socket = tunnelSocketFactory(app).createSocket()
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(host, port), 4000)
                tcpMs = (System.nanoTime() - t0) / 1_000_000

                val stream = if (needTls) {
                    val t1 = System.nanoTime()
                    val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                        .createSocket(socket, sni, port, true) as javax.net.ssl.SSLSocket
                    tlsMs = (System.nanoTime() - t1) / 1_000_000
                    ssl
                } else {
                    socket
                }

                stream.use { s ->
                    val t2 = System.nanoTime()
                    val key = Base64.getEncoder().encodeToString(ByteArray(16) { (it * 7 + 11).toByte() })
                    val request = buildString {
                        append("GET ").append(path).append(" HTTP/1.1\r\n")
                        append("Host: ").append(config.stream.wsHost ?: host).append("\r\n")
                        append("Upgrade: websocket\r\n")
                        append("Connection: Upgrade\r\n")
                        append("Sec-WebSocket-Key: ").append(key).append("\r\n")
                        append("Sec-WebSocket-Version: 13\r\n")
                        append("User-Agent: OtaredVPN/2.8\r\n\r\n")
                    }
                    s.getOutputStream().write(request.toByteArray(Charsets.ISO_8859_1))
                    s.getOutputStream().flush()
                    val reader = java.io.BufferedReader(InputStreamReader(s.getInputStream(), Charsets.ISO_8859_1))
                    statusLine = reader.readLine()
                    httpMs = (System.nanoTime() - t2) / 1_000_000
                }
            } catch (e: Exception) {
                failure = e.javaClass.simpleName
            }

            val verdict = WsUpgradeVerdict.classify(statusLine)
            val state = WsProbeState(
                ranAt = now(),
                verdict = verdict.name,
                statusCode = statusLine?.take(60) ?: "",
                tcpMs = tcpMs, tlsMs = tlsMs, httpMs = httpMs,
                target = "$host:$port$path",
                detail = failure?.let { "no HTTP answer ($it)" }
                    ?: when (verdict) {
                        WsUpgradeVerdict.UPGRADED -> "path speaks WebSocket (101)"
                        WsUpgradeVerdict.SERVER_RESPONDS -> "server reachable, rejects unauthenticated upgrade probe (expected without credentials)"
                        WsUpgradeVerdict.UNREACHABLE -> "no HTTP answer"
                    },
            )
            SecurityEventLog.shared(app).record("WS_OPT", "ws probe ${state.target}: ${state.verdict} ${state.statusCode}")
            publish(state)
        } finally {
            wsProbeRunning = false
        }
    }

    private fun publish(state: WsProbeState): WsProbeState {
        _wsProbe.value = state
        return state
    }

    private fun now(): Long = System.currentTimeMillis()

    // ---------------- Feature 16: diagnostics pass ----------------

    data class DiagResult(
        val ranAt: Long = 0,
        val pingMs: Double? = null,
        val p95Ms: Double? = null,
        val jitterMs: Double? = null,
        val lossPct: Double? = null,
        val downMbps: Double? = null,
        val upMbps: Double? = null,
        val exitIpv4: String? = null,
        val exitIpv6: String? = null,
        val tunnelDns: List<String> = emptyList(),
        val physicalDns: List<String> = emptyList(),
        val dnsVerdict: String = "unknown",
        val note: String = "",
    )

    private val _diagnostics = MutableStateFlow<DiagResult?>(null)
    val diagnostics: StateFlow<DiagResult?> = _diagnostics

    @Volatile private var diagRunning = false

    suspend fun runDiagnostics(context: Context): DiagResult = withContext(Dispatchers.IO) {
        val app = context.applicationContext
        if (diagRunning) return@withContext _diagnostics.value ?: DiagResult(ranAt = now(), note = "already running")
        diagRunning = true
        try {
            // latency / jitter / loss — five REAL TCP connects
            val window = LatencyWindow()
            repeat(5) {
                val t0 = System.nanoTime()
                val ok = runCatching {
                    tunnelSocketFactory(app).createSocket().use { s ->
                        s.connect(InetSocketAddress("1.1.1.1", 443), 3000)
                        true
                    }
                }.getOrDefault(false)
                if (ok) window.add((System.nanoTime() - t0) / 1_000_000.0) else window.addLoss()
            }
            val q = window.summary()

            // exit IPs (real HTTPS probes via the engine's own path)
            val v4 = runCatching { TrafficAnalyzer.fetchPublicIpv4() }.getOrNull()
            val v6 = runCatching { TrafficAnalyzer.fetchPublicIpv6() }.getOrNull()

            // DNS: tunnel vs physical resolvers (real system state)
            val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val vpnNet = vpnNetwork(app)
            val tunnelDns = vpnNet?.let { cm.getLinkProperties(it)?.dnsServers?.mapNotNull { a -> a.hostAddress } }.orEmpty()
            val physical = cm.allNetworks.firstOrNull { n ->
                cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
            }
            val physicalDns = physical?.let { cm.getLinkProperties(it)?.dnsServers?.mapNotNull { a -> a.hostAddress } }.orEmpty()
            val dnsVerdict = when {
                tunnelDns.isEmpty() -> "unknown (no tunnel resolvers visible)"
                physicalDns.isEmpty() -> "routed in tunnel (no physical resolvers visible)"
                tunnelDns.intersect(physicalDns.toSet()).isNotEmpty() -> "LEAK EVIDENCE — same resolver on both paths"
                else -> "routed in tunnel (resolvers differ from physical)"
            }

            // throughput — real transfers over the tunnel
            val down = measureDownload(app)
            val up = measureUpload(app)

            val note = buildList {
                if (v4 == null) add("exit-IPv4 probe failed")
                if (down == null) add("download probe failed")
                if (up == null) add("upload probe failed")
            }.joinToString("; ").ifBlank { "all probes completed" }

            val result = DiagResult(
                ranAt = now(),
                pingMs = q.avgMs, p95Ms = q.p95Ms, jitterMs = q.jitterMs,
                lossPct = q.lossPct.takeIf { q.attempts > 0 },
                downMbps = down, upMbps = up,
                exitIpv4 = v4, exitIpv6 = v6,
                tunnelDns = tunnelDns, physicalDns = physicalDns, dnsVerdict = dnsVerdict,
                note = note,
            )
            _diagnostics.value = result
            SecurityEventLog.shared(app).record(
                "DIAG",
                "diagnostics: ping=${result.pingMs?.toInt() ?: "-"}ms loss=${result.lossPct ?: "-"}% " +
                    "down=${result.downMbps ?: "-"}Mbps up=${result.upMbps ?: "-"}Mbps ip4=${result.exitIpv4 ?: "-"} dns=$dnsVerdict",
            )
            result
        } finally {
            diagRunning = false
        }
    }

    /** Real download: 3 MB from Cloudflare's speed endpoint over the tunnel. */
    private fun measureDownload(app: Context): Double? = runCatching {
        tunnelSocketFactory(app).createSocket().use { tcp ->
            tcp.connect(InetSocketAddress("speed.cloudflare.com", 443), 4000)
            tcp.soTimeout = 6000
            val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(tcp, "speed.cloudflare.com", 443, true) as javax.net.ssl.SSLSocket
            ssl.use { s ->
                s.outputStream.write(
                    ("GET /__down?bytes=3000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\n" +
                        "Connection: close\r\n\r\n").toByteArray(Charsets.ISO_8859_1),
                )
                s.outputStream.flush()
                var headerDone = false
                val header = StringBuilder()
                var total = 0L
                val buf = ByteArray(16 * 1024)
                val t0 = System.currentTimeMillis()
                while (true) {
                    val n = s.inputStream.read(buf)
                    if (n < 0) break
                    if (!headerDone) {
                        header.append(String(buf, 0, n, Charsets.ISO_8859_1))
                        val idx = header.indexOf("\r\n\r\n")
                        if (idx >= 0) {
                            headerDone = true
                            total += (header.length - (idx + 4)).coerceAtLeast(0)
                            continue
                        }
                        if (header.length > 32 * 1024) return@runCatching null
                    } else {
                        total += n
                    }
                    if (System.currentTimeMillis() - t0 > 8000) break
                }
                val elapsed = System.currentTimeMillis() - t0
                if (!headerDone || total == 0L) return@runCatching null
                ThroughputMath.mbps(total, elapsed)
            }
        }
    }.getOrNull()

    /** Real upload: POST 1 MB to Cloudflare's speed endpoint over the tunnel. */
    private fun measureUpload(app: Context): Double? = runCatching {
        val body = ByteArray(1_000_000) { 'x'.code.toByte() }
        tunnelSocketFactory(app).createSocket().use { tcp ->
            tcp.connect(InetSocketAddress("speed.cloudflare.com", 443), 4000)
            tcp.soTimeout = 10000
            val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(tcp, "speed.cloudflare.com", 443, true) as javax.net.ssl.SSLSocket
            ssl.use { s ->
                s.outputStream.write(
                    ("POST /__up HTTP/1.1\r\nHost: speed.cloudflare.com\r\n" +
                        "Content-Type: application/octet-stream\r\nContent-Length: ${body.size}\r\n" +
                        "Connection: close\r\n\r\n").toByteArray(Charsets.ISO_8859_1),
                )
                val t0 = System.currentTimeMillis()
                var written = 0
                while (written < body.size) {
                    val chunk = minOf(64 * 1024, body.size - written)
                    s.outputStream.write(body, written, chunk)
                    written += chunk
                    if (System.currentTimeMillis() - t0 > 10000) break
                }
                val elapsed = System.currentTimeMillis() - t0
                val status = java.io.BufferedReader(InputStreamReader(s.inputStream, Charsets.ISO_8859_1)).readLine()
                if (written < body.size) return@runCatching null
                if (status == null || !status.contains(" 2")) return@runCatching null
                ThroughputMath.mbps(written.toLong(), elapsed)
            }
        }
    }.getOrNull()

    // ---------------- Feature 15: trading split tunneling ----------------

    data class SplitTunnelState(
        val enabled: Boolean,
        val includeMode: Boolean,
        val packages: List<String>,
    )

    fun splitTunnelState(): SplitTunnelState = SplitTunnelState(
        enabled = SettingsRepository.perAppProxyEnabled,
        includeMode = SettingsRepository.perAppProxyMode == SettingsRepository.MODE_INCLUDE,
        packages = SettingsRepository.perAppProxyList,
    )

    /** Quick-set: add the curated trading apps and switch to include mode. */
    suspend fun addTradingPackages(context: Context) = withContext(Dispatchers.IO) {
        val current = SettingsRepository.perAppProxyList
        val merged = TradingAppSuggestions.merge(current, TradingAppSuggestions.allPackageNames())
        SettingsRepository.update(context) {
            setBool("perAppEnabled", true)
            setInt("perAppMode", SettingsRepository.MODE_INCLUDE)
            setStr("perAppList", merged.joinToString("\n"))
        }
        SecurityEventLog.shared(context.applicationContext).record(
            "SPLIT_TUNNEL",
            "trading apps quick-set: ${merged.size} packages routed through VPN (include mode)",
        )
    }

    /** Remove the curated trading packages; other entries stay untouched. */
    suspend fun removeTradingPackages(context: Context) = withContext(Dispatchers.IO) {
        val remaining = TradingAppSuggestions.remove(SettingsRepository.perAppProxyList, TradingAppSuggestions.allPackageNames())
        SettingsRepository.update(context) {
            setStr("perAppList", remaining.joinToString("\n"))
            if (remaining.isEmpty()) setBool("perAppEnabled", false)
        }
        SecurityEventLog.shared(context.applicationContext).record(
            "SPLIT_TUNNEL",
            "trading apps removed from split tunneling (${remaining.size} entries remain)",
        )
    }

    // ---------------- Features 13/14: honest snapshots ----------------

    data class DnsSnapshot(val tunnel: List<String>, val physical: List<String>, val verdict: String)

    fun dnsSnapshot(context: Context): DnsSnapshot {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val vpnNet = vpnNetwork(context)
        val tunnel = vpnNet?.let { cm.getLinkProperties(it)?.dnsServers?.mapNotNull { a -> a.hostAddress } }.orEmpty()
        val physical = cm.allNetworks.firstOrNull { n ->
            cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
        }?.let { cm.getLinkProperties(it)?.dnsServers?.mapNotNull { a -> a.hostAddress } }.orEmpty()
        val verdict = when {
            tunnel.isEmpty() -> "no tunnel resolvers visible"
            physical.isEmpty() -> "routed in tunnel"
            tunnel.intersect(physical.toSet()).isNotEmpty() -> "LEAK EVIDENCE — same resolver on both paths"
            else -> "routed in tunnel (differs from physical)"
        }
        return DnsSnapshot(tunnel, physical, verdict)
    }

    data class HandoverSnapshot(val transport: String, val lastHandover: String)

    fun handoverSnapshot(context: Context): HandoverSnapshot {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val transport = when {
            caps == null -> "none"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN tunnel"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val last = SecurityEventLog.shared(context.applicationContext).events()
            .firstOrNull { it.type.contains("HANDOVER", ignoreCase = true) || it.detail.contains("handover", ignoreCase = true) }
        return HandoverSnapshot(transport, last?.let { "${it.type}: ${it.detail.take(90)}" } ?: "none recorded yet")
    }

    // ---------------- cycle hook (feature 11 periodic watch) ----------------

    fun onCycle(app: Context, tunnelUp: Boolean) {
        if (!TradeModeRepository.wsOptimization) return
        if (!tunnelUp) return
        if (TradeModeEngine.cycleCountPublic() % 6 != 0) return
        scope.launch {
            val st = runWsProbe(app)
            if (st.verdict == WsUpgradeVerdict.UNREACHABLE.name) {
                SecurityEventLog.shared(app).record("LEAK_WARNING", "WebSocket path unreachable: ${st.target} — real-time feeds may stall")
                if (TradeModeRepository.interruptionAlerts) {
                    TradeModeEngine.tradeAlertPublic(app, "WebSocket path unreachable (${st.target}) — real-time feeds may stall")
                }
            }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    // ---------------- helpers ----------------

    /** The VPN network when a tunnel is up — probes are bound to it so a
     *  split-tunnel exclude rule for THIS app can never fake the numbers. */
    private fun vpnNetwork(context: Context): Network? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        return cm.allNetworks.firstOrNull { n ->
            cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    private fun tunnelSocketFactory(context: Context): SocketFactory =
        vpnNetwork(context)?.socketFactory ?: SocketFactory.getDefault()
}
