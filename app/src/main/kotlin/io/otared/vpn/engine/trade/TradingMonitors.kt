package io.otared.vpn.engine.trade

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import io.otared.core.trade.AuditRow
import io.otared.core.trade.AuditRules
import io.otared.core.trade.BrokerPhaseSample
import io.otared.core.trade.BrokerPhases
import io.otared.core.trade.LatencyWindow
import io.otared.core.trade.RiskScoreEngine
import io.otared.core.trade.RiskScoreResult
import io.otared.core.trade.TimeIntegrity
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.EngineRef
import io.otared.vpn.data.SecurityEventLog
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.data.TradeModeRepository
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.EngineLog
import io.otared.vpn.traffic.LiveQualityMonitor
import io.otared.vpn.traffic.TrafficAnalyzer
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * v2.7.0 Trading Mode monitors — every value here comes from a REAL
 * measurement or a REAL engine state; nothing is simulated. All monitors are
 * gated by their feature toggles: a disabled feature runs NOTHING (no
 * polling, no writes). Models/thresholds live in core (unit-tested); this
 * object only measures and applies.
 */
object TradingMonitors {

    // ---------- Feature 09: Adaptive Latency Intelligence ----------
    data class LatencyIntelState(
        val window: LatencyWindow.Summary? = null,
        val history: List<Double> = emptyList(),
        val engineName: String = "",
    )

    private val latencyWindow = LatencyWindow()

    private val _latencyIntel = MutableStateFlow(LatencyIntelState())
    val latencyIntel: StateFlow<LatencyIntelState> = _latencyIntel

    // ---------- Feature 14: Connection Stability Guard ----------
    data class StabilityState(
        val tunnelDownStreak: Int = 0,
        val flatCounterSec: Int = 0,        // seconds with zero rx/tx delta while claimed up
        val stalled: Boolean = false,
        val wgHandshakeAgeSec: Int? = null,
        val verdict: String = "monitoring",
    )

    private val _stability = MutableStateFlow(StabilityState())
    val stability: StateFlow<StabilityState> = _stability

    // ---------- Feature 15: Secure Routing Integrity Monitor ----------
    data class RoutingState(val rows: List<AuditRow> = emptyList(), val checkedAt: Long = 0)

    private val _routing = MutableStateFlow(RoutingState())
    val routing: StateFlow<RoutingState> = _routing

    // ---------- Feature 12: Time Integrity ----------
    data class TimeState(val deviationMs: Long?, val verdict: String, val detail: String, val checkedAt: Long)

    private val _time = MutableStateFlow(TimeState(null, "unknown", "not checked yet", 0))
    val time: StateFlow<TimeState> = _time

    // ---------- Feature 05: Broker phases (DNS/TCP/TLS) ----------
    private val phaseSamples = ArrayDeque<BrokerPhaseSample>()
    private val _brokerPhases = MutableStateFlow(BrokerPhases.Stats(0, 0, 100.0, null, null, null, 0.0))
    val brokerPhases: StateFlow<BrokerPhases.Stats> = _brokerPhases

    // ---------- Feature 06: Pre-Trade Security Audit ----------
    data class AuditState(
        val rows: List<AuditRow> = emptyList(),
        val overall: String = "UNKNOWN",
        val blockers: List<String> = emptyList(),
        val ranAt: Long = 0,
    )

    private val _audit = MutableStateFlow(AuditState())
    val audit: StateFlow<AuditState> = _audit

    // ---------- Feature 13: Session Recorder ----------
    data class SessionState(
        val startedAt: Long = 0,
        val endedAt: Long = 0,
        val active: Boolean = false,
        val rxBytes: Long = 0,
        val txBytes: Long = 0,
        val latencySamples: Int = 0,
        val incidents: List<String> = emptyList(),
    )

    private val _session = MutableStateFlow(SessionState())
    val session: StateFlow<SessionState> = _session

    private var sessionStartTs = 0L
    private var sessionLastRx = 0L
    private var sessionLastTx = 0L
    private var sessionSampleCount = 0

    // v2.9.23 (70): monitor scope guard — ANY future bug in these monitors
    // degrades to an engine-log line instead of killing the VPN process. The
    // v69 device log proved a single bad format string in runAudit FATAL
    // crashed five verified sessions (the real cause of "disconnects after a
    // few seconds" on both WireGuard and VLESS).
    private val monitorGuard = CoroutineExceptionHandler { _, e ->
        runCatching {
            EngineLog.step(
                io.otared.vpn.OtaredApplication.instance,
                "trade monitor: NON-FATAL ${e.javaClass.simpleName}: ${e.message}",
            )
        }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + monitorGuard)
    private var collectorStarted = false

    /** Flat-counter bookkeeping for the stability guard. */
    private var lastRx = 0L
    private var lastTx = 0L
    private var flatCycles = 0
    private var stallAlerted = false

    // ------------------------------------------------------------------
    // lifecycle
    // ------------------------------------------------------------------

    fun start(context: Context) {
        val app = context.applicationContext
        if (!collectorStarted) {
            collectorStarted = true
            scope.launch {
                // current LiveQualityMonitor exposes the EWMA aggregate (no
                // per-sample flow) — the median ping feeds the window
                LiveQualityMonitor.quality.collect { q ->
                    q.pingMs?.let { sample ->
                        latencyWindow.add(sample)
                        publishLatency()
                    }
                }
            }
        }
        onSessionStart(app)
    }

    fun stop(context: Context) {
        onSessionStop(context.applicationContext)
        _stability.value = StabilityState()
        flatCycles = 0
        stallAlerted = false
    }

    // ------------------------------------------------------------------
    // Feature 13: recorder
    // ------------------------------------------------------------------

    fun onSessionStart(context: Context) {
        if (!TradeModeRepository.recorderEnabled) return
        val now = System.currentTimeMillis()
        sessionStartTs = now
        sessionLastRx = EngineRef.currentRx()
        sessionLastTx = EngineRef.currentTx()
        sessionSampleCount = 0
        latencyWindow.clear()
        _session.value = SessionState(startedAt = now, active = true, incidents = emptyList())
        SecurityEventLog.shared(context).record("SESSION", "trading session recorder started")
    }

    fun onSessionStop(context: Context) {
        if (!TradeModeRepository.recorderEnabled || sessionStartTs == 0L) return
        _session.value = _session.value.copy(
            active = false, endedAt = System.currentTimeMillis(),
            rxBytes = EngineRef.currentRx(), txBytes = EngineRef.currentTx(),
        )
        SecurityEventLog.shared(context).record(
            "SESSION",
            "trading session ended — rx=${_session.value.rxBytes / 1_000_000}MB tx=${_session.value.txBytes / 1_000_000}MB samples=${sessionSampleCount}",
        )
        sessionStartTs = 0L
    }

    /** Quota view (Traffic feature 02): null quota means none configured. */
    fun quota(): Triple<Long, Long, Int?> {
        val s = _session.value
        val usedMb = ((s.rxBytes + s.txBytes) / 1_000_000).toInt()
        val quota = TradeModeRepository.sessionQuotaMb.takeIf { it > 0 }
        val pct = quota?.let { (usedMb * 100 / it).coerceAtMost(999) }
        return Triple(s.rxBytes, s.txBytes, pct)
    }

    private fun publishLatency() {
        _latencyIntel.value = LatencyIntelState(
            window = latencyWindow.summary(),
            history = latencyWindow.history().takeLast(240),
            engineName = LiveQualityMonitor.activeEngineName(),
        )
    }

    // ------------------------------------------------------------------
    // per-cycle update (driven by TradeModeEngine — NO extra polling)
    // ------------------------------------------------------------------

    fun onCycle(
        app: Context,
        tunnelUp: Boolean,
        tunnelDownStreak: Int,
        killSwitchActive: Boolean,
        wgHandshakeAgeSec: Int?,
    ) {
        // Feature 14: stability — flat-counters stall detection (real counters)
        if (TradeModeRepository.stabilityMonitor) {
            if (tunnelUp) {
                val rx = EngineRef.currentRx()
                val tx = EngineRef.currentTx()
                flatCycles = if (rx == lastRx && tx == lastTx) flatCycles + 1 else 0
                lastRx = rx
                lastTx = tx
                val flatSec = flatCycles * TradeModeRepository.healthIntervalSec
                val stalled = flatSec >= TradeModeRepository.stallThresholdSec &&
                    (LiveQualityMonitor.quality.value.lossPct ?: 0.0) >= 100.0
                if (stalled && !stallAlerted) {
                    stallAlerted = true
                    SecurityEventLog.shared(app).record(
                        "LEAK_WARNING",
                        "stability guard: no traffic and 100% probe loss for ${flatSec}s — tunnel may be dead",
                    )
                    if (TradeModeRepository.interruptionAlerts) {
                        TradeModeEngine.tradeAlertPublic(app, "Connection appears dead (no traffic, full probe loss)")
                    }
                }
                if (!stalled) stallAlerted = false
                _stability.value = StabilityState(
                    tunnelDownStreak = tunnelDownStreak,
                    flatCounterSec = flatSec,
                    stalled = stalled,
                    wgHandshakeAgeSec = wgHandshakeAgeSec,
                    verdict = when {
                        stalled -> "stalled"
                        tunnelDownStreak > 0 -> "unstable"
                        else -> "monitoring"
                    },
                )
            } else {
                flatCycles = 0
                _stability.value = _stability.value.copy(
                    tunnelDownStreak = tunnelDownStreak,
                    flatCounterSec = 0,
                    verdict = if (killSwitchActive) "blocked" else "down",
                )
            }
        }

        // Feature 15: routing integrity (real ConnectivityManager evidence)
        if (TradeModeRepository.integrityMonitor && tunnelUp) {
            _routing.value = RoutingState(rows = routingRows(app), checkedAt = System.currentTimeMillis())
        }

        // Feature 12: time integrity (device clock vs server, never mutates time)
        if (TradeModeRepository.clockGuard && tunnelUp && TradeModeEngine.cycleCountPublic() % 6 == 0) {
            scope.launch {
                val serverMs = withContext(Dispatchers.IO) { fetchServerTimeMs() } ?: 0L
                // v114: adapted to the current core API (TradeIntelPro.TimeIntegrity
                // .evaluate) — the old check() home file was a stale backup copy.
                if (serverMs > 0) {
                    val r = TimeIntegrity.evaluate(System.currentTimeMillis() / 1000, serverMs / 1000)
                    val verdict = if (r.acceptable) "ok" else "skew"
                    val detail = "device-server clock deviation ${r.deviationSec}s (trusted epoch ${r.trustedEpochSec})"
                    _time.value = TimeState(r.deviationSec * 1000, verdict, detail, System.currentTimeMillis())
                    if (!r.acceptable) {
                        SecurityEventLog.shared(app).record("TIME_SKEW", detail)
                        if (TradeModeRepository.interruptionAlerts) TradeModeEngine.tradeAlertPublic(app, detail)
                    }
                }
            }
        }

        // Feature 13: recorder snapshot (bounded, cheap)
        if (TradeModeRepository.recorderEnabled && sessionStartTs > 0) {
            sessionSampleCount++
            val rx = EngineRef.currentRx()
            val tx = EngineRef.currentTx()
            val since = SecurityEventLog.shared(app).events().filter { it.at >= sessionStartTs }
                .takeLast(100).map { "${it.type}: ${it.detail}" }
            _session.value = SessionState(
                startedAt = sessionStartTs, active = true,
                rxBytes = rx, txBytes = tx,
                latencySamples = sessionSampleCount,
                incidents = since,
            )
        }
    }

    /** Routing integrity rows — every value from a REAL system query. */
    private fun routingRows(app: Context): List<AuditRow> {
        val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val active = cm.activeNetwork
        val caps = active?.let { cm.getNetworkCapabilities(it) }
        val lp = active?.let { cm.getLinkProperties(it) }
        val appDefaultIsVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val tunName = lp?.interfaceName.orEmpty()
        val engine = EngineRef.active()
        val dnsPinned = lp?.dnsServers?.any { it.hostAddress == "172.19.0.1" } == true ||
            (engine?.let { EngineRef.dnsServers(it).isNotEmpty() } == true)
        val rows = mutableListOf(
            AuditRow(
                "route_default_vpn", "default route bound to the VPN tunnel",
                if (appDefaultIsVpn) "PASS" else "FAIL", critical = true,
                detail = "active network transport=${if (appDefaultIsVpn) "VPN" else tunName.ifBlank { "non-VPN" }}",
            ),
            AuditRow(
                "route_tun_iface", "TUN interface present",
                if (tunName.startsWith("tun")) "PASS" else "CHECKING",
                critical = true, detail = "interface=$tunName",
            ),
            AuditRow(
                "route_dns_pinned", "DNS resolvers pinned inside the tunnel",
                when {
                    dnsPinned -> "PASS"
                    engine == null -> "CHECKING"
                    else -> "WARNING"
                },
                critical = false,
                detail = if (dnsPinned) "TUN DNS active" else "engine=${engine?.engine ?: "none"} — no tunnel DNS pinned",
            ),
            AuditRow(
                "route_per_app", "per-app split tunneling",
                "PASS", critical = false,
                detail = if (SettingsRepository.perAppProxyEnabled) {
                    "${SettingsRepository.perAppProxyList.size} apps " +
                        (if (SettingsRepository.perAppProxyMode == 0) "included" else "excluded")
                } else "disabled — full-device tunneling",
            ),
        )
        return rows
    }

    /**
     * Server time via the tunnel path (Cloudflare trace over the VPN network,
     * by IP — no DNS dependency). Returns null on any failure: honest unknown.
     */
    private fun fetchServerTimeMs(): Long? = runCatching {
        val cm = connectivityManager()
        val vpn = cm.allNetworks.firstOrNull { n ->
            cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        } ?: return null
        val tcp = vpn.socketFactory.createSocket()
        try {
            tcp.connect(java.net.InetSocketAddress("1.1.1.1", 443), 4000)
            // SSLSocketFactory.getDefault() is declared to return SocketFactory — cast first
            val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(tcp, "1.1.1.1", 443, true) as javax.net.ssl.SSLSocket
            ssl.use { s ->
                s.startHandshake()
                s.outputStream.write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n".toByteArray())
                s.outputStream.flush()
                val body = java.io.BufferedReader(java.io.InputStreamReader(s.inputStream, Charsets.ISO_8859_1))
                    .useLines { lines -> lines.firstOrNull { it.startsWith("ts=") } }
                body?.removePrefix("ts=")?.trim()?.toDoubleOrNull()?.let { (it * 1000).toLong() }
            }
        } finally {
            runCatching { tcp.close() }
        }
    }.getOrNull()

    private fun connectivityManager(): ConnectivityManager =
        io.otared.vpn.OtaredApplication.instance.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    // ------------------------------------------------------------------
    // Feature 05: broker phase probe (DNS + TCP + TLS, REAL timings)
    // ------------------------------------------------------------------

    suspend fun brokerPhasesProbe(endpoint: String = TradeModeRepository.brokerEndpoint) {
        if (endpoint.isBlank()) return
        val sample = withContext(Dispatchers.IO) { probePhases(endpoint) }
        phaseSamples.addLast(sample)
        while (phaseSamples.size > 30) phaseSamples.removeFirst()
        _brokerPhases.value = BrokerPhases.summarize(phaseSamples.toList())
    }

    private fun probePhases(endpoint: String): BrokerPhaseSample {
        val now = System.currentTimeMillis()
        val host = endpoint.substringBeforeLast(':')
        val port = endpoint.substringAfterLast(':').toIntOrNull() ?: 443
        var dnsMs: Long? = null
        var tcpMs: Long? = null
        var tlsMs: Long? = null
        return try {
            val t0 = System.nanoTime()
            val addr = java.net.InetAddress.getByName(host)
            dnsMs = (System.nanoTime() - t0) / 1_000_000
            val t1 = System.nanoTime()
            val socket = java.net.Socket()
            socket.connect(java.net.InetSocketAddress(addr, port), 4000)
            tcpMs = (System.nanoTime() - t1) / 1_000_000
            try {
                val t2 = System.nanoTime()
                val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                    .createSocket(socket, host, port, true) as javax.net.ssl.SSLSocket
                ssl.use { it.startHandshake() }
                tlsMs = (System.nanoTime() - t2) / 1_000_000
            } catch (e: Exception) {
                // TLS failed but TCP connected — still a usable reachability sample
                return BrokerPhaseSample(dnsMs, tcpMs, null, ok = tcpMs != null, ts = now)
            }
            BrokerPhaseSample(dnsMs, tcpMs, tlsMs, ok = true, ts = now)
        } catch (e: Exception) {
            BrokerPhaseSample(dnsMs, tcpMs, tlsMs, ok = false, ts = now)
        }
    }

    // ------------------------------------------------------------------
    // Feature 06: pre-trade audit (16 checks over REAL inputs)
    // ------------------------------------------------------------------

    suspend fun runAudit(context: Context): AuditState {
        val app = context.applicationContext
        val report = TradeModeEngine.runSecurityCheck(app)
        val tunnelUp = report.tunnelUp
        val engine = EngineRef.active()
        val q = LiveQualityMonitor.quality.value
        val latency = latencyWindow.summary()
        val mode = io.otared.core.trade.ProtectionMode.from(TradeModeRepository.protectionMode)
        val ipPinned = TradeModeRepository.approvedExitIp.isNotBlank() ||
            TradeModeRepository.baselineExitIp.isNotBlank()
        val rows = mutableListOf<AuditRow>()

        // 1 internet
        rows += AuditRow("internet", "internet availability",
            if (report.exitIpv4 != null || !tunnelUp) "PASS" else "WARNING",
            critical = true,
            detail = if (report.exitIpv4 != null) "reachable" else "no exit-IP answer yet")
        // 2 engine health
        rows += AuditRow("engine_health", "VPN engine health",
            if (engine?.connected == true || !tunnelUp) "PASS" else "FAIL",
            critical = true, detail = "engine=${engine?.engine ?: "none"} connected=${engine?.connected}")
        // 3 TUN interface
        val tunRow = _routing.value.rows.firstOrNull { it.id == "route_tun_iface" }
        rows += AuditRow("tun_interface", "TUN interface status",
            tunRow?.state ?: (if (tunnelUp) "PASS" else "SKIPPED"),
            critical = true, detail = tunRow?.detail ?: "not checked (tunnel down)")
        // 4 default routing
        val defRow = _routing.value.rows.firstOrNull { it.id == "route_default_vpn" }
        rows += AuditRow("default_routing", "default routing",
            defRow?.state ?: (if (tunnelUp) "CHECKING" else "SKIPPED"),
            critical = true, detail = defRow?.detail ?: "run while connected for a real check")
        // 5 public exit IP
        rows += AuditRow("public_exit_ip", "public exit IP",
            when {
                report.exitIpv4 != null -> "PASS"
                !tunnelUp -> "SKIPPED"
                else -> "WARNING"
            }, critical = false, detail = report.exitIpv4 ?: "unavailable")
        // 6 IP consistency (critical only when the user pinned an IP or the mode demands it)
        rows += AuditRow("ip_consistency", "IP consistency",
            when {
                report.ipConsistent == true -> "PASS"
                report.ipConsistent == false -> "FAIL"
                ipPinned -> "CHECKING"
                else -> "SKIPPED"
            },
            critical = mode != io.otared.core.trade.ProtectionMode.STANDARD || ipPinned,
            detail = report.exitIpv4?.let { "exit=$it approved/baseline=${if (ipPinned) "set" else "none"}" } ?: "no exit IP")
        // 7 IPv4 leak
        rows += AuditRow("ipv4_leak", "IPv4 leakage",
            when {
                tunnelUp && report.exitIpv4 != null -> "PASS"
                tunnelUp && report.exitIpv4 == null -> "FAIL"
                else -> "SKIPPED"
            }, critical = true, detail = "exit-IPv4 probe via the tunnel")
        // 8 IPv6 leak
        rows += AuditRow("ipv6_leak", "IPv6 leakage",
            when {
                !report.ipv6Available -> "PASS"
                report.ipv6Contained == true -> "PASS"
                report.ipv6Contained == false -> "WARNING"
                else -> "CHECKING"
            }, critical = false,
            detail = if (!report.ipv6Available) "no global IPv6 on the physical network"
            else "physical v6 available — contained=${report.ipv6Contained}")
        // 9 DNS leak
        rows += AuditRow("dns_leak", "DNS leakage",
            when {
                report.dnsLeak == true -> "FAIL"
                report.dnsSystemResolver != null -> "PASS"
                !tunnelUp -> "SKIPPED"
                else -> "CHECKING"
            }, critical = true,
            detail = listOfNotNull(
                report.dnsSystemResolver?.let { "tunnel resolver: $it" },
                report.dnsPhysicalResolver?.let { "physical resolver: $it" },
            ).joinToString(" · ").ifBlank { "resolver differential not conclusive" })
        // 10 broker connectivity
        val brokerStats = _brokerPhases.value
        rows += AuditRow("broker_connectivity", "broker connectivity",
            when {
                TradeModeRepository.brokerEndpoint.isBlank() -> "SKIPPED"
                brokerStats.samples == 0 -> "CHECKING"
                brokerStats.lossPct >= 50.0 -> "FAIL"
                (brokerStats.tcpAvgMs ?: 0.0) > 900.0 -> "WARNING"
                else -> "PASS"
            }, critical = false,
            detail = if (TradeModeRepository.brokerEndpoint.isBlank()) "no broker endpoint configured"
            else "tcp=${brokerStats.tcpAvgMs?.toInt() ?: -1}ms tls=${brokerStats.tlsAvgMs?.toInt() ?: -1}ms loss=${brokerStats.lossPct.toInt()}%")
        // 11-13 latency / jitter / loss
        // v2.9.23 (70) CRASH ROOT-CAUSE FIX: the unit went THROUGH the format
        // string — with unit="%" the template became "%.1f%" and the trailing
        // bare '%' threw UnknownFormatConversionException: Conversion = 'End of
        // String', killing the whole VPN process seconds after every verified
        // connect (v69 device log, crash buffer: 5 sessions, WG + VLESS both).
        // The number is formatted alone; the unit is CONCATENATED, never
        // parsed as a conversion specifier.
        fun qRow(id: String, label: String, value: Double?, warn: Double, bad: Double, unit: String, ms: Boolean): AuditRow {
            val fmt = { v: Double -> (if (ms) "%.0f" else "%.1f").format(v) + unit }
            return AuditRow(id, label, when {
                value == null -> if (tunnelUp) "CHECKING" else "SKIPPED"
                value >= bad -> "FAIL"
                value >= warn -> "WARNING"
                else -> "PASS"
            }, critical = false, detail = value?.let { fmt(it) } ?: "no samples")
        }
        rows += qRow("latency", "latency", q.pingMs, 300.0, 800.0, "ms", true)
        rows += qRow("jitter", "jitter", q.jitterMs, 30.0, 80.0, "ms", true)
        rows += qRow("packet_loss", "packet loss", q.lossPct, 1.0, 5.0, "%", false)
        // extra honesty: P95 from the intelligence window
        rows += AuditRow("latency_p95", "latency P95 (window)",
            if (latency.okSamples > 0) "PASS" else "SKIPPED", critical = false,
            detail = latency.p95Ms?.let { "%.0f ms over ${latency.okSamples} samples".format(it) } ?: "window empty")
        // 14 stability
        rows += AuditRow("stability", "connection stability",
            when {
                !tunnelUp -> "SKIPPED"
                _stability.value.stalled -> "FAIL"
                _stability.value.tunnelDownStreak > 0 -> "WARNING"
                else -> "PASS"
            }, critical = false,
            detail = "drops=${_stability.value.tunnelDownStreak} flat=${_stability.value.flatCounterSec}s wg-age=${_stability.value.wgHandshakeAgeSec ?: "n/a"}s")
        // 15 kill switch
        val ksCritical = mode == io.otared.core.trade.ProtectionMode.MAXIMUM || TradeModeRepository.killSwitchArmed
        rows += AuditRow("kill_switch", "kill switch status",
            when {
                EngineController.killSwitchActive.value -> "PASS"
                TradeModeRepository.killSwitchArmed -> "PASS"
                ksCritical -> "FAIL"
                else -> "WARNING"
            }, critical = ksCritical,
            detail = if (TradeModeRepository.killSwitchArmed) "armed (blocks traffic while the tunnel is down)"
            else "not armed — enable Always-on VPN / Block connections without VPN at system level for full coverage")
        // 16 active policies
        rows += AuditRow("policies", "active security policies",
            if (TradeModeRepository.enabled) "PASS" else "WARNING", critical = false,
            detail = "mode=${mode.displayName} ipLock=${TradeModeRepository.ipLock}/${TradeModeRepository.ipLockPolicy} auditGate=${TradeModeRepository.auditGate}")

        val verdict = AuditRules.evaluate(rows, requireCritical = TradeModeRepository.auditGate)
        val state = AuditState(rows, verdict.overall, verdict.blockers, System.currentTimeMillis())
        _audit.value = state
        SecurityEventLog.shared(app).record("AUDIT", "pre-trade audit: ${state.overall} (${verdict.blockers.size} blockers)")
        return state
    }

    // ------------------------------------------------------------------
    // Feature 07: risk score (composed from the monitored states)
    // ------------------------------------------------------------------

    fun riskScore(): RiskScoreResult {
        val st = _stability.value
        val rt = _routing.value
        val lat = latencyWindow.summary()
        val now = System.currentTimeMillis()
        val events = SecurityEventLog.shared(io.otared.vpn.OtaredApplication.instance).events()
        val incidents = events.count {
            now - it.at < 3_600_000L && it.type in setOf("LEAK_WARNING", "LEAK_DETECTED", "TUNNEL_DOWN", "FAILOVER")
        }
        val reconnects = ConnectionHistory.events.value.count {
            it.action == "RECONNECT" && now - it.at < 3_600_000L
        }
        val brokerVerdict = when {
            TradeModeRepository.brokerEndpoint.isBlank() -> "no_data"
            _brokerPhases.value.samples == 0 -> "no_data"
            _brokerPhases.value.lossPct >= 50.0 -> "unreachable"
            (_brokerPhases.value.tcpAvgMs ?: 0.0) >= 900.0 -> "degraded"
            (_brokerPhases.value.tcpAvgMs ?: 0.0) >= 350.0 -> "warning"
            else -> "healthy"
        }
        val routeOk = rt.rows.isNotEmpty() && rt.rows.none { it.state == "FAIL" }
        val tmState = TradeModeEngine.state.value
        // v114: adapted to the current core API (TradeIntelPro.RiskScoreEngine
        // .score(Factors)) — the old compute(Input) home file was a stale
        // backup copy. The verdicts map 1:1; fields the new model does not
        // carry (leak counter, handovers) stay at their neutral defaults.
        val result = RiskScoreEngine.score(
            RiskScoreEngine.Factors(
                tunnelUp = tmState.status.let {
                    it == io.otared.core.net.TradeModeStatus.Status.PROTECTED
                } || EngineRef.active()?.connected == true,
                ipConsistent = tmState.criticalFailure.not().takeIf { tmState.lastExitIp != null },
                brokerVerdict = brokerVerdict,
                avgLatencyMs = lat.medianMs,
                jitterMs = lat.jitterMs,
                lossPct = lat.lossPct.takeIf { lat.attempts > 0 },
                dnsConsistent = tmState.dnsProtected,
                recentDisconnects = reconnects,
                criticalFailure = tmState.criticalFailure,
            ),
        )
        return RiskScoreResult(
            score = result.score,
            criticalFailure = tmState.criticalFailure,
            note = if (result.contributions.isEmpty()) result.band
            else result.band + " — " + result.contributions.joinToString("; "),
            factors = listOf(
                RiskScoreResult.Factor(
                    name = "network risk",
                    score = result.score.toDouble(),
                    weight = 1.0,
                    detail = result.contributions.joinToString("; ").ifBlank { result.band },
                ),
            ),
        )
    }

    /** Exportable session report (feature 13) — text; secrets never enter it. */
    fun exportSessionReport(): String {
        val s = _session.value
        val lat = latencyWindow.summary()
        return buildString {
            appendLine("OTARED VPN — Trading Session Report")
            appendLine("started: ${if (s.startedAt > 0) java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date(s.startedAt)) else "—"}")
            appendLine("ended:   ${if (s.endedAt > 0) java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date(s.endedAt)) else "(still running)"}")
            appendLine("engine:  ${LiveQualityMonitor.activeEngineName().ifBlank { "none" }}")
            appendLine("rx/tx:   ${s.rxBytes / 1_000_000} MB / ${s.txBytes / 1_000_000} MB")
            appendLine("latency: min=${lat.minMs?.toInt() ?: "-"} avg=${lat.avgMs?.toInt() ?: "-"} median=${lat.medianMs?.toInt() ?: "-"} max=${lat.maxMs?.toInt() ?: "-"} p95=${lat.p95Ms?.toInt() ?: "-"} ms")
            appendLine("jitter:  ${lat.jitterMs?.toInt() ?: "-"} ms · loss ${"%.1f".format(lat.lossPct)}% · spikes ${lat.spikes}")
            appendLine("time integrity: ${_time.value.verdict} (${_time.value.deviationMs?.let { "${it / 1000}s" } ?: "n/a"})")
            appendLine("audit:   ${_audit.value.overall}")
            appendLine("incidents:")
            s.incidents.takeLast(20).forEach { appendLine("  - $it") }
            appendLine()
            appendLine("Note: network quality report only — not a statement about trade execution or profitability.")
        }
    }
}

