package io.otared.vpn.engine.trade.intel

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import io.otared.core.trade.BrokerQuality
import io.otared.core.trade.BrokerSample
import io.otared.core.trade.BrokerStats
import io.otared.core.trade.DnsConsistency
import io.otared.core.trade.IntegrityRules
import io.otared.core.trade.IpLockDecisionEngine
import io.otared.core.trade.IpLockPolicy
import io.otared.core.trade.MtuAdvisor
import io.otared.core.trade.ReadinessRow
import io.otared.core.trade.ReadinessRules
import io.otared.core.trade.RecoveryPolicy
import io.otared.core.trade.TradeTimelineEvent
import io.otared.core.trade.TradeTimelineModel
import io.otared.vpn.data.TradeModeRepository
import io.otared.vpn.data.EngineRef
import io.otared.vpn.data.SecurityEventLog
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.DefaultNetworkMonitor
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.NotificationManagerCompatSafe
import io.otared.vpn.engine.OtaredVpnService
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.WireGuardEngine
import io.otared.vpn.engine.trade.KillSwitchManager
import io.otared.vpn.traffic.TrafficAnalyzer
import io.otared.vpn.OtaredApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL

/**
 * OTARED Trading Network Intelligence (v2.5.0) — the REAL backend behind the
 * ten trading-network features. Every value it reports comes from a genuine
 * measurement (engine state, kernel counters, real TCP connects, real DNS
 * answers, real HTTP exit-IP checks). There is NO simulated success anywhere:
 * probe failures produce honest FAIL/UNKNOWN rows, never fake PASS.
 *
 * Features and their independent switches (TradeModeRepository):
 *  1  IP Identity Lock          ipLock (+ ipLockPolicy: alert|recover|blackhole)
 *  2  Trade Session Guardian    guardian
 *  3  Broker Connection Monitor brokerMonitor (+ brokerEndpoint host:port)
 *  4  Pre-Trade Readiness Check readinessGate
 *  5  Trading Network Timeline  timelineEnabled
 *  6  Smart Recovery            smartRecovery (bounded, backoff)
 *  7  MTU Optimizer             mtuOptimizer
 *  8  DNS Consistency Guard     dnsGuard
 *  9  Network Handover Protect  handoverGuard
 * 10  Session Integrity Monitor integrityMonitor
 *
 * Honest boundaries (enforced here, restated in the UI):
 *  - VPN latency is NOT broker execution latency; the broker monitor measures
 *    TCP reachability/RTT to the user-configured endpoint only.
 *  - Nothing here can guarantee profitable trades, uninterrupted exchange
 *    access or zero latency.
 */
object TradeIntel {

    data class BrokerState(
        val endpoint: String,
        val stats: BrokerStats?,
        val verdict: String,
        val lastCheckAt: Long,
    )

    data class RecoveryState(
        val attempt: Int,
        val maxAttempts: Int,
        val recovering: Boolean,
        val note: String,
    )

    data class UiState(
        val sessionArmed: Boolean = false,
        val timeline: List<TradeTimelineEvent> = emptyList(),
        val broker: BrokerState? = null,
        val readiness: List<ReadinessRow> = emptyList(),
        val readinessOverall: String? = null,
        val ipLockNote: String? = null,
        val mtuNote: String? = null,
        val recovery: RecoveryState? = null,
    )

    private const val BROKER_WINDOW = 12
    private const val BROKER_CONNECT_TIMEOUT_MS = 3_000
    private const val DNS_REFERENCE_HOST = "www.google.com"

    // v2.5.3: a probe may never crash the app — every uncaught probe error is
    // recorded instead of reaching the default (fatal) handler.
    private val probeGuard = kotlinx.coroutines.CoroutineExceptionHandler { _, e ->
        runCatching { record("PROBE", "WARNING", "probe error suppressed: ${e.message}") }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + probeGuard)
    private var recoveryJob: Job? = null

    @Volatile private var sessionArmed = false
    @Volatile private var cycles = 0
    @Volatile private var lastBrokerVerdict: String? = null
    private val brokerWindow = ArrayDeque<BrokerSample>()

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    // ------------------------------------------------------------------
    // 5) Trading Network Timeline — file-backed structured event store
    // ------------------------------------------------------------------

    private val timeline = TradeTimelineModel(cap = TradeTimelineModel.DEFAULT_CAP)
    private var timelineFile: java.io.File? = null

    private fun loadTimeline(app: Context) {
        val f = java.io.File(java.io.File(app.filesDir, "data").apply { mkdirs() }, "trade_timeline.json")
        timelineFile = f
        if (f.exists()) {
            TradeTimelineModel.parse(f.readText()).forEach { timeline.add(it) }
        }
    }

    private fun record(kind: String, severity: String, title: String, detail: String = "") {
        if (!TradeModeRepository.timelineEnabled) return
        timeline.add(TradeTimelineEvent(System.currentTimeMillis(), kind, severity, title, detail))
        runCatching { timelineFile?.writeText(timeline.exportJson()) }
        publish()
        SecurityEventLog.shared(OtaredApplication.instance).record(kind, "$title${if (detail.isNotBlank()) ": $detail" else ""}")
    }

    private fun publish() {
        _state.value = _state.value.copy(
            timeline = timeline.all().asReversed().take(60),
            sessionArmed = sessionArmed,
        )
    }

    fun clearTimeline() {
        timeline.clear()
        runCatching { timelineFile?.writeText(timeline.exportJson()) }
        publish()
    }

    // ------------------------------------------------------------------
    // Session lifecycle
    // ------------------------------------------------------------------

    fun onSessionStart(app: Context) {
        loadTimeline(app)
        cycles = 0
        brokerWindow.clear()
        lastBrokerVerdict = null
        sessionArmed = TradeModeRepository.enabled
        record("SESSION", "INFO", "trading session armed — monitoring started")
        // 9) Network Handover Protection: own the secondary hook while armed
        if (TradeModeRepository.handoverGuard && sessionArmed) {
            DefaultNetworkMonitor.onNetworkChangedSecondary = { onHandover() }
        }
        publish()
    }

    fun onSessionStop(app: Context) {
        val wasArmed = sessionArmed
        sessionArmed = false
        recoveryJob?.cancel()
        recoveryJob = null
        DefaultNetworkMonitor.onNetworkChangedSecondary = null
        if (wasArmed) record("SESSION", "INFO", "trading session disarmed")
        _state.value = _state.value.copy(recovery = null)
        publish()
    }

    fun onTunnelConnected(app: Context) {
        if (!sessionArmed) return
        record("TUNNEL_UP", "INFO", "tunnel connected and egress verified")
        // 3) immediate broker measurement at session start
        if (TradeModeRepository.brokerMonitor) scope.launch { brokerProbe(app) }
        // 7) MTU Optimizer: report the effective cap + a real throughput sample
        if (TradeModeRepository.mtuOptimizer) scope.launch { mtuCheck(app) }
    }

    /** Default network changed while the session is armed. */
    fun onHandover() {
        if (!sessionArmed || !TradeModeRepository.handoverGuard) return
        record("HANDOVER", "WARNING", "default network changed — re-verifying tunnel path")
        val app = OtaredApplication.instance
        scope.launch {
            delay(2_500) // let the engine rebind first
            val ip = TrafficAnalyzer.fetchPublicIpv4()
            if (ip == null) {
                record("HANDOVER", "CRITICAL", "egress verification failed after handover")
            } else {
                record("HANDOVER", "INFO", "egress verified after handover (exit IP $ip)")
                if (TradeModeRepository.brokerMonitor && TradeModeRepository.brokerEndpoint.isNotBlank()) {
                    brokerProbe(app)
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Cycle entry point (called from TradeModeEngine every 30s)
    // ------------------------------------------------------------------

    fun onCycle(app: Context, tunnelUp: Boolean) {
        if (!sessionArmed) return
        cycles++
        // 1) IP Identity Lock — every 2nd cycle (≈60s)
        if (TradeModeRepository.ipLock && tunnelUp && cycles % 2 == 0) {
            scope.launch { ipLockCheck(app) }
        }
        // 3) Broker Connection Monitor — every cycle
        if (TradeModeRepository.brokerMonitor && TradeModeRepository.brokerEndpoint.isNotBlank()) {
            if (tunnelUp) {
                scope.launch { brokerProbe(app) }
            } else if (cycles % 4 == 0) {
                brokerWindow.add(BrokerSample(false, 0, System.currentTimeMillis()))
                trimBrokerWindow()
                updateBrokerState("unreachable")
            }
        }
        // 8) DNS Consistency Guard — every 10th cycle (≈5min)
        if (TradeModeRepository.dnsGuard && tunnelUp && cycles % 10 == 0) {
            scope.launch { dnsGuardCheck(app) }
        }
        // 10) Session Integrity Monitoring — every cycle
        if (TradeModeRepository.integrityMonitor) {
            integrityCheck(tunnelUp)
        }
        // 2) Trade Session Guardian + 6) Smart Recovery
        if (TradeModeRepository.guardian && !tunnelUp && !EngineController.killSwitchActive.value) {
            guardianTunnelLost(app)
        } else if (tunnelUp && _state.value.recovery?.recovering == true) {
            record("RECOVERY", "INFO", "tunnel recovered — session restored")
            recoveryJob?.cancel()
            recoveryJob = null
            _state.value = _state.value.copy(recovery = null)
        }
    }

    // ------------------------------------------------------------------
    // 1) IP Identity Lock
    // ------------------------------------------------------------------

    /** v2.5.2: exit-IP change evidence gate (two consecutive mismatches). */
    private val ipGate = io.otared.core.trade.IpChangeGate()

    private suspend fun ipLockCheck(app: Context) {
        val ip = TrafficAnalyzer.fetchPublicIpv4() ?: run {
            record("IP_LOCK", "WARNING", "exit-IP check failed (no answer) — inconclusive, no action")
            ipGate.onMeasurement(null) // v2.5.2: inconclusive — the gate holds
            return
        }
        val approved = TradeModeRepository.approvedExitIp.takeIf { it.isNotBlank() }
        val reference = approved ?: TradeModeRepository.baselineExitIp.takeIf { it.isNotBlank() }
        if (reference == null) {
            TradeModeRepository.setBaselineExitIp(app, ip)
            record("IP_LOCK", "INFO", "exit IP baseline locked: $ip")
            _state.value = _state.value.copy(ipLockNote = ip)
            return
        }
        val changed = ip != reference
        if (!changed) {
            ipGate.onMeasurement(false)
            _state.value = _state.value.copy(ipLockNote = ip)
            return
        }
        // v2.5.2: TWO-STRIKE evidence rule — one mismatched probe against the
        // reference never blackholes traffic; the next successful check must
        // confirm the change first (one flaky probe on cellular used to lock
        // the user out of the internet).
        val gate = ipGate.onMeasurement(mismatch = true)
        if (!gate.engage) {
            record("IP_LOCK", "WARNING", "exit IP differs from reference — first strike, confirming on the next check",
                "$reference → $ip")
            _state.value = _state.value.copy(ipLockNote = "$reference → $ip (confirming)")
            return
        }
        val policy = IpLockPolicy.from(TradeModeRepository.ipLockPolicy)
        val d = IpLockDecisionEngine.decide(policy, true, approvedSet = approved != null)
        record("IP_LOCK", "CRITICAL", d.note, "$reference → $ip")
        _state.value = _state.value.copy(ipLockNote = "$reference → $ip")
        NotificationManagerCompatSafe.tradeAlert(app, d.note)
        TradeModeRepository.setBaselineExitIp(app, ip)
        if (d.recover) requestRecovery(app, "IP Identity Lock (recover policy)")
        if (d.blackhole) {
            val r = KillSwitchManager.engage(app, "IP Identity Lock (blackhole policy): exit IP changed")
            if (r == KillSwitchManager.EngageResult.ENGAGED) record("IP_LOCK", "CRITICAL", "traffic blackholed per policy")
        }
        ipGate.reset()
    }

    /**
     * v2.5.2: called after a verified (re)connection re-baselined the exit IP —
     * clears the pending-mismatch state so the new reference starts clean.
     */
    fun onExitIpRebaselined() {
        ipGate.reset()
    }

    // ------------------------------------------------------------------
    // 3) Broker Connection Monitor — REAL TCP connects to the user endpoint
    // ------------------------------------------------------------------

    private suspend fun brokerProbe(app: Context) {
        val endpoint = TradeModeRepository.brokerEndpoint
        if (endpoint.isBlank()) return
        val host = endpoint.substringBeforeLast(':')
        val port = endpoint.substringAfterLast(':').toIntOrNull()
        if (host.isBlank() || port == null || port !in 1..65535) {
            record("BROKER", "WARNING", "broker endpoint invalid — expected host:port", endpoint)
            updateBrokerState("no_data")
            return
        }
        val sample = withContext(Dispatchers.IO) {
            val startNs = System.nanoTime()
            val ok = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), BROKER_CONNECT_TIMEOUT_MS)
                }
                true
            }.getOrDefault(false)
            val ms = (System.nanoTime() - startNs) / 1_000_000
            BrokerSample(ok, if (ok) ms.coerceAtLeast(1) else 0, System.currentTimeMillis())
        }
        brokerWindow.add(sample)
        trimBrokerWindow()
        val stats = BrokerQuality.evaluate(brokerWindow.toList())
        val v = BrokerQuality.verdict(stats)
        val st = BrokerState(endpoint, stats, v, System.currentTimeMillis())
        // alert only on verdict TRANSITIONS — no spam
        if (lastBrokerVerdict != null && v != lastBrokerVerdict && (v == "unreachable" || v == "degraded")) {
            record("BROKER", "CRITICAL", "broker path degraded: $v", "avg=${stats.avgOkMs?.toInt()}ms loss=${stats.lossPct.toInt()}% over ${stats.samples} probes")
            NotificationManagerCompatSafe.tradeAlert(app, "Broker endpoint $v (${stats.avgOkMs?.toInt() ?: '-'}ms avg)")
        } else if (lastBrokerVerdict == null) {
            record("BROKER", "INFO", "broker path measured: $v", "avg=${stats.avgOkMs?.toInt()}ms loss=${stats.lossPct.toInt()}% over ${stats.samples} probes")
        }
        lastBrokerVerdict = v
        _state.value = _state.value.copy(broker = st)
    }

    /** Timing scratch (unused since the probe captures its own start) — kept out of the API. */
    private fun trimBrokerWindow() {
        while (brokerWindow.size > BROKER_WINDOW) brokerWindow.removeFirst()
    }

    private fun updateBrokerState(verdict: String) {
        val endpoint = TradeModeRepository.brokerEndpoint
        _state.value = _state.value.copy(
            broker = BrokerState(endpoint, BrokerQuality.evaluate(brokerWindow.toList()), verdict, System.currentTimeMillis()),
        )
    }

    // ------------------------------------------------------------------
    // 8) DNS Consistency Guard — resolver identity + answer-set comparison
    // ------------------------------------------------------------------

    private suspend fun dnsGuardCheck(app: Context) {
        val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val tunnelNet = cm.activeNetwork
        val physical = TrafficAnalyzer.underlyingNetwork(app)
        val tunnelProbe = TrafficAnalyzer.dnsLeakProbeViaNetwork(app, tunnelNet)
        val physicalProbe = TrafficAnalyzer.dnsLeakProbeViaNetwork(app, physical)
        val tRes = tunnelProbe.resolverInfo.firstOrNull { it.isNotBlank() }
        val pRes = physicalProbe.resolverInfo.firstOrNull { it.isNotBlank() }
        if (tRes != null && pRes != null && tRes == pRes) {
            record("DNS", "WARNING", "same resolver seen on tunnel and physical paths", tRes)
        }
        // answer-set comparison: tunnel path (system resolver via TUN) vs DoH reference
        val observed = runCatching {
            InetAddress.getAllByName(DNS_REFERENCE_HOST).mapNotNull { it.hostAddress }.toSet()
        }.getOrDefault(emptySet())
        val reference = dohReferenceSet()
        when (DnsConsistency.compare(reference, observed)) {
            DnsConsistency.Verdict.CONSISTENT ->
                record("DNS", "INFO", "answers consistent (${observed.size} addresses)")
            DnsConsistency.Verdict.DIFFERENT ->
                record("DNS", "WARNING", "answer sets differ between tunnel DNS and DoH reference",
                    "tunnel=${observed.take(3)} reference=${reference.take(3)}")
            DnsConsistency.Verdict.INCONCLUSIVE ->
                record("DNS", "WARNING", "DNS comparison inconclusive (a path failed to answer)")
        }
    }

    /** Real DoH JSON query (application/dns-json) used as the reference answer set. */
    private fun dohReferenceSet(): Set<String> = runCatching {
        val conn = URL("https://1.1.1.1/dns-query?name=$DNS_REFERENCE_HOST&type=A").openConnection() as java.net.HttpURLConnection
        conn.connectTimeout = 4_000
        conn.readTimeout = 4_000
        conn.setRequestProperty("accept", "application/dns-json")
        val body = conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        val json = kotlinx.serialization.json.Json.parseToJsonElement(body).jsonObject
        (json["Answer"] as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { (it as? kotlinx.serialization.json.JsonObject)?.get("data")?.toString()?.trim('"') }
            ?.filter { it.matches(Regex("[0-9a-fA-F:.]+")) }
            ?.toSet()
            ?: emptySet()
    }.getOrDefault(emptySet())

    // ------------------------------------------------------------------
    // 7) MTU Optimizer — cap report + real measured throughput
    // ------------------------------------------------------------------

    private suspend fun mtuCheck(app: Context) {
        val tunnel = TradeModeRepository_activeWgTunnel() ?: return
        val cfg = runCatching { io.otared.core.parser.WireguardConfParser.parse(tunnel.configText) }.getOrNull()
        val wgMtu = (cfg?.proxy as? io.otared.core.model.ProxyConfig.Wireguard)?.mtu ?: return
        val tunMtu = SettingsRepository.tunMtu
        val (eff, changed, why) = MtuAdvisor.recommend(wgMtu, tunMtu)
        if (changed) {
            record("MTU", "WARNING", why, "fragmentation would collapse throughput")
        } else {
            record("MTU", "INFO", why)
        }
        _state.value = _state.value.copy(mtuNote = "TUN MTU $eff (WG $wgMtu)")
        // real throughput sample through the tunnel (bounded download)
        delay(8_000) // let the tunnel warm up
        val mbps = runCatching { TrafficAnalyzer.downloadSpeedProbe() }.getOrNull()
        if (mbps != null) {
            record("MTU", "INFO", "measured throughput %.1f Mbps at TUN MTU %d".format(mbps, eff))
        } else {
            record("MTU", "WARNING", "throughput probe failed after 2s warm-up — inconclusive")
        }
    }

    // ------------------------------------------------------------------
    // 2) Guardian + 6) Smart Recovery
    // ------------------------------------------------------------------

    private fun guardianTunnelLost(app: Context) {
        val cur = _state.value.recovery
        if (cur?.recovering == true) return // recovery already in flight
        record("GUARDIAN", "WARNING", "tunnel lost during protected session")
        requestRecovery(app, "Trade Session Guardian")
    }

    fun requestRecovery(app: Context, source: String) {
        if (!TradeModeRepository.smartRecovery) {
            record("RECOVERY", "WARNING", "tunnel lost — Smart Recovery is OFF, no automatic action")
            return
        }
        // v2.9.17 — NO AUTO-CONNECT POLICY: recovery restores a session the
        // user started; it is not a launch-time connector. Without an explicit
        // user start in THIS app run there is nothing to restore — connecting
        // here would be exactly the unwanted automatic connection (e.g. a
        // handover event right after the app opens, before any Connect tap).
        if (!io.otared.vpn.data.SettingsRepository.startedByUser) {
            record("RECOVERY", "INFO", "no user-started session in this app run — recovery skipped (no auto-connect)")
            return
        }
        // v2.5.2 FIX: recovery must NEVER switch engines. OtaredVpnService.start
        // cold-starts the SELECTED profile — for a WireGuard session that meant
        // the VLESS profile auto-started and KILLED the healthy WG tunnel (the
        // reported "WG connects → other VPN auto-connects" bug). WG recovery is
        // owned by the service's own auto-reconnect; Trade Mode only reports.
        if (OtaredVpnService.lastSessionWasWg) {
            record("RECOVERY", "WARNING", "WireGuard tunnel lost — no automatic engine switch; reconnect WireGuard manually if needed")
            NotificationManagerCompatSafe.tradeAlert(app, "WireGuard tunnel lost — reconnect manually")
            return
        }
        if (recoveryJob?.isActive == true) return
        recoveryJob = scope.launch {
            for (attempt in 1..RecoveryPolicy.DEFAULT_MAX_ATTEMPTS) {
                if (!sessionArmed) return@launch
                _state.value = _state.value.copy(
                    recovery = RecoveryState(attempt, RecoveryPolicy.DEFAULT_MAX_ATTEMPTS, true, "attempt $attempt of ${RecoveryPolicy.DEFAULT_MAX_ATTEMPTS}"),
                )
                record("RECOVERY", "WARNING", "recovery attempt $attempt/${RecoveryPolicy.DEFAULT_MAX_ATTEMPTS}", "source=$source")
                runCatching { OtaredVpnService.start(app) } // same profile / pending WG config — NEVER a different exit path
                delay(RecoveryPolicy.backoffMs(attempt))
                if (engineConnected()) {
                    record("RECOVERY", "INFO", "tunnel restored on attempt $attempt")
                    _state.value = _state.value.copy(recovery = null)
                    return@launch
                }
                if (RecoveryPolicy.shouldGiveUp(attempt)) {
                    if (TradeModeRepository.killSwitchArmed) {
                        val r = KillSwitchManager.engage(app, "recovery gave up after ${RecoveryPolicy.DEFAULT_MAX_ATTEMPTS} attempts — traffic blackholed")
                        record("RECOVERY", "CRITICAL",
                            if (r == KillSwitchManager.EngageResult.ENGAGED) "recovery gave up — traffic blackholed per kill-switch arming"
                            else "recovery gave up — kill-switch could not engage ($r)")
                    } else {
                        record("RECOVERY", "CRITICAL", "recovery gave up — kill switch not armed, traffic is NOT protected")
                        NotificationManagerCompatSafe.tradeAlert(app, "Recovery failed — reconnect manually")
                    }
                    _state.value = _state.value.copy(recovery = RecoveryState(attempt, RecoveryPolicy.DEFAULT_MAX_ATTEMPTS, false, "gave up"))
                    return@launch
                }
            }
        }
    }

    private fun engineConnected(): Boolean =
        EngineController.serviceStatus.value == ServiceStatus.STARTED ||
            EngineController.serviceStatus.value == ServiceStatus.RECONNECTING ||
            WireGuardEngine.state.value == io.otared.vpn.engine.WgState.CONNECTED

    // ------------------------------------------------------------------
    // 10) Session Integrity Monitoring
    // ------------------------------------------------------------------

    private fun integrityCheck(tunnelUp: Boolean) {
        // v2.9.23 (73) audit fix: the old check ran Os.fstat() on the detached
        // ParcelFileDescriptor's FileDescriptor — detachFd() invalidates that
        // object (descriptor = -1), so EVERY healthy connected session reported
        // "integrity anomalies: integ_tunfd (FAIL)" once per cycle. Liveness is
        // now checked against the RAW fd number via /proc/self/fd (the same
        // /proc trick the service's own leak detection uses).
        val fdNo = OtaredVpnService.tunFdNumber
        val fdValid: Boolean? = fdNo?.let { n ->
            runCatching {
                java.io.File("/proc/self/fd/$n").exists() &&
                    (android.system.Os.readlink("/proc/self/fd/$n") ?: "").contains("tun")
            }.getOrDefault(false)
        }
        val killSwitchActive = EngineController.killSwitchActive.value
        val rows = IntegrityRules.evaluate(
            IntegrityRules.Input(
                tunnelClaimedUp = tunnelUp,
                engineStatusConnected = EngineRef.active()?.connected == true,
                tunFdValid = fdValid,
                killSwitchConsistent = !(killSwitchActive && EngineRef.active()?.connected == true),
            ),
        )
        val failed = rows.filter { it.state == "FAIL" }
        if (failed.isNotEmpty()) {
            record("INTEGRITY", "WARNING", "integrity anomalies: " + failed.joinToString("; ") { "${it.id} (${it.detail})" })
        }
    }

    // ------------------------------------------------------------------
    // 4) Pre-Trade Readiness Check — composite, on-demand, real
    // ------------------------------------------------------------------

    suspend fun runReadiness(app: Context): Pair<String, List<ReadinessRow>> {
        val engine = EngineRef.active()
        val tunnelUp = engine?.connected == true && !EngineController.killSwitchActive.value
        val rows = mutableListOf<ReadinessRow>()

        rows += ReadinessRow("tunnel", "VPN tunnel connected", if (tunnelUp) "PASS" else "FAIL", "engine=${engine?.engine ?: "none"}")

        val exitIp = if (tunnelUp) TrafficAnalyzer.fetchPublicIpv4() else null
        rows += ReadinessRow(
            "egress", "real egress through the tunnel",
            when {
                !tunnelUp -> "UNKNOWN"
                exitIp != null -> "PASS"
                else -> "FAIL"
            },
            exitIp ?: "no answer from exit-IP service",
        )
        rows += ReadinessRow(
            "ip_identity", "exit IP matches the approved IP",
            when {
                !tunnelUp || exitIp == null -> "UNKNOWN"
                TradeModeRepository.approvedExitIp.isBlank() -> "UNKNOWN"
                exitIp == TradeModeRepository.approvedExitIp -> "PASS"
                else -> "FAIL"
            },
            if (TradeModeRepository.approvedExitIp.isBlank()) "no approved IP pinned" else exitIp ?: "",
        )

        val endpoint = TradeModeRepository.brokerEndpoint
        if (TradeModeRepository.brokerMonitor && endpoint.isNotBlank() && tunnelUp) {
            brokerProbe(app)
            val st = _state.value.broker?.stats
            rows += ReadinessRow(
                "broker", "broker endpoint reachable",
                when (BrokerQuality.verdict(st ?: BrokerQuality.evaluate(emptyList()))) {
                    "healthy", "warning" -> "PASS"
                    "degraded", "unreachable" -> "FAIL"
                    else -> "UNKNOWN"
                },
                st?.let { "avg=${it.avgOkMs?.toInt()}ms loss=${it.lossPct.toInt()}%" } ?: "no samples",
            )
        } else {
            rows += ReadinessRow("broker", "broker endpoint reachable", "UNKNOWN", "monitor off or endpoint not configured")
        }

        val dnsProt = engine != null && EngineRef.dnsServers(engine).isNotEmpty()
        rows += ReadinessRow(
            "dns", "DNS carried inside the tunnel",
            when {
                !tunnelUp -> "UNKNOWN"
                engine?.engine == "SINGBOX" || engine?.engine == "WIREGUARD" -> if (dnsProt) "PASS" else "FAIL"
                else -> "UNKNOWN" // OpenVPN: server-push dependent — honest unknown
            },
            "engine=${engine?.engine ?: "none"}",
        )

        rows += ReadinessRow(
            "killswitch", "kill switch armed",
            if (TradeModeRepository.killSwitchArmed) "PASS" else "UNKNOWN",
            if (TradeModeRepository.killSwitchArmed) "armed" else "not armed — no blackhole fallback",
        )

        val (overall, evaluated) = ReadinessRules.evaluate(rows)
        _state.value = _state.value.copy(readiness = evaluated, readinessOverall = overall)
        record("READINESS", if (overall == "READY") "INFO" else "WARNING", "pre-trade readiness: $overall",
            evaluated.joinToString("; ") { "${it.id}=${it.state}" })
        return overall to evaluated
    }

    /** The WG tunnel behind an active core-mode session (for MTU advice). */
    private fun TradeModeRepository_activeWgTunnel(): io.otared.vpn.data.WgTunnel? =
        WireGuardEngine.activeTunnelId.value?.let { io.otared.vpn.data.WgTunnelRepository.get(it) }
}
