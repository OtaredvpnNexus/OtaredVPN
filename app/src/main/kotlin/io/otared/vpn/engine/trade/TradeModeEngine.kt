package io.otared.vpn.engine.trade

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import io.otared.core.net.TradeHealth
import io.otared.vpn.data.EngineRef
import io.otared.vpn.data.SecurityEventLog
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.data.TradeModeRepository
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.EngineLog
import io.otared.vpn.engine.OtaredVpnService
import io.otared.vpn.engine.NotificationManagerCompatSafe
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.WireGuardEngine
import io.otared.vpn.traffic.LiveQualityMonitor
import io.otared.vpn.traffic.TrafficAnalyzer
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Trade Mode monitoring loop. Every check is a REAL measurement:
 *  - tunnel state from the engines (never assumed);
 *  - default network VPN transport via ConnectivityManager;
 *  - exit IP via HTTPS (ipify/icanhazip) compared against the baseline that
 *    was verified right after connect;
 *  - WireGuard handshake age from engine statistics;
 *  - quality (ping/jitter/loss) from [LiveQualityMonitor].
 *
 * Leak protection is event-driven: warnings reflect measurements, and the
 * prompt example ("40 minutes") style countdowns are deliberately NOT
 * implemented because an IP leak cannot be reliably predicted that way.
 */
object TradeModeEngine {

    data class UiState(
        val enabled: Boolean = false,
        val monitoring: Boolean = false,
        val killSwitchArmed: Boolean = true,
        val killSwitchActive: Boolean = false,
        val ipProtected: Boolean? = null,     // null = cannot be determined right now
        val dnsProtected: Boolean? = null,    // null = not measurable for this engine
        val health: TradeHealth.Level = TradeHealth.Level.UNAVAILABLE,
        val lastExitIp: String? = null,
        val baselineExitIp: String? = null,
        val wgHandshakeAgeSec: Int? = null,   // null = no WG tunnel / no data
        val alwaysOnUnknown: Boolean = false,
        val status: io.otared.core.net.TradeModeStatus.Status =
            io.otared.core.net.TradeModeStatus.Status.DISARMED,
        val criticalFailure: Boolean = false,
        val ipv6Contained: Boolean? = null,   // null = no v6 path / not measurable
        val exitIpv6: String? = null,
        val lastIpChange: String? = null,     // human note of the most recent change
    )

    // ---------- Trading Security Check (all measurements are real) ----------
    data class SecurityCheckReport(
        val exitIpv4: String?,
        val exitIpv6: String?,
        val ipConsistent: Boolean?,          // null = no approved IP pinned
        val dnsLeak: Boolean?,               // true = same resolver seen on both paths
        val dnsSystemResolver: String?,
        val dnsPhysicalResolver: String?,
        val ipv6Available: Boolean,
        val ipv6Contained: Boolean?,         // tunnel advertises v6 / strict_route
        val tunnelUp: Boolean,
        val killSwitchArmed: Boolean,
        val killSwitchActive: Boolean,
        val pingMs: Double?,
        val lossPct: Double?,
        val verdict: String,                 // honest overall assessment key
    )

    private const val CYCLE_MS = 30_000L
    private const val EXIT_IP_EVERY_CYCLES = 3
    private const val ALERT_EVERY_CYCLES = 12
    private const val PROBE_EVERY_CYCLES = 5
    private var degradedStreak = 0

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    private var job: Job? = null
    // v2.9.23 (70): same non-fatal guard as TradingMonitors — a bug in the
    // trading loop must degrade to an engine-log line, never kill the VPN
    // process (the v69 log proved one bad format string crashed 5 sessions).
    private val engineGuard = CoroutineExceptionHandler { _, e ->
        runCatching {
            EngineLog.step(
                io.otared.vpn.OtaredApplication.instance,
                "trade engine: NON-FATAL ${e.javaClass.simpleName}: ${e.message}",
            )
        }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + engineGuard)
    private var cycles = 0
    private var tunnelDownStreak = 0
    /** v156: true only after a sing-box session actually reached STARTED — prevents initial STARTING/VERIFYING from counting as a tunnel drop. */
    @Volatile private var tunnelEverConnectedThisSession = false

    /** Pure policy helper (unit-tested): only count a tunnel drop after an established sing-box session actually went down. */
    internal fun shouldCountTunnelDrop(
        tunnelUp: Boolean,
        killSwitchActive: Boolean,
        userWantsConnected: Boolean,
        everConnected: Boolean,
        serviceStatus: ServiceStatus,
        lastSessionWasWg: Boolean,
    ): Boolean {
        if (tunnelUp || killSwitchActive || !userWantsConnected) return false
        if (!everConnected) return false
        if (lastSessionWasWg) return false
        if (serviceStatus == ServiceStatus.STARTING || serviceStatus == ServiceStatus.VERIFYING) return false
        return true
    }

    fun start(context: Context) {
        val app = context.applicationContext
        if (job?.isActive == true) return
        SecurityEventLog.shared(app).record("TM_ENABLED", "Trade Mode monitoring started")
        io.otared.vpn.engine.trade.intel.TradeIntel.onSessionStart(app)
        applyProtectionMode(app)      // v2.7.0: mode policy may only TIGHTEN choices
        TradingMonitors.start(app)    // v2.7.0: recorder + sample collector
        LiveQualityMonitor.acquire()  // v2.1.0: demand-driven quality polling only while Trade Mode active
        job = scope.launch {
            while (isActive && TradeModeRepository.enabled) {
                runCatching { cycle(app) }
                // v2.6.0: health-check cadence is user-configurable (15-120 s);
                // every cycle cadence scales with it
                delay(TradeModeRepository.healthIntervalSec * 1000L)
            }
        }
    }

    fun stop(context: Context) {
        job?.cancel()
        job = null
        tunnelDownStreak = 0
        tunnelEverConnectedThisSession = false
        KillSwitchManager.cancelPending("trade mode stop")
        io.otared.vpn.engine.trade.intel.TradeIntel.onSessionStop(context.applicationContext)
        TradingMonitors.stop(context.applicationContext)
        LiveQualityMonitor.release()
        SecurityEventLog.shared(context.applicationContext).record("TM_DISABLED", "Trade Mode monitoring stopped")
        if (EngineController.killSwitchActive.value) {
            // protection off → the blocked tunnel must be released, never stay silent
            KillSwitchManager.restore(context)
        }
        _state.value = _state.value.copy(monitoring = false, ipProtected = null, dnsProtected = null)
    }

    /** v2.5.2: exit-IP change evidence gate (two consecutive mismatches). */
    private val ipGate = io.otared.core.trade.IpChangeGate()

    /** v2.5.2: reset from the service after a verified (re)baseline. */
    fun ipGateResetPublic() {
        ipGate.reset()
        _state.value = _state.value.copy(lastExitIp = null)
    }

    // ---- v2.6.0 smart failover / failback state ----
    private var lastSwitchAt = 0L
    private var failbackHealthyStreak = 0

    /** UI: when the last automatic config switch happened (0 = never). */
    fun lastSwitchTimestamp(): Long = lastSwitchAt

    /**
     * v2.6.0 SMART FAILOVER (capability 1/2/5/14): the active config is down;
     * probe the pool for real (parallel TCP), move to the healthiest reachable
     * candidate. Compatibility is enforced at pool selection time
     * (MultiConfigEngine.select validates each candidate); the switch is a hot
     * reload (startOrReloadService): the Android VPN network persists and the
     * reload gap is fail-closed, so the real IP is never exposed (zero-leak).
     */
    private suspend fun attemptFailover(app: Context): Boolean {
        val current = io.otared.vpn.data.ProfileRepository.selectedProfile()?.id
        val results = MultiConfigEngine.probeAll(app)
        val target = results.filter { it.reachable && it.profileId != current }
            .minByOrNull { it.latencyMs }?.profileId
        if (target == null) {
            MultiConfigEngine.recordAction(app, "failover blocked: no healthy pool candidate")
            return false
        }
        val name = io.otared.vpn.data.ProfileRepository.store.value.profiles
            .firstOrNull { it.id == target }?.displayName ?: return false
        if (TradeModeRepository.primaryProfileId == null)
            TradeModeRepository.setPrimaryProfileId(app, current)
        MultiConfigEngine.setActive(target)
        io.otared.vpn.data.ProfileRepository.setSelected(target)
        lastSwitchAt = System.currentTimeMillis()
        failbackHealthyStreak = 0
        MultiConfigEngine.recordAction(app, "failover → $name (zero-leak hot reload)")
        SecurityEventLog.shared(app).record("FAILOVER", "switched to $name after ${tunnelDownStreak} failed cycles")
        io.otared.vpn.engine.OtaredVpnService.start(app)
        return true
    }

    /**
     * v2.6.0 SMART FAILBACK (capability 16) + AUTO RECOVERY (10): after the
     * primary has been reachable on 3 consecutive checks (real TCP probes),
     * return to it — with a 5-minute cooldown between switches to prevent
     * flapping.
     */
    private suspend fun maybeFailback(app: Context) {
        if (!TradeModeRepository.smartFailback) return
        val primary = TradeModeRepository.primaryProfileId ?: return
        val current = io.otared.vpn.data.ProfileRepository.selectedProfile()?.id ?: return
        if (primary == current) { TradeModeRepository.setPrimaryProfileId(app, null); return }
        if (System.currentTimeMillis() - lastSwitchAt < 5 * 60_000L) return
        if (cycles % 6 != 0) return
        val profile = io.otared.vpn.data.ProfileRepository.store.value.profiles
            .firstOrNull { it.id == primary } ?: run {
            TradeModeRepository.setPrimaryProfileId(app, null); return
        }
        val reachable = runCatching {
            java.net.Socket().use {
                it.connect(java.net.InetSocketAddress(profile.serverConfig.server, profile.serverConfig.port), 4000)
                true
            }
        }.getOrDefault(false)
        if (!reachable) { failbackHealthyStreak = 0; return }
        failbackHealthyStreak++
        if (failbackHealthyStreak >= 3) {
            MultiConfigEngine.setActive(primary)
            io.otared.vpn.data.ProfileRepository.setSelected(primary)
            lastSwitchAt = System.currentTimeMillis()
            failbackHealthyStreak = 0
            MultiConfigEngine.recordAction(app, "failback → ${profile.displayName} (primary recovered)")
            SecurityEventLog.shared(app).record("FAILBACK", "returned to primary ${profile.displayName}")
            io.otared.vpn.engine.OtaredVpnService.start(app)
        }
    }

    private suspend fun cycle(app: Context) {
        cycles++
        val log = SecurityEventLog.shared(app)
        val engine = EngineRef.active()
        val killSwitchActive = EngineController.killSwitchActive.value
        // v2.5.2 FIX: engine?.connected misses WireGuard core-mode sessions on
        // some builds (the reported bug: WG connected while Trade Mode believed
        // the tunnel was down → recovery started VLESS over it and killed WG,
        // then the kill switch blackholed the rest, every 30 s cycle). The
        // service status is the single source of truth and is engine-agnostic.
        val svcStatus = EngineController.serviceStatus.value
        val tunnelUp = svcStatus == io.otared.vpn.engine.ServiceStatus.STARTED && !killSwitchActive
        val userWantsConnected = SettingsRepository.startedByUser
        if (!userWantsConnected) {
            tunnelDownStreak = 0
            tunnelEverConnectedThisSession = false
        } else if (tunnelUp) {
            tunnelEverConnectedThisSession = true
        }
        // Trading Network Intelligence runs its own real probes off this cycle
        io.otared.vpn.engine.trade.intel.TradeIntel.onCycle(app, tunnelUp)

        // 1) tunnel-down handling (unexpected drops ONLY — never during initial STARTING/VERIFYING or WireGuard sessions)
        if (shouldCountTunnelDrop(
                tunnelUp = tunnelUp,
                killSwitchActive = killSwitchActive,
                userWantsConnected = userWantsConnected,
                everConnected = tunnelEverConnectedThisSession,
                serviceStatus = svcStatus,
                lastSessionWasWg = OtaredVpnService.lastSessionWasWg,
            )
        ) {
            tunnelDownStreak++
            if (tunnelDownStreak == 1) {
                log.record("TUNNEL_DOWN", "tunnel lost while Trade Mode expects it up")
            }
            // v2.6.0 SMART FAILOVER: try the healthiest pool candidate BEFORE
            // the kill switch blackholes traffic — a working alternative tunnel
            // beats a deliberate outage for a trading session.
            val failoverDone = if (TradeModeRepository.failover &&
                tunnelDownStreak >= TradeModeRepository.failoverThreshold
            ) attemptFailover(app) else false
            if (!failoverDone && TradeModeRepository.killSwitchArmed && tunnelDownStreak >= 2) {
                val result = KillSwitchManager.engage(app, "tunnel down during Trade Mode — traffic blackholed")
                if (result == KillSwitchManager.EngageResult.ENGAGED) tunnelDownStreak = 0
            } else if (!failoverDone && !TradeModeRepository.killSwitchArmed && tunnelDownStreak == 1) {
                log.record("LEAK_WARNING", "tunnel down and kill switch is not armed")
            }
        } else if (tunnelUp) {
            if (tunnelDownStreak > 0) {
                log.record("RECONNECT", "tunnel recovered after drop (${tunnelDownStreak} cycles)")
            }
            tunnelDownStreak = 0
            // v2.6.0 SMART FAILBACK: primary recovered? return to it (bounded)
            runCatching { maybeFailback(app) }
        }

        // 2) exit-IP verification (real HTTPS measurement, every 3rd cycle) — feature A/G
        var exitIp: String? = _state.value.lastExitIp
        var criticalFailure = _state.value.criticalFailure
        var ipChangeNote: String? = null
        if (tunnelUp && cycles % EXIT_IP_EVERY_CYCLES == 1 && TradeModeRepository.ipMonitor) {
            exitIp = TrafficAnalyzer.fetchPublicIpv4()
            if (exitIp == null) ipGate.onMeasurement(null) // v2.5.2: inconclusive — gate holds
            if (exitIp != null) {
                val approved = TradeModeRepository.approvedExitIp.takeIf { it.isNotBlank() }
                val reference = approved ?: TradeModeRepository.baselineExitIp.takeIf { it.isNotBlank() }
                if (reference == null) {
                    TradeModeRepository.setBaselineExitIp(app, exitIp)
                    log.record("DNS_EVENT", "exit IP baseline verified: $exitIp")
                } else {
                    // v2.5.2: TWO-STRIKE evidence rule (core IpChangeGate) — a
                    // single mismatched probe never engages the emergency lock;
                    // the next successful check must confirm the change first.
                    // v2.9.19 audit fix: this branch ran on EVERY successful
                    // exit-IP check with a hardcoded mismatch=true — the gate
                    // counted HEALTHY checks as strikes and black-holed a
                    // healthy tunnel on a timer (engage after 2 checks, then
                    // re-baseline and repeat). Compare against the reference
                    // first; an unchanged IP simply resets the strike counter.
                    val changed = exitIp != reference
                    val d = ipGate.onMeasurement(mismatch = changed)
                    ipChangeNote = if (!changed) {
                        null
                    } else if (approved != null) {
                        "exit IP $exitIp does NOT match the approved IP $approved"
                    } else {
                        "exit IP changed from $reference to $exitIp"
                    }
                    if (changed && !d.engage) {
                        log.record("LEAK_WARNING", ipChangeNote + " — first strike, confirming on the next check")
                        criticalFailure = true
                        if (TradeModeRepository.ipChangeAlerts) tradeAlert(app, ipChangeNote + " (confirming)")
                    } else if (changed && d.engage) {
                        log.record("LEAK_DETECTED", ipChangeNote + " — confirmed twice, protection engaged")
                        criticalFailure = true
                        if (TradeModeRepository.ipChangeAlerts) tradeAlert(app, ipChangeNote!!)
                        if (TradeModeRepository.killSwitchArmed) {
                            KillSwitchManager.engage(app, "exit IP changed unexpectedly — emergency protection")
                        }
                        TradeModeRepository.setBaselineExitIp(app, exitIp)
                        ipGate.reset()
                    }
                }
            }
        }

        // smart selection (4): refresh pool health every PROBE_EVERY_CYCLES
        if (TradeModeRepository.smartSelection && cycles % PROBE_EVERY_CYCLES == 0) {
            scope.launch { MultiConfigEngine.probeAll(app) }
        }

        // 2b) exit IPv6 (real measurement when the tunnel advertises v6)
        var exitV6: String? = _state.value.exitIpv6
        if (tunnelUp && cycles % EXIT_IP_EVERY_CYCLES == 2) {
            exitV6 = TrafficAnalyzer.fetchPublicIpv6()
        }

        // 3) VPN transport + DNS protection evidence
        var ipProtected: Boolean? = null
        var dnsProtected: Boolean? = null
        if (tunnelUp) {
            val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val active = cm.activeNetwork
            val hasVpn = active?.let {
                cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            } == true
            ipProtected = if (hasVpn) true else {
                log.record("LEAK_WARNING", "engine reports CONNECTED but default network has no VPN transport")
                false
            }
            dnsProtected = when (engine?.engine) {
                "WIREGUARD" -> {
                    val hasDns = io.otared.vpn.data.EngineRef.dnsServers(engine).isNotEmpty()
                    if (!hasDns) log.record("DNS_EVENT", "WireGuard profile has no DNS line — DNS may bypass the tunnel")
                    hasDns
                }
                "SINGBOX" -> true // all DNS is hijacked into the tunnel by config (hijack-dns + strict_route)
                else -> null       // OpenVPN: depends on server push; honest unknown
            }
            // D: IPv6 containment — real signals: does the tunnel path carry v6?
            if (TradeModeRepository.ipv6Protect) {
                val hasPhysicalV6 = TrafficAnalyzer.underlyingHasGlobalIpv6(app)
                if (hasPhysicalV6 && exitV6 == null && engine?.engine == "OPENVPN") {
                    log.record(
                        "LEAK_WARNING",
                        "physical network has global IPv6 and the OpenVPN path is IPv4-only — IPv6 containment depends on the server",
                    )
                }
            }
        }

        // 4) WireGuard handshake staleness (real timestamp from statistics)
        var wgAge: Int? = null
        if (engine?.engine == "WIREGUARD") {
            val hs = WireGuardEngine.stats.value.lastHandshakeAt
            if (hs > 0) {
                wgAge = (System.currentTimeMillis() - hs).toInt() / 1000
                if (wgAge > 180 && tunnelUp) {
                    log.record("LEAK_WARNING", "WireGuard handshake stale for ${wgAge}s — connection unstable")
                }
            }
        }

        // 5) health from real quality window
        val q = LiveQualityMonitor.quality.value
        val health = TradeHealth.evaluate(
            TradeHealth.Input(tunnelUp = tunnelUp || killSwitchActive, pingMs = q.pingMs, jitterMs = q.jitterMs, lossPct = q.lossPct),
        )

        // v2.7.0: stability/routing/time/recorder monitors — gated by their own
        // toggles inside TradingMonitors; a disabled feature runs nothing.
        TradingMonitors.onCycle(app, tunnelUp, tunnelDownStreak, killSwitchActive, wgAge)

        KillSwitchManager.refreshSystemState(app)
        val alwaysOnUnknown = KillSwitchManager.alwaysOnGranted.value == null

        val status = io.otared.core.net.TradeModeStatus.compute(
            tmEnabled = TradeModeRepository.enabled,
            permissionOk = io.otared.vpn.engine.WireGuardEngine.isPermissionGranted(app),
            tunnelConnected = tunnelUp,
            tunnelVerifying = io.otared.vpn.engine.EngineController.serviceStatus.value ==
                io.otared.vpn.engine.ServiceStatus.VERIFYING,
            killSwitchActive = killSwitchActive,
            ipProtected = ipProtected,
            dnsProtected = dnsProtected,
            monitoring = true,
            criticalFailure = criticalFailure,
        )
        _state.value = UiState(
            enabled = TradeModeRepository.enabled,
            monitoring = true,
            killSwitchArmed = TradeModeRepository.killSwitchArmed,
            killSwitchActive = killSwitchActive,
            ipProtected = ipProtected,
            dnsProtected = dnsProtected,
            health = health,
            lastExitIp = exitIp,
            baselineExitIp = TradeModeRepository.baselineExitIp.takeIf { it.isNotBlank() },
            wgHandshakeAgeSec = wgAge,
            alwaysOnUnknown = alwaysOnUnknown,
            status = status,
            criticalFailure = criticalFailure,
            ipv6Contained = if (TrafficAnalyzer.underlyingHasGlobalIpv6(app) && tunnelUp) (exitV6 != null) else null,
            exitIpv6 = exitV6,
            lastIpChange = ipChangeNote ?: _state.value.lastIpChange,
        )
    }

    /**
     * Session stability report (16): composed from REAL counters — duration,
     * live quality window, interruption history and the event log.
     */
    data class SessionReport(
        val startedAt: Long?,
        val durationMs: Long,
        val pingMs: Double?,
        val jitterMs: Double?,
        val lossPct: Double?,
        val drops: Int,
        val failovers: Int,
        val events: List<String>,
    )

    fun sessionReport(context: Context): SessionReport {
        val st = _state.value
        val q = LiveQualityMonitor.quality.value
        val hist = io.otared.vpn.data.ConnectionHistory.events.value
        val drops = hist.count { it.action == "ERROR" }
        val failovers = MultiConfigEngine.state.value.lastAction?.let { it.startsWith("failover") }?.let { 1 } ?: 0
        val events = SecurityEventLog.shared(context).events().takeLast(20)
            .map { "${it.type}: ${it.detail}" }
        return SessionReport(
            startedAt = SettingsRepository.lastConnectedAt.takeIf { it > 0 },
            // v2.5.4: end on the recorded stop time so a report taken after
            // disconnect shows the real session length (was: now - start ≈ 0)
            durationMs = SettingsRepository.lastConnectedAt.takeIf { it > 0 }?.let { start ->
                if (SettingsRepository.lastSessionEndAt > start) SettingsRepository.lastSessionEndAt - start
                else System.currentTimeMillis() - start  // session still running
            } ?: 0,
            pingMs = q.pingMs, jitterMs = q.jitterMs, lossPct = q.lossPct,
            drops = drops, failovers = failovers, events = events,
        )
    }

    /** v2.7.0: public alert path for the TradingMonitors module. */
    fun tradeAlertPublic(context: Context, text: String) = tradeAlert(context, text)

    /** v2.7.0: re-apply the protection mode after the user switches it live. */
    fun applyProtectionModePublic(context: Context) = applyProtectionMode(context.applicationContext)

    /** v2.7.0: cycle counter for cadence-gated monitors. */
    fun cycleCountPublic(): Int = cycles

    /** Posts an immediate, honest alert for protection failures. */
    private fun tradeAlert(context: Context, text: String) {
        runCatching {
            NotificationManagerCompatSafe.tradeAlert(context, text)
        }
    }

    /**
     * Trading Security Check: every row is a REAL measurement performed now —
     * exit IPv4/IPv6, consistency against the approved IP, DNS differential
     * (tunnel path vs physical path), IPv6 availability/containment, tunnel
     * and kill-switch state, latency and loss from the live quality window.
     */
    suspend fun runSecurityCheck(context: Context): SecurityCheckReport {
        val app = context.applicationContext
        val engine = EngineRef.active()
        val tunnelUp = engine?.connected == true && !EngineController.killSwitchActive.value
        val exit4 = if (tunnelUp) TrafficAnalyzer.fetchPublicIpv4() else null
        val exit6 = if (tunnelUp) TrafficAnalyzer.fetchPublicIpv6() else null
        val approved = TradeModeRepository.approvedExitIp.takeIf { it.isNotBlank() }
        val consistent = if (approved != null && exit4 != null) exit4 == approved else null
        if (exit4 != null) TradeModeRepository.setBaselineExitIp(app, exit4)

        val tunnelNet = if (tunnelUp) {
            val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.activeNetwork
        } else null
        val physical = TrafficAnalyzer.underlyingNetwork(app)
        val dnsTunnel = TrafficAnalyzer.dnsLeakProbeViaNetwork(app, tunnelNet)
        val dnsPhysical = TrafficAnalyzer.dnsLeakProbeViaNetwork(app, physical)
        val resolver = dnsTunnel.resolverInfo.firstOrNull { it.isNotBlank() }
        val physicalResolver = dnsPhysical.resolverInfo.firstOrNull { it.isNotBlank() }
        val dnsLeak = if (resolver != null && physicalResolver != null) resolver == physicalResolver else null
        if (dnsLeak == true) {
            SecurityEventLog.shared(app).record(
                "DNS_EVENT",
                "DNS leak evidence: same resolver ($resolver) reached from tunnel and physical paths",
            )
        }

        val ipv6Available = TrafficAnalyzer.underlyingHasGlobalIpv6(app)
        val ipv6Contained = if (ipv6Available && tunnelUp) (exit6 != null) else null

        val q = LiveQualityMonitor.quality.value
        val verdict = when {
            !tunnelUp -> "verdict_no_tunnel"
            dnsLeak == true -> "verdict_dns_leak"
            consistent == false -> "verdict_ip_mismatch"
            ipv6Available && ipv6Contained == false -> "verdict_ipv6_risk"
            q.lossPct != null && q.lossPct > 10.0 -> "verdict_unstable"
            else -> "verdict_ok"
        }
        val report = SecurityCheckReport(
            exitIpv4 = exit4, exitIpv6 = exit6, ipConsistent = consistent,
            dnsLeak = dnsLeak, dnsSystemResolver = resolver, dnsPhysicalResolver = physicalResolver,
            ipv6Available = ipv6Available, ipv6Contained = ipv6Contained,
            tunnelUp = tunnelUp, killSwitchArmed = TradeModeRepository.killSwitchArmed,
            killSwitchActive = EngineController.killSwitchActive.value,
            pingMs = q.pingMs, lossPct = q.lossPct, verdict = verdict,
        )
        SecurityEventLog.shared(app).record("DNS_EVENT", "security check completed: $verdict")
        return report
    }

    /**
     * v2.7.0: apply the protection-mode policy. Modes may only TIGHTEN the
     * user's choices — STANDARD keeps everything as configured, STRICT_IP
     * forces the IP lock with the recover policy, MAXIMUM additionally arms
     * the kill switch, requires the audit gate and the recorder. The notes
     * are recorded so the user sees exactly what was tightened.
     */
    private fun applyProtectionMode(app: Context) {
        val mode = io.otared.core.trade.ProtectionMode.from(TradeModeRepository.protectionMode)
        val policy = io.otared.core.trade.ProtectionModePolicy.apply(
            mode,
            killSwitchCurrentlyArmed = TradeModeRepository.killSwitchArmed,
            ipLockCurrentlyOn = TradeModeRepository.ipLock,
            currentIpLockPolicy = TradeModeRepository.ipLockPolicy,
        )
        val log = SecurityEventLog.shared(app)
        scope.launch {
            if (!TradeModeRepository.ipLock && policy.ipLockOn) {
                TradeModeRepository.setFeature(app, "ipLock", true)
            }
            if (policy.ipLockOn && TradeModeRepository.ipLockPolicy != policy.ipLockPolicy) {
                TradeModeRepository.setIpLockPolicy(app, policy.ipLockPolicy)
            }
            if (!TradeModeRepository.killSwitchArmed && policy.killSwitchArmed) {
                TradeModeRepository.setKillSwitchArmed(app, true)
            }
            if (policy.auditRequired && !TradeModeRepository.auditGate) {
                TradeModeRepository.setFeature(app, "auditGate", true)
            }
            policy.notes.forEach { log.record("POLICY", it) }
        }
    }

    /** Called right after a tunnel becomes CONNECTED: refresh the exit-IP baseline. */
    fun onTunnelConnected(context: Context) {
        tunnelEverConnectedThisSession = true
        tunnelDownStreak = 0
        if (!TradeModeRepository.enabled) return
        val app = context.applicationContext
        io.otared.vpn.engine.trade.intel.TradeIntel.onTunnelConnected(app)
        // v2.7.0: pre-trade audit gate — when required, a failing critical row
        // must never pass silently: alert + record; the UI surfaces blockers.
        if (TradeModeRepository.auditGate) {
            scope.launch {
                val audit = TradingMonitors.runAudit(app)
                if (audit.overall == "BLOCKED") {
                    val note = "Pre-trade audit BLOCKED the session: " + audit.blockers.joinToString(", ")
                    tradeAlert(app, note)
                }
            }
        }
        scope.launch {
            val ip = TrafficAnalyzer.fetchPublicIpv4()
            if (ip != null) {
                TradeModeRepository.setBaselineExitIp(app, ip)
                SecurityEventLog.shared(app).record("DNS_EVENT", "exit IP baseline refreshed: $ip")
            }
        }
    }
}
