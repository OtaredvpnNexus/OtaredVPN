package io.otared.vpn.engine.trade

import android.content.Context
import android.net.VpnService
import android.provider.Settings
import io.otared.vpn.data.SecurityEventLog
import io.otared.vpn.engine.ConnectionCoordinator
import io.otared.vpn.data.EngineRef
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.OtaredVpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Trade Mode emergency protection.
 *
 * Real mechanism per engine:
 *  - sing-box (Home): the TUN stays UP with auto_route + strict_route and a
 *    reject rule blackholes every tun-in connection — the device's traffic is
 *    captured and DROPPED, so the real IP cannot leak. Internet stays blocked
 *    until the normal profile is reloaded AND egress-verified (the service
 *    already refuses CONNECTED without a successful probe).
 *  - WireGuard / OpenVPN: Android allows ONE active VpnService per app, so no
 *    second TUN can be held while those tunnels run. The app-level blackhole
 *    is NOT available there — this manager says so honestly, records it, and
 *    the UI points the user to Android's Always-on VPN + "Block connections
 *    without VPN" (system-level kill switch) instead. Protection is never
 *    claimed when it is not actually active.
 */
object KillSwitchManager {

    enum class EngageResult { ENGAGED, NOT_AVAILABLE_FOR_ENGINE }

    private val _alwaysOnGranted = MutableStateFlow<Boolean?>(null)
    val alwaysOnGranted: StateFlow<Boolean?> = _alwaysOnGranted

    private val _lockdownGranted = MutableStateFlow<Boolean?>(null)
    val lockdownGranted: StateFlow<Boolean?> = _lockdownGranted

    /** v156: monotonic cancellation token — every user disconnect or new start bumps it. */
    private val engageGen = java.util.concurrent.atomic.AtomicLong(0L)
    @Volatile private var pendingHandler: android.os.Handler? = null

    /**
     * Cancels any queued delayed kill-switch start immediately. Must be called
     * on every deliberate user disconnect or new engine start so an already-queued
     * 400ms engage timer can never hijack a clean disconnect into a blackhole tunnel
     * (proven in Dec 17 log at 20:52:40.683 -> 20:52:41.146).
     */
    fun cancelPending(reason: String = "user action") {
        engageGen.incrementAndGet()
        runCatching { pendingHandler?.removeCallbacksAndMessages(null) }
    }

    /** Current generation token (visible for deterministic unit tests). */
    internal fun currentGeneration(): Long = engageGen.get()

    /**
     * Pure decision gate re-checked right before launching [OtaredVpnService.startKillSwitch].
     * Prevents accidental blackhole activation after user disconnect or for WG/OVPN sessions.
     */
    internal fun shouldStartKillSwitch(
        capturedGen: Long,
        currentGen: Long,
        userWantsConnected: Boolean,
        tradeEnabled: Boolean,
        killSwitchArmed: Boolean,
        lastSessionWasWg: Boolean,
        activeEngine: String?,
    ): Boolean {
        if (capturedGen != currentGen) return false
        if (!userWantsConnected) return false
        if (!tradeEnabled || !killSwitchArmed) return false
        if (lastSessionWasWg) return false
        if (activeEngine == "WIREGUARD" || activeEngine == "OPENVPN") return false
        return true
    }

    /**
     * Reads the real system Always-on VPN + lockdown state for this app.
     * Keys are readable via Settings.Secure; null on OEM builds that hide them
     * (reported as unknown, not as granted).
     */
    fun refreshSystemState(context: Context) {
        val cr = context.applicationContext.contentResolver
        val app = Settings.Secure.getString(cr, "always_on_vpn_app")
        val lockdown = Settings.Secure.getString(cr, "always_on_vpn_lockdown")
        _alwaysOnGranted.value = app?.let { it == context.packageName }
        _lockdownGranted.value = lockdown?.let { it == "1" }
    }

    fun isPermissionGranted(context: Context): Boolean = VpnService.prepare(context) == null

    /**
     * Engages the emergency protection. Returns NOT_AVAILABLE_FOR_ENGINE when
     * the active tunnel is WireGuard/OpenVPN and no blackhole can be armed;
     * in that case the caller must surface the limitation, never pretend.
     */
    fun engage(context: Context, reason: String): EngageResult {
        val app = context.applicationContext
        val log = SecurityEventLog.shared(app)
        val engine = EngineRef.active()?.engine
        if (engine == "WIREGUARD" || engine == "OPENVPN" || OtaredVpnService.lastSessionWasWg) {
            val label = engine ?: "WIREGUARD"
            log.record(
                "LEAK_WARNING",
                "kill switch unavailable while $label owns the TUN — enable Always-on VPN + Block without VPN in system settings",
            )
            return EngageResult.NOT_AVAILABLE_FOR_ENGINE
        }
        if (EngineController.killSwitchActive.value) return EngageResult.ENGAGED
        val myGen = engageGen.incrementAndGet()
        log.record("KILL_SWITCH_ON", reason)
        // stop whatever holds the TUN, then bring the blackhole config up
        ConnectionCoordinator.stopWireGuardIfActive()
        ConnectionCoordinator.stopOpenVpnIfActive()
        OtaredVpnService.stop(app)
        // v156: re-verify generation + user intent + TradeMode state right before
        // starting blackhole mode; a deliberate disconnect bumps engageGen and
        // aborts this timer immediately.
        val h = android.os.Handler(app.mainLooper)
        pendingHandler = h
        fun attemptStart(attempt: Int) {
            h.postDelayed({
                val allowed = shouldStartKillSwitch(
                    capturedGen = myGen,
                    currentGen = engageGen.get(),
                    userWantsConnected = io.otared.vpn.data.SettingsRepository.startedByUser,
                    tradeEnabled = io.otared.vpn.data.TradeModeRepository.enabled,
                    killSwitchArmed = io.otared.vpn.data.TradeModeRepository.killSwitchArmed,
                    lastSessionWasWg = OtaredVpnService.lastSessionWasWg,
                    activeEngine = EngineRef.active()?.engine,
                )
                if (!allowed) {
                    io.otared.vpn.engine.EngineLog.step(app, "kill switch delayed start aborted (cancelled or user disconnected)")
                    return@postDelayed
                }
                val st = EngineController.serviceStatus.value
                if (st == io.otared.vpn.engine.ServiceStatus.STOPPED || attempt >= 10) {
                    OtaredVpnService.startKillSwitch(app)
                } else {
                    attemptStart(attempt + 1)
                }
            }, 400)
        }
        attemptStart(0)
        return EngageResult.ENGAGED
    }

    /**
     * Releases the kill switch by starting the normal engine path — which
     * verifies real egress through the tunnel before reporting CONNECTED, so
     * internet resumes only through a working protected tunnel.
     */
    fun restore(context: Context) {
        cancelPending("kill switch restore")
        val app = context.applicationContext
        if (!EngineController.killSwitchActive.value) return
        SecurityEventLog.shared(app).record("KILL_SWITCH_OFF", "restoring normal tunnel after verification")
        OtaredVpnService.stop(app)
        android.os.Handler(app.mainLooper).postDelayed({
            ConnectionCoordinator.startMain(app)
        }, 800)
    }
}
