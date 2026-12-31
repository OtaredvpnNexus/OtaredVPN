package io.otared.vpn.engine

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.ProfileRepository

/**
 * Coordinates the three engines: Android allows a single active TUN per app,
 * so starting one engine stops the others first. The toggle always reflects
 * the real engine state, never a simulated one.
 */
object ConnectionCoordinator {

    /** v141: per-candidate end-to-end SOCKS RTT budget during AUTO measurement. */
    private const val AUTO_MEASURE_RTT_BUDGET_MS = 12_000L

    enum class EngineStatus { STOPPED, STARTING, STARTED, STOPPING }

    /** Pure toggle decision shared by the Home hero, QS tile and widget. */
    enum class ToggleAction { START, STOP, IGNORE }

    /**
     * Maps the aggregate [EngineStatus] to the exact toggle action:
     *  - STARTED / STARTING (incl. VERIFYING, RECONNECTING) → STOP the owning engine;
     *  - STOPPING → IGNORE so rapid taps never race an active teardown;
     *  - STOPPED → START.
     */
    fun decidePrimaryToggle(status: EngineStatus): ToggleAction = when (status) {
        EngineStatus.STARTED, EngineStatus.STARTING -> ToggleAction.STOP
        EngineStatus.STOPPING -> ToggleAction.IGNORE
        EngineStatus.STOPPED -> ToggleAction.START
    }

    fun engineStatus(): EngineStatus = when (EngineController.serviceStatus.value) {
        ServiceStatus.STARTED -> EngineStatus.STARTED
        // v124: VERIFYING/RECONNECTING are ACQUIRING states — the toggle must
        // cancel them, not issue a duplicate start the service guard drops.
        ServiceStatus.STARTING, ServiceStatus.VERIFYING, ServiceStatus.RECONNECTING -> EngineStatus.STARTING
        ServiceStatus.STOPPING -> EngineStatus.STOPPING
        else -> EngineStatus.STOPPED
    }

    // ===== v113: AGGREGATE STATUS + OWNER ROUTING (brief items 2 + 4) =====

    /**
     * Same mapping as [engineStatus] but over the AGGREGATE status (the
     * OpenVPN engine's real state merged in). The main toggle and the QS tile
     * must act on what the user actually sees — an OpenVPN session is STARTED
     * for them even though the shared sing-box service is STOPPED.
     */
    fun uiEngineStatus(): EngineStatus = when (EngineController.uiStatus.value) {
        ServiceStatus.STARTED -> EngineStatus.STARTED
        // v124: same acquiring-states rule as [engineStatus] — the aggregate
        // hero toggle must be able to cancel VERIFYING/RECONNECTING too.
        ServiceStatus.STARTING, ServiceStatus.VERIFYING, ServiceStatus.RECONNECTING -> EngineStatus.STARTING
        ServiceStatus.STOPPING -> EngineStatus.STOPPING
        else -> EngineStatus.STOPPED
    }

    /** True while the OpenVPN engine owns (or is acquiring) the session. */
    fun openVpnOwnsSession(): Boolean =
        UiStatusMapper.openVpnOwnsSession(OpenVpnEngine.state.value)

    /**
     * Stop the engine that currently owns the aggregate status: OpenVPN gets
     * its own disconnect (the shared service STOP cannot reach the :openvpn
     * process), everything else goes through the shared service stop.
     */
    fun stopPrimary(context: Context) {
        io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("coordinator stopPrimary")
        if (openVpnOwnsSession()) {
            EngineLog.step(context, "stopPrimary: OpenVPN owns the session — disconnecting the OpenVPN engine")
            OpenVpnEngine.disconnect()
        } else {
            stopMain(context)
        }
    }

    /** True while WireGuard owns (or is acquiring) the TUN — the main engine must not start. */
    fun wireGuardOwnsTun(): Boolean = WireGuardEngine.state.value in WG_TUN_OWNER_STATES

    // ===== v127 (connectivity review D2): single source of truth for TUN-ownership state sets =====
    // Before v127 the same membership test was spelled out inline in FOUR places, and
    // waitTunFree disagreed with wireGuardOwnsTun on PREPARING (free vs owning) — any
    // future caller of the dead-code helper would have raced a WG session still
    // acquiring the TUN. The sets are pinned by EngineLifecycleTest.

    /** WG states that hold or are acquiring the dedicated TUN. */
    val WG_TUN_OWNER_STATES: Set<WgState> = setOf(
        WgState.PREPARING, WgState.CONNECTING, WgState.ESTABLISHING_TUNNEL,
        WgState.VERIFYING_CONNECTION, WgState.CONNECTED, WgState.RECONNECTING,
    )

    /** WG states under which the TUN is genuinely free (complement of the owner set). */
    val WG_TUN_FREE_STATES: Set<WgState> = WgState.values().toSet() - WG_TUN_OWNER_STATES

    /** OVPN states under which the :openvpn process has released its TUN. */
    val OVPN_TUN_FREE_STATES: Set<OvpnState> = setOf(
        OvpnState.DISCONNECTED, OvpnState.ERROR, OvpnState.PERMISSION_NOT_GRANTED,
    )

    private val coordScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    // ===== code154 CONNECT/DISCONNECT SERIALIZATION (user directive item 2) =====
    //
    // Even 100 rapid connect/disconnect taps must produce ONE predictable,
    // serialized transition chain — never 100 concurrent preparation
    // coroutines. Two primitives:
    //
    //  - [transitionMutex]: at most ONE start preparation runs at a time.
    //  - [transitionSeq]: a monotonically increasing request stamp. Every NEW
    //    request (start OR stop) invalidates every older in-flight one; the
    //    loser aborts at its next checkpoint instead of racing the winner. A
    //    stop therefore also instantly cancels a pending connect, and a newer
    //    connect supersedes an older queued one.
    //
    // Stop itself stays OUTSIDE the mutex (it must never queue behind a start
    // that is waiting for the service to stop — that would deadlock the
    // wait). It just bumps the stamp and acts immediately; stops are
    // idempotent by design (requestStop + the duplicate-START guards).
    private val transitionMutex = Mutex()
    /**
     * Centralized Single-TUN Engine Arbitration Mutex (v2.1.0 Mission 1):
     * Serializes every cross-engine handoff (OpenVPN <-> WireGuard <-> sing-box)
     * so two cores can NEVER race over Android's exclusive VpnService / TUN
     * ownership or run concurrent teardown/startup sequences.
     */
    val arbitrationMutex = Mutex()
    private val transitionLock = Any()
    private var transitionSeq = 0L

    private fun bumpTransition(): Long = synchronized(transitionLock) {
        transitionSeq += 1
        transitionSeq
    }

    private fun transitionCurrent(): Long = synchronized(transitionLock) { transitionSeq }

    fun startMain(context: Context) {
        // code154-license: a locked device never starts an engine from ANY
        // entry point (hero toggle, QS tile, widget) — defense in depth on
        // top of the per-engine and service gates.
        if (!io.otared.vpn.license.LicenseGate.isUnlocked()) {
            EngineLog.step(context, "license: LOCKED — start refused (coordinator)")
            return
        }
        val seq = bumpTransition()
        coordScope.launch {
            transitionMutex.withLock {
                // superseded by a newer request while queued → this attempt
                // must not run at all
                if (seq != transitionCurrent()) return@withLock
                startMainLocked(context, seq)
            }
        }
    }

    /**
     * The proven v2.9.2 start body, now serialized through [transitionMutex]
     * and stamped with [transitionSeq] (code154 item 2): a superseded start
     * aborts before touching any engine; the newest request always wins.
     */
    private suspend fun startMainLocked(context: Context, seq: Long) {
            // v2.9.2 ROOT FIX: the hero toggle and the QS tile must route to
            // the setup the user actually has. A generic START with no sing-box
            // profile selected used to die on "start aborted: no profile
            // selected" (device log 19:26:46/19:27:00) — a WireGuard/OpenVPN
            // user could never connect from the main control.
            if (ProfileRepository.selectedProfile() == null) {
                val tunnel = io.otared.vpn.data.WgTunnelRepository.tunnels.value.firstOrNull()
                val ovpn = io.otared.vpn.data.OvpnRepository.profiles.value.firstOrNull()
                // v2.9.4: an OpenVPN attempt in flight is NEVER killed by the
                // main toggle (device log 23:27:32 — routing killed a CONNECTING
                // session); OpenVPN is preferred, WireGuard next.
                val ovpnBusy = OpenVpnEngine.state.value in listOf(
                    OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL,
                    OvpnState.VERIFYING_CONNECTION, OvpnState.CONNECTED,
                )
                when {
                    ovpnBusy -> EngineLog.step(context, "startMain: OpenVPN already active — leaving it alone")
                    ovpn != null -> {
                        EngineLog.step(context, "startMain: no sing-box profile — routed to OpenVPN profile ${ovpn.name}")
                        stopWireGuardIfActive()
                        OtaredVpnService.pendingWgConfig = null
                        waitServiceStopped(8_000)
                        if (seq != transitionCurrent()) {
                            EngineLog.step(context, "startMain: superseded before OpenVPN connect — aborting")
                            return
                        }
                        if (!OpenVpnEngine.isPermissionGranted(context)) {
                            EngineLog.step(context, "ovpn: VPN permission missing — grant it in the OpenVPN tab")
                            OpenVpnEngine.onConnectionState(com.tim.basevpn.state.ConnectionState.PERMISSION_NOT_GRANTED)
                        } else {
                            OpenVpnEngine.connect(context, ovpn, null, null)
                        }
                    }
                    tunnel != null -> {
                        EngineLog.step(context, "startMain: no sing-box profile — routed to WireGuard tunnel ${tunnel.name}")
                        arbitrationMutex.withLock {
                            stopOpenVpnIfActive()
                            waitOvpnStopped(5_000)
                            OtaredVpnService.pendingWgConfig = null
                            waitServiceStopped(8_000)
                        }
                        if (seq != transitionCurrent()) {
                            EngineLog.step(context, "startMain: superseded before WireGuard connect — aborting")
                            return
                        }
                        WireGuardEngine.connect(context, tunnel)
                    }
                    // v2.9.23 (73) audit: the old unreachable duplicate
                    // `ovpn != null ->` branch (identical to the first) is removed.
                    else -> EngineLog.step(
                        context,
                        "start aborted: no profile selected (no sing-box / WireGuard / OpenVPN profile)",
                    )
                }
                return
            }
            arbitrationMutex.withLock {
                if (OtaredVpnService.pendingWgConfig != null || wireGuardOwnsTun()) {
                    EngineLog.step(context, "startMain: stopping WireGuard session first")
                    stopWireGuardIfActive()
                }
                stopOpenVpnIfActive()
                waitOvpnStopped(5_000)
                // a profile start must NEVER consume a pending WG config
                OtaredVpnService.pendingWgConfig = null
                waitServiceStopped(8_000)
            }
            val selectedProfile = ProfileRepository.selectedProfile()!!
            val coreEngine = io.otared.core.engine.CoreProcessSpec.ENGINE_SINGBOX
            val requestedEngineId = io.otared.core.engine.EngineId.SINGBOX
            io.otared.core.engine.EngineManager.setCoordinatorState(
                io.otared.core.engine.CoordinatorState.INITIALIZING,
                requestedEngineId,
            )

            // v2.2.0 Production Policy: ONLY sing-box, OpenVPN, and WireGuard may run.
            // Strict enablement gate — if sing-box is disabled by user, refuse cleanly (no silent fallback).
            val resolution = io.otared.core.engine.EngineManager.resolveForStart(requestedEngineId)
            if (resolution is io.otared.core.engine.EngineSelectionResult.Rejected) {
                EngineLog.step(context, "engine: REFUSED — ${resolution.reasonEn}")
                io.otared.core.engine.EngineManager.markInitFailed(requestedEngineId, resolution.reasonEn)
                io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.ERROR)
                EngineController.onServiceFailed(Alert.CREATE_SERVICE, resolution.reasonEn)
                return
            }

            // Auto Core Selection: if profile uses XHTTP/SplitHTTP, automatically start bundled
            // Xray-core v26.12.22 (libxray.so) on a local loopback SOCKS port and chain TUN through it.
            // If libxray.so is unavailable (e.g. unit tests), honestly reject [UNSUPPORTED_TRANSPORT].
            val unsupportedTransport = selectedProfile.serverConfig.stream.unsupportedTransport
            val startedXray = if (!unsupportedTransport.isNullOrBlank()) {
                if (unsupportedTransport.equals("xhttp", ignoreCase = true) && CoreProcessHost.startXrayForConfig(context, selectedProfile.serverConfig)) {
                    EngineLog.step(context, "engine: AUTO selected Xray-core v26.12.22 for xhttp transport")
                    true
                } else {
                    val msg = "transport \"$unsupportedTransport\" is not supported by the sing-box 1.14 core — use ws, grpc or httpupgrade"
                    EngineLog.step(context, "engine: REFUSED [UNSUPPORTED_TRANSPORT] — $msg")
                    io.otared.core.engine.EngineManager.markConnectionFailed(requestedEngineId, "[UNSUPPORTED_TRANSPORT] $msg")
                    io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.ERROR)
                    EngineController.onServiceFailed(Alert.CREATE_SERVICE, msg)
                    return
                }
            } else {
                false
            }

            // Runtime TLS / plaintext validation — reads the exact persisted setting
            // (enabled by default on clean installs, immediately reflects manual disable).
            val tlsError = io.otared.core.engine.TlsSettingsValidator.validate(
                selectedProfile.serverConfig,
                allowPlaintextVlessTrojan = io.otared.vpn.data.SettingsRepository.allowPlaintextVlessTrojan,
            )
            if (tlsError == io.otared.core.engine.TlsSettingsValidator.TlsValidationError.PLAINTEXT_TRANSPORT_NOT_ALLOWED) {
                val msg = "Plaintext ${selectedProfile.serverConfig.type.displayName} (security=none) has NO transport encryption. " +
                    "Enable 'Allow plaintext VLESS/Trojan' in Engine Management to connect."
                EngineLog.step(context, "security: REFUSED plaintext profile — $msg")
                io.otared.core.engine.EngineManager.markInitFailed(requestedEngineId, msg)
                io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.ERROR)
                EngineController.onServiceFailed(Alert.CREATE_SERVICE, msg)
                return
            }

            // Direct sing-box: ensure no child core endpoint is active (unless Xray was auto-selected for xhttp).
            if (!startedXray) CoreProcessHost.stopAll()
            // code154: final checkpoint — a stop or a newer start issued while
            // this preparation was waiting must never reach the engine.
            if (seq != transitionCurrent()) {
                EngineLog.step(context, "startMain: superseded by a newer request — aborting before engine start")
                CoreProcessHost.stopAll()
                return
            }
            io.otared.core.engine.EngineManager.setCoordinatorState(
                io.otared.core.engine.CoordinatorState.CONNECTING,
                requestedEngineId,
            )
            OtaredVpnService.start(context)
            ConnectionHistory.record(
                coreEngine, selectedProfile.displayName, "CONNECT",
            )
    }

    /** Bounded wait until OpenVPN finishes teardown and releases :openvpn process + TUN. */
    private suspend fun waitOvpnStopped(timeoutMs: Long = 5_000) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline &&
            OpenVpnEngine.state.value !in OVPN_TUN_FREE_STATES
        ) kotlinx.coroutines.delay(50)
        runCatching { OpenVpnEngine.awaitStopped("coordinator handoff") }
    }

    /**
     * v124: bounded wait until the shared service is fully STOPPED. Raised
     * 3s → 8s: the engine close is now bounded at ~4s (+2s retry) — a switch
     * issued while a disconnect was still finishing used to expire here, the
     * follow-up START was then DROPPED by the service guard (status != STOPPED)
     * and the user had to restart the app to connect to another profile.
     */
    private suspend fun waitServiceStopped(timeoutMs: Long = 8_000) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline &&
            EngineController.serviceStatus.value != ServiceStatus.STOPPED
        ) kotlinx.coroutines.delay(100)
    }

    fun stopMain(context: Context) {
        // code154 serialization: a stop invalidates every in-flight start
        // preparation immediately (newest-wins), then acts at once.
        bumpTransition()
        io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("coordinator stopMain")
        io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.DISCONNECTING)
        OtaredVpnService.stop(context)
        // v149: the user's stop intent belongs to the session alive AT INTENT
        // time — if a newer session's connect already superseded it
        // (generation bumped), the destroy must skip itself instead of
        // SIGTERM-ing the fresh spawn (the code148 PSIPHON exit=143 kill).
        CoreProcessHost.stopAll(expectedGen = CoreProcessHost.liveGeneration)
    }

    /**
     * Ordered engine-switch teardown (Part 5):
     * 1. Stop currently active engine (sing-box / child core / WG / OVPN)
     * 2. Verify tunnel shutdown
     * 3. Release file descriptors & TUN resources
     * 4. Clear engine-specific runtime state
     * 5. Persist new default engine selection (ready for next connect)
     */
    suspend fun switchDefaultCoreEngine(context: Context, targetEngine: io.otared.core.engine.EngineId): Boolean {
        val resolution = io.otared.core.engine.EngineManager.resolveForStart(targetEngine)
        if (resolution is io.otared.core.engine.EngineSelectionResult.Rejected) {
            EngineLog.step(context, "engine-switch: refused ${targetEngine.name} — ${resolution.reasonEn}")
            return false
        }
        return transitionMutex.withLock {
            bumpTransition()
            io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.DISCONNECTING)
            EngineLog.step(context, "engine-switch: stopping active session before selecting ${targetEngine.name}")
            stopWireGuardIfActive()
            stopOpenVpnIfActive()
            OtaredVpnService.stop(context)
            waitTunFree(8_000)
            CoreProcessHost.stopAll()
            io.otared.core.engine.EngineId.entries.forEach { io.otared.core.engine.EngineManager.markIdle(it) }
            io.otared.vpn.data.SettingsRepository.setCoreEngine(context, targetEngine.name)
            io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.DISCONNECTED)
            EngineLog.step(context, "engine-switch: switched default engine to ${targetEngine.name} cleanly")
            true
        }
    }

    /**
     * Bounded in-place recovery: stops and immediately restarts the main
     * engine on the SAME selected profile (used by low-latency optimization
     * after sustained degradation — never silent, always logged).
     */
    fun restartMain(context: Context) {
        if (wireGuardOwnsTun() || OtaredVpnService.pendingWgConfig != null) return
        if (EngineController.serviceStatus.value != ServiceStatus.STARTED &&
            EngineController.serviceStatus.value != ServiceStatus.STARTING
        ) return
        OtaredVpnService.stop(context)
        // v127 (connectivity review D1): the fixed 1.5 s restart raced the bounded
        // engine close (~4 s + 2 s retry) — a restart landing on STOPPING was DROPPED
        // by the duplicate-START guard (onStartCommand: status != STOPPED → no-op),
        // silently killing the auto-recovery session. Poll for the REAL stopped
        // state instead — the happy path exits earlier than 1.5 s, slow stops now
        // survive, and the same startedByUser gate is applied at fire time.
        coordScope.launch {
            waitServiceStopped(10_000)
            if (io.otared.vpn.data.SettingsRepository.startedByUser) {
                OtaredVpnService.start(context)
            }
        }
    }

    fun stopWireGuardIfActive() {
        val st = WireGuardEngine.state.value
        if (st in WG_TUN_OWNER_STATES) {
            val id = WireGuardEngine.activeTunnelId.value
                ?: io.otared.vpn.data.WgTunnelRepository.tunnels.value.firstOrNull()?.id
            val tunnel = id?.let { io.otared.vpn.data.WgTunnelRepository.get(it) }
            if (tunnel != null) WireGuardEngine.disconnect(tunnel)
        }
    }

    fun stopOpenVpnIfActive() {
        // v113 (brief item 4): cover EVERY acquiring/active state — the old
        // check missed PREPARING / ESTABLISHING_TUNNEL / VERIFYING_CONNECTION,
        // so a handoff could start a second TUN while the first session was
        // still being established. DISCONNECTING is owned by the engine's own
        // guards (a second stop call is an idempotent no-op there).
        val st = OpenVpnEngine.state.value
        if (st == OvpnState.CONNECTED || st == OvpnState.CONNECTING ||
            st == OvpnState.PREPARING || st == OvpnState.ESTABLISHING_TUNNEL ||
            st == OvpnState.VERIFYING_CONNECTION
        ) {
            OpenVpnEngine.disconnect()
        }
    }

    /**
     * Waits until no engine owns the TUN (bounded): used before a WireGuard
     * connect so the exclusive-VpnService handshake cannot collide with a
     * tearing-down sing-box/OpenVPN session.
     */
    suspend fun waitTunFree(timeoutMs: Long = 3_000): Boolean {
        runCatching { OpenVpnEngine.awaitStopped("waitTunFree") }
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val ovpnFree = OpenVpnEngine.state.value in OVPN_TUN_FREE_STATES
            if (engineStatus() == EngineStatus.STOPPED && ovpnFree &&
                WireGuardEngine.state.value in WG_TUN_FREE_STATES
            ) return true
            kotlinx.coroutines.delay(50)
        }
        return engineStatus() == EngineStatus.STOPPED
    }
}
