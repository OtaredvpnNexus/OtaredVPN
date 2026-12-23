package io.otared.vpn.engine

import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn

/**
 * App-facing controller between UI and the VPN service.
 * Holds no engine state itself — the engine lives in [OtaredVpnService].
 */
object EngineController {

    private val _serviceStatus = MutableStateFlow(ServiceStatus.STOPPED)
    val serviceStatus: StateFlow<ServiceStatus> = _serviceStatus

    /**
     * v113: the AGGREGATE status — the OpenVPN engine's real state merged
     * over the shared sing-box service status (which covers server profiles
     * AND core-mode WireGuard). ONE source of truth consumed by the home
     * hero, the QS tile and the home-screen widget, so an OpenVPN session
     * lights up every UI element even though the shared service is STOPPED.
     */
    val uiStatus: StateFlow<ServiceStatus> = combine(
        _serviceStatus,
        OpenVpnEngine.state,
        WireGuardEngine.state,
    ) { svc, ovpn, wg ->
        UiStatusMapper.map(svc, ovpn, wg in ConnectionCoordinator.WG_TUN_OWNER_STATES)
    }.stateIn(GlobalScope, SharingStarted.Eagerly, ServiceStatus.STOPPED)

    /**
     * Monotonic (elapsedRealtime) timestamp when the service reached STARTED.
     * The session timer is SessionClock.since(connectedAt); UI recreation
     * cannot distort it and wall-clock jumps do not apply.
     */
    @Volatile var connectedAt: Long = 0
        private set

    /**
     * v113: the AGGREGATE session clock — the OWNER engine's start time. A
     * live OpenVPN session (its own :openvpn process) reports ITS clock; the
     * shared service path reports the service clock. SessionClock.since()
     * keeps it monotonic across UI recreation.
     */
    fun uiConnectedAt(): Long {
        val ovpn = OpenVpnEngine.state.value
        return if (ovpn == OvpnState.CONNECTED) OpenVpnEngine.stats.value.connectedAt else connectedAt
    }

    @Volatile var startedByUser: Boolean = false

    private val _lastFailAlert = MutableStateFlow<Pair<Alert, String?>?>(null)
    val lastFailAlert: StateFlow<Pair<Alert, String?>?> = _lastFailAlert

    /**
     * Trade Mode emergency kill switch: the TUN is up but every connection is
     * rejected by the engine — internet is BLOCKED on purpose until the tunnel
     * is safely restored. The session timer stays at zero while this is active
     * (no internet is flowing, so reporting session time would be dishonest).
     */
    private val _killSwitchActive = MutableStateFlow(false)
    val killSwitchActive: StateFlow<Boolean> = _killSwitchActive

    fun onKillSwitchEngaged() {
        connectedAt = 0
        _killSwitchActive.value = true
        _serviceStatus.value = ServiceStatus.STARTED
        _lastFailAlert.value = null
    }

    fun onKillSwitchReleased() {
        _killSwitchActive.value = false
    }

    fun onReconnecting() {
        _serviceStatus.value = ServiceStatus.RECONNECTING
    }

    /**
     * Service is starting the tunnel but CONNECTED is not confirmed yet:
     * egress verification is in progress. No timer, no connected state.
     */
    fun onServiceVerifying() {
        _serviceStatus.value = ServiceStatus.VERIFYING
    }

    fun onServiceStarted() {
        connectedAt = io.otared.core.util.SessionClock.now()
        _serviceStatus.value = ServiceStatus.STARTED
        _lastFailAlert.value = null
        BoxCommandClient.shared().start()
    }

    fun onServiceStopped() {
        connectedAt = 0
        _serviceStatus.value = ServiceStatus.STOPPED
        BoxCommandClient.shared().stop()
        io.otared.core.engine.EngineManager.activeEngineId.value?.let {
            io.otared.core.engine.EngineManager.markIdle(it)
        }
        io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.DISCONNECTED)
    }

    fun onServiceFailed(alert: Alert, message: String?) {
        connectedAt = 0
        _serviceStatus.value = ServiceStatus.STOPPED
        BoxCommandClient.shared().stop()
        // Never mark coordinator or engine as ERROR when a coroutine/connect was
        // intentionally cancelled by the user or engine arbitration.
        if (io.otared.core.engine.EngineErrorCategory.isCancellationMessage(message)) {
            io.otared.core.engine.EngineManager.activeEngineId.value?.let {
                io.otared.core.engine.EngineManager.markIdle(it)
            }
            io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.DISCONNECTED)
            return
        }
        val cat = io.otared.core.engine.EngineErrorCategory.classify(message)
        _lastFailAlert.value = alert to message
        io.otared.core.engine.EngineManager.activeEngineId.value?.let {
            io.otared.core.engine.EngineManager.markConnectionFailed(it, "[${cat.name}] ${message ?: alert.name}")
        }
        io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.ERROR)
    }

    fun clearAlert() {
        _lastFailAlert.value = null
    }
}
