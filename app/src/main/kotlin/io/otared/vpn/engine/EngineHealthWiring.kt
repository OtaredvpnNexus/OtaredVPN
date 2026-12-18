package io.otared.vpn.engine

import io.otared.core.engine.EngineHealthMonitor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * v133 — ENGINE HEALTH WIRING: attaches PASSIVE collectors to the engines'
 * EXISTING state flows. Nothing here writes engine state, calls the
 * coordinator, or can affect a connection: the monitor only records
 * transitions and detects anomalies (skipped lifecycle, dual dedicated-TUN
 * ownership) for the Debug Center diagnostics.
 *
 * Conflict rule is deliberately conservative to avoid false positives:
 *  - WireGuard core mode runs INSIDE the shared sing-box service (since
 *    v2.4.3), so "service STARTED + WG CONNECTED" is NOT flagged;
 *  - only two dedicated TUNs claiming CONNECTED at once (WireGuard engine +
 *    OpenVPN engine) is a genuine stale-session conflict.
 */
object EngineHealthWiring {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Volatile
    private var started = false

    fun start() {
        if (started) return
        started = true

        scope.launch {
            var prev = EngineController.serviceStatus.value
            runCatching { EngineHealthMonitor.recordTransition("SINGBOX", prev.name, prev.name) } // baseline no-op
            EngineController.serviceStatus.collect { s ->
                EngineHealthMonitor.recordTransition("SINGBOX", prev.name, s.name)
                prev = s
                checkConflicts()
            }
        }
        scope.launch {
            var prev = WireGuardEngine.state.value
            WireGuardEngine.state.collect { st ->
                EngineHealthMonitor.recordTransition("WIREGUARD", prev.name, st.name)
                prev = st
                checkConflicts()
            }
        }
        scope.launch {
            var prev = OpenVpnEngine.state.value
            OpenVpnEngine.state.collect { st ->
                EngineHealthMonitor.recordTransition("OPENVPN", prev.name, st.name)
                prev = st
                checkConflicts()
            }
        }
        EngineHealthMonitor.record("SINGBOX", EngineHealthMonitor.Kind.INFO, "health wiring attached")
    }

    private fun checkConflicts() {
        val wgConnected = WireGuardEngine.state.value == WgState.CONNECTED
        val ovpnConnected = OpenVpnEngine.state.value == OvpnState.CONNECTED
        if (wgConnected && ovpnConnected) {
            EngineHealthMonitor.recordConflict("WIREGUARD", "OPENVPN")
        }
    }
}
