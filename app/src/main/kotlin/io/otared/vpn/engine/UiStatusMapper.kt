package io.otared.vpn.engine

/**
 * v113 (brief item 2 + 9): ONE aggregate connection status for the UI.
 *
 * Problem (code112): the home hero and the QS tile read ONLY
 * [EngineController.serviceStatus], which tracks the shared sing-box service.
 * An OpenVPN session lives in the separate `:openvpn` process and exposes its
 * state only through [OpenVpnEngine.state] — so the home screen showed
 * "Disconnected" (no spinning ring, no green) while OpenVPN was connected.
 * WireGuard was immune only because core-mode WG runs INSIDE the sing-box
 * service.
 *
 * The mapper is PURE so it is unit-testable; [EngineController] feeds it from
 * the two live state flows. No UI element changes — the screens only switch
 * their data source to the aggregate flow.
 */
object UiStatusMapper {

    /**
     * Aggregate UI status.
     * @param serviceStatus  the shared sing-box service status (covers server
     *   profiles and core-mode WireGuard).
     * @param ovpnState      the real OpenVPN engine state.
     * @param wgActive       true while the WireGuard engine owns (or acquires)
     *   the TUN (its active states, incl. RECONNECTING).
     */
    fun map(
        serviceStatus: ServiceStatus,
        ovpnState: OvpnState,
        wgActive: Boolean,
    ): ServiceStatus = when (ovpnState) {
        OvpnState.PREPARING, OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL ->
            ServiceStatus.STARTING
        OvpnState.VERIFYING_CONNECTION -> ServiceStatus.VERIFYING
        OvpnState.CONNECTED -> ServiceStatus.STARTED
        OvpnState.DISCONNECTING -> ServiceStatus.STOPPING
        // AUTHENTICATING never occurs (the core exposes no distinct auth event);
        // the remaining OVPN states are terminal/idle — fall through to the
        // shared service (sing-box server profiles + core-mode WireGuard).
        else -> when {
            wgActive && serviceStatus == ServiceStatus.STOPPED -> ServiceStatus.STARTING
            else -> serviceStatus
        }
    }

    /** True while the OpenVPN engine owns (or is acquiring) the session. */
    fun openVpnOwnsSession(ovpnState: OvpnState): Boolean = when (ovpnState) {
        OvpnState.PREPARING, OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL,
        OvpnState.VERIFYING_CONNECTION, OvpnState.CONNECTED, OvpnState.DISCONNECTING,
        OvpnState.AUTHENTICATING,
        -> true
        else -> false
    }

    /**
     * v124 CANCEL-DURING-CONNECTING: every state where a connect attempt is
     * still being ACQUIRED. The main toggle must treat these as STARTING —
     * a tap routes to a real cancel. The old mapping collapsed VERIFYING and
     * RECONNECTING into STOPPED, so a tap there issued a doomed duplicate
     * START (dropped by the service guard) and the user was trapped waiting
     * for the pending attempt with no way out.
     */
    fun isAcquiring(status: ServiceStatus): Boolean = when (status) {
        ServiceStatus.STARTING, ServiceStatus.VERIFYING, ServiceStatus.RECONNECTING -> true
        else -> false
    }

    /**
     * v141 ENGINE TRUTH (locked prompt §5: the app reports the engine that
     * REALLY carries the traffic, never the merely-selected one; fallback is
     * explicit). Pure and JVM-testable — consumed by DebugCenter's ENGINE
     * diagnostics step. Tokens are stable ASCII so reports stay greppable:
     * `SELECTED=<choice> RUNNING=<carrier>` plus `FALLBACK_ACTIVE` when the
     * selected core did NOT start and the session rides the direct path.
     */
    fun coreEngineTruth(selectedCore: String?, resolvedCore: String?, fallbackActive: Boolean): String = when {
        selectedCore == null || selectedCore == "SINGBOX" -> "SELECTED=SINGBOX RUNNING=sing-box"
        fallbackActive -> "SELECTED=$selectedCore RUNNING=sing-box FALLBACK_ACTIVE"
        else -> "SELECTED=$selectedCore RUNNING=${resolvedCore ?: "sing-box"}"
    }

    /**
     * v142 OT DISPLAY NAME (locked prompt §نام نمایشی): the FIRST engine's
     * user-visible name is `OT` — in the engine selector, its related status
     * labels and the Send Log engine field. ONLY the display name changes:
     * the internal id (`SINGBOX`), config keys, library/executable names and
     * the technical truth/log tokens (which keep `sing-box`) are untouched,
     * and the sing-box/WireGuard/OpenVPN/Xray library names stay as they are.
     */
    fun coreEngineDisplayName(coreEngineId: String?): String =
        if (coreEngineId == "SINGBOX") "OT" else (coreEngineId ?: "SINGBOX")
}
