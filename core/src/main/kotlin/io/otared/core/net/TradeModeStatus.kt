package io.otared.core.net

/**
 * Trade Mode protection state machine (pure, testable). The UI shows exactly
 * one of these — computed from REAL engine/permission/measurement signals,
 * never set directly by the UI.
 */
object TradeModeStatus {

    enum class Status { DISARMED, ARMED, CONNECTING, PROTECTED, PROTECTION_ERROR }

    /** Per-feature summary states shown in the dashboard. */
    enum class SecurityState { ACTIVE, INACTIVE, MONITORING, WARNING, FAILED, REQUIRES_PERMISSION }

    /**
     * @param tmEnabled user switched Trade Mode on
     * @param permissionOk VpnService.prepare == null
     * @param tunnelConnected an engine reports a verified CONNECTED state
     * @param tunnelVerifying the tunnel is between start and verification
     * @param killSwitchActive the blackhole TUN is engaged (traffic blocked)
     * @param ipProtected null = not measured yet, true/false = VPN-transport check
     * @param dnsProtected null = not measurable, true/false = DNS verdict
     * @param monitoring the monitor loop is running
     * @param criticalFailure a leak/error event fired since the last clean state
     */
    fun compute(
        tmEnabled: Boolean,
        permissionOk: Boolean,
        tunnelConnected: Boolean,
        tunnelVerifying: Boolean,
        killSwitchActive: Boolean,
        ipProtected: Boolean?,
        dnsProtected: Boolean?,
        monitoring: Boolean,
        criticalFailure: Boolean,
    ): Status = when {
        !tmEnabled -> Status.DISARMED
        !permissionOk -> Status.PROTECTION_ERROR
        killSwitchActive -> Status.ARMED // protection holds the traffic — not an error
        tunnelVerifying -> Status.CONNECTING
        tunnelConnected && ipProtected == true && dnsProtected != false && !criticalFailure -> Status.PROTECTED
        tunnelConnected && (ipProtected == false || dnsProtected == false || criticalFailure) -> Status.PROTECTION_ERROR
        !tunnelConnected && criticalFailure -> Status.PROTECTION_ERROR
        else -> Status.ARMED // enabled, waiting for a tunnel, kill switch armed
    }

    /** Summary row state: accurate, no invented values. */
    fun featureState(
        enabled: Boolean,
        permissionRequired: Boolean = false,
        measuredOk: Boolean? = null, // null = monitoring/no data
        warning: Boolean = false,
        failed: Boolean = false,
    ): SecurityState = when {
        failed -> SecurityState.FAILED
        warning -> SecurityState.WARNING
        !enabled -> SecurityState.INACTIVE
        permissionRequired -> SecurityState.REQUIRES_PERMISSION
        measuredOk == true -> SecurityState.ACTIVE
        measuredOk == false -> SecurityState.FAILED
        else -> SecurityState.MONITORING
    }
}
