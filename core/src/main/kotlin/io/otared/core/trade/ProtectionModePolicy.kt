package io.otared.core.trade

/**
 * Protection modes: STANDARD keeps exactly the user's choices; higher modes
 * only TIGHTEN switches (never silently relax them). STRICT_IP forces the IP
 * Identity Lock with the recover policy; MAXIMUM additionally arms the kill
 * switch, requires the pre-trade audit, the session recorder and every
 * leak/routing watch.
 */
object ProtectionModePolicy {
    fun apply(
        mode: ProtectionMode,
        killSwitchCurrentlyArmed: Boolean,
        ipLockCurrentlyOn: Boolean,
        currentIpLockPolicy: String,
    ): ModePolicy = when (mode) {
        ProtectionMode.STANDARD -> ModePolicy(
            ipLockOn = ipLockCurrentlyOn,
            ipLockPolicy = currentIpLockPolicy,
            killSwitchArmed = killSwitchCurrentlyArmed,
            auditRequired = false, recorderOn = false, leakChecksOn = true, routingWatchOn = false,
            notes = emptyList(),
        )
        ProtectionMode.STRICT_IP -> ModePolicy(
            ipLockOn = true,
            ipLockPolicy = "recover",
            killSwitchArmed = killSwitchCurrentlyArmed,
            auditRequired = false, recorderOn = false, leakChecksOn = true, routingWatchOn = false,
            notes = listOf("IP Identity Lock forced ON (recover policy) — silent exit-IP switching is prevented"),
        )
        ProtectionMode.MAXIMUM -> ModePolicy(
            ipLockOn = true,
            ipLockPolicy = "recover",
            killSwitchArmed = true,
            auditRequired = true, recorderOn = true, leakChecksOn = true, routingWatchOn = true,
            notes = listOf(
                "Kill switch armed (traffic blocked while the tunnel is down)",
                "Pre-trade audit required before a trading session",
                "Session recorder + leak/routing watches enabled",
            ),
        )
    }
}
