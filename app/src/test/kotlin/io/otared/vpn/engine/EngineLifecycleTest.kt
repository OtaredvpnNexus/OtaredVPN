package io.otared.vpn.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v127 (connectivity review D2): pins the TUN-ownership state sets to ONE
 * partition of each engine's state enum — the regression that would
 * reintroduce the waitTunFree vs wireGuardOwnsTun PREPARING disagreement.
 */
class EngineLifecycleTest {

    @Test
    fun `WG owner and free sets partition the enum with no overlap`() {
        val all = WgState.values().toSet()
        assertEquals(
            emptySet<WgState>(),
            ConnectionCoordinator.WG_TUN_OWNER_STATES intersect ConnectionCoordinator.WG_TUN_FREE_STATES,
        )
        assertEquals(all, ConnectionCoordinator.WG_TUN_OWNER_STATES union ConnectionCoordinator.WG_TUN_FREE_STATES)
    }

    @Test
    fun `PREPARING is an OWNING state (the v127 waitTunFree fix)`() {
        assertTrue(WgState.PREPARING in ConnectionCoordinator.WG_TUN_OWNER_STATES)
        assertFalse(WgState.PREPARING in ConnectionCoordinator.WG_TUN_FREE_STATES)
        assertTrue(WgState.CONNECTED in ConnectionCoordinator.WG_TUN_OWNER_STATES)
        assertTrue(WgState.DISCONNECTED in ConnectionCoordinator.WG_TUN_FREE_STATES)
        assertTrue(WgState.ERROR in ConnectionCoordinator.WG_TUN_FREE_STATES)
    }

    @Test
    fun `OVPN free set contains only genuinely released states`() {
        assertEquals(
            setOf(OvpnState.DISCONNECTED, OvpnState.ERROR, OvpnState.PERMISSION_NOT_GRANTED),
            ConnectionCoordinator.OVPN_TUN_FREE_STATES,
        )
        assertFalse(OvpnState.CONNECTED in ConnectionCoordinator.OVPN_TUN_FREE_STATES)
        assertFalse(OvpnState.PREPARING in ConnectionCoordinator.OVPN_TUN_FREE_STATES)
        assertFalse(OvpnState.ESTABLISHING_TUNNEL in ConnectionCoordinator.OVPN_TUN_FREE_STATES)
    }
}
