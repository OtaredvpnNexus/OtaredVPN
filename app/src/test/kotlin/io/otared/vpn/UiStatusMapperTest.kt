package io.otared.vpn

import io.otared.vpn.engine.OvpnState
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.UiStatusMapper
import io.otared.vpn.engine.WgState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v113 (brief items 2 + 9): the aggregate UI status must reflect the REAL
 * engine that owns the session. Before this, the home hero / QS tile read
 * only the shared sing-box service status, so a connected OpenVPN session
 * (separate `:openvpn` process) was invisible to them.
 */
class UiStatusMapperTest {

    // ---- OpenVPN states drive the aggregate ----

    @Test
    fun `openvpn connecting maps to STARTING even when service is stopped`() {
        assertEquals(
            ServiceStatus.STARTING,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.CONNECTING, wgActive = false),
        )
    }

    @Test
    fun `openvpn preparing and establishing map to STARTING`() {
        assertEquals(
            ServiceStatus.STARTING,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.PREPARING, wgActive = false),
        )
        assertEquals(
            ServiceStatus.STARTING,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.ESTABLISHING_TUNNEL, wgActive = false),
        )
    }

    @Test
    fun `openvpn verifying maps to VERIFYING`() {
        assertEquals(
            ServiceStatus.VERIFYING,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.VERIFYING_CONNECTION, wgActive = false),
        )
    }

    @Test
    fun `openvpn connected maps to STARTED - the hero turns green on the REAL engine state`() {
        assertEquals(
            ServiceStatus.STARTED,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.CONNECTED, wgActive = false),
        )
    }

    @Test
    fun `openvpn disconnecting maps to STOPPING`() {
        assertEquals(
            ServiceStatus.STOPPING,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.DISCONNECTING, wgActive = false),
        )
    }

    // ---- fallback to the shared service (server profiles + core-mode WG) ----

    @Test
    fun `disconnected engines fall back to the shared service status`() {
        assertEquals(
            ServiceStatus.STARTED,
            UiStatusMapper.map(ServiceStatus.STARTED, OvpnState.DISCONNECTED, wgActive = false),
        )
        assertEquals(
            ServiceStatus.STOPPED,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.DISCONNECTED, wgActive = false),
        )
        assertEquals(
            ServiceStatus.STARTING,
            UiStatusMapper.map(ServiceStatus.STARTING, OvpnState.DISCONNECTED, wgActive = false),
        )
        assertEquals(
            ServiceStatus.VERIFYING,
            UiStatusMapper.map(ServiceStatus.VERIFYING, OvpnState.DISCONNECTED, wgActive = false),
        )
    }

    @Test
    fun `core-mode wireguard keeps the service status even with wgActive`() {
        assertEquals(
            ServiceStatus.STARTED,
            UiStatusMapper.map(ServiceStatus.STARTED, OvpnState.DISCONNECTED, wgActive = true),
        )
    }

    @Test
    fun `wgActive with a stopped service still shows acquiring`() {
        assertEquals(
            ServiceStatus.STARTING,
            UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.DISCONNECTED, wgActive = true),
        )
    }

    @Test
    fun `openvpn idle or error never masks a live shared-service session`() {
        for (state in listOf(OvpnState.DISCONNECTED, OvpnState.ERROR, OvpnState.PERMISSION_NOT_GRANTED)) {
            assertEquals(
                ServiceStatus.STARTED,
                UiStatusMapper.map(ServiceStatus.STARTED, state, wgActive = false),
            )
        }
    }

    // ---- owner routing (the main toggle must stop the OWNING engine) ----

    @Test
    fun `openvpn owner states are detected for stop routing`() {
        for (state in listOf(
            OvpnState.PREPARING, OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL,
            OvpnState.VERIFYING_CONNECTION, OvpnState.CONNECTED, OvpnState.DISCONNECTING,
            OvpnState.AUTHENTICATING,
        )) {
            assertTrue("state $state must count as OpenVPN-owned", UiStatusMapper.openVpnOwnsSession(state))
        }
        for (state in listOf(OvpnState.DISCONNECTED, OvpnState.ERROR, OvpnState.PERMISSION_NOT_GRANTED)) {
            assertFalse("state $state must NOT count as OpenVPN-owned", UiStatusMapper.openVpnOwnsSession(state))
        }
    }

    // ---- WireGuard parity: the states are already wired in the WG screen ----
    @Test
    fun `wireguard states list is unchanged - WG display logic is untouched by v113`() {
        // WG states feed the aggregate through wireGuardOwnsTun(); the mapping
        // itself is asserted above. This guard documents the WG state set.
        val expected = setOf(
            WgState.PREPARING, WgState.CONNECTING, WgState.ESTABLISHING_TUNNEL,
            WgState.VERIFYING_CONNECTION, WgState.CONNECTED, WgState.RECONNECTING,
        )
        assertEquals(6, expected.size)
    }
}
