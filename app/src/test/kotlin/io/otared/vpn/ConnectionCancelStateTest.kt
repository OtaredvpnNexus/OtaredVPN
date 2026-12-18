package io.otared.vpn

import io.otared.vpn.engine.OvpnState
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.UiStatusMapper
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v124 (master debugging prompt §2/§6/§8): CANCEL-DURING-CONNECTING contract.
 * Every ACQUIRING status must be recognized as cancellable — the toggle maps
 * it to STARTING (routes a tap to a real cancel). Before this fix VERIFYING
 * and RECONNECTING collapsed into STOPPED, so a tap there issued a duplicate
 * start the service guard silently dropped: the user was trapped with no way
 * to cancel a pending connection.
 */
class ConnectionCancelStateTest {

    @Test
    fun `all acquiring states are cancellable`() {
        assertTrue(UiStatusMapper.isAcquiring(ServiceStatus.STARTING))
        assertTrue(UiStatusMapper.isAcquiring(ServiceStatus.VERIFYING))
        assertTrue(UiStatusMapper.isAcquiring(ServiceStatus.RECONNECTING))
    }

    @Test
    fun `terminal and steady states are not acquiring`() {
        assertFalse(UiStatusMapper.isAcquiring(ServiceStatus.STOPPED))
        assertFalse(UiStatusMapper.isAcquiring(ServiceStatus.STARTED))
        assertFalse(UiStatusMapper.isAcquiring(ServiceStatus.STOPPING))
    }

    @Test
    fun `openvpn handshake phases surface as acquiring aggregate states`() {
        // the aggregate must NEVER present an in-flight handshake as STOPPED —
        // that was the exact mapping that blocked cancellation
        assertTrue(UiStatusMapper.isAcquiring(UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.CONNECTING, wgActive = false)))
        assertTrue(UiStatusMapper.isAcquiring(UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.ESTABLISHING_TUNNEL, wgActive = false)))
        assertTrue(UiStatusMapper.isAcquiring(UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.VERIFYING_CONNECTION, wgActive = false)))
    }

    @Test
    fun `wireGuard acquisition surfaces as acquiring even with stopped service`() {
        assertTrue(UiStatusMapper.isAcquiring(UiStatusMapper.map(ServiceStatus.STOPPED, OvpnState.DISCONNECTED, wgActive = true)))
    }

    @Test
    fun `reconnecting service status is acquiring (cancel must reach it)`() {
        assertTrue(UiStatusMapper.isAcquiring(UiStatusMapper.map(ServiceStatus.RECONNECTING, OvpnState.DISCONNECTED, wgActive = false)))
    }
}
