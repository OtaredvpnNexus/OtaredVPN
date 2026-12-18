package io.otared.vpn

import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.ui.home.liquidTargetLevel
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * v123 (master prompt items 6/8/10): the home liquid fill must ALWAYS derive
 * from the real aggregate engine status — animation completion can never
 * drive connection state. These tests pin the state→level contract.
 */
class LiquidFillStateTest {

    @Test
    fun `full level only after engine-confirmed STARTED`() {
        assertEquals(1f, liquidTargetLevel(ServiceStatus.STARTED))
    }

    @Test
    fun `mid level during all connecting phases`() {
        assertEquals(0.55f, liquidTargetLevel(ServiceStatus.STARTING))
        assertEquals(0.55f, liquidTargetLevel(ServiceStatus.VERIFYING))
        assertEquals(0.55f, liquidTargetLevel(ServiceStatus.RECONNECTING))
    }

    @Test
    fun `cleared while stopping and when stopped`() {
        assertEquals(0f, liquidTargetLevel(ServiceStatus.STOPPING))
        assertEquals(0f, liquidTargetLevel(ServiceStatus.STOPPED))
    }

    @Test
    fun `level sequence across a normal session is honest`() {
        val seq = listOf(
            ServiceStatus.STOPPED,
            ServiceStatus.STARTING,
            ServiceStatus.VERIFYING,
            ServiceStatus.STARTED,
            ServiceStatus.STOPPING,
            ServiceStatus.STOPPED,
        )
        assertEquals(
            listOf(0f, 0.55f, 0.55f, 1f, 0f, 0f),
            seq.map { liquidTargetLevel(it) },
        )
    }
}
