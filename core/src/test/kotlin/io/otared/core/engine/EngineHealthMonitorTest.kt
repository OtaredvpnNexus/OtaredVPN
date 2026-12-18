package io.otared.core.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import org.junit.Test

/** v133: passive health monitor — transitions, anomalies, conflicts, report. */
class EngineHealthMonitorTest {

    @Test
    fun `normal transitions are recorded in order`() {
        EngineHealthMonitor.clearForTest()
        EngineHealthMonitor.recordTransition("WIREGUARD", "DISCONNECTED", "PREPARING")
        EngineHealthMonitor.recordTransition("WIREGUARD", "PREPARING", "CONNECTED")
        val snap = EngineHealthMonitor.snapshot("WIREGUARD")
        assertEquals(2, snap.size)
        assertEquals("DISCONNECTED → PREPARING", snap[0].detail)
        assertEquals(0, EngineHealthMonitor.anomalyCount("WIREGUARD"))
    }

    @Test
    fun `a jump straight to CONNECTED is flagged as an anomaly`() {
        EngineHealthMonitor.clearForTest()
        EngineHealthMonitor.recordTransition("OPENVPN", "DISCONNECTED", "CONNECTED")
        val snap = EngineHealthMonitor.snapshot("OPENVPN")
        assertEquals(2, snap.size) // transition + anomaly
        assertEquals(EngineHealthMonitor.Kind.ANOMALY, snap[1].kind)
        assertNotNull(EngineHealthMonitor.lastFailure("OPENVPN"))
    }

    @Test
    fun `no anomaly when the lifecycle is respected`() {
        EngineHealthMonitor.clearForTest()
        EngineHealthMonitor.recordTransition("SINGBOX", "STARTING", "VERIFYING_CONNECTION")
        EngineHealthMonitor.recordTransition("SINGBOX", "VERIFYING_CONNECTION", "CONNECTED")
        assertEquals(0, EngineHealthMonitor.anomalyCount("SINGBOX"))
    }

    @Test
    fun `dual TUN ownership is recorded as a conflict on BOTH engines`() {
        EngineHealthMonitor.clearForTest()
        EngineHealthMonitor.recordConflict("WIREGUARD", "OPENVPN")
        assertTrue(EngineHealthMonitor.snapshot("WIREGUARD").any { it.kind == EngineHealthMonitor.Kind.CONFLICT })
        assertTrue(EngineHealthMonitor.snapshot("OPENVPN").any { it.kind == EngineHealthMonitor.Kind.CONFLICT })
        assertEquals(1, EngineHealthMonitor.anomalyCount("WIREGUARD"))
    }

    @Test
    fun `per-engine ring is capped at 30 events`() {
        EngineHealthMonitor.clearForTest()
        repeat(40) { EngineHealthMonitor.record("SINGBOX", EngineHealthMonitor.Kind.INFO, "tick $it") }
        assertEquals(30, EngineHealthMonitor.snapshot("SINGBOX").size)
        assertEquals("tick 39", EngineHealthMonitor.snapshot("SINGBOX").last().detail)
    }

    @Test
    fun `lastFailure is null for clean engines`() {
        EngineHealthMonitor.clearForTest()
        EngineHealthMonitor.record("SINGBOX", EngineHealthMonitor.Kind.TRANSITION, "STARTING → CONNECTED")
        assertNull(EngineHealthMonitor.lastFailure("SINGBOX"))
    }

    @Test
    fun `report lists only engines with events and is redaction-safe`() {
        EngineHealthMonitor.clearForTest()
        EngineHealthMonitor.recordTransition("SINGBOX", "STOPPED", "CONNECTING")
        val lines = EngineHealthMonitor.report()
        assertEquals(1, lines.size)
        assertTrue(lines[0].startsWith("SINGBOX:"))
        assertTrue(!lines[0].contains('\n'))
    }

    @Test
    fun `concurrent recording never loses the store or crashes`() {
        EngineHealthMonitor.clearForTest()
        val pool = Executors.newFixedThreadPool(4)
        val latch = CountDownLatch(4)
        repeat(4) { worker ->
            pool.execute {
                repeat(50) { EngineHealthMonitor.record("E$worker", EngineHealthMonitor.Kind.INFO, "m") }
                latch.countDown()
            }
        }
        latch.await()
        pool.shutdown()
        assertEquals(setOf("E0", "E1", "E2", "E3"), EngineHealthMonitor.recordedEngineIds())
        repeat(4) { w -> assertEquals(30, EngineHealthMonitor.snapshot("E$w").size) }
    }
}
