package io.otared.core.trade

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v2.6.1: no emergency action on a single mismatched exit-IP probe. */
class IpChangeGateTest {

    @Test
    fun `single mismatch warns but never engages`() {
        val g = IpChangeGate()
        val d = g.onMeasurement(true)
        assertEquals(IpChangeGate.Verdict.FIRST_MISMATCH, d.verdict)
        assertFalse(d.engage)
    }

    @Test
    fun `two consecutive mismatches confirm and engage`() {
        val g = IpChangeGate()
        g.onMeasurement(true)
        val d = g.onMeasurement(true)
        assertEquals(IpChangeGate.Verdict.CONFIRMED_MISMATCH, d.verdict)
        assertTrue(d.engage)
    }

    @Test
    fun `matching probe clears the pending mismatch`() {
        val g = IpChangeGate()
        g.onMeasurement(true)
        val d = g.onMeasurement(false)
        assertEquals(IpChangeGate.Verdict.CONSISTENT, d.verdict)
        assertFalse(d.engage)
    }

    @Test
    fun `failed probe is inconclusive and never engages`() {
        val g = IpChangeGate()
        g.onMeasurement(true)
        val d = g.onMeasurement(null)
        assertFalse(d.engage)
        // a later confirmed mismatch still needs its second strike:
        // null held the state, so the next mismatch confirms
        val d2 = g.onMeasurement(true)
        assertTrue(d2.engage)
    }

    @Test
    fun `reset on verified reconnect starts a fresh reference`() {
        val g = IpChangeGate()
        g.onMeasurement(true)
        g.reset()
        val d = g.onMeasurement(true)
        assertEquals(IpChangeGate.Verdict.FIRST_MISMATCH, d.verdict)
        assertFalse(d.engage)
    }

    @Test
    fun `first ever measurement that matches is consistent`() {
        val g = IpChangeGate()
        val d = g.onMeasurement(false)
        assertEquals(IpChangeGate.Verdict.CONSISTENT, d.verdict)
        assertFalse(d.engage)
    }
}
