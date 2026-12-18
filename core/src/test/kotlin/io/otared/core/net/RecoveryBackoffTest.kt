package io.otared.core.net

import kotlin.random.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Otared Core audit Phase 3C regression tests: the bounded backoff-with-jitter
 * contract used by BOTH auto-reconnect paths (shared service + OpenVPN).
 */
class RecoveryBackoffTest {

    private val serviceCurve = listOf(2_000L, 5_000L, 10_000L)
    private val ovpnCurve = listOf(3_000L, 7_000L, 15_000L)

    @Test
    fun `zero jitter reproduces the base curves exactly`() {
        assertEquals(2_000L, RecoveryBackoff.delayMs(0, serviceCurve, jitterFraction = 0.0))
        assertEquals(5_000L, RecoveryBackoff.delayMs(1, serviceCurve, jitterFraction = 0.0))
        assertEquals(10_000L, RecoveryBackoff.delayMs(2, serviceCurve, jitterFraction = 0.0))
        assertEquals(3_000L, RecoveryBackoff.delayMs(0, ovpnCurve, jitterFraction = 0.0))
        assertEquals(15_000L, RecoveryBackoff.delayMs(2, ovpnCurve, jitterFraction = 0.0))
    }

    @Test
    fun `jittered samples stay within the bounded envelope`() {
        val rng = Random(42)
        repeat(500) { i ->
            val v = RecoveryBackoff.delayMs(i % 3, serviceCurve, random = rng)
            assertTrue("$v out of bounds", v in 1_600L..2_400L || v in 4_000L..6_000L || v in 8_000L..12_000L)
        }
    }

    @Test
    fun `extreme attempt indices are coerced safely`() {
        val rng = Random(7)
        assertEquals(
            RecoveryBackoff.delayMs(2, serviceCurve, jitterFraction = 0.0),
            RecoveryBackoff.delayMs(99, serviceCurve, jitterFraction = 0.0),
        )
        assertEquals(
            RecoveryBackoff.delayMs(0, serviceCurve, jitterFraction = 0.0),
            RecoveryBackoff.delayMs(-5, serviceCurve, jitterFraction = 0.0),
        )
        // and with jitter they stay in the clamp even for absurd indices
        repeat(50) {
            assertTrue(RecoveryBackoff.delayMs(-999, ovpnCurve, random = rng) >= RecoveryBackoff.MIN_DELAY_MS)
            assertTrue(RecoveryBackoff.delayMs(999, ovpnCurve, random = rng) <= RecoveryBackoff.MAX_DELAY_MS)
        }
    }

    @Test
    fun `hard clamp protects against a corrupted curve`() {
        // a curve entry below the floor is raised; an absurd entry is capped
        assertEquals(1_000L, RecoveryBackoff.delayMs(0, listOf(50L), jitterFraction = 0.0))
        assertEquals(20_000L, RecoveryBackoff.delayMs(0, listOf(60_000L), jitterFraction = 0.0))
        // even with full jitter nothing escapes the clamp
        val rng = Random(3)
        repeat(100) {
            val v = RecoveryBackoff.delayMs(0, listOf(60_000L), random = rng)
            assertTrue(v <= RecoveryBackoff.MAX_DELAY_MS)
        }
    }

    @Test
    fun `empty curve falls back to the floor`() {
        assertEquals(1_000L, RecoveryBackoff.delayMs(0, emptyList()))
    }

    @Test
    fun `samples desynchronize across concurrent sessions`() {
        // two sessions retrying at the same curve must NOT all wake at the
        // same instant — at least some spread must exist across 20 samples
        val rng = Random(11)
        val samples = (0 until 20).map { RecoveryBackoff.delayMs(0, serviceCurve, random = rng) }
        assertTrue("all samples identical — no jitter", samples.distinct().size > 1)
    }
}
