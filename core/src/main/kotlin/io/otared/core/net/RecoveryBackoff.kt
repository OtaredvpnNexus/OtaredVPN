package io.otared.core.net

import kotlin.math.roundToLong
import kotlin.random.Random

/**
 * Multi-Engine ecosystem audit (Phase 3C — connection reliability):
 * centralized BOUNDED exponential backoff with jitter for every
 * auto-reconnect path.
 *
 * Before this, each engine kept its own fixed delay list (2/5/10 s in the
 * shared service, 3/7/15 s in OpenVPN). Fixed schedules are bounded but
 * synchronized: when a network flap (base-station handoff, Wi-Fi↔mobile,
 * brief outage) drops every session at once, all retries then fire at the
 * SAME instant — a thundering-herd reconnect storm that hammers DNS and the
 * endpoint and can trip rate limiting exactly when the network is weakest.
 * A ±20% spread desynchronizes the retries while preserving each engine's
 * intended curve as the base.
 *
 * Design rules (audit Phase 4):
 *  - the base curves are UNCHANGED — only jitter is added, so default
 *    behavior is preserved (zero-regression);
 *  - retries remain bounded by the callers' existing give-up counters
 *    (3 attempts) — no endless loops here;
 *  - every result is clamped to [MIN_DELAY_MS, MAX_DELAY_MS] so a corrupted
 *    curve can never stall recovery for minutes.
 */
object RecoveryBackoff {

    /** Default jitter fraction — ±20% around the base delay. */
    const val JITTER_FRACTION = 0.20

    /** Hard floor: a recovery attempt must never be faster than 1 s. */
    const val MIN_DELAY_MS = 1_000L

    /** Hard ceiling: a recovery attempt must never wait longer than 20 s. */
    const val MAX_DELAY_MS = 20_000L

    /**
     * Bounded, jittered backoff delay for [attempt] (0-based) against the
     * caller's base curve. The attempt index is coerced into the curve, the
     * base is floored at [MIN_DELAY_MS], and the sampled result is clamped
     * to [MIN_DELAY_MS, MAX_DELAY_MS]. Passing an explicit [random] makes
     * the outcome deterministic for tests.
     */
    fun delayMs(
        attempt: Int,
        baseCurve: List<Long>,
        jitterFraction: Double = JITTER_FRACTION,
        random: Random = Random,
    ): Long {
        if (baseCurve.isEmpty()) return MIN_DELAY_MS
        val base = baseCurve[attempt.coerceIn(0, baseCurve.lastIndex)].coerceAtLeast(MIN_DELAY_MS)
        if (jitterFraction <= 0.0) return base.coerceAtMost(MAX_DELAY_MS)
        val jitter = base * jitterFraction
        val sampled = base - jitter + random.nextDouble() * 2 * jitter
        return sampled.roundToLong().coerceIn(MIN_DELAY_MS, MAX_DELAY_MS)
    }
}
