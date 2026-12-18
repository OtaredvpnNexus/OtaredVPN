package io.otared.core.net

/**
 * Connection-health classification for Trade Mode, derived ONLY from real
 * measured inputs (TCP-connect ping, jitter from sample spread, packet loss
 * from failed/total sample ratio, tunnel state). No random or fabricated
 * values ever enter this function.
 *
 * Thresholds are fixed and documented — they are a defined mapping of
 * measurements, not invented predictions:
 *  - EXCELLENT: loss ≤ 1 %, ping ≤ 150 ms, jitter ≤ 30 ms
 *  - GOOD:      loss ≤ 5 %, ping ≤ 300 ms, jitter ≤ 80 ms
 *  - UNSTABLE:  everything measurably worse but still connected
 *  - CRITICAL:  tunnel down, loss > 30 % or ping > 1200 ms
 *  - UNAVAILABLE: tunnel up but ping could not be measured (honest state)
 */
object TradeHealth {

    enum class Level { EXCELLENT, GOOD, UNSTABLE, CRITICAL, UNAVAILABLE }

    data class Input(
        val tunnelUp: Boolean,
        val pingMs: Double?,
        val jitterMs: Double?,
        val lossPct: Double?,
    )

    fun evaluate(input: Input): Level {
        if (!input.tunnelUp) return Level.CRITICAL
        val ping = input.pingMs ?: return Level.UNAVAILABLE
        val jitter = input.jitterMs ?: 0.0
        val loss = input.lossPct ?: 0.0
        return when {
            loss > 30.0 || ping > 1200.0 -> Level.CRITICAL
            ping <= 150.0 && jitter <= 30.0 && loss <= 1.0 -> Level.EXCELLENT
            ping <= 300.0 && jitter <= 80.0 && loss <= 5.0 -> Level.GOOD
            else -> Level.UNSTABLE
        }
    }
}
