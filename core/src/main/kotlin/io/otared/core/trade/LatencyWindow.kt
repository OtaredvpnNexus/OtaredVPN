package io.otared.core.trade

import kotlin.math.abs

/**
 * Adaptive Latency Intelligence window (feature 09, v2.7.0): a bounded,
 * thread-safe series of REAL latency samples with honest percentile math.
 *
 * v2.9.19: this type was referenced by TradingMonitors but had never been
 * added to core — the app module could not compile at all. Restored with the
 * documented behaviour.
 *
 * The window only ever receives SUCCESSFUL samples (failed probes are counted
 * as loss by the live-quality monitor, not here), so [Summary.lossPct] is 0.0
 * once anything was recorded and 100.0 for an untouched window — it is never
 * invented. All statistics are computed on demand from the raw samples; no
 * measurement happens in core.
 */
class LatencyWindow(private val cap: Int = DEFAULT_CAP) {

    @Volatile private var losses = 0

    /** A failed probe attempt: counted into the loss percentage. */
    @Synchronized
    fun addLoss() {
        losses++
        attempts++
    }

    /** Percentile snapshot of the window; nulls mean "no samples yet". */
    data class Summary(
        val okSamples: Int,    // samples currently in the window
        val attempts: Int,     // successful samples observed since last clear
        val minMs: Double?,
        val avgMs: Double?,
        val medianMs: Double?,
        val maxMs: Double?,
        val p95Ms: Double?,
        val jitterMs: Double?, // mean |Δ| between consecutive samples
        val lossPct: Double,   // 0.0 once samples exist, 100.0 when empty
        val spikes: Int,       // samples above twice the median
    ) {
        // v99: display aliases used by the traffic quality card
        val successful: Int get() = okSamples
        val samples: Int get() = attempts
    }

    private val samples = ArrayDeque<Double>()

    @Volatile
    private var attempts = 0

    /** Records one successful latency sample (ms), rotating out the oldest. */
    @Synchronized
    fun add(sampleMs: Double) {
        attempts++
        samples.addLast(sampleMs)
        while (samples.size > cap) samples.removeFirst()
    }

    /** Session reset — the recorder clears the window when a session starts. */
    @Synchronized
    fun clear() {
        samples.clear()
        attempts = 0
    }

    @Synchronized
    fun history(): List<Double> = samples.toList()

    @Synchronized
    fun summary(): Summary {
        val n = samples.size
        if (n == 0) return Summary(0, attempts, null, null, null, null, null, null, if (attempts > 0) losses * 100.0 / attempts else 100.0, 0)
        val sorted = samples.sorted()
        val median = sorted[n / 2] // same upper-median convention as the live monitor
        val avg = samples.average()
        val p95 = sorted[((n - 1) * 95) / 100] // nearest-rank P95
        val jitter = if (n >= 2) {
            var sum = 0.0
            var prev = samples.first()
            samples.drop(1).forEach { s ->
                sum += abs(s - prev); prev = s
            }
            sum / (n - 1)
        } else null
        return Summary(
            okSamples = n,
            attempts = attempts,
            minMs = sorted.first(),
            avgMs = avg,
            medianMs = median,
            maxMs = sorted.last(),
            p95Ms = p95,
            jitterMs = jitter,
            lossPct = if (attempts > 0) losses * 100.0 / attempts else 0.0, // only successful samples enter this window (see KDoc)
            spikes = samples.count { it > median * 2 },
        )
    }

    companion object {
        /** 60 samples ≈ 5 minutes at the 5 s live-quality cadence. */
        const val DEFAULT_CAP = 60
    }
}
