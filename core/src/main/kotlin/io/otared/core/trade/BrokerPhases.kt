package io.otared.core.trade

/**
 * Aggregated broker-phase statistics over a window of [BrokerPhaseSample]s
 * (feature 05, v2.7.0): per-phase averages plus an honest loss figure.
 *
 * v2.9.19: this type was referenced by TradingMonitors but had never been
 * added to core — the app module could not compile at all. Restored with the
 * documented behaviour.
 *
 * Empty-window convention matches [BrokerStats]: samples = 0, lossPct = 100.0
 * (nothing succeeded because nothing was measured — never reported as healthy).
 */
object BrokerPhases {

    data class Stats(
        val samples: Int,        // ALL probes in the window (successes + losses)
        val okCount: Int,        // probes where TCP connected
        val lossPct: Double,     // (samples - ok) / samples * 100
        val dnsAvgMs: Double?,   // avg DNS time over probes that resolved
        val tcpAvgMs: Double?,   // avg TCP time over probes that connected
        val tlsAvgMs: Double?,   // avg TLS time over probes that handshook
        val score: Double,       // 0-100 path quality; 0.0 = no usable data
    )

    fun summarize(samples: List<BrokerPhaseSample>): Stats {
        if (samples.isEmpty()) return Stats(0, 0, 100.0, null, null, null, 0.0)
        val ok = samples.filter { it.ok }
        val lossPct = (samples.size - ok.size) * 100.0 / samples.size
        val dnsAvg = samples.mapNotNull { it.dnsMs }.average().takeIf { !it.isNaN() }
        val tcpAvg = samples.mapNotNull { it.tcpMs }.average().takeIf { !it.isNaN() }
        val tlsAvg = samples.mapNotNull { it.tlsMs }.average().takeIf { !it.isNaN() }
        val totalAvg = ok.filter { it.tlsMs != null }
            .map { (it.dnsMs ?: 0L) + (it.tcpMs ?: 0L) + it.tlsMs!! }
            .average().takeIf { !it.isNaN() }
        return Stats(
            samples = samples.size,
            okCount = ok.size,
            lossPct = lossPct,
            dnsAvgMs = dnsAvg,
            tcpAvgMs = tcpAvg,
            tlsAvgMs = tlsAvg,
            score = score(lossPct, tcpAvg, tlsAvg, dnsAvg),
        )
    }

    /**
     * Deterministic path-quality score: full marks only when the window is
     * loss-free and every phase is fast; penalties are additive and bounded.
     * Thresholds mirror the app-side verdicts (TCP 350/900 ms warn/bad).
     */
    private fun score(lossPct: Double, tcpAvg: Double?, tlsAvg: Double?, dnsAvg: Double?): Double {
        if (tcpAvg == null) return 0.0 // nothing ever connected — worst case
        var s = 100.0 - lossPct * 0.5                 // up to -50 for total loss
        s -= when {                                   // TCP connect dominates the verdict
            tcpAvg >= 900.0 -> 30.0
            tcpAvg >= 350.0 -> 15.0
            else -> 0.0
        }
        if (tlsAvg != null) s -= when {
            tlsAvg >= 1_000.0 -> 15.0
            tlsAvg >= 500.0 -> 7.5
            else -> 0.0
        }
        if (dnsAvg != null && dnsAvg >= 500.0) s -= 5.0
        return s.coerceIn(0.0, 100.0)
    }
}
