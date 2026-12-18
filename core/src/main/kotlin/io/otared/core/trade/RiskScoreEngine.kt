package io.otared.core.trade

/**
 * Trading Connection Risk Score (feature 6): composes the monitored session
 * state into a single 1..100 figure with a human band.
 *
 * v117 rebuild: the /tmp-era backup carried an older compute(Input) home
 * copy — the surviving app call site (TradingMonitors risk guard) and the
 * surviving TradeIntelProTest pin the canonical `score(Factors)` contract
 * below, so the engine is restored to exactly that API and its thresholds.
 *
 * Design rules (unchanged):
 *  - Deterministic thresholds, no machine learning, no hidden state: the same
 *    inputs always produce the same score.
 *  - An unmeasured factor neither fakes confidence nor destroys the score
 *    (small explicit penalty, visible contribution line).
 *  - A critical protection failure is passed through verbatim (forced 100)
 *    so the UI can color the figure red.
 */
object RiskScoreEngine {

    /** A critical failure never presents a healthy figure — forced worst. */
    const val CRITICAL_FAILED_CAP = 100

    data class Factors(
        val tunnelUp: Boolean,
        val ipConsistent: Boolean? = null,   // null = no reference IP pinned yet
        val leaksConfirmed: Int = 0,         // confirmed traffic leaks this session
        val brokerVerdict: String = "no_data", // healthy | warning | degraded | unreachable | no_data
        val avgLatencyMs: Double? = null,    // window median; null = no samples yet
        val jitterMs: Double? = null,
        val lossPct: Double? = null,         // null = no probe attempts
        val dnsConsistent: Boolean? = null,  // null = DNS protection not measurable
        val recentDisconnects: Int = 0,
        val handovers: Int = 0,              // Wi-Fi <-> mobile transitions this session
        val criticalFailure: Boolean = false,
    )

    data class Result(val score: Int, val band: String, val contributions: List<String>)

    /** Band names/thresholds pinned by TradeIntelProTest. */
    fun band(score: Int): String = when {
        score <= 20 -> "Very Low Connection Risk"
        score <= 40 -> "Low Connection Risk"
        score <= 60 -> "Moderate Connection Risk"
        score <= 80 -> "High Connection Risk"
        else -> "Critical Connection Risk"
    }

    fun score(f: Factors): Result {
        val c = mutableListOf<String>()
        var s = 1 // 1-point floor — a measured session is never advertised as a perfect 0
        if (f.criticalFailure) {
            c.add("critical security failure (+forced $CRITICAL_FAILED_CAP)")
            return Result(CRITICAL_FAILED_CAP, band(CRITICAL_FAILED_CAP), c)
        }
        if (!f.tunnelUp) { s += 30; c.add("tunnel down (+30)") }
        when (f.ipConsistent) {
            true -> { /* exit IP matches the pinned reference */ }
            null -> { s += 7; c.add("exit IP unverified (+7)") }
            false -> { s += 25; c.add("exit IP changed (+25)") }
        }
        if (f.leaksConfirmed > 0) {
            val p = f.leaksConfirmed * 25
            s += p
            c.add("${f.leaksConfirmed} confirmed leak(s) (+$p)")
        }
        when (f.brokerVerdict) {
            "healthy" -> { /* broker path healthy */ }
            "no_data" -> { s += 5; c.add("broker path unmeasured (+5)") }
            "warning" -> { s += 8; c.add("broker path warning (+8)") }
            "degraded" -> { s += 12; c.add("broker path degraded (+12)") }
            else -> { s += 15; c.add("broker unreachable (+15)") }
        }
        // latency/jitter/loss windows mirror the audit-row thresholds (v2.7)
        s += when (f.avgLatencyMs) {
            null -> { c.add("latency unmeasured (+4)"); 4 }
            else -> when {
                f.avgLatencyMs <= 150.0 -> 0
                f.avgLatencyMs <= 300.0 -> 3
                f.avgLatencyMs <= 500.0 -> 6
                f.avgLatencyMs <= 800.0 -> 10
                else -> 15
            }
        }
        s += when (f.jitterMs) {
            null -> 3
            else -> when {
                f.jitterMs <= 20.0 -> 0
                f.jitterMs <= 50.0 -> 3
                f.jitterMs <= 100.0 -> 6
                else -> 10
            }
        }
        when (f.lossPct) {
            null -> { s += 4; c.add("packet loss unmeasured (+4)") }
            else -> s += when {
                f.lossPct <= 1.0 -> 0
                f.lossPct <= 3.0 -> 4
                f.lossPct <= 10.0 -> 10
                else -> 15
            }
        }
        when (f.dnsConsistent) {
            false -> { s += 10; c.add("DNS protection not active (+10)") }
            null -> { s += 5; c.add("DNS protection unmeasured (+5)") }
            else -> { /* DNS carried inside the tunnel */ }
        }
        if (f.recentDisconnects > 0) {
            val p = (f.recentDisconnects * 5).coerceAtMost(15)
            s += p
            c.add("${f.recentDisconnects} recent disconnect(s) (+$p)")
        }
        if (f.handovers > 0) {
            val p = (f.handovers * 3).coerceAtMost(12)
            s += p
            c.add("${f.handovers} network handover(s) (+$p)")
        }
        val score = s.coerceIn(1, CRITICAL_FAILED_CAP)
        return Result(score, band(score), c)
    }
}
