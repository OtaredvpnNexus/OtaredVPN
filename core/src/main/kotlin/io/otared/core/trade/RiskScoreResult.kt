package io.otared.core.trade

/**
 * Outcome of the network risk score (feature 07, v2.7.0): a 0-100 readiness
 * figure plus the per-factor breakdown that produced it, so the UI can show
 * WHY the score is what it is instead of a bare number.
 *
 * v2.9.19: this type was referenced by TradingMonitors but had never been
 * added to core — the app module could not compile at all. Restored with the
 * documented fields.
 */
data class RiskScoreResult(
    val score: Int,               // 0-100, weighted sum of the factor scores
    val criticalFailure: Boolean, // passthrough: an active protection incident
    val note: String,             // human summary (weakest factor or healthy)
    val factors: List<Factor>,
) {
    /**
     * One scored input of the model.
     * @param score  0-100 for this factor alone; 50 = honest "no data" neutral
     * @param weight share of the total score this factor contributes (0-1)
     * @param detail measured evidence behind the factor score
     */
    data class Factor(
        val name: String,
        val score: Double,
        val weight: Double,
        val detail: String,
    )
}
