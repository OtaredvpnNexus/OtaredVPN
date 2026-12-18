package io.otared.core.trade

/**
 * Verdict rule for the pre-trade security audit (feature 06, v2.7.0).
 *
 * v2.9.19: this type was referenced by TradingMonitors but had never been
 * added to core — the app module could not compile at all. Restored with the
 * documented behaviour.
 *
 * Pure and deterministic: the Android side measures, this object only decides.
 *
 * Blocking policy ("why"):
 *  - A FAIL on a CRITICAL row always blocks — those rows guard against an
 *    exposed identity (routing, TUN, DNS, engine health), which must never be
 *    traded through regardless of the user's gate setting.
 *  - With the audit gate ON ([evaluate]'s requireCritical), every FAIL blocks:
 *    the user explicitly asked for the strict pre-session gate.
 *  - CHECKING/SKIPPED rows never block (inconclusive/not applicable), but a
 *    WARNING or non-critical FAIL degrades the verdict to WARN honestly.
 */
object AuditRules {

    /** Overall audit outcome; [blockers] holds the ids of the blocking rows. */
    data class Verdict(val overall: String, val blockers: List<String>)

    const val PASS = "PASS"
    const val WARN = "WARN"
    const val BLOCKED = "BLOCKED"
    const val UNKNOWN = "UNKNOWN"

    fun evaluate(rows: List<AuditRow>, requireCritical: Boolean = false): Verdict {
        if (rows.isEmpty()) return Verdict(UNKNOWN, emptyList())
        val blocking = rows
            .filter { it.state == "FAIL" && (it.critical || requireCritical) }
            .map { it.id }
        val overall = when {
            blocking.isNotEmpty() -> BLOCKED
            rows.any { it.state == "FAIL" || it.state == "WARNING" } -> WARN
            else -> PASS
        }
        return Verdict(overall, blocking)
    }
}
