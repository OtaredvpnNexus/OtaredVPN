package io.otared.core.trade

/**
 * One row of the pre-trade security audit (feature 06, v2.7.0).
 *
 * v2.9.19: this type was referenced by TradingMonitors but had never been
 * added to core — the app module could not compile at all. Restored with the
 * documented fields.
 *
 * Every value in a row comes from a REAL measurement or engine state on the
 * Android side; core only models the shape so rules stay unit-testable.
 *
 * @param id     stable machine key (e.g. "route_default_vpn", "dns_leak")
 * @param label  human-readable description shown in the audit UI
 * @param state  PASS | WARNING | FAIL | CHECKING | SKIPPED — CHECKING means
 *               "not conclusive yet" and SKIPPED means "not applicable"
 *               (e.g. broker endpoint not configured); neither is a pass.
 * @param critical  a FAIL on a critical row blocks the session even when the
 *               audit gate is off (see [AuditRules.evaluate])
 * @param detail measured evidence for the row (never a fabricated value)
 */
data class AuditRow(
    val id: String,
    val label: String,
    val state: String,
    val critical: Boolean = false,
    val detail: String = "",
)
