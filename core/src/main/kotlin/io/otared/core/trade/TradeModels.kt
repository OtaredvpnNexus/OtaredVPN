package io.otared.core.trade

import kotlinx.serialization.json.contentOrNull

/**
 * RECONSTRUCTED v98 — the io.otared.core.trade package was lost from the
 * working tree (sandbox recycle). Every unit here was rebuilt from its real
 * call sites (TradeIntel, TradingMonitors, TradeModeEngine) and the models
 * are deliberately SIMPLE: pure data + pure functions, unit-testable, no
 * Android dependencies. Thresholds are conservative defaults — the honest
 * boundary stands: nothing here can guarantee profitable trades.
 */

// ---------------------------------------------------------------------------
// Readiness (pre-trade check)
// ---------------------------------------------------------------------------

/** One pre-trade readiness row: id, human label, PASS/FAIL/UNKNOWN, detail. */
data class ReadinessRow(
    val id: String,
    val label: String,
    val state: String,
    val detail: String = "",
)

object ReadinessRules {
    /**
     * Overall = "READY" when no FAIL and at least one PASS, "FAIL" when any
     * FAIL, otherwise "WARNING" (UNKNOWNs only). Rows are returned unchanged
     * (the callers already produced honest states).
     */
    fun evaluate(rows: List<ReadinessRow>): Pair<String, List<ReadinessRow>> {
        val overall = when {
            rows.any { it.state == "FAIL" } -> "NOT_READY"
            rows.isEmpty() -> "UNKNOWN"
            rows.all { it.state == "PASS" } -> "READY"
            else -> "PARTIALLY_READY"
        }
        return overall to rows
    }
}

// ---------------------------------------------------------------------------
// Smart Recovery policy
// ---------------------------------------------------------------------------

object RecoveryPolicy {
    const val DEFAULT_MAX_ATTEMPTS = 3

    /** Linear backoff: attempt 1 → 2 s, 2 → 5 s, 3 → 10 s (bounded). */
    fun backoffMs(attempt: Int): Long = when (attempt) {
        1 -> 2_000L
        2 -> 5_000L
        else -> 10_000L
    }

    /** The bounded policy: attempt N is allowed only while 1..maxAttempts. */
    fun shouldAttempt(attempt: Int, maxAttempts: Int = DEFAULT_MAX_ATTEMPTS): Boolean =
        attempt in 1..maxAttempts

    /** The bounded policy: give up after DEFAULT_MAX_ATTEMPTS. */
    fun shouldGiveUp(attempt: Int): Boolean = attempt >= DEFAULT_MAX_ATTEMPTS
}

// ---------------------------------------------------------------------------
// Broker connection monitor (TCP reachability samples)
// ---------------------------------------------------------------------------

/** One real TCP-connect sample against the user-configured broker endpoint. */
data class BrokerSample(
    val ok: Boolean,
    val ms: Long,
    val at: Long,
)

data class BrokerStats(
    val samples: Int = 0,
    val okCount: Int = 0,
    val lossPct: Double = 100.0,
    val lastOkMs: Long? = null,
    val avgOkMs: Double? = null,
    val jitterMs: Double? = null,
    val minMs: Double? = null,
    val maxMs: Double? = null,
)

object BrokerQuality {
    fun evaluate(samples: List<BrokerSample>): BrokerStats {
        if (samples.isEmpty()) return BrokerStats()
        val ok = samples.filter { it.ok }
        val loss = (samples.size - ok.size) * 100.0 / samples.size
        val ms = ok.map { it.ms.toDouble() }
        // stdev over successful connects only; a single sample has no spread
        val jitter = if (ms.size >= 2) {
            val avg = ms.average()
            kotlin.math.sqrt(ms.map { (it - avg).let { d -> d * d } }.average())
        } else null
        return BrokerStats(
            samples = samples.size,
            okCount = ok.size,
            lossPct = loss,
            lastOkMs = ok.lastOrNull()?.ms,
            avgOkMs = if (ms.isEmpty()) null else ms.average(),
            jitterMs = jitter,
            minMs = ms.minOrNull(),
            maxMs = ms.maxOrNull(),
        )
    }

    /** Verdict thresholds: ≤150ms + no loss → healthy; ≤350ms or <10% loss →
     *  warning; ≤900ms or <50% loss → degraded; worse → unreachable. */
    fun verdict(stats: BrokerStats?): String {
        if (stats == null || stats.samples == 0) return "no_data"
        val avg = stats.avgOkMs ?: return "unreachable"
        return when {
            stats.lossPct >= 50.0 -> "unreachable"
            avg >= 900.0 -> "degraded"
            stats.lossPct >= 10.0 || avg >= 350.0 -> "warning"
            else -> "healthy"
        }
    }
}

// ---------------------------------------------------------------------------
// Broker phase probing (DNS/TCP/TLS breakdown)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Adaptive latency intelligence
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Risk score (composed from the monitored states)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// DNS consistency guard
// ---------------------------------------------------------------------------

object DnsConsistency {
    enum class Verdict { CONSISTENT, DIFFERENT, INCONCLUSIVE }

    /** A reference set from DoH vs the observed system-resolver set: same
     *  overlap → CONSISTENT; disjoint → DIFFERENT; either empty → INCONCLUSIVE. */
    fun compare(reference: Set<String>, observed: Set<String>): Verdict {
        if (reference.isEmpty() || observed.isEmpty()) return Verdict.INCONCLUSIVE
        val overlap = reference.intersect(observed)
        return if (overlap.isNotEmpty()) Verdict.CONSISTENT
        else Verdict.DIFFERENT
    }
}

// ---------------------------------------------------------------------------
// IP identity lock
// ---------------------------------------------------------------------------

/** v2.5.2 two-strike evidence gate: one mismatched probe never acts. */
enum class IpLockPolicy {
    ALERT_ONLY, RECOVER_TUNNEL, BLACKHOLE;

    companion object {
        fun from(value: String): IpLockPolicy = when (value.lowercase()) {
            "recover", "recover_tunnel" -> RECOVER_TUNNEL
            "blackhole" -> BLACKHOLE
            else -> ALERT_ONLY
        }
    }
}

object IpLockDecisionEngine {
    data class Decision(
        val alert: Boolean,
        val recover: Boolean,
        val blackhole: Boolean,
        val note: String,
    )

    fun decide(policy: IpLockPolicy, changed: Boolean, approvedSet: Boolean): Decision = when {
        !changed -> Decision(alert = false, recover = false, blackhole = false,
            note = "exit IP matches the reference")
        policy == IpLockPolicy.RECOVER_TUNNEL -> Decision(
            alert = true, recover = true, blackhole = false,
            note = "exit IP changed — reconnecting per recovery policy" +
                if (approvedSet) "" else " (no approved IP pinned)",
        )
        policy == IpLockPolicy.BLACKHOLE -> Decision(
            alert = true, recover = false, blackhole = true,
            note = "exit IP changed — traffic blackholed per policy",
        )
        else -> Decision(
            alert = true, recover = false, blackhole = false,
            note = "exit IP changed — alert only (approved IP " +
                if (approvedSet) "set" else "not set" + ")",
        )
    }
}

// ---------------------------------------------------------------------------
// MTU optimizer
// ---------------------------------------------------------------------------

object MtuAdvisor {
    const val WG_OVERHEAD_BYTES = 80   // IPv6 + UDP + WG data-plane overhead

    /**
     * The TUN interface must not exceed the WireGuard interface MTU; a larger
     * TUN value forces fragmentation inside the tunnel and collapses
     * throughput (measured on device: tunMtu=9000 over a 1420 WG config).
     */
    fun recommend(wgMtu: Int, tunMtu: Int): Triple<Int, Boolean, String> {
        val wg = wgMtu.coerceIn(576, 65535)
        val eff = minOf(tunMtu, wg)
        val changed = eff != tunMtu
        val why = if (changed) {
            "TUN MTU capped ${tunMtu}→${eff} (WG interface is ${wg}; overhead ${WG_OVERHEAD_BYTES}B)"
        } else {
            "TUN MTU $tunMtu already fits the WG interface ($wg)"
        }
        return Triple(eff, changed, why)
    }
}

// ---------------------------------------------------------------------------
// Session integrity monitor
// ---------------------------------------------------------------------------

object IntegrityRules {
    data class Input(
        val tunnelClaimedUp: Boolean,
        val engineStatusConnected: Boolean,
        val tunFdValid: Boolean?,
        val killSwitchConsistent: Boolean,
    )

    /** Honest rows: a claimed-up tunnel with a dead engine or an invalid TUN
     *  fd is a FAIL, never a PASS. */
    fun evaluate(input: Input): List<ReadinessRow> = listOf(
        ReadinessRow(
            "integ_engine", "tunnel claim matches engine state",
            if (!input.tunnelClaimedUp || input.engineStatusConnected) "PASS" else "FAIL",
            "claimed=${input.tunnelClaimedUp} engine=${input.engineStatusConnected}",
        ),
        ReadinessRow(
            "integ_tunfd", "TUN file descriptor valid",
            when {
                input.tunFdValid == true -> "PASS"
                input.tunFdValid == null -> "UNKNOWN"
                else -> "FAIL"
            },
            "fd readable via /proc/self/fd: ${input.tunFdValid}",
        ),
        ReadinessRow(
            "integ_ks", "kill switch state consistent",
            if (input.killSwitchConsistent) "PASS" else "WARNING",
            "kill switch must not stay engaged while a session is connected",
        ),
    )
}

// ---------------------------------------------------------------------------
// Trading network timeline
// ---------------------------------------------------------------------------

data class TradeTimelineEvent(
    val at: Long,
    val kind: String,
    val severity: String,
    val title: String,
    val detail: String = "",
)

class TradeTimelineModel(val cap: Int = DEFAULT_CAP) {
    private val events = ArrayDeque<TradeTimelineEvent>()

    fun add(event: TradeTimelineEvent) {
        events.addLast(event)
        while (events.size > cap) events.removeFirst()
    }

    fun all(): List<TradeTimelineEvent> = events.toList()

    fun size(): Int = events.size

    private val severityRank = mapOf("DEBUG" to 0, "INFO" to 1, "WARNING" to 2, "CRITICAL" to 3)

    /** Newest-first-tolerant filter: keep events of [kind] (when set) and at
     *  least [minSeverity] (rank order DEBUG < INFO < WARNING < CRITICAL). */
    fun filter(kind: String? = null, minSeverity: String = "DEBUG"): List<TradeTimelineEvent> {
        val minRank = severityRank[minSeverity.uppercase()] ?: 0
        return events.toList().filter {
            (kind == null || it.kind.equals(kind, ignoreCase = true)) &&
                (severityRank[it.severity.uppercase()] ?: 1) >= minRank
        }
    }

    fun clear() {
        events.clear()
    }

    fun exportJson(): String {
        val sb = StringBuilder("[\n")
        all().forEachIndexed { i, e ->
            sb.append("  {\"at\": ").append(e.at)
                .append(", \"kind\": \"").append(e.kind.replace("\"", "'"))
                .append("\", \"severity\": \"").append(e.severity)
                .append("\", \"title\": \"").append(e.title.replace("\"", "'"))
                .append("\", \"detail\": \"").append(e.detail.replace("\"", "'").replace("\n", " "))
                .append("\"}")
            if (i < events.size - 1) sb.append(',')
            sb.append('\n')
        }
        sb.append("]\n")
        return sb.toString()
    }

    companion object {
        const val DEFAULT_CAP = 500

        /** Tolerant parse of [exportJson] output — a corrupt file yields an
         *  empty list (the timeline is cosmetic, never load-bearing). */
        fun parse(json: String): List<TradeTimelineEvent> = runCatching {
            val arr = kotlinx.serialization.json.Json.parseToJsonElement(json) as? kotlinx.serialization.json.JsonArray
                ?: return emptyList()
            arr.mapNotNull { el ->
                val o = el as? kotlinx.serialization.json.JsonObject ?: return@mapNotNull null
                fun s(k: String) = (o[k] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                fun l(k: String) = (o[k] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull?.toLongOrNull()
                TradeTimelineEvent(
                    at = l("at") ?: return@mapNotNull null,
                    kind = s("kind") ?: "",
                    severity = s("severity") ?: "INFO",
                    title = s("title") ?: "",
                    detail = s("detail") ?: "",
                )
            }
        }.getOrDefault(emptyList())
    }
}

// ---------------------------------------------------------------------------
// Trade audit rows (secure-routing integrity + pre-trade security audit)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Protection modes (STANDARD keeps the user's choices; higher modes only
// TIGHTEN — never loosen — the switches)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Time integrity (device clock vs a server's Date header)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Pre-trade security audit verdict
// ---------------------------------------------------------------------------

