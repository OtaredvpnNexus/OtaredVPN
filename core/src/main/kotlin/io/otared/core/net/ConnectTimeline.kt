package io.otared.core.net

/**
 * v127 (master prompt §2): shared connect-path instrumentation — the missing
 * measurement layer between "user tap" and "verified traffic".
 *
 * Marks the session lifecycle once, in ONE timeline shared by all three
 * engines, so the exported engine log can show exactly where connect time
 * goes on a real device:
 *   user_start → engine_started → egress_verified → … → stop_requested → stopped
 * (engine-specific marks: wg_connect_requested/wg_connected,
 *  ovpn_connect_requested/ovpn_connected.)
 *
 * Redaction-safe by construction (master prompt §5): the API accepts ONLY
 * short event labels — every label is sanitized (non-word chars stripped,
 * capped at 48 chars) and no method accepts raw configuration content, so no
 * credential/address can leak through this class. The mark count is capped
 * (32) so a reconnect storm cannot grow it unboundedly.
 *
 * Pure Kotlin (no Android imports) — unit-tested on the JVM; on-device
 * numbers become measurable through the exported log line (UNVERIFIED in the
 * sandbox, see AUDIT/V127/DEVICE_TEST_MATRIX.md).
 */
class ConnectTimeline(private val clock: () -> Long = System::currentTimeMillis) {

    data class Mark(val tMs: Long, val label: String)

    private val lock = Any()
    private val marks = ArrayList<Mark>(16)
    private var t0 = -1L

    /** Records one event; the FIRST mark defines t=0 of the current timeline. */
    fun mark(label: String) = synchronized(lock) {
        val now = clock()
        if (t0 < 0) t0 = now
        if (marks.size < MAX_MARKS) marks.add(Mark(now - t0, sanitize(label)))
        Unit
    }

    /** Clears the timeline — called when a NEW session start is requested. */
    fun reset() = synchronized(lock) {
        marks.clear()
        t0 = -1L
        Unit
    }

    fun count(): Int = synchronized(lock) { marks.size }

    /** Elapsed time from the first mark to the latest one (0 if empty). */
    fun totalMs(): Long = synchronized(lock) { marks.lastOrNull()?.tMs ?: 0L }

    /**
     * Elapsed time between the FIRST occurrences of two labels, e.g.
     * deltaBetween("user_start", "engine_started") = tap→engine-start latency.
     * Null when either mark is absent.
     */
    fun deltaBetween(fromLabel: String, toLabel: String): Long? = synchronized(lock) {
        val from = marks.firstOrNull { it.label == sanitize(fromLabel) } ?: return null
        val to = marks.firstOrNull { it.label == sanitize(toLabel) } ?: return null
        to.tMs - from.tMs
    }

    /** One exportable line: "t+0 user_start | t+123 engine_started | …". */
    fun summaryLine(): String = synchronized(lock) {
        if (marks.isEmpty()) ""
        else marks.joinToString(" | ") { "t+${it.tMs} ${it.label}" }
    }

    /** Redaction FIRST (the same filter the import diagnostics ring uses — one
     *  redaction truth in core), then strip control/punctuation noise, then cap.
     *  A label can never carry a credential even if a caller misuses the API. */
    private fun sanitize(label: String): String =
        io.otared.core.diagnostics.ImportDiagnostics.redact(label)
            .replace(Regex("[^\\w .:/-]"), "")
            .trim()
            .take(48)

    companion object {
        const val MAX_MARKS = 32
    }
}

/** The ONE session timeline shared by the coordinator, the service and the engines. */
object ConnectTimelineHub {
    val session = ConnectTimeline()
}
