package io.otared.core.engine

import java.util.Collections

/**
 * v133 — ENGINE HEALTH REPORTING: a passive, purely observational event
 * store fed from the engines' EXISTING state flows. It records; it never
 * mutates engine or coordinator behavior — the integration adds zero control
 * flow to the connection path (wired in OtaredApplication as flow collectors,
 * so a monitor bug cannot affect a connection).
 *
 * Features the diagnostics layer consumes:
 *  - per-engine transition history (bounded ring per engine),
 *  - anomaly detection: (a) a jump straight into CONNECTED from a
 *    disconnected/stopped phase (skipped lifecycle), (b) two engines claiming
 *    TUN ownership at the same time (stale-session conflict),
 *  - lastFailure per engine + a compact report line set for DebugCenter.
 */
object EngineHealthMonitor {

    enum class Kind { TRANSITION, ANOMALY, CONFLICT, INFO }

    data class Event(
        val engineId: String,
        val kind: Kind,
        val detail: String,
        val timestampMs: Long,
    )

    private const val PER_ENGINE_CAP = 30
    private val events = LinkedHashMap<String, MutableList<Event>>()
    private val lock = Any()

    fun record(engineId: String, kind: Kind, detail: String, timestampMs: Long = System.currentTimeMillis()) {
        synchronized(lock) {
            val list = events.getOrPut(engineId) { ArrayList() }
            list.add(Event(engineId, kind, detail, timestampMs))
            while (list.size > PER_ENGINE_CAP) list.removeAt(0)
        }
    }

    /** Transition recorder with the two lifecycle anomaly checks. */
    fun recordTransition(engineId: String, from: String, to: String, timestampMs: Long = System.currentTimeMillis()) {
        if (from == to) return
        record(engineId, Kind.TRANSITION, "$from → $to", timestampMs)
        val connectedJump = to.uppercase() == "CONNECTED" &&
            from.uppercase() in setOf(
                "DISCONNECTED", "STOPPED", "ERROR", "PERMISSION_NOT_GRANTED", "IDLE", "",
            )
        if (connectedJump) {
            record(engineId, Kind.ANOMALY, "CONNECTED observed without a CONNECTING/VERIFYING phase (from=$from)", timestampMs)
        }
    }

    /** Two engines claiming the TUN simultaneously — stale-session evidence. */
    fun recordConflict(holder: String, other: String, timestampMs: Long = System.currentTimeMillis()) {
        record(holder, Kind.CONFLICT, "TUN ownership conflict: $other also reports ownership", timestampMs)
        record(other, Kind.CONFLICT, "TUN ownership conflict: $holder also reports ownership", timestampMs)
    }

    fun lastFailure(engineId: String): Event? = synchronized(lock) {
        events[engineId]?.lastOrNull {
            it.kind == Kind.ANOMALY || it.kind == Kind.CONFLICT ||
                it.detail.contains("ERROR") || it.detail.contains("FAILED")
        }
    }

    fun snapshot(engineId: String): List<Event> = synchronized(lock) {
        events[engineId]?.toList() ?: emptyList()
    }

    fun anomalyCount(engineId: String): Int = synchronized(lock) {
        events[engineId]?.count { it.kind != Kind.TRANSITION && it.kind != Kind.INFO } ?: 0
    }

    /** Compact EN report lines, one per engine that has anything to report. */
    fun report(): List<String> = synchronized(lock) {
        events.entries.map { (id, list) ->
            val last = list.last()
            val anomalies = list.count { it.kind != Kind.TRANSITION && it.kind != Kind.INFO }
            val tail = if (anomalies > 0) " · anomalies=$anomalies" else ""
            "$id: last=${last.kind}(${last.detail.take(60)})$tail"
        }
    }

    /** Test hook — production never clears. */
    fun clearForTest() = synchronized(lock) { events.clear() }

    /** Thread-safety smoke helper used by tests. */
    fun recordedEngineIds(): Set<String> = Collections.unmodifiableSet(
        synchronized(lock) { events.keys.toSet() },
    )
}
