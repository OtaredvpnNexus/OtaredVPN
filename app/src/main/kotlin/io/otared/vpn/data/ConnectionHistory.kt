package io.otared.vpn.data

import android.content.Context
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.util.Locale

/** One connect/disconnect milestone, persisted as JSON lines in a store object. */
@Serializable
data class HistoryEvent(
    val at: Long,
    val engine: String,
    val name: String,
    val action: String,
    val detail: String,
    val durationMs: Long = 0L,
    val rx: Long = 0L,
    val tx: Long = 0L,
)

@Serializable
data class HistoryStore(val events: List<HistoryEvent> = emptyList())

/**
 * In-memory + on-disk connection history (max 50 entries), shown in the Home
 * "recent activity" strip and the Analytics tab. Atomic writes (tmp + rename)
 * keep the store consistent even if the process dies mid-flush.
 * Recovered from the release DEX (v1.1.1-153).
 */
object ConnectionHistory {
    private const val FILE_NAME = "connection-history.json"
    private const val MAX_ENTRIES = 50

    private val json = Json { isLenient = true; ignoreUnknownKeys = true }
    private val _events = kotlinx.coroutines.flow.MutableStateFlow<List<HistoryEvent>>(emptyList())
    val events: kotlinx.coroutines.flow.StateFlow<List<HistoryEvent>> = _events
    private var storeFile: File? = null

    fun load(context: Context) {
        val dir = File(context.filesDir, "data").apply { mkdirs() }
        storeFile = File(dir, FILE_NAME)
        val parsed: List<HistoryEvent>? = runCatching {
            json.decodeFromString(HistoryStore.serializer(), storeFile!!.readText()).events
        }.getOrNull()
        _events.value = (parsed ?: emptyList()).take(MAX_ENTRIES)
    }

    fun record(
        engineRaw: String,
        profileRaw: String,
        actionRaw: String,
        detail: String = "",
        durationMs: Long = 0L,
        rx: Long = 0L,
        tx: Long = 0L,
    ) {
        synchronized(this) {
            val at = System.currentTimeMillis()
            val engine = engineRaw.trim().uppercase(Locale.ROOT).ifBlank { "UNKNOWN" }
            val profile = sanitize(profileRaw).ifBlank { "-" }
            val action = actionRaw.trim().uppercase(Locale.ROOT).ifBlank { "EVENT" }
            val event = HistoryEvent(
                at = at,
                engine = engine,
                name = profile,
                action = action,
                detail = sanitize(detail),
                durationMs = durationMs.coerceAtLeast(0L),
                rx = rx.coerceAtLeast(0L),
                tx = tx.coerceAtLeast(0L),
            )
            _events.value = (listOf(event) + _events.value).take(MAX_ENTRIES)
            if (storeFile != null) flush()
        }
    }

    fun clear() {
        synchronized(this) {
            _events.value = emptyList()
            storeFile?.delete()
        }
    }

    private fun sanitize(input: String): String =
        Regex("[\\p{Cntrl}\\n\\r\\t]").replace(input, " ").trim().take(200)

    private fun flush() {
        synchronized(this) {
            val file = storeFile ?: return
            val payload = json.encodeToString(
                HistoryStore.serializer(),
                HistoryStore(_events.value),
            )
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(payload)
            if (!tmp.renameTo(file)) {
                tmp.copyTo(file, overwrite = true)
                tmp.delete()
            }
        }
    }
}
