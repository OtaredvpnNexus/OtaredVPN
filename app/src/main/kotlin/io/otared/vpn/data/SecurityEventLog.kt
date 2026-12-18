package io.otared.vpn.data

import android.content.Context
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File

/** One security-relevant milestone (kill-switch arm, concurrent session, …). */
@Serializable
data class SecurityEvent(val at: Long, val type: String, val detail: String)

/**
 * Append-only, sanitized, capped security log (security-events.log) for the
 * Analytics screen. Every line is one JSON event; control characters are
 * stripped and entries are truncated so hostile server names can't poison
 * the log file. Recovered from the release DEX (v1.1.1-153).
 */
class SecurityEventLog(private val dir: File, private val maxEntries: Int = 200) {

    private val json = Json { isLenient = true; ignoreUnknownKeys = true }
    private val lock = Any()

    private val file: File get() = File(dir, "security-events.log")

    fun record(typeRaw: String, detailRaw: String, at: Long = System.currentTimeMillis()) {
        val detail = Regex("[\\p{Cntrl}\\n\\r\\t]")
            .replace(detailRaw, " ")
            .trim()
            .take(200)
        synchronized(lock) {
            dir.mkdirs()
            val events = readAllLocked()
            val updated = (events + SecurityEvent(at, typeRaw, detail)).take(maxEntries)
            file.writeText(updated.joinToString("\n") { event ->
                json.encodeToString(SecurityEvent.serializer(), event)
            })
        }
    }

    fun events(): List<SecurityEvent> = synchronized(lock) { readAllLocked() }

    fun clear(): Boolean = synchronized(lock) { file.delete() }

    private fun readAllLocked(): List<SecurityEvent> {
        if (!file.exists()) return emptyList()
        return file.readLines()
            .filterNot { it.isBlank() }
            .mapNotNull { line ->
                runCatching {
                    json.decodeFromString(SecurityEvent.serializer(), line)
                }.getOrNull()
            }
    }

    companion object {
        @Volatile
        private var shared: SecurityEventLog? = null

        fun shared(context: Context): SecurityEventLog {
            shared?.let { return it }
            synchronized(this) {
                shared?.let { return it }
                val log = SecurityEventLog(
                    File(context.applicationContext.filesDir, "security"),
                )
                shared = log
                return log
            }
        }
    }
}
