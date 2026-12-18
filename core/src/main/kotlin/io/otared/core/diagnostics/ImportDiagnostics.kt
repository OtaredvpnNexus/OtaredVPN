package io.otared.core.diagnostics

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json

/**
 * Structured, redacted diagnostics for every configuration import and
 * connection attempt. Severity-ordered, timestamped, kept in memory (and
 * persisted to EncryptedStore by callers when asked). Secrets — private keys,
 * passwords, UUIDs, tokens, cookie headers — are REDACTED before an entry is
 * ever stored; the raw configuration never enters this module.
 */
object ImportDiagnostics {

    enum class Severity { DEBUG, INFO, WARNING, ERROR, CRITICAL }

    @Serializable
    data class Entry(
        val id: Long,
        val timestampMs: Long,
        val severity: String,      // DEBUG/INFO/WARNING/ERROR/CRITICAL
        val stage: String,         // DECODE/PARSE/VALIDATE/CONVERT/STORE/ENGINE/SUCCESS
        val source: String,        // QR_CAMERA/QR_GALLERY/FILE/CLIPBOARD/SHARE/URL/SUBSCRIPTION/MANUAL/ENGINE
        val protocol: String,      // VLESS/WireGuard/OpenVPN/...
        val configId: String,      // short hash or store id (never contains secrets)
        val durationMs: Long,
        val message: String,       // already redacted
        val detail: String = "",   // redacted multiline detail (e.g. field presence)
    )

    private val _entries = MutableStateFlow<List<Entry>>(emptyList())
    val entries: StateFlow<List<Entry>> = _entries

    private const val MAX_ENTRIES = 300
    private var nextId = 1L

    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }

    // ---------- redaction ----------

    private val redactPatterns = listOf(
        Regex("(?i)(PrivateKey|PresharedKey|password|pass|secret|token|uuid|id|auth)\\s*[=:]\\s*(\\S+)"),
        Regex("(?i)<key>\\s*\\n[\\s\\S]*?\\n\\s*</key>"),
        Regex("(?i)auth-user-pass\\s+\\S+"),
        Regex("[A-Za-z0-9+/=]{43}="), // base64 WireGuard-style 44-char keys
    )

    private val safeValueChars = Regex("[A-Za-z0-9._-]")

    /** Masks any value that could be a credential. Called on every free-text field. */
    fun redact(text: String): String {
        var out = text
        redactPatterns.forEach { re ->
            out = re.replace(out) { m ->
                val groups = m.groupValues
                when {
                    groups.size >= 3 && groups[2].isNotEmpty() -> groups[1] + ": " + mask(groups[2])
                    m.value.length == 44 -> mask(m.value)
                    else -> mask(m.value)
                }
            }
        }
        return out
    }

    private fun mask(value: String): String {
        if (value.isEmpty()) return value
        val head = value.take(4).map { if (safeValueChars.matches(it.toString())) it else '*' }.joinToString("")
        return "$head****(redacted)"
    }

    // ---------- recording ----------

    fun record(
        severity: Severity,
        stage: String,
        source: String,
        protocol: String,
        message: String,
        configId: String = "",
        durationMs: Long = 0,
        detail: String = "",
    ) {
        val entry = Entry(
            id = nextId++,
            timestampMs = System.currentTimeMillis(),
            severity = severity.name,
            stage = stage,
            source = source,
            protocol = protocol,
            configId = configId,
            durationMs = durationMs,
            message = redact(message).take(500),
            detail = redact(detail).take(2000),
        )
        _entries.value = (_entries.value + entry).takeLast(MAX_ENTRIES)
    }

    fun error(stage: String, source: String, protocol: String, e: Throwable, durationMs: Long = 0, configId: String = "") {
        record(
            Severity.ERROR, stage, source, protocol,
            message = "${e.javaClass.simpleName}: ${e.message ?: "no message"}",
            configId = configId, durationMs = durationMs,
            detail = e.stackTraceToString().lineSequence().take(6).joinToString("\n"),
        )
    }

    fun success(source: String, protocol: String, message: String, configId: String, durationMs: Long) =
        record(Severity.INFO, "SUCCESS", source, protocol, message, configId, durationMs)

    // ---------- tools ----------

    fun clear() { _entries.value = emptyList() }

    fun exportJson(): String = json.encodeToString(ListSerializer(Entry.serializer()), _entries.value)

    fun copyForShare(): String = buildString {
        appendLine("OTARED VPN — Import Debug Report")
        appendLine("generated: ${System.currentTimeMillis()}")
        appendLine("entries: ${_entries.value.size}")
        _entries.value.forEach { e ->
            appendLine("#${e.id} [${e.severity}] ${e.stage} src=${e.source} proto=${e.protocol} ${e.durationMs}ms")
            appendLine("  msg: ${e.message}")
            if (e.detail.isNotBlank()) appendLine("  detail: ${e.detail.replace("\n", " | ")}")
        }
    }
}
