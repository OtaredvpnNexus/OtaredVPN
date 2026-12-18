package io.otared.core.subscription

import io.otared.core.parser.ClashYamlParser
import io.otared.core.parser.JsonConfigParser
import io.otared.core.parser.LinkParser
import io.otared.core.parser.XrayJsonParser
import io.otared.core.model.ServerConfig
import io.otared.core.model.fingerprint
import io.otared.core.util.B64
import io.otared.core.util.gzipDecompress
import kotlinx.serialization.Serializable

/**
 * Parses subscription documents in every format used by x-ui / 3x-ui (Sanaei panel),
 * marzban and plain v2ray subscriptions:
 *  1. base64 (possibly double-encoded) list of share links
 *  2. plain-text list of share links
 *  3. JSON array of strings / objects with "url" or "address"+"port" (marzban style)
 */
object SubscriptionParser {

    class SubParseException(message: String) : Exception(message)

    private fun startsWithPlainLink(trimmed: String): Boolean {
        val prefixes = listOf(
            "vless://", "vmess://", "ss://", "trojan://",
            "hysteria2://", "hy2://", "hysteria://", "tuic://",
            "socks://", "socks5://", "anytls://", "wireguard://", "wg://", "ssh://", "naive://",
        )
        val lower = trimmed.lowercase()
        return prefixes.any { lower.startsWith(it) }
    }

    fun parseDocument(body: String): List<ServerConfig> {
        val r = parseDocumentDetailed(body)
        if (r.configs.isEmpty() && r.errors.isNotEmpty()) {
            throw SubParseException("no valid configs: ${r.errors.take(5).joinToString("; ")}")
        }
        return r.configs
    }

    /**
     * v129 / v2.2.0: parseDocument + a per-line error report across base64/plain links,
     * Clash YAML (Hiddify/Happ/Clash), sing-box/Xray JSON outbounds, and Marzban JSON arrays.
     */
    class ParsedDocument(val configs: List<ServerConfig>, val errors: List<String>)

    fun parseDocumentDetailed(body: String): ParsedDocument {
        val trimmed = body.trim()
        if (trimmed.isEmpty()) throw SubParseException("subscription body is empty")

        // JSON? (Marzban array/proxies, Xray JSON outbounds, or sing-box JSON outbounds)
        if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
            return ParsedDocument(parseJson(trimmed), emptyList())
        }

        // Clash / Clash Meta / Hiddify YAML subscription?
        if (trimmed.lineSequence().any { it.trim() == "proxies:" }) {
            val clash = runCatching { ClashYamlParser.parse(trimmed) }.getOrElse {
                throw SubParseException("subscription Clash YAML is malformed: ${it.message}")
            }
            if (clash.configs.isEmpty()) {
                throw SubParseException("subscription Clash YAML contains no usable entries")
            }
            return ParsedDocument(clash.configs, clash.skipped)
        }

        // base64? decode (with double-layer tolerance)
        val candidate = if (startsWithPlainLink(trimmed)) {
            trimmed
        } else {
            val decoded = B64.decodeFlexible(trimmed) ?: throw SubParseException(
                "subscription body is not base64-encoded link list, Clash YAML, JSON, or plain links"
            )
            // Some panels base64-encode a Clash YAML or JSON document
            val dt = decoded.trim()
            if (dt.startsWith("[") || dt.startsWith("{")) {
                return ParsedDocument(parseJson(dt), emptyList())
            }
            if (dt.lineSequence().any { it.trim() == "proxies:" }) {
                val clash = ClashYamlParser.parse(dt)
                return ParsedDocument(clash.configs, clash.skipped)
            }
            decoded
        }
        val r = LinkParser.parseManyDetailed(candidate)
        return ParsedDocument(r.configs, r.errors)
    }

    private fun parseJson(text: String): List<ServerConfig> {
        val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true; isLenient = true }
        val element = try {
            json.parseToJsonElement(text)
        } catch (e: Exception) {
            throw SubParseException("subscription JSON is malformed: ${e.message}")
        }
        val arr = when {
            element is kotlinx.serialization.json.JsonArray -> element
            element is kotlinx.serialization.json.JsonObject && element.containsKey("proxies") ->
                element["proxies"] as? kotlinx.serialization.json.JsonArray
                    ?: throw SubParseException("subscription JSON \"proxies\" is not an array")
            element is kotlinx.serialization.json.JsonObject &&
                (element.containsKey("outbounds") || element.containsKey("endpoints")) -> {
                val xray = runCatching { XrayJsonParser.parse(text) }.getOrDefault(emptyList())
                val found = if (xray.isNotEmpty()) xray else runCatching { JsonConfigParser.parse(text) }.getOrDefault(emptyList())
                if (found.isNotEmpty()) return found
                throw SubParseException("subscription JSON outbounds contain no usable entries")
            }
            else -> throw SubParseException("unsupported subscription JSON shape")
        }
        val links = mutableListOf<ServerConfig>()
        for (item in arr) {
            when (item) {
                is kotlinx.serialization.json.JsonPrimitive -> {
                    val s = item.content.trim()
                    if (s.isNotEmpty()) links += LinkParser.parse(s)
                }
                is kotlinx.serialization.json.JsonObject -> {
                    val url = (item["url"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                        ?: (item["link"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                    if (url != null && url.trim().isNotEmpty()) {
                        links += LinkParser.parse(url.trim())
                    }
                    // objects without url/link: unsupported structure -> precise error later if list empty
                }
                else -> {}
            }
        }
        if (links.isEmpty()) throw SubParseException("subscription JSON contains no usable entries")
        return links
    }

    fun decodeBody(contentType: String?, contentEncoding: String?, bytes: ByteArray): String {
        val data = if (contentEncoding?.contains("gzip", ignoreCase = true) == true ||
            (bytes.size > 2 && bytes[0] == 0x1f.toByte() && bytes[1] == 0x8b.toByte())
        ) {
            try {
                gzipDecompress(bytes)
            } catch (e: Exception) {
                throw SubParseException("subscription body is gzip but corrupt: ${e.message}")
            }
        } else bytes
        return String(data, Charsets.UTF_8)
    }

    /** Parses the subscription-userinfo header; tolerant of ordering and spaces. */
    fun parseUsageHeader(value: String?): SubscriptionUsage? {
        if (value.isNullOrBlank()) return null
        var upload = 0L; var download = 0L; var total = 0L; var expire = 0L
        for (part in value.split(';')) {
            val kv = part.trim().split('=', limit = 2)
            if (kv.size != 2) continue
            val v = kv[1].trim().toLongOrNull() ?: continue
            when (kv[0].trim().lowercase()) {
                "upload" -> upload = v
                "download" -> download = v
                "total" -> total = v
                "expire" -> expire = v
            }
        }
        if (total == 0L && expire == 0L && upload == 0L && download == 0L) return null
        return SubscriptionUsage(upload, download, total, expire)
    }

    /**
     * Merges a fresh server list into the existing one, preserving stable identities:
     * - existing profiles matched by fingerprint keep their id, user renamed name and selection
     * - new configs are appended
     * - configs that disappeared are removed
     */
    data class MergeResult(val merged: List<MergedProfile>, val added: Int, val removed: Int)

    @Serializable
    data class MergedProfile(
        val existingId: Long?, // null = new profile
        val server: ServerConfig,
        val name: String, // kept user name if existing and renamed
        val fingerprint: String,
    )

    fun merge(existing: List<Pair<Long, ServerConfig>>, fresh: List<ServerConfig>, keepNames: Map<String, String> = emptyMap()): MergeResult {
        val existingByFp = existing.associate { it.second.fingerprint() to it }
        val out = mutableListOf<MergedProfile>()
        val seen = mutableSetOf<String>()
        var added = 0
        for (cfg in fresh) {
            val fp = cfg.fingerprint()
            if (fp in seen) continue // dedup within the same subscription
            seen += fp
            val prev = existingByFp[fp]
            if (prev != null) {
                val displayName = keepNames[fp] ?: cfg.tag
                out += MergedProfile(prev.first, cfg, displayName.ifBlank { cfg.tag }, fp)
            } else {
                added++
                out += MergedProfile(null, cfg, cfg.tag.ifBlank { "Server" }, fp)
            }
        }
        val removed = existingByFp.size - seen.intersect(existingByFp.keys).size
        return MergeResult(out, added, removed)
    }
}
