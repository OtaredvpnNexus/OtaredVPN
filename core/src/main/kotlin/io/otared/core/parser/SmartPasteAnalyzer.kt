package io.otared.core.parser

import io.otared.core.model.ServerConfig

data class SmartPasteResult(
    val validConfigs: List<ServerConfig>,
    val duplicateCount: Int,
    val brokenLinks: List<String>,
)

/**
 * SmartPasteAnalyzer:
 * Extracts valid VPN share links from messy Telegram messages (mixed with Persian prose,
 * channel ads, emojis, and line breaks), deduplicates them, and reports broken/unsupported links.
 */
object SmartPasteAnalyzer {

    private val linkRegex = Regex(
        """(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|anytls|wireguard|wg|socks5?|http)://[^\s<>"'\]\)]+""",
    )

    fun analyze(rawText: String): SmartPasteResult {
        val matches = linkRegex.findAll(rawText).map { it.value.trimEnd('.', ',', ';', ')') }.toList()
        val seen = LinkedHashSet<String>()
        val valid = mutableListOf<ServerConfig>()
        val broken = mutableListOf<String>()
        var dupes = 0

        for (uri in matches) {
            if (!seen.add(uri)) {
                dupes++
                continue
            }
            val parsed = runCatching { LinkParser.parse(uri) }.getOrNull()
            if (parsed != null) {
                valid += parsed
            } else {
                broken += uri.take(64)
            }
        }
        return SmartPasteResult(valid, dupes, broken)
    }
}
