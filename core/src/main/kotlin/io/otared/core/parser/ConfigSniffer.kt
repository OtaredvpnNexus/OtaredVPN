package io.otared.core.parser

import io.otared.core.util.B64

/**
 * Classifies raw configuration text before choosing a parser. Every import
 * path (QR, clipboard, share intent, file, URL) funnels through the sniffer
 * so one protocol's import never breaks another and nothing is dropped.
 */
object ConfigSniffer {

    enum class Kind { WIREGUARD_CONF, OPENVPN_CONF, SHARE_LINK, LINK_LIST, JSON_CONFIG, CLASH_YAML, UNKNOWN }

    data class Sniffed(
        val kind: Kind,
        val protocol: String,
        val preview: String,
        val count: Int = 1,
        /** The body a parser should consume — DECODED for base64 subscriptions. */
        val text: String = "",
    )

    fun sniff(raw: String): Sniffed {
        val text = normalize(raw)
        if (text.isBlank()) return Sniffed(Kind.UNKNOWN, "empty", "", 0)
        val t = text.trim()
        // wg-quick conf (case-insensitive section headers)
        val upper = t.uppercase()
        if (upper.contains("[INTERFACE]") && upper.contains("PRIVATEKEY")) {
            return Sniffed(Kind.WIREGUARD_CONF, "wireguard", preview(t), text = t)
        }
        if (t.contains("client", true) && (t.contains("<ca>", true) || t.contains("remote ", true)) ||
            t.contains("<ca>", true) && t.contains("remote ", true)
        ) {
            return Sniffed(Kind.OPENVPN_CONF, "openvpn", preview(t), text = t)
        }
        if (t.trimStart().startsWith("{") || t.trimStart().startsWith("[")) {
            return Sniffed(Kind.JSON_CONFIG, "json", preview(t), text = t)
        }
        if (t.lineSequence().any { it.trim() == "proxies:" }) {
            return Sniffed(Kind.CLASH_YAML, "clash", preview(t), text = t)
        }
        val lines = t.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
        val linkLines = lines.filter { isVpnLink(it) }
        if (linkLines.size > 1) {
            return Sniffed(Kind.LINK_LIST, "list", preview(t), count = linkLines.size, text = t)
        }
        if (linkLines.size == 1) {
            val scheme = linkLines[0].substringBefore("://").substringBefore(':').lowercase()
            return Sniffed(Kind.SHARE_LINK, scheme, preview(t), text = t)
        }
        // subscription payloads: base64 of a link list — the DECODED body is the text
        if (t.length > 24 && !t.contains(' ') && B64.decodeFlexible(t) != null) {
            val decoded = B64.decodeFlexible(t)?.trim().orEmpty()
            val decodedLinks = decoded.lineSequence().filter { isVpnLink(it.trim()) }.toList()
            if (decodedLinks.isNotEmpty()) {
                return Sniffed(Kind.LINK_LIST, "list", preview(t), count = decodedLinks.size, text = decoded)
            }
        }
        return Sniffed(Kind.UNKNOWN, "unknown", preview(t), text = t)
    }

    /** A VPN share link — an https URL is NOT one (subscription URLs are fetched, not parsed). */
    private fun isVpnLink(line: String): Boolean {
        val scheme = line.substringBefore("://", "").lowercase()
        return scheme in setOf(
            "vless", "vmess", "trojan", "ss", "ssr", "socks", "socks5", "socks4", "socks4a",
            "hysteria2", "hy2", "hysteria", "tuic", "wireguard", "wg", "anytls", "ssh", "naive", "naive+https",
        )
    }

    fun protocolName(scheme: String): String = when (scheme.lowercase()) {
        "vless" -> "VLESS"
        "vmess" -> "VMess"
        "trojan" -> "Trojan"
        "ss" -> "Shadowsocks"
        "socks", "socks5" -> "SOCKS"
        "http", "https" -> "HTTP"
        "hysteria2", "hy2" -> "Hysteria 2"
        "tuic" -> "TUIC"
        "wireguard", "wg" -> "WireGuard"
        else -> scheme.uppercase()
    }

    /** Strips BOM/zero-width/control characters and unifies line endings (markers and case kept). */
    fun normalize(raw: String): String = raw
        .replace("\uFEFF", "")
        .replace("\u200B", "")
        .replace("\r\n", "\n")
        .replace('\r', '\n')
        // control characters other than \n are noise from share-sheet pastes
        .replace(Regex("[\\p{Cntrl}&&[^\n]]"), "")

    private fun preview(t: String) = if (t.length > 120) t.take(117) + "..." else t
}
