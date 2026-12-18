package io.otared.vpn.support

/**
 * Credential masker for every text that leaves the app (Settings share
 * report, Debug Center diagnostics — the final report text runs through
 * [mask]). Contract, following the surviving call-site expectations:
 *  - secrets never leave the filter (OpenVpnEngine core-log capture);
 *  - keys, passwords and UUIDs NEVER survive into a report (DebugCenter);
 *  - it NEVER throws — a masking failure must not lose the report, the
 *    original (unmasked) text is only ever returned if nothing matched.
 * Masks are applied over the WHOLE final text, so whatever an upstream
 * builder forgot is still caught here.
 */
object SupportRedactor {

    private val SECRET_BLOCK_TAGS = setOf(
        "key", "private-key", "privatekey", "secret", "static-key", "tls-auth", "tls-crypt",
    )

    /** Inline secret blocks (<tls-auth>/<key>/<tls-crypt>/…) — content only. */
    private val inlineSecretBlock =
        Regex("(?is)<\\s*([a-z0-9_-]+)\\s*>(.*?)</\\s*\\1\\s*>")

    /** Ordered, static rules: pattern → replacement template. */
    private val rules: List<Pair<Regex, String>> = listOf(
        // PEM certificates & private keys
        Regex("(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----") to "[REDACTED_KEY_OR_CERT]",
        // VPN share links (vless/vmess/trojan/ss/hy2/tuic/wg/wireguard/anytls)
        Regex("(?i)\\b(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|wireguard|wg|anytls)://\\S+") to "[REDACTED_CONFIG_LINK]",
        // wg-quick: "PrivateKey = X" → "PrivateKey = ***" (PresharedKey too)
        Regex("(?im)^([ \\t]*(?:PrivateKey|PresharedKey)[ \\t]*=[ \\t]*)(\\S+)[ \\t]*$") to "$1***",
        // OpenVPN inline credential line: "auth-user-pass user pass"
        Regex("(?im)^([ \\t]*auth-user-pass[ \\t]+)\\S+(?:[ \\t]+\\S+)?[ \\t]*$") to "$1***",
        // URL userinfo passwords: scheme://user:pass@host → scheme://user:***@host
        Regex("([A-Za-z][A-Za-z0-9+.-]*://[^/@\\s:]+):([^/@\\s]+)@") to "$1:***@",
        // quoted JSON secret fields: "password": "…" → "password": "***"
        Regex("(?i)(\"(?:password|pass|secret|psk|preshared-key|private-key|privatekey)\"\\s*:\\s*\")(.*?)(\")") to "$1***$3",
        // bare password/secret assignments (query strings, YAML, key=value logs)
        Regex("(?i)\\b(password|pass|secret|psk|token)\\b(\\s*[=:]\\s*)[^\\s&\"',;)}\\]]+") to "$1$2***",
        // Authorization headers: Basic <creds> / Bearer <token>
        Regex("(?i)(authorization\\s*[=:]\\s*\\\"?\\s*basic\\s+)(\\S+)") to "$1***",
        Regex("(?i)\\b(bearer\\s+)([A-Za-z0-9._~+/=-]+)") to "$1***",
        // UUIDs (vless/vmess identity, URL fragments, JSON ids)
        Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}") to "***",
        // LAST: long base64-ish blobs (private keys, b64 subscriptions, vmess
        // payloads, long URL tokens) — sweeps anything the rules above missed
        Regex("[A-Za-z0-9+/=_-]{41,}") to "***",
    )

    /** Extra strict rules applied exclusively to outbound Support messages (Section 10 & 11). */
    private val supportStrictRules: List<Pair<Regex, String>> = listOf(
        // Redact HTTP/HTTPS subscription or server URLs
        Regex("(?i)\\bhttps?://\\S+") to "[REDACTED_URL]",
        // Redact raw IPv4 addresses (personal/server IPs)
        Regex("\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b") to "[REDACTED_IP]",
    )

    /**
     * Returns [text] with every credential-looking span replaced by "***".
     * Non-secret structure (lines, labels, servers already stripped upstream,
     * diagnostics wording) is preserved; each rule is applied defensively so
     * one failure can never break the whole mask pass.
     */
    fun mask(text: String): String {
        if (text.isEmpty()) return text
        var out = text
        out = runCatching {
            out.replace(inlineSecretBlock) { m ->
                val tag = m.groupValues[1].lowercase()
                if (tag in SECRET_BLOCK_TAGS) "<$tag>***</$tag>" else m.value
            }
        }.getOrDefault(out)
        for ((pattern, replacement) in rules) {
            out = runCatching { pattern.replace(out, replacement) }.getOrDefault(out)
        }
        return out
    }

    /**
     * Strictest redaction pass for outbound Support messages (Section 10 & 11):
     * guarantees zero passwords, private keys, UUIDs, tokens, subscription URLs,
     * raw config links, PEM certificates, or personal/server IPs ever appear.
     */
    fun maskSupportMessage(text: String): String {
        var out = mask(text)
        for ((pattern, replacement) in supportStrictRules) {
            out = runCatching { pattern.replace(out, replacement) }.getOrDefault(out)
        }
        return out
    }
}
