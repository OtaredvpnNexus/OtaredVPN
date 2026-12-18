package io.otared.core.parser

import java.io.File

/** Parsed fields of an .ovpn profile. The raw text is kept for the engine. */
data class OvpnParsed(
    val name: String,
    val host: String,
    val port: Int,
    val proto: String, // udp|tcp (lowercase, udp4/tcp4 normalized)
    val cipher: String?,
    val auth: String?,
    val ca: String?,
    val cert: String?,
    val key: String?,
    val tlsAuth: String?,
    val tlsCrypt: String?,
    val needsUserPass: Boolean,
    /** Certificates/keys referenced as external files; the profile cannot be self-contained. */
    val externalRefs: List<String>,
    val configText: String,
)

/**
 * Parses OpenVPN .ovpn profiles: inline <ca>/<cert>/<key>/<tls-crypt>/<tls-auth>
 * blocks, remote/proto/cipher/auth, and auth-user-pass detection.
 * The raw profile text is passed to the OpenVPN3 engine; credentials are
 * supplied through a private file (standard `auth-user-pass <file>` form).
 */
object OpenVpnConfParser {

    private val inlineBlock = Regex("(?i)<([a-z0-9_-]+)>\\s*\\n(.*?)\\n?\\s*</\\1>", RegexOption.DOT_MATCHES_ALL)

    fun looksLikeOvpn(text: String): Boolean =
        text.contains("<ca>", ignoreCase = true) || text.contains("remote ", ignoreCase = true)

    fun parse(text: String, name: String = ""): OvpnParsed {
        if (!looksLikeOvpn(text)) throw ParseException("not an OpenVPN profile (no remote/<ca> found)")

        var host = ""
        var port = 1194
        var proto = "udp"
        text.lineSequence().forEach { raw ->
            val line = raw.trim()
            val lower = line.lowercase()
            if (lower.startsWith("remote ")) {
                val parts = line.split(Regex("\\s+"))
                if (parts.size >= 2) host = parts[1]
                if (parts.size >= 3) port = parts[2].toIntOrNull() ?: 1194
            } else if (lower.startsWith("proto ")) {
                val p = line.split(Regex("\\s+")).getOrNull(1)?.lowercase()
                proto = when (p) {
                    "tcp", "tcp-client", "tcp4", "tcp6" -> "tcp"
                    "udp", "udp4", "udp6" -> "udp"
                    null -> proto
                    else -> p
                }
            }
        }
        if (host.isBlank()) throw ParseException("profile has no remote host")

        val blocks = inlineBlock.findAll(text).associate { (it.groupValues[1].lowercase() to it.groupValues[2].trim()) }
        val cipher = Regex("(?i)^cipher\\s+(.+)$", RegexOption.MULTILINE).find(text)?.groupValues?.get(1)?.trim()
        val auth = Regex("(?i)^auth\\s+(.+)$", RegexOption.MULTILINE).find(text)?.groupValues?.get(1)?.trim()
        val needsUserPass = Regex("(?i)^\\s*auth-user-pass", RegexOption.MULTILINE).containsMatchIn(text)
        // Detect certificate/key directives pointing at external files (inline
        // <ca>/<cert>/<key> blocks are self-contained; a file argument is not).
        val externalRefs = mutableListOf<String>()
        Regex("(?im)^\\s*(ca|cert|key|dh|crl-verify|tls-auth|tls-crypt)\\s+(\\S+)$").findAll(text).forEach { m ->
            val path = m.groupValues[2]
            if (path.contains('/') || path.endsWith(".crt", true) || path.endsWith(".pem", true) ||
                path.endsWith(".key", true) || path.endsWith(".ca", true)
            ) {
                externalRefs += "${m.groupValues[1].lowercase()}: $path"
            }
        }
        // strip auth-user-pass argument (file path pointing outside the app is invalid).
        // IMPORTANT: use [ \t] not \s — \s matches newlines and would swallow the
        // following inline <ca> block into the replacement.
        val sanitized = text.replace(Regex("(?i)^\\s*auth-user-pass[ \t]+\\S+.*$", RegexOption.MULTILINE), "auth-user-pass")
        return OvpnParsed(
            name = name.ifBlank { host },
            host = host,
            port = port,
            proto = proto,
            cipher = cipher?.takeIf { it.isNotBlank() && !it.equals("none", true) },
            auth = auth?.takeIf { it.isNotBlank() },
            ca = blocks["ca"],
            cert = blocks["cert"],
            key = blocks["key"],
            tlsAuth = blocks["tls-auth"] ?: blocks["tls-crypt-v2"],
            tlsCrypt = blocks["tls-crypt"],
            needsUserPass = needsUserPass,
            externalRefs = externalRefs,
            configText = sanitized.trim() + "\n",
        )
    }

    /** True when the profile declares auth-user-pass (with or without an argument) — credentials required. */
    fun hasAuthUserPass(text: String): Boolean =
        Regex("(?i)^\\s*auth-user-pass", RegexOption.MULTILINE).containsMatchIn(text)

    /**
     * v135 marker contract (CredsMarkers/OpenVpnCredsDirective tests, v114):
     * the directive is REWRITTEN to `auth-user-pass /dev/null` (the core never
     * reads a file; the AAR hook provides credentials from the markers) and
     * NOTHING is written to disk. Credentials ride the text as base64 markers
     * (`#otared-user:` / `#otared-pass:`). Blank credentials → /dev/null only.
     */
    fun withCredentials(configText: String, username: String, password: String, dir: File): String {
        val devNull = "auth-user-pass /dev/null"
        val rewritten = configText.replace(Regex("(?im)^\\s*auth-user-pass.*$"), devNull)
        val sb = StringBuilder(rewritten.trimEnd())
        if (!rewritten.contains(devNull)) sb.append("\n").append(devNull)
        if (username.isNotBlank() || password.isNotBlank()) {
            val userB64 = java.util.Base64.getEncoder().encodeToString(username.toByteArray(Charsets.UTF_8))
            val passB64 = java.util.Base64.getEncoder().encodeToString(password.toByteArray(Charsets.UTF_8))
            sb.append("\n#otared-user: ").append(userB64)
            sb.append("\n#otared-pass: ").append(passB64)
        }
        return sb.toString() + "\n"
    }

    fun summary(parsed: OvpnParsed): String =
        "OpenVPN · ${parsed.host}:${parsed.port} · ${parsed.proto.uppercase()}" +
            (parsed.cipher?.let { " · $it" } ?: "")
}
