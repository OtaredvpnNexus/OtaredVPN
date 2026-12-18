package io.otared.core.parser

/**
 * Builds the ovpn3-minimal text: a WHITELIST transform of the delivered
 * profile that keeps only what the vendored OpenVPN3 core (io.github.tim06:
 * openvpn) actually reads — client/dev/proto/remote + the TLS material and
 * negotiated params — and drops the 2.x-only junk (user/group/... the reason
 * the whitelist exists). The pinned coords (host/port/proto of the CURRENT
 * physical resolution) go first, deduped against the source's own remotes so
 * provider failover order is preserved.
 *
 * Returns null when the profile has no inline <ca> block — the caller falls
 * back to the delivered text (never silently: the engine logs both ways).
 */
object Ovpn3Minimal {

    // Directives the minimal OpenVPN3 core natively supports (persist-key, persist-tun,
    // data-ciphers, and data-ciphers-fallback are intentionally excluded because
    // libovpn3.so logs Unsupported Option for them; strong cipher negotiation is
    // preserved via `cipher` + OpenVPN3's built-in NCP).
    private val WHITELIST = setOf(
        "proto", "remote-random", "resolv-retry", "nobind",
        "remote-cert-tls", "verify-x509-name",
        "tls-version-min", "cipher",
        "auth", "compress", "tun-mtu", "keepalive", "ping", "ping-restart", "reneg-sec",
        "key-direction", "static-challenge", "auth-nocache", "auth-user-pass",
        "setenv", "pull-filter", "verb",
    )

    // Inline blocks carried verbatim (TLS material).
    private val BLOCKS = setOf("ca", "cert", "key", "tls-crypt", "tls-auth", "secret", "extra-certs")

    // Lines that pass through the whitelist untouched (credentials markers the
    // AAR hook reads; comments in general are dropped except these).
    private val MARKER = Regex("^#otared-(user|pass): \\S+$")

    fun build(profileText: String, host: String, port: Int, proto: String): String? {
        val text = ConfigSniffer.normalize(profileText)
        val pinnedTriple = "remote $host $port $proto"
        val lines = mutableListOf<String>()
        val blocks = mutableListOf<Pair<String, String>>() // tag → content
        val remotes = mutableListOf<String>()
        var inBlock: String? = null
        var blockContent = StringBuilder()
        var sawCa = false
        var dataCiphersSpec: String? = null
        var dataCiphersFallbackSpec: String? = null

        text.lineSequence().forEach { raw ->
            val line = raw.trim()
            if (inBlock == null) {
                if (line.startsWith("<", true)) {
                    val tag = line.substringAfter('<').substringBefore('>').lowercase()
                    if (tag in BLOCKS) {
                        inBlock = tag
                        blockContent = StringBuilder()
                    }
                    return@forEach
                }
                if (line.startsWith("#otared-", true) && MARKER.containsMatchIn(line)) {
                    lines += line
                    return@forEach
                }
                val lower = line.lowercase()
                if (lower.startsWith("remote ")) {
                    val triple = normalizeRemote(line, proto)
                    // dedup against the pinned coords AND among themselves (first wins)
                    if (triple != null && triple != pinnedTriple && !remotes.contains(triple)) remotes += triple
                    return@forEach
                }
                // v143 RESTORATION (Ovpn3MinimalTest v89 contract): the PINNED
                // proto (the precheck-proven coordinates the engine starts on)
                // owns the transport — a source "proto udp" line must not
                // contradict the pinned "proto tcp". The line is REWRITTEN to
                // the pinned proto at its whitelisted position (the v103 head
                // contract keeps client/dev/pinned-remote first).
                if (lower.startsWith("proto ")) {
                    lines += "proto $proto"
                    return@forEach
                }
                val key = lower.substringBefore(' ').substringBefore('\t')
                if (key == "data-ciphers") {
                    dataCiphersSpec = line.substringAfter(' ', "").trim().ifEmpty { null }
                    return@forEach
                }
                if (key == "data-ciphers-fallback") {
                    dataCiphersFallbackSpec = line.substringAfter(' ', "").trim().ifEmpty { null }
                    return@forEach
                }
                if (key in WHITELIST) lines += line
                return@forEach
            }
            // inside a TLS block
            if (line.startsWith("</", true) && line.substringAfter("</").substringBefore('>').lowercase() == inBlock) {
                blocks += (inBlock ?: "") to blockContent.toString().trim()
                if (inBlock == "ca") sawCa = true
                inBlock = null
                return@forEach
            }
            if (line.isNotEmpty()) blockContent.appendLine(line)
        }
        if (!sawCa) return null

        val out = StringBuilder()
        // pinned coords FIRST (deduped against the source's own remotes)
        out.appendLine("client")
        out.appendLine("dev tun")
        out.appendLine(pinnedTriple)
        remotes.forEach { out.appendLine(it) }
        lines.forEach { out.appendLine(it) }
        blocks.forEach { (tag, content) ->
            out.appendLine("<$tag>")
            out.appendLine(content)
            out.appendLine("</$tag>")
        }
        // If the profile used OpenVPN 2.5+ `data-ciphers` without an explicit
        // `cipher` line, preserve the strongest supported cipher via `cipher <alg>`
        // (never emit `data-ciphers` / `data-ciphers-fallback` which libovpn3.so
        // flags as Unsupported Option, and never weaken encryption).
        val hasCipher = lines.any { it.lowercase().startsWith("cipher ") }
        if (!hasCipher && (dataCiphersSpec != null || dataCiphersFallbackSpec != null)) {
            val safeCipher = dataCiphersSpec?.let { OpenVpn3Compat.selectSafeCipher(it) }
                ?: dataCiphersFallbackSpec?.let { OpenVpn3Compat.selectSafeCipher(it) }
            if (safeCipher != null) {
                out.appendLine("cipher $safeCipher")
            }
        }
        // negotiation + full-tunnel guarantees (always present)
        out.appendLine("redirect-gateway def1")
        out.appendLine("dhcp-option DNS 1.1.1.1")
        out.appendLine("verb 4")
        return out.toString().trim() + "\n"
    }

    /** Normalizes a source remote line to "remote host port proto" (proto falls back to [defaultProto]). */
    private fun normalizeRemote(line: String, defaultProto: String): String? {
        val parts = line.trim().split(Regex("\\s+"))
        if (parts.size < 3) return null
        val h = parts[1]
        val p = parts[2]
        val protoPart = parts.getOrNull(3)?.lowercase()?.removeSuffix("4")?.removeSuffix("6")
        val resolved = when (protoPart) {
            "tcp", "tcp-client" -> "tcp"
            "udp" -> "udp"
            null, "" -> defaultProto
            else -> protoPart
        }
        return "remote $h $p $resolved"
    }
}
