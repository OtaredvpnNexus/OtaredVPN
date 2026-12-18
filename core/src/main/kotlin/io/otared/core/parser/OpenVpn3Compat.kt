package io.otared.core.parser

/**
 * Compatibility shim between provider .ovpn profiles and the vendored
 * OpenVPN3 core (io.github.tim06:openvpn, the patched "otared3" AAR running
 * in the isolated :openvpn process).
 *
 * Provider profiles are written for OpenVPN2 / desktop builds and routinely
 * carry directives the OpenVPN3 core does not implement for a client run;
 * handed through verbatim they either abort the session (option_error) or
 * quietly do nothing while the user believes they are active. [preprocess]
 * strips those directives — recorded in the result, never silent (the engine
 * logs and diagnostics-record every stripped name) — and, when asked,
 * applies the full-tunnel guarantee (v2.9.16): a profile without a
 * redirect-gateway and without a DNS option gets them injected, identical on
 * every start and every watchdog kick.
 *
 * Pure Kotlin: text in, text out — no Android classes, so the shim stays
 * unit-testable on the JVM and the engine only applies the result.
 */
object OpenVpn3Compat {

    /**
     * Directives the vendored OpenVPN3 core (libovpn3.so) rejects or logs as
     * Unsupported Option for a client run:
     *  - fragment, script-security: OpenVPN2-only daemon/fragmentation options
     *  - persist-key, persist-tun: OpenVPN3 manages TUN & key persistence natively
     *  - data-ciphers, data-ciphers-fallback: OpenVPN 2.5+ directives not parsed by
     *    this OpenVPN3 snapshot; strong cipher preference is safely adapted to
     *    `cipher <alg>` when no explicit `cipher` line exists (never weakening crypto).
     */
    private val STRIPPED = linkedSetOf(
        "fragment", "script-security",
        "persist-key", "persist-tun",
        "data-ciphers", "data-ciphers-fallback",
    )

    /** Strong ciphers accepted for OpenVPN3 safe adaptation (ordered by preference). */
    private val STRONG_CIPHERS = setOf(
        "AES-256-GCM",
        "AES-128-GCM",
        "CHACHA20-POLY1305",
        "AES-256-CBC",
        "AES-128-CBC",
    )

    /**
     * Selects the strongest OpenVPN3-compatible cipher from a colon-separated
     * `data-ciphers` or single `data-ciphers-fallback` value. Rejects weak/null
     * ciphers (NONE, BF-CBC, DES-CBC, RC2-CBC, etc.) so security is never weakened.
     */
    fun selectSafeCipher(rawCipherSpec: String): String? {
        val tokens = rawCipherSpec.split(':')
            .map { it.trim().removePrefix("?").uppercase() }
            .filter { it.isNotEmpty() }
        // Prefer AEAD ciphers first if listed, otherwise first strong cipher in list
        val preferredOrder = listOf("AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM", "AES-256-CBC", "AES-128-CBC")
        for (pref in preferredOrder) {
            if (pref in tokens) return pref
        }
        return tokens.firstOrNull { it in STRONG_CIPHERS }
    }

    /**
     * Engine-side gate before the start chain touches the :openvpn service:
     * the text must BE an OpenVPN profile with at least one remote host.
     * The messages match [OpenVpnConfParser] exactly — one definition of
     * "usable .ovpn" across the whole engine chain. The TAP and PKCS#12
     * checks run FIRST: a tap/pkcs12 profile must fail with ITS OWN reason,
     * not a generic "no remote host" (the honest-failure contract).
     */
    fun validate(text: String) {
        if (text.isBlank()) throw ParseException("OpenVPN profile is empty")
        if (Regex("(?im)^\\s*dev\\s+tap\\b").containsMatchIn(text)) {
            throw ParseException("TAP devices are not supported by the OpenVPN3 core — use a tun profile")
        }
        if (Regex("(?i)<pkcs12>").containsMatchIn(text)) {
            throw ParseException("PKCS#12 containers are not supported — export the certificate and key as <cert>/<key> blocks")
        }
        if (!OpenVpnConfParser.looksLikeOvpn(text)) {
            throw ParseException("not an OpenVPN profile (no remote/<ca> found)")
        }
        if (!Regex("(?im)^\\s*remote\\s+\\S+").containsMatchIn(text)) {
            throw ParseException("profile has no remote host")
        }
    }

    /**
     * Result of [preprocess]. [added]/[dropped] carry DIRECTIVE NAMES (not
     * their arguments' credentials — a dropped http-proxy line must never
     * leak its server or auth into a log), so the engine can report every
     * transform without a redaction pass.
     */
    class PreprocessResult(
        val text: String,
        /** Directives ADDED by compatibility adaptation or full-tunnel guarantee. */
        val added: List<String>,
        /** Directive names stripped for the OpenVPN3 core (one entry per stripped line). */
        val dropped: List<String>,
        /** Human-readable compatibility notes explaining safe option mappings. */
        val notes: List<String> = emptyList(),
    )

    fun preprocess(
        text: String,
        injectFullTunnel: Boolean = false,
        fallbackDns: String = "1.1.1.1",
    ): PreprocessResult {
        val added = mutableListOf<String>()
        val dropped = mutableListOf<String>()
        val notes = mutableListOf<String>()
        val kept = mutableListOf<String>()
        var hasExplicitCipher = false
        var dataCiphersArg: String? = null
        var dataCiphersFallbackArg: String? = null
        var inInlineBlock: String? = null
        // v143: strip the trailing newline BEFORE the line loop so the scan
        // can never see a phantom trailing empty line, then restore the
        // input's own terminator at the end — a clean profile round-trips
        // BYTE-IDENTICAL under any lineSequence semantics.
        val hadTrailingNewline = text.endsWith("\n")
        val body = text.trimEnd('\n')
        body.lineSequence().forEach { raw ->
            val line = raw.trim()
            if (inInlineBlock != null) {
                kept += raw
                if (line.equals("</$inInlineBlock>", ignoreCase = true)) {
                    inInlineBlock = null
                }
                return@forEach
            }
            if (line.startsWith("<") && line.endsWith(">") && !line.startsWith("</")) {
                inInlineBlock = line.substring(1, line.length - 1).trim().lowercase()
                kept += raw
                return@forEach
            }
            val parts = line.split(Regex("\\s+"), limit = 2)
            val directive = parts.firstOrNull()?.lowercase()
            val arg = parts.getOrNull(1)?.trim().orEmpty()
            if (directive == "cipher" && arg.isNotEmpty()) {
                hasExplicitCipher = true
            }
            if (directive != null && directive in STRIPPED) {
                dropped += directive
                when (directive) {
                    "data-ciphers" -> if (arg.isNotEmpty()) dataCiphersArg = arg
                    "data-ciphers-fallback" -> if (arg.isNotEmpty()) dataCiphersFallbackArg = arg
                    "persist-tun", "persist-key" ->
                        notes += "$directive handled natively by OpenVPN3"
                }
                return@forEach
            }
            if (injectFullTunnel && directive == "pull-filter" &&
                line.contains("redirect-gateway", true) && line.contains("ignore", true)
            ) {
                // the profile actively blocks the full-tunnel guarantee — an
                // injected redirect-gateway would never be pulled; drop the filter
                dropped += "pull-filter"
                return@forEach
            }
            kept += raw
        }
        var out = kept.joinToString("\n")
        var modified = false
        // Safe cipher adaptation: if data-ciphers / data-ciphers-fallback was present
        // and no explicit `cipher` directive exists, preserve strong encryption via `cipher`.
        if (!hasExplicitCipher && (dataCiphersArg != null || dataCiphersFallbackArg != null)) {
            val chosen = dataCiphersArg?.let { selectSafeCipher(it) }
                ?: dataCiphersFallbackArg?.let { selectSafeCipher(it) }
            if (chosen != null) {
                out = addDirective(out, "cipher $chosen")
                added += "cipher $chosen"
                notes += "mapped data-ciphers to OpenVPN3-compatible cipher $chosen (NCP preserved)"
                modified = true
            } else {
                notes += "skipped weak/unrecognized data-ciphers value; OpenVPN3 default AEAD NCP applies"
            }
        }
        if (injectFullTunnel) {
            if (!Regex("(?im)^\\s*(redirect-gateway|redirect-private)\\b").containsMatchIn(out)) {
                out = addDirective(out, "redirect-gateway def1")
                added += "redirect-gateway def1"
                modified = true
            }
            if (!Regex("(?im)^\\s*dhcp-option\\s+DNS\\b").containsMatchIn(out)) {
                out = addDirective(out, "dhcp-option DNS $fallbackDns")
                added += "dhcp-option DNS $fallbackDns"
                modified = true
            }
            // nothing injected → the source's own terminator is preserved
            if (!modified && hadTrailingNewline) out += "\n"
        } else if (!modified && hadTrailingNewline) {
            out += "\n"
        }
        return PreprocessResult(out, added, dropped, notes)
    }

    /**
     * Appends a directive after the last line. Directive order is free in an
     * OpenVPN profile — appending after the trailing inline <ca>…</ca> block
     * is valid and cannot corrupt the block.
     */
    private fun addDirective(text: String, directive: String): String =
        text.trimEnd('\n') + "\n" + directive + "\n"
}
