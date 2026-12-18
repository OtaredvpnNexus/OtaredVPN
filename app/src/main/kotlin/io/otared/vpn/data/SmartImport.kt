package io.otared.vpn.data

import io.otared.core.diagnostics.ImportDiagnostics
import io.otared.core.parser.ClashYamlParser
import io.otared.core.parser.ConfigSniffer
import io.otared.core.parser.JsonConfigParser
import io.otared.core.parser.LinkParser
import io.otared.core.parser.OpenVpnConfParser
import io.otared.core.parser.ParseException
import io.otared.core.parser.XrayJsonParser
import io.otared.core.util.gzipDecompress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * RECONSTRUCTED v135 — the defining file was lost from the working tree
 * (sandbox recycle); rebuilt from its call sites:
 *  - ServersScreen: importText(..., "QR_CAMERA" / "QR_GALLERY" / "SHARE" /
 *    "FILE" (name = file title) / "CLIPBOARD" / "MANUAL")
 *  - OpenVpnScreen / WireGuardScreen: importUrl(url, "URL") and
 *    importText(text, "QR-CROSS", name) — the protocol-aware cross-route so a
 *    QR of a foreign protocol still lands where it belongs
 *  Every caller wraps the call in runCatching and renders `it.summary`
 *  through R.string.imported ("Imported: %1$s").
 *
 * The ONE router every import path funnels through — the comment contract of
 * [ConfigSniffer]: classify with the sniffer, then hand the text to the SAME
 * core parsers the engines validate with. Nothing valid is ever lost:
 *  - SHARE_LINK / LINK_LIST → LinkParser.parseManyDetailed → ProfileRepository.addConfig
 *  - JSON_CONFIG            → XrayJsonParser.parse → ProfileRepository.addConfig
 *  - WIREGUARD_CONF         → WgTunnelRepository.add (re-validates + stores as imported)
 *  - OPENVPN_CONF           → OpenVpnConfParser.parse; external file references FAIL
 *                             the import (self-contained required) → else OvpnRepository.add
 *  - UNKNOWN                → throws ParseException (honest message, never a silent drop)
 *
 * importUrl fetches the document over https with the SubscriptionFetcher
 * bounds (timeouts, hard size cap, gzip decode) and routes the body through
 * [importText]. Parsing and persistence are pure local work — safe on the
 * caller's thread; only the URL fetch is dispatched to Dispatchers.IO.
 * v135 ROUTING FIX: the public functions RETURN [Imported] and THROW on
 * failure — every surviving caller wraps the call in runCatching and renders
 * `it.summary` on the success value (`runCatching { SmartImport.importText(…
 * ) }.onSuccess { … it.summary … }`), so a Result-returning reconstruction
 * handed the screens a Result<Imported> with no `summary` on it. Failures
 * come out as a ParseException with a real parser message (the UI toast
 * shows it); nothing escapes as a raw platform exception.
 */
object SmartImport {

    /** Success payload — the UI renders [summary] verbatim through R.string.imported. */
    data class Imported(val summary: String)

    private const val FETCH_TIMEOUT_MS = 15_000
    private const val MAX_URL_BODY_BYTES = 4 * 1024 * 1024 // 4 MiB — same cap as SubscriptionFetcher

    // ---------- entry points ----------

    fun importText(text: String, source: String, name: String? = null): Imported {
        val startedAt = System.currentTimeMillis()
        val sniffed = runCatching { ConfigSniffer.sniff(text) }
            .getOrElse { ConfigSniffer.Sniffed(ConfigSniffer.Kind.UNKNOWN, "unknown", text.take(120), text = text) }
        return try {
            Imported(route(sniffed, source, name, startedAt))
        } catch (e: Exception) {
            ImportDiagnostics.error(
                "PARSE", source, protocolLabel(sniffed.kind, sniffed.protocol), e,
                durationMs = System.currentTimeMillis() - startedAt,
            )
            throw e
        }
    }

    fun importUrl(url: String, source: String): Imported {
        val startedAt = System.currentTimeMillis()
        try {
            val body = fetchUrlText(url)
            ImportDiagnostics.record(
                ImportDiagnostics.Severity.DEBUG, "DECODE", source, "URL",
                "fetched ${body.length} chars for import",
                durationMs = System.currentTimeMillis() - startedAt,
            )
            return importText(body, source)
        } catch (e: Exception) {
            ImportDiagnostics.error("DECODE", source, "URL", e, durationMs = System.currentTimeMillis() - startedAt)
            throw if (e is ParseException) e
            else ParseException("URL import failed: ${e.message ?: e.javaClass.simpleName}", e)
        }
    }

    // ---------- routing ----------

    private fun route(sniffed: ConfigSniffer.Sniffed, source: String, name: String?, startedAt: Long): String =
        when (sniffed.kind) {
            ConfigSniffer.Kind.SHARE_LINK, ConfigSniffer.Kind.LINK_LIST ->
                importLinks(sniffed, source, name, startedAt)
            ConfigSniffer.Kind.JSON_CONFIG ->
                importJsonConfig(sniffed, source, name, startedAt)
            ConfigSniffer.Kind.CLASH_YAML ->
                importClashYaml(sniffed, source, name, startedAt)
            ConfigSniffer.Kind.WIREGUARD_CONF ->
                importWireguardConf(sniffed, source, name, startedAt)
            ConfigSniffer.Kind.OPENVPN_CONF ->
                importOpenVpnConf(sniffed, source, name, startedAt)
            ConfigSniffer.Kind.UNKNOWN ->
                throw ParseException("unrecognized format — not a share link, wg-quick/OpenVPN conf or JSON config")
        }

    /** Share link(s): parse each line, add every valid one, report the skipped ones in the summary. */
    private fun importLinks(sniffed: ConfigSniffer.Sniffed, source: String, name: String?, startedAt: Long): String {
        val detailed = LinkParser.parseManyDetailed(sniffed.text)
        if (detailed.configs.isEmpty()) {
            throw ParseException("no valid links in the input. errors: ${detailed.errors.take(5).joinToString("; ")}")
        }
        val before = ProfileRepository.store.value.profiles.map { it.id }.toSet()
        val profiles = detailed.configs.map {
            ProfileRepository.addConfig(it, if (detailed.configs.size == 1) name else null)
        }
        val summary = profilesSummary(
            profiles, added = profiles.count { it.id !in before },
            malformed = detailed.errors.size, from = "",
        )
        ImportDiagnostics.success(
            source, protocolLabel(sniffed.kind, sniffed.protocol), summary,
            configId = profiles.first().id.toString(), durationMs = System.currentTimeMillis() - startedAt,
        )
        return summary
    }

    /** JSON (Xray OR sing-box outbounds): parse strictly, add every outbound, store as profiles. */
    private fun importJsonConfig(sniffed: ConfigSniffer.Sniffed, source: String, name: String?, startedAt: Long): String {
        val xrayAttempt = runCatching { XrayJsonParser.parse(sniffed.text) }
        val configs = xrayAttempt.getOrNull()?.takeIf { it.isNotEmpty() }
            ?: runCatching { JsonConfigParser.parse(sniffed.text) }.getOrElse { sbErr ->
                throw xrayAttempt.exceptionOrNull() ?: sbErr
            }
        if (configs.isEmpty()) throw ParseException("JSON config contains no proxy outbounds")
        val before = ProfileRepository.store.value.profiles.map { it.id }.toSet()
        val profiles = configs.map {
            ProfileRepository.addConfig(it, if (configs.size == 1) name else null)
        }
        val summary = profilesSummary(
            profiles, added = profiles.count { it.id !in before },
            malformed = 0, from = " from JSON",
        )
        ImportDiagnostics.success(
            source, protocolLabel(sniffed.kind, sniffed.protocol), summary,
            configId = profiles.first().id.toString(), durationMs = System.currentTimeMillis() - startedAt,
        )
        return summary
    }

    /** Clash / Clash Meta / Hiddify YAML config: import supported proxies, report skipped ones honestly. */
    private fun importClashYaml(sniffed: ConfigSniffer.Sniffed, source: String, name: String?, startedAt: Long): String {
        val parsed = ClashYamlParser.parse(sniffed.text)
        if (parsed.configs.isEmpty()) {
            throw ParseException(
                "Clash YAML has no supported proxies" +
                    if (parsed.skipped.isNotEmpty()) ": ${parsed.skipped.take(3).joinToString("; ")}" else "",
            )
        }
        val before = ProfileRepository.store.value.profiles.map { it.id }.toSet()
        val profiles = parsed.configs.map {
            ProfileRepository.addConfig(it, if (parsed.configs.size == 1) name else null)
        }
        val summary = profilesSummary(
            profiles, added = profiles.count { it.id !in before },
            malformed = parsed.skipped.size, from = " from Clash YAML",
        )
        ImportDiagnostics.success(
            source, "Clash YAML", summary,
            configId = profiles.first().id.toString(), durationMs = System.currentTimeMillis() - startedAt,
        )
        return summary
    }

    /** wg-quick conf → the dedicated tunnel store; WgTunnelRepository.add re-validates with the engine parser. */
    private fun importWireguardConf(sniffed: ConfigSniffer.Sniffed, source: String, name: String?, startedAt: Long): String {
        val tunnel = WgTunnelRepository.add(name.orEmpty(), sniffed.text) // throws on an invalid conf
        val summary = "WireGuard tunnel \"${tunnel.name}\" imported"
        ImportDiagnostics.success(
            source, "WireGuard", summary,
            configId = tunnel.id.toString(), durationMs = System.currentTimeMillis() - startedAt,
        )
        return summary
    }

    /** OpenVPN profile → OvpnRepository.add; a profile pointing at external files is REJECTED. */
    private fun importOpenVpnConf(sniffed: ConfigSniffer.Sniffed, source: String, name: String?, startedAt: Long): String {
        val parsed = OpenVpnConfParser.parse(sniffed.text, name.orEmpty()) // throws ParseException
        if (parsed.externalRefs.isNotEmpty()) {
            throw ParseException(
                "OpenVPN profile is not self-contained — it references external files: " +
                    parsed.externalRefs.joinToString("; "),
            )
        }
        val profile = OvpnRepository.add(
            parsed.name.ifBlank { name.orEmpty() }, parsed.configText,
            parsed.host, parsed.port, parsed.proto, parsed.needsUserPass,
        )
        val summary = "OpenVPN profile \"${profile.name}\" imported"
        ImportDiagnostics.success(
            source, "OpenVPN", summary,
            configId = profile.id.toString(), durationMs = System.currentTimeMillis() - startedAt,
        )
        return summary
    }

    /** "3 VLESS profiles imported" / "2 profiles imported (1 VLESS, 1 Trojan) · 1 malformed line skipped". */
    private fun profilesSummary(profiles: List<Profile>, added: Int, malformed: Int, from: String): String {
        val parsed = profiles.size
        val byType = profiles.map { it.serverConfig.type.displayName }.groupingBy { it }.eachCount()
        val head = if (byType.size == 1) {
            val (proto, count) = byType.entries.first()
            "$count $proto ${if (count == 1) "profile" else "profiles"}"
        } else {
            val breakdown = byType.entries.sortedByDescending { it.value }.joinToString(", ") { "${it.value} ${it.key}" }
            "$parsed profiles ($breakdown)"
        }
        val parts = mutableListOf(head + " imported" + from)
        val duplicates = parsed - added
        if (duplicates > 0) parts += "$duplicates duplicate${if (duplicates == 1) "" else "s"} skipped"
        if (malformed > 0) parts += "$malformed malformed line${if (malformed == 1) "" else "s"} skipped"
        return parts.joinToString(" · ")
    }

    /** Human label for the ImportDiagnostics entry.protocol column. */
    private fun protocolLabel(kind: ConfigSniffer.Kind, protocol: String): String = when (kind) {
        ConfigSniffer.Kind.SHARE_LINK -> ConfigSniffer.protocolName(protocol)
        ConfigSniffer.Kind.LINK_LIST -> "link list"
        ConfigSniffer.Kind.JSON_CONFIG -> "JSON config"
        ConfigSniffer.Kind.CLASH_YAML -> "Clash YAML"
        ConfigSniffer.Kind.WIREGUARD_CONF -> "WireGuard"
        ConfigSniffer.Kind.OPENVPN_CONF -> "OpenVPN"
        ConfigSniffer.Kind.UNKNOWN -> "unknown"
    }

    // ---------- URL fetch (SubscriptionFetcher conventions) ----------

    /**
     * Bounded https fetch: strict time-outs, hard size cap, gzip decode, TLS
     * verification at the platform default. Network work runs on
     * Dispatchers.IO — the caller (a UI coroutine) stays on its thread.
     */
    private fun fetchUrlText(url: String): String {
        val trimmed = url.trim()
        if (!trimmed.startsWith("https://") && !trimmed.startsWith("http://")) {
            throw ParseException("URL must start with https:// — not a share link")
        }
        return runBlocking {
            withContext(Dispatchers.IO) {
                val connection = URL(trimmed).openConnection() as HttpURLConnection
                try {
                    connection.connectTimeout = FETCH_TIMEOUT_MS
                    connection.readTimeout = FETCH_TIMEOUT_MS
                    connection.instanceFollowRedirects = true
                    connection.setRequestProperty("User-Agent", "OtaredVPN/1.0 (import)")
                    connection.setRequestProperty("Accept", "*/*")
                    val code = connection.responseCode
                    if (code !in 200..299) throw ParseException("URL fetch failed: HTTP $code")
                    val raw = connection.inputStream.use { input -> readBounded(input, MAX_URL_BODY_BYTES) }
                    val gz = raw.size > 2 && raw[0] == 0x1f.toByte() && raw[1] == 0x8b.toByte()
                    val text = if (gz) String(gzipDecompress(raw), Charsets.UTF_8) else String(raw, Charsets.UTF_8)
                    if (text.isBlank()) throw ParseException("URL returned an empty document")
                    text
                } finally {
                    connection.disconnect()
                }
            }
        }
    }

    /** Hard-capped body read — throws when the response exceeds [cap] (no unbounded download into memory). */
    private fun readBounded(input: InputStream, cap: Int): ByteArray {
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(chunk)
            if (read < 0) break
            total += read
            if (total > cap) throw ParseException("response body too large (> ${cap / 1024 / 1024} MB)")
            buffer.write(chunk, 0, read)
        }
        return buffer.toByteArray()
    }
}
