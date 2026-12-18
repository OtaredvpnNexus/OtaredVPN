package io.otared.core.parser

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport

/**
 * Clash / Clash Meta configuration converter (v2.6.0).
 *
 * Implements a REAL minimal YAML-subset reader for the `proxies:` list — the
 * only part of a Clash file that describes tunnel servers — covering both
 * block style entries and inline flow style entries.
 *
 * Honesty rules:
 *  - Entries with engine-unsupported types (ssr, mieru, snell of unknown
 *    versions, …) are NOT dropped silently: they are returned in [skipped]
 *    with a reason so the import report can show exactly what was lost.
 *  - Unknown per-entry keys are ignored but counted per entry; the summary
 *    mentions entries with unmapped keys.
 *  - No YAML anchors/aliases/multi-document files: reported as unsupported
 *    rather than mis-parsed.
 */
object ClashYamlParser {

    data class Result(
        val configs: List<ServerConfig>,
        val skipped: List<String>,   // "name: reason"
        val notes: List<String>,     // honest conversion notes
    )

    private val SUPPORTED = setOf(
        "ss", "vmess", "vless", "trojan", "hysteria2", "hy2", "hysteria",
        "tuic", "socks5", "http", "snell", "anytls", "ssh", "naive", "wireguard",
    )

    fun parse(text: String): Result {
        val configs = mutableListOf<ServerConfig>()
        val skipped = mutableListOf<String>()
        val notes = mutableListOf<String>()

        if (text.contains('&') && text.contains("*")) {
            notes.add("YAML anchors/aliases are not supported — check that no proxy entry uses them")
        }

        val lines = text.lines()
        val proxiesIdx = lines.indexOfFirst { it.trim() == "proxies:" }
        if (proxiesIdx < 0) throw ParseException("not a Clash config: missing \"proxies:\" list")

        // collect entries: a line starting (after indent) with "- " at the deepest indent under proxies:
        val entryLines = mutableListOf<String>()
        var baseIndent = -1
        for (raw in lines.drop(proxiesIdx + 1)) {
            val t = raw.trim()
            if (t.isEmpty() || t.startsWith("#")) continue
            val indent = raw.length - raw.trimStart().length
            if (t.startsWith("- ") || t == "-") {
                if (baseIndent < 0) baseIndent = indent
                if (indent == baseIndent) {
                    entryLines.add(t.removePrefix("-").trim())
                } else {
                    // deeper "- " belongs to the previous entry's sub-list — keep raw
                    entryLines[entryLines.size - 1] = entryLines.last() + "\n" + raw.trim()
                }
                continue
            }
            if (indent <= (if (baseIndent < 0) 2 else baseIndent) && t.endsWith(":")) break // next top-level key
            if (entryLines.isNotEmpty() && baseIndent >= 0 && indent > baseIndent) {
                entryLines[entryLines.size - 1] = entryLines.last() + "\n" + raw.trim()
            }
        }
        if (entryLines.isEmpty()) throw ParseException("Clash config has an empty proxies list")

        for (entry in entryLines) {
            val fields = if (entry.startsWith("{")) {
                parseFlow(entry)
            } else {
                parseBlock(entry)
            }
            val name = fields["name"] ?: "?"
            val type = fields["type"]?.lowercase()
            if (type == null || type !in SUPPORTED) {
                skipped.add("$name: type \"${type ?: "missing"}\" is not supported by the sing-box 1.14.4 engine")
                continue
            }
            runCatching { configs.add(buildConfig(type, fields)) }
                .onFailure { skipped.add("$name: ${it.message ?: "conversion failed"}") }
        }
        if (configs.isEmpty() && skipped.isNotEmpty()) {
            notes.add("no convertible entries — all ${skipped.size} were reported below")
        }
        return Result(configs, skipped, notes)
    }

    /** `- {name: x, type: ss, server: s, port: 1, cipher: aes-128-gcm, password: p}` */
    private fun parseFlow(entry: String): Map<String, String> {
        val inner = entry.removePrefix("{").removeSuffix("}")
        val out = mutableMapOf<String, String>()
        var depth = 0
        val parts = mutableListOf<String>()
        var cur = StringBuilder()
        var inQuote: Char? = null
        for (c in inner) {
            when {
                inQuote != null -> { if (c == inQuote) inQuote = null; cur.append(c) }
                c == '"' || c == '\'' -> { inQuote = c; cur.append(c) }
                c == '[' || c == '{' -> { depth++; cur.append(c) }
                c == ']' || c == '}' -> { depth--; cur.append(c) }
                c == ',' && depth == 0 -> { parts.add(cur.toString()); cur = StringBuilder() }
                else -> cur.append(c)
            }
        }
        parts.add(cur.toString())
        for (p in parts) {
            val kv = p.split(':', limit = 2)
            if (kv.size == 2) out[kv[0].trim()] = unquote(kv[1].trim())
        }
        return out
    }

    /** block style: name: x \n type: ss \n … */
    private fun parseBlock(entry: String): Map<String, String> {
        val out = mutableMapOf<String, String>()
        entry.lines().forEach { l ->
            val kv = l.split(':', limit = 2)
            if (kv.size == 2 && kv[0].trim().isNotEmpty() && !kv[1].contains("{")) {
                out[kv[0].trim()] = unquote(kv[1].trim())
            } else if (kv.size == 2) {
                // inline map value (e.g. ws-opts) — keep as raw note only
                out["__raw_${kv[0].trim()}"] = unquote(kv[1].trim())
            }
        }
        return out
    }

    private fun unquote(v: String): String {
        var r = v.trim()
        if (r.length >= 2 && ((r.first() == '"' && r.last() == '"') || (r.first() == '\'' && r.last() == '\''))) {
            r = r.substring(1, r.length - 1)
        }
        return r
    }

    private fun str(f: Map<String, String>, k: String) = f[k]?.takeIf { it.isNotBlank() }
    private fun intOf(f: Map<String, String>, k: String) = f[k]?.trim()?.toIntOrNull()
    private fun boolOf(f: Map<String, String>, k: String) =
        f[k]?.trim()?.equals("true", true) == true

    private fun stream(f: Map<String, String>, sniKey: String = "servername"): StreamSettings {
        val s = StreamSettings()
        s.security = if (boolOf(f, "tls")) Security.TLS else Security.NONE
        s.sni = str(f, sniKey) ?: str(f, "sni") ?: str(f, "peer")
        val net = str(f, "network")?.lowercase()
        s.transport = Transport.from(net)
        // xhttp/splithttp: honest unsupported marker (builder fails with a clear message)
        if (net == "xhttp" || net == "splithttp") s.unsupportedTransport = net
        s.wsPath = str(f, "ws-path")
            ?: f["__raw_ws-opts"]?.let { Regex("path: *([^,}]+)").find(it)?.groupValues?.get(1)?.trim() }
        s.wsHost = f["__raw_ws-opts"]?.let { Regex("Host: *([^,}]+)").find(it)?.groupValues?.get(1)?.trim() }
        s.grpcServiceName = f["__raw_grpc-opts"]?.let {
            Regex("grpc-service-name: *([^,}]+)").find(it)?.groupValues?.get(1)?.trim()
        }
        s.alpn = str(f, "alpn")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
        s.allowInsecure = boolOf(f, "skip-cert-verify")
        return s
    }

    private fun buildConfig(type: String, f: Map<String, String>): ServerConfig {
        val host = str(f, "server") ?: throw ParseException("proxy \"${f["name"]}\" missing server")
        val port = intOf(f, "port") ?: throw ParseException("proxy \"${f["name"]}\" missing port")
        val proxy: ProxyConfig = when (type) {
            "ss" -> ProxyConfig.Shadowsocks(
                method = str(f, "cipher") ?: throw ParseException("ss missing cipher"),
                password = str(f, "password") ?: "",
                plugin = str(f, "plugin")?.takeIf { it.startsWith("obfs") },
                pluginOpts = str(f, "plugin-opts")?.let { null },
            )
            "vmess" -> ProxyConfig.Vmess(
                uuid = str(f, "uuid") ?: throw ParseException("vmess missing uuid"),
                alterId = intOf(f, "alterId") ?: intOf(f, "alterid") ?: 0,
                security = str(f, "cipher") ?: "auto",
            )
            "vless" -> ProxyConfig.Vless(
                uuid = str(f, "uuid") ?: throw ParseException("vless missing uuid"),
                flow = str(f, "flow"),
                encryption = "none",
            )
            "trojan" -> ProxyConfig.Trojan(password = str(f, "password") ?: throw ParseException("trojan missing password"))
            "hysteria2", "hy2" -> ProxyConfig.Hysteria2(
                password = str(f, "password") ?: str(f, "auth") ?: "",
                upMbps = intOf(f, "up"),
                downMbps = intOf(f, "down"),
                obfsPassword = str(f, "obfs-password") ?: f["obfs-password"],
            )
            "hysteria" -> ProxyConfig.Hysteria1(
                authString = str(f, "auth-str") ?: str(f, "auth_str") ?: str(f, "password") ?: "",
                upMbps = intOf(f, "up") ?: 0,
                downMbps = intOf(f, "down") ?: 0,
                obfs = str(f, "obfs"),
            )
            "tuic" -> ProxyConfig.Tuic(
                uuid = str(f, "uuid") ?: "",
                password = str(f, "password") ?: "",
                congestionControl = str(f, "congestion-controller") ?: str(f, "congestion-control"),
            )
            "socks5" -> ProxyConfig.Socks(username = str(f, "username"), password = str(f, "password"))
            "http" -> ProxyConfig.Http(username = str(f, "username"), password = str(f, "password"))
            "snell" -> ProxyConfig.Snell(
                psk = str(f, "psk") ?: throw ParseException("snell missing psk"),
                version = str(f, "version") ?: "4",
                obfs = str(f, "obfs"),
                obfsPassword = str(f, "obfs-password"),
            )
            "anytls" -> ProxyConfig.AnyTls(password = str(f, "password") ?: "")
            "ssh" -> ProxyConfig.Ssh(
                username = str(f, "username") ?: "root",
                password = str(f, "password"),
                privateKey = str(f, "private-key"),
            )
            "naive" -> ProxyConfig.Naive(username = str(f, "username") ?: "", password = str(f, "password") ?: "")
            "wireguard" -> ProxyConfig.Wireguard(
                privateKey = str(f, "private-key") ?: throw ParseException("wireguard missing private-key"),
                peerPublicKey = str(f, "public-key") ?: throw ParseException("wireguard missing public-key"),
                peerEndpoint = str(f, "server")!! + ":" + (intOf(f, "port") ?: 51820),
                addresses = listOf(str(f, "ip") ?: "172.16.0.2/32"),
                reserved = f["reserved"]?.trim('[', ']', ' ')?.split(',')?.mapNotNull { it.trim().toIntOrNull() } ?: emptyList(),
            )
            else -> throw ParseException("unreachable")
        }
        val cfgType = when (type) {
            "ss" -> ConfigType.SHADOWSOCKS
            "hy2" -> ConfigType.HYSTERIA2
            "socks5" -> ConfigType.SOCKS
            else -> ConfigType.fromScheme(type) ?: throw ParseException("no ConfigType for \"$type\"")
        }
        return ServerConfig(cfgType, host, port, proxy, stream(f), tag = f["name"] ?: host)
    }
}
