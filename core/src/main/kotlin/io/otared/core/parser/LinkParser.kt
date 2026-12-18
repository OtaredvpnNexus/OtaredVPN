package io.otared.core.parser

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import io.otared.core.util.B64
import io.otared.core.util.hex
import io.otared.core.util.hexToBytes
import io.otared.core.util.safeUrlDecode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Thrown with a precise, user-visible message; callers must never drop configs silently. */
class ParseException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** Parses all supported share-link formats into [ServerConfig]s. */
object LinkParser {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    /** Entry point: parse a single share link of any supported scheme. */
    fun parse(raw: String): ServerConfig {
        try {
            return parseInner(raw)
        } catch (e: ParseException) {
            throw e
        } catch (e: Exception) {
            // invalid input must surface as a clean rejection, never a crash
            throw ParseException("malformed link: ${e.message ?: e.javaClass.simpleName}", e)
        }
    }

    private fun parseInner(raw: String): ServerConfig {
        val link = raw.trim()
        if (link.isEmpty()) throw ParseException("empty link")
        val schemeEnd = link.indexOf("://")
        if (schemeEnd <= 0) throw ParseException("not a share link (missing scheme): ${short(link)}")
        val scheme = link.substring(0, schemeEnd).lowercase()
        val body = link.substring(schemeEnd + 3)
        return when (scheme) {
            ConfigType.VLESS.scheme -> parseUserHostLink(ConfigType.VLESS, body)
            ConfigType.TROJAN.scheme -> parseUserHostLink(ConfigType.TROJAN, body)
            ConfigType.HYSTERIA2.scheme, "hy2" -> parseUserHostLink(ConfigType.HYSTERIA2, body)
            ConfigType.TUIC.scheme -> parseUserHostLink(ConfigType.TUIC, body)
            ConfigType.ANYTLS.scheme -> parseUserHostLink(ConfigType.ANYTLS, body)
            ConfigType.HYSTERIA.scheme -> parseHysteria1(body)
            ConfigType.WIREGUARD.scheme, "wg" -> parseUserHostLink(ConfigType.WIREGUARD, body)
            ConfigType.SOCKS.scheme, "socks5" -> parseUserHostLink(ConfigType.SOCKS, body)
            "socks4" -> parseUserHostLink(ConfigType.SOCKS, body, socksVersion = "4")
            "socks4a" -> parseUserHostLink(ConfigType.SOCKS, body, socksVersion = "4a")
            ConfigType.SSH.scheme -> parseUserHostLink(ConfigType.SSH, body)
            ConfigType.NAIVE.scheme, "naive+https" -> parseUserHostLink(ConfigType.NAIVE, body)
            ConfigType.TOR.scheme -> ServerConfig(
                ConfigType.TOR,
                server = "127.0.0.1",
                port = 9050,
                proxy = ProxyConfig.Socks(socksVersion = "5"),
                stream = StreamSettings(security = Security.NONE),
                tag = "Tor (via Orbot 127.0.0.1:9050)",
            )
            ConfigType.HTTP.scheme -> parseUserHostLink(ConfigType.HTTP, body)
            ConfigType.SHADOWSOCKS.scheme -> parseShadowsocks(body)
            ConfigType.VMESS.scheme -> parseVmess(body)
            else -> throw ParseException("unsupported scheme \"$scheme\"")
        }
    }

    /** Parses a multi-line payload of links (subscription body or clipboard dump). */
    /**
     * v129: lenient multi-line parse that also REPORTS per-line failures.
     * A subscription with 100 links where 30 are malformed used to import 70
     * with the 30 dropped SILENTLY (errors were collected but discarded
     * unless every line failed) — the v129 implementation prompt forbids
     * unreported input loss. parseMany keeps its exact behavior and now
     * delegates here.
     */
    class ParseManyResult(val configs: List<ServerConfig>, val errors: List<String>)

    fun parseManyDetailed(text: String): ParseManyResult {
        val results = mutableListOf<ServerConfig>()
        val errors = mutableListOf<String>()
        text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.forEach { line ->
            try {
                results += parse(line)
            } catch (e: ParseException) {
                errors += e.message ?: line
            }
        }
        return ParseManyResult(results, errors)
    }

    fun parseMany(text: String): List<ServerConfig> {
        val r = parseManyDetailed(text)
        if (r.configs.isEmpty() && r.errors.isNotEmpty()) {
            throw ParseException("no valid configs. errors: ${r.errors.take(5).joinToString("; ")}")
        }
        return r.configs
    }

    // ---------- URL-style links: scheme://user[:pass]@host:port?query#name ----------

    private class ParsedLink(val name: String, val host: String, val port: Int, val user: String?, val pass: String?, val query: Map<String, String>)

    private fun splitLink(body: String, expectQuery: Boolean = true): ParsedLink {
        // fragment
        var rest = body
        var name = ""
        val hashIdx = rest.indexOf('#')
        if (hashIdx >= 0) {
            name = safeUrlDecode(rest.substring(hashIdx + 1)).trim()
            rest = rest.substring(0, hashIdx)
        }
        // query
        var query: Map<String, String> = emptyMap()
        val qIdx = rest.indexOf('?')
        if (qIdx >= 0) {
            query = rest.substring(qIdx + 1).split('&')
                .filter { it.contains('=') }
                .associate { val kv = it.split('=', limit = 2); safeUrlDecode(kv[0]).trim() to safeUrlDecode(kv[1]).trim() }
            rest = rest.substring(0, qIdx)
        }
        // path (dropped for proxies; kept only if no query expected)
        if (expectQuery) {
            val slash = rest.indexOf('/')
            if (slash >= 0) rest = rest.substring(0, slash)
        }
        // userinfo@host:port
        val atIdx = rest.lastIndexOf('@')
        var user: String? = null
        var pass: String? = null
        var hostPart = rest
        if (atIdx >= 0) {
            val userInfo = rest.substring(0, atIdx)
            hostPart = rest.substring(atIdx + 1)
            val colon = userInfo.indexOf(':')
            if (colon >= 0) {
                user = safeUrlDecode(userInfo.substring(0, colon))
                pass = safeUrlDecode(userInfo.substring(colon + 1))
            } else {
                user = safeUrlDecode(userInfo)
            }
        }
        val (host, port) = splitHostPort(hostPart)
        return ParsedLink(name, host, port, user, pass, query)
    }

    private fun splitHostPort(hostPort: String): Pair<String, Int> {
        if (hostPort.isEmpty()) throw ParseException("missing host")
        val host: String
        val portStr: String
        if (hostPort.startsWith("[")) {
            // IPv6 literal [::1]:443
            val close = hostPort.indexOf(']')
            if (close < 0) throw ParseException("malformed IPv6 literal: ${short(hostPort)}")
            host = hostPort.substring(1, close)
            val after = hostPort.substring(close + 1)
            portStr = if (after.startsWith(":")) after.substring(1) else ""
        } else {
            val colon = hostPort.lastIndexOf(':')
            if (colon < 0) throw ParseException("missing port in \"$hostPort\"")
            host = hostPort.substring(0, colon)
            portStr = hostPort.substring(colon + 1)
        }
        val port = portStr.toIntOrNull() ?: throw ParseException("invalid port \"$portStr\"")
        require(port in 1..65535) { "port out of range: $port" }
        if (host.isEmpty()) throw ParseException("missing host")
        return host to port
    }

    private fun q(query: Map<String, String>, key: String): String? =
        query[key]?.takeIf { it.isNotBlank() }
            ?: query.entries.firstOrNull { it.key.equals(key, ignoreCase = true) }?.value?.takeIf { it.isNotBlank() }

    /**
     * v130: hysteria2 mport= ("20000-50000,30000:40000") → sing-box
     * server_ports ["20000:50000", …]. The bundled core supports port
     * hopping; the parameter used to be accepted at import and dropped.
     */
    private fun parsePortRanges(raw: String?): List<String>? {
        if (raw.isNullOrBlank()) return null
        val out = raw.split(',').mapNotNull { seg ->
            val parts = seg.trim().split('-', ':')
            if (parts.size == 2) {
                val a = parts[0].trim().filter { it.isDigit() }
                val b = parts[1].trim().filter { it.isDigit() }
                if (a.isNotEmpty() && b.isNotEmpty()) "$a:$b" else null
            } else {
                null
            }
        }
        return out.ifEmpty { null }
    }

    private fun buildStream(link: ParsedLink, defaultSni: String? = null): StreamSettings {
        val s = StreamSettings()
        s.transport = Transport.from(q(link.query, "type") ?: q(link.query, "net"))
        val securityRaw = q(link.query, "security")
        val headerType = q(link.query, "headerType")
        s.security = when {
            securityRaw.equals("reality", true) -> Security.REALITY
            // v130: a pbk query parameter IS Reality — Reality servers always
            // publish a public key and plain-TLS links never carry one. Links
            // omitting security= (or mislabeling it security=tls) used to be
            // classified TLS, silently dropping pbk/sid: the builder then
            // dialed a PLAIN TLS handshake that a Reality server always
            // rejects, with no diagnostic.
            link.query.containsKey("pbk") -> Security.REALITY
            securityRaw.equals("tls", true) -> Security.TLS
            else -> Security.NONE
        }
        s.sni = q(link.query, "sni") ?: q(link.query, "peer") ?: defaultSni
        s.fingerprint = q(link.query, "fp")
        q(link.query, "alpn")?.let { s.alpn = it.split(',').map { a -> a.trim() }.filter { a -> a.isNotEmpty() } }
        s.allowInsecure = q(link.query, "allowInsecure")?.equals("1", true) == true
            || q(link.query, "insecure")?.equals("1", true) == true
            || q(link.query, "allow_insecure")?.equals("1", true) == true
        // Otared Multi-Engine share-link parameters (FmtBase.kt parity)
        s.cipherSuites = q(link.query, "cs")
        s.curvePreferences = q(link.query, "cp")
        s.enableSessionResumption = q(link.query, "esr") == "1"
        s.echConfigList = q(link.query, "ech")
        s.verifyPeerCertByName = q(link.query, "vcn")
        s.pinnedPeerCertSha256 = q(link.query, "pcs")
        s.tcpUserTimeout = q(link.query, "tut")?.toIntOrNull()?.takeIf { it > 0 }
        when (s.transport) {
            Transport.WS -> {
                s.wsPath = q(link.query, "path") ?: "/"
                s.wsHost = q(link.query, "host")
                q(link.query, "ed")?.toIntOrNull()?.let { s.maxEarlyData = it }
                s.earlyDataHeaderName = q(link.query, "eh")
                // Otared Multi-Engine TlsSettingsCheck.fixImportedAlpn: prevent Cloudflare h2 upgrade breaking WS
                io.otared.core.engine.TlsSettingsValidator.normalizeUpgradeAlpn(s)?.let { s.alpn = it }
            }
            Transport.HTTPUPGRADE, Transport.XHTTP -> {
                s.wsPath = q(link.query, "path") ?: "/"
                s.wsHost = q(link.query, "host")
                if (s.transport == Transport.XHTTP) {
                    s.xhttpMode = q(link.query, "mode")
                } else {
                    io.otared.core.engine.TlsSettingsValidator.normalizeUpgradeAlpn(s)?.let { s.alpn = it }
                }
            }
            Transport.GRPC -> {
                s.grpcServiceName = q(link.query, "serviceName") ?: q(link.query, "path")
                s.grpcAuthority = q(link.query, "authority")
                s.grpcMultiMode = q(link.query, "mode").equals("multi", true)
            }
            Transport.H2, Transport.TCP -> {
                if (headerType == "http") {
                    s.httpHost = q(link.query, "host")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
                    s.httpPath = q(link.query, "path") ?: "/"
                }
            }
        }
        // multiplex (where the core supports it: vless/vmess outbounds)
        q(link.query, "mux")?.let {
            s.muxEnabled = it.equals("1", true) || it.equals("true", true)
        }
        q(link.query, "muxprotocol")?.let { s.muxProtocol = it }
        // xhttp is NOT implemented by the sing-box 1.14 core (supported by the Xray engine)
        if (s.transport == Transport.XHTTP) s.unsupportedTransport = "xhttp"
        if (s.security == Security.REALITY) {
            s.realityPublicKey = q(link.query, "pbk")
            s.realityShortId = q(link.query, "sid")
            s.spiderX = q(link.query, "spx")
            s.mldsa65Verify = q(link.query, "pqv")
            if (s.realityPublicKey.isNullOrBlank()) throw ParseException("Reality link missing public key (pbk)")
        }
        return s
    }

    /** hysteria:// (v1, QUIC-native): host:port?auth=..&upmbps=..&downmbps=..&obfsParam=..&alpn=h3 */
    private fun parseHysteria1(body: String): ServerConfig {
        val link = splitLink(body)
        val auth = q(link.query, "auth") ?: q(link.query, "password")
            ?: throw ParseException("hysteria link missing auth")
        val stream = StreamSettings().apply {
            security = Security.NONE
            q(link.query, "alpn")?.let { alpn = it.split(',').map { a -> a.trim() }.filter { a -> a.isNotEmpty() } }
            allowInsecure = q(link.query, "insecure")?.equals("1", true) == true
        }
        return ServerConfig(
            ConfigType.HYSTERIA,
            link.host,
            link.port,
            ProxyConfig.Hysteria1(
                authString = auth,
                upMbps = q(link.query, "upmbps")?.toIntOrNull() ?: 0,
                downMbps = q(link.query, "downmbps")?.toIntOrNull() ?: 0,
                obfs = q(link.query, "obfsParam"),
            ),
            stream,
            tag = link.name,
        )
    }

    private fun parseUserHostLink(type: ConfigType, body: String, socksVersion: String = "5"): ServerConfig {
        val link = splitLink(body)
        val proxy = when (type) {
            ConfigType.VLESS -> {
                val enc = q(link.query, "encryption")
                // v130: honest import-time rejection — the bundled sing-box
                // core only implements vless encryption "none"; anything else
                // used to build a broken outbound silently dialed as none.
                if (enc != null && !enc.equals("none", true)) {
                    throw ParseException(
                        "vless encryption '$enc' is not supported by the bundled sing-box core (only none)"
                    )
                }
                ProxyConfig.Vless(
                    uuid = link.user ?: throw ParseException("vless link missing UUID"),
                    flow = q(link.query, "flow"),
                    encryption = enc,
                )
            }
            ConfigType.TROJAN -> ProxyConfig.Trojan(
                password = link.user ?: link.pass ?: throw ParseException("trojan link missing password"),
            )
            ConfigType.HYSTERIA2 -> {
                val obfs = q(link.query, "obfs")
                val obfsPassword = q(link.query, "obfs-password")
                ProxyConfig.Hysteria2(
                    password = link.user ?: throw ParseException("hysteria2 link missing password"),
                    // v130: upmbps=/downmbps= are valid URI aliases of up=/down=
                    upMbps = (q(link.query, "up") ?: q(link.query, "upmbps"))?.filter { it.isDigit() }?.toIntOrNull(),
                    downMbps = (q(link.query, "down") ?: q(link.query, "downmbps"))?.filter { it.isDigit() }?.toIntOrNull(),
                    // v130: obfs-password with the type omitted implies salamander
                    // (the only obfs hy2 servers ship); it used to be accepted and
                    // silently dropped unless obfs=salamander was ALSO present.
                    // An explicit obfs=none suppresses obfuscation.
                    obfsSalamander = obfsPassword?.takeIf { !obfs.equals("none", true) },
                    obfsPassword = obfsPassword,
                    serverPorts = parsePortRanges(q(link.query, "mport")),
                    hopIntervalSeconds = (q(link.query, "hopInterval") ?: q(link.query, "hop_interval"))
                        ?.filter { it.isDigit() }?.toIntOrNull(),
                )
            }
            ConfigType.TUIC -> ProxyConfig.Tuic(
                uuid = link.user ?: throw ParseException("tuic link missing UUID"),
                password = link.pass ?: "",
                congestionControl = q(link.query, "congestion_control") ?: q(link.query, "congestionControl"),
                // v130: the model field existed and the builder emitted it, but
                // no parser ever FILLED it — udp_relay_mode from the link vanished.
                udpRelayMode = q(link.query, "udp_relay_mode") ?: q(link.query, "udpRelayMode"),
            )
            ConfigType.WIREGUARD -> {
                val pk = q(link.query, "privateKey") ?: link.user ?: throw ParseException("wireguard link missing private key")
                val rawReserved = q(link.query, "reserved")
                val parsedReserved = when {
                    rawReserved.isNullOrBlank() -> emptyList()
                    rawReserved.contains(',') -> rawReserved.trim('[', ']', ' ')
                        .split(',').mapNotNull { it.trim().toIntOrNull() }
                    else -> WireguardConfParser.reservedFromBase64(rawReserved)
                        ?: rawReserved.toIntOrNull()?.let { listOf(it) } ?: emptyList()
                }
                ProxyConfig.Wireguard(
                    privateKey = pk,
                    peerPublicKey = q(link.query, "peerPublicKey") ?: q(link.query, "publicKey")
                        ?: throw ParseException("wireguard link missing peer public key"),
                    peerEndpoint = q(link.query, "peerEndpoint")
                        ?: if (link.host.contains(':')) "[${link.host}]:${link.port}" else "${link.host}:${link.port}",
                    addresses = q(link.query, "address")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList(),
                    reserved = parsedReserved,
                    preSharedKey = q(link.query, "preSharedKey") ?: q(link.query, "psk"),
                    mtu = q(link.query, "mtu")?.toIntOrNull() ?: 1420,
                    allowedIps = q(link.query, "allowedIps")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList(),
                    persistentKeepalive = (q(link.query, "persistentKeepalive") ?: q(link.query, "keepalive"))?.toIntOrNull() ?: 0,
                    dnsServers = q(link.query, "dns")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList(),
                )
            }
            ConfigType.ANYTLS -> ProxyConfig.AnyTls(
                password = link.user ?: link.pass ?: throw ParseException("anytls link missing password"),
            )
            ConfigType.SOCKS -> ProxyConfig.Socks(
                username = link.user,
                password = link.pass,
                socksVersion = socksVersion,
            )
            ConfigType.SSH -> ProxyConfig.Ssh(
                username = link.user ?: throw ParseException("ssh link missing user"),
                password = link.pass ?: q(link.query, "password"),
                privateKey = q(link.query, "privateKey"),
            )
            ConfigType.NAIVE -> ProxyConfig.Naive(
                username = link.user ?: throw ParseException("naive link missing user"),
                password = link.pass ?: throw ParseException("naive link missing password"),
            )
            ConfigType.HTTP -> ProxyConfig.Http(username = link.user, password = link.pass)
            else -> throw ParseException("unexpected scheme for ${type.displayName}")
        }
        val stream = if (type in listOf(ConfigType.VLESS, ConfigType.TROJAN, ConfigType.VMESS)) {
            buildStream(link, defaultSni = if (type == ConfigType.TROJAN) q(link.query, "sni") else null)
        } else {
            // hysteria2 / tuic: TLS-only protocols; keep security field meaningful
            val s = StreamSettings()
            s.security = Security.TLS
            s.sni = q(link.query, "sni") ?: q(link.query, "peer")
            s.allowInsecure = q(link.query, "insecure")?.equals("1", true) == true || q(link.query, "skipVerify")?.equals("1", true) == true
            q(link.query, "alpn")?.let { s.alpn = it.split(',').map { a -> a.trim() }.filter { a -> a.isNotEmpty() } }
            s.pinnedPeerCertSha256 = q(link.query, "pinSHA256") ?: q(link.query, "pcs")
            s.fingerprint = q(link.query, "fp")
            s
        }
        return ServerConfig(type, link.host, link.port, proxy, stream, tag = link.name)
    }

    // ---------- shadowsocks ----------

    private fun parseShadowsocks(body: String): ServerConfig {
        val name: String
        val rest: String
        val hashIdx = body.indexOf('#')
        if (hashIdx >= 0) {
            name = safeUrlDecode(body.substring(hashIdx + 1)).trim()
            rest = body.substring(0, hashIdx)
        } else {
            name = ""
            rest = body
        }
        // strip query (?plugin=...) — base64 alphabet never contains '?'
        var pluginRaw: String? = null
        var main = rest
        val qIdx = main.indexOf('?')
        if (qIdx >= 0) {
            val query = main.substring(qIdx + 1)
            main = main.substring(0, qIdx)
            query.split('&').forEach { kv ->
                val i = kv.indexOf('=')
                if (i > 0 && safeUrlDecode(kv.substring(0, i)).trim() == "plugin") {
                    pluginRaw = safeUrlDecode(kv.substring(i + 1))
                }
            }
        }

        // Legacy whole-URI base64: ss://BASE64(method:password@host:port)
        if (!main.contains('@')) {
            val decoded = B64.decode(main)
                ?: throw ParseException("ss link: missing '@' and not decodable base64")
            val at = decoded.lastIndexOf('@')
            if (at <= 0) throw ParseException("ss link: decoded legacy payload has no user@host")
            return parse("ss://" + decoded.substring(0, at) + "@" + decoded.substring(at + 1) + "#" + name)
        }

        // SIP002: ss://(base64|plain method:password)@host:port[/path]
        val atIdx = main.lastIndexOf('@')
        val userInfo = main.substring(0, atIdx)
        val hostPart = main.substring(atIdx + 1).substringBefore('/')
        val (host, port) = splitHostPort(hostPart)

        var method: String
        var password: String
        val colon = userInfo.indexOf(':')
        if (colon > 0) {
            // plain method:password (SIP002 allows plain method for most ciphers)
            method = safeUrlDecode(userInfo.substring(0, colon))
            password = safeUrlDecode(userInfo.substring(colon + 1))
            if (!ShadowsocksCiphers.isValidMethod(method)) {
                // maybe base64
                val decoded = B64.decode(userInfo)
                val decColon = decoded?.indexOf(':') ?: -1
                if (decoded != null && decColon > 0) {
                    method = decoded.substring(0, decColon)
                    password = decoded.substring(decColon + 1)
                }
            }
        } else {
            val decoded = B64.decode(userInfo)
                ?: throw ParseException("ss link: cannot decode method:password (invalid base64)")
            val decColon = decoded.indexOf(':')
            if (decColon <= 0) throw ParseException("ss link: decoded payload has no method:password separator")
            method = decoded.substring(0, decColon)
            password = decoded.substring(decColon + 1)
        }
        method = method.trim()
        if (!ShadowsocksCiphers.isValidMethod(method)) {
            throw ParseException("unsupported Shadowsocks cipher \"$method\"")
        }
        // "obfs-local;obfs=http;obfs-host=x" → plugin="obfs-local", pluginOpts="obfs=http;obfs-host=x"
        var pluginName: String? = null
        var pluginOpts: String? = null
        pluginRaw?.takeIf { it.isNotBlank() }?.let { raw ->
            val parts = raw.split(';')
            pluginName = parts.first().trim()
            pluginOpts = parts.drop(1).filter { it.isNotBlank() }.joinToString(";")
        }
        val proxy = ProxyConfig.Shadowsocks(method, password, pluginName, pluginOpts)
        return ServerConfig(ConfigType.SHADOWSOCKS, host, port, proxy, StreamSettings(), tag = name)
    }

    // ---------- vmess ----------

    private fun parseVmess(body: String): ServerConfig {
        val decoded = B64.decodeFlexible(body)
        if (decoded != null && decoded.trimStart().startsWith("{")) {
            return parseVmessJson(decoded)
        }
        // Standard AEAD / Happ / V2Box / Shadowrocket URL-style: vmess://uuid@host:port?encryption=auto&type=ws...
        if (body.contains('@')) {
            val link = splitLink(body)
            val uuid = link.user?.takeIf { it.isNotBlank() } ?: throw ParseException("vmess link missing UUID")
            val cipher = q(link.query, "encryption") ?: q(link.query, "scy") ?: "auto"
            val alterId = (q(link.query, "alterId") ?: q(link.query, "aid"))?.toIntOrNull() ?: 0
            val vmessProxy = ProxyConfig.Vmess(uuid = uuid, alterId = alterId, security = cipher)
            val stream = buildStream(link)
            return ServerConfig(ConfigType.VMESS, link.host, link.port, vmessProxy, stream, tag = link.name)
        }
        throw ParseException("vmess link: neither base64 JSON nor URL format")
    }

    private fun parseVmessJson(decoded: String): ServerConfig {
        val obj = try {
            json.parseToJsonElement(decoded).jsonObject()
        } catch (e: Exception) {
            throw ParseException("vmess base64 payload is not valid JSON", e)
        }
        val add = obj.str("add")
        val portStr = obj.str("port")
        val id = obj.str("id")
        if (add.isNullOrBlank() || id.isNullOrBlank()) {
            throw ParseException("vmess JSON missing add/id")
        }
        val portInt = portStr?.toIntOrNull()
        val (host, port) = if (portInt != null) add to portInt else splitHostPort("$add:$portStr")
        val ps = obj.str("ps") ?: ""
        val proxy = ProxyConfig.Vmess(
            uuid = id,
            alterId = obj.str("aid")?.toIntOrNull() ?: obj.str("alterId")?.toIntOrNull() ?: 0,
            security = obj.str("scy")?.takeIf { it.isNotBlank() } ?: "auto",
        )
        val s = StreamSettings()
        s.transport = Transport.from(obj.str("net"))
        val tlsRaw = obj.str("tls")
        s.security = when {
            tlsRaw.equals("reality", true) -> Security.REALITY
            tlsRaw.equals("tls", true) -> Security.TLS
            else -> Security.NONE
        }
        s.sni = obj.str("sni") ?: obj.str("peer") ?: obj.str("host")
        s.fingerprint = obj.str("fp")
        obj.str("alpn")?.let { s.alpn = it.split(',').map { a -> a.trim() }.filter { a -> a.isNotEmpty() } }
        when (s.transport) {
            Transport.WS -> {
                s.wsPath = obj.str("path") ?: "/"
                s.wsHost = obj.str("host")
                obj.str("ed")?.toIntOrNull()?.let { s.maxEarlyData = it }
                s.earlyDataHeaderName = obj.str("eh")
            }
            Transport.GRPC -> s.grpcServiceName = obj.str("path") ?: obj.str("serviceName")
            Transport.HTTPUPGRADE, Transport.XHTTP -> {
                s.wsPath = obj.str("path") ?: "/"
                s.wsHost = obj.str("host")
                if (s.transport == Transport.XHTTP) s.unsupportedTransport = "xhttp"
            }
            Transport.H2, Transport.TCP -> {
                if (obj.str("type") == "http") {
                    s.httpHost = obj.str("host")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
                    s.httpPath = obj.str("path") ?: "/"
                }
            }
        }
        if (s.security == Security.REALITY) {
            s.realityPublicKey = obj.str("pbk")
            s.realityShortId = obj.str("sid")
        }
        if (obj.str("allowInsecure") == "1" || obj.str("insecure") == "1") s.allowInsecure = true
        return ServerConfig(ConfigType.VMESS, host, port, proxy, s, tag = ps)
    }

    // ---------- helpers ----------

    private fun short(s: String) = if (s.length > 64) s.take(61) + "..." else s

    private fun kotlinx.serialization.json.JsonElement.jsonObject(): JsonObject =
        this as? JsonObject ?: throw ParseException("expected JSON object")

    private fun JsonObject.str(key: String): String? =
        (this[key] as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString || it.content.isNotBlank() }?.content

    /** Decodes a raw UUID for display. Reserved for future validation. */
    @Suppress("unused")
    private fun isProbablyUuid(s: String) = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").matches(s)

    /** Used when parsing WireGuard peer public keys from base64. */
    @Suppress("unused")
    private fun b64KeyToHex(key: String): String = try {
        val bytes = java.util.Base64.getDecoder().decode(key)
        bytes.hex()
    } catch (_: Exception) {
        // maybe already hex
        key.hexToBytes().hex()
    }
}

/** Ciphers known to sing-box's shadowsocks implementation. */
object ShadowsocksCiphers {
    private val known = setOf(
        "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "rc4-md5", "chacha20-ietf", "xchacha20",
        "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        "none",
    )
    fun isValidMethod(method: String) = method.lowercase() in known
}
