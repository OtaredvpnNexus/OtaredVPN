package io.otared.core.parser

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Imports v2rayN / Xray-core JSON documents: extracts the importable proxy
 * outbounds (vless/vmess/trojan/shadowsocks/socks/http) from a full client
 * config (outbounds[]), a bare outbound object, or an array of outbounds.
 * settings.vnext[0]/servers[0] and streamSettings are mapped into the
 * internal [ServerConfig]/[StreamSettings] model with the same field
 * conventions [LinkParser] uses for share links.
 *
 * Outbounds with non-proxy protocols (freedom, blackhole, dns, …) are
 * skipped, never reported as an error; a valid document with NO importable
 * outbound yields an empty list. Malformed JSON, or an importable outbound
 * that cannot be parsed, throws [ParseException] — nothing is dropped
 * silently (the same contract as [LinkParser]).
 */
object XrayJsonParser {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    fun parse(text: String): List<ServerConfig> {
        val element = runCatching { json.parseToJsonElement(text) }.getOrElse {
            throw ParseException("invalid JSON document: ${it.message}")
        }
        val outbounds = mutableListOf<JsonObject>()
        fun collect(obj: JsonObject) {
            (obj["outbounds"] as? JsonArray)?.forEach { e -> (e as? JsonObject)?.let { outbounds += it } }
            // a bare outbound object ({"protocol": …}) is accepted as a one-element document
            if (obj["protocol"] != null && obj["outbounds"] == null) outbounds += obj
        }
        when (element) {
            is JsonObject -> collect(element)
            is JsonArray -> element.forEach { e -> (e as? JsonObject)?.let { outbounds += it } }
            else -> throw ParseException("JSON must be an object or an array of outbounds")
        }
        val parsed = mutableListOf<ServerConfig>()
        outbounds.forEach { o ->
            val type = typeOf(str(o, "protocol")) ?: return@forEach
            parsed += outboundToConfig(o, type)
        }
        return parsed
    }

    // ---------- outbound → ServerConfig ----------

    private fun outboundToConfig(o: JsonObject, type: ConfigType): ServerConfig {
        val tag = str(o, "tag").orEmpty()
        fun fail(why: String): Nothing =
            throw ParseException("outbound \"${tag.ifBlank { type.displayName }}\": $why")
        val settings = o["settings"] as? JsonObject ?: fail("missing settings object")
        val endpoint = when (type) {
            ConfigType.VLESS, ConfigType.VMESS ->
                (settings["vnext"] as? JsonArray)?.firstOrNull() as? JsonObject
                    ?: fail("settings.vnext has no server entry")
            else ->
                (settings["servers"] as? JsonArray)?.firstOrNull() as? JsonObject
                    ?: fail("settings.servers has no server entry")
        }
        val server = str(endpoint, "address") ?: fail("missing server address")
        val port = intOrNull(endpoint, "port") ?: fail("missing server port")
        if (port !in 1..65535) fail("server port out of range: $port")
        val proxy: ProxyConfig = when (type) {
            ConfigType.VLESS -> {
                val user = firstUser(endpoint) ?: fail("users has no user entry")
                ProxyConfig.Vless(
                    uuid = str(user, "id") ?: fail("vless user has no id (UUID)"),
                    flow = str(user, "flow")?.takeIf { it.isNotBlank() },
                    encryption = str(user, "encryption")?.takeIf { it.isNotBlank() },
                )
            }
            ConfigType.VMESS -> {
                val user = firstUser(endpoint) ?: fail("users has no user entry")
                ProxyConfig.Vmess(
                    uuid = str(user, "id") ?: fail("vmess user has no id (UUID)"),
                    alterId = intOrNull(user, "alterId") ?: 0,
                    security = str(user, "security")?.takeIf { it.isNotBlank() } ?: "auto",
                )
            }
            ConfigType.TROJAN -> ProxyConfig.Trojan(
                password = str(endpoint, "password") ?: fail("trojan server has no password"),
            )
            ConfigType.SHADOWSOCKS -> ProxyConfig.Shadowsocks(
                method = str(endpoint, "method") ?: fail("shadowsocks server has no method"),
                password = str(endpoint, "password") ?: fail("shadowsocks server has no password"),
            )
            ConfigType.SOCKS -> {
                val user = firstUser(endpoint)
                ProxyConfig.Socks(
                    username = user?.let { str(it, "user") },
                    password = user?.let { str(it, "pass") },
                )
            }
            ConfigType.HTTP -> {
                val user = firstUser(endpoint)
                ProxyConfig.Http(
                    username = user?.let { str(it, "user") },
                    password = user?.let { str(it, "pass") },
                )
            }
            else -> fail("${type.displayName} outbound is not importable from an Xray JSON document")
        }
        return ServerConfig(type, server, port, proxy, streamFrom(o), tag = tag)
    }

    /** users[0] of a vnext/servers endpoint entry (vless/vmess/socks/http carry users). */
    private fun firstUser(endpoint: JsonObject): JsonObject? =
        (endpoint["users"] as? JsonArray)?.firstOrNull() as? JsonObject

    private fun typeOf(protocol: String?): ConfigType? = when (protocol?.lowercase()) {
        "vless" -> ConfigType.VLESS
        "vmess" -> ConfigType.VMESS
        "trojan" -> ConfigType.TROJAN
        "shadowsocks", "shadowsocks2022" -> ConfigType.SHADOWSOCKS
        "socks" -> ConfigType.SOCKS
        "http" -> ConfigType.HTTP
        else -> null
    }

    // ---------- streamSettings → StreamSettings ----------

    private fun streamFrom(o: JsonObject): StreamSettings {
        val s = StreamSettings()
        val ss = o["streamSettings"] as? JsonObject ?: return s
        s.transport = Transport.from(str(ss, "network"))
        val securityRaw = str(ss, "security")
        s.security = when {
            securityRaw.equals("reality", true) -> Security.REALITY
            securityRaw.equals("tls", true) || securityRaw.equals("xtls", true) -> Security.TLS
            else -> Security.NONE
        }
        val tls = ss["tlsSettings"] as? JsonObject
        val reality = ss["realitySettings"] as? JsonObject
        if (reality != null) {
            // a realitySettings block IS Reality — the same rule LinkParser
            // applies to a pbk query parameter
            s.security = Security.REALITY
            s.sni = str(reality, "serverName")
            s.fingerprint = str(reality, "fingerprint")
            s.realityPublicKey = str(reality, "publicKey")
            s.realityShortId = str(reality, "shortId")
        } else if (tls != null && s.security != Security.NONE) {
            s.sni = str(tls, "serverName")
            s.fingerprint = str(tls, "fingerprint")
            s.alpn = stringList(tls, "alpn")
            s.allowInsecure = bool(tls, "allowInsecure") == true
        }
        when (s.transport) {
            Transport.WS -> {
                val ws = ss["wsSettings"] as? JsonObject
                if (ws != null) {
                    s.wsPath = str(ws, "path")
                    s.wsHost = (ws["headers"] as? JsonObject)?.let { firstString(it["Host"]) }
                    s.maxEarlyData = intOrNull(ws, "maxEarlyData") ?: 0
                    s.earlyDataHeaderName = str(ws, "earlyDataHeaderName")
                }
            }
            Transport.GRPC -> {
                s.grpcServiceName = (ss["grpcSettings"] as? JsonObject)?.let { str(it, "serviceName") }
            }
            Transport.HTTPUPGRADE -> {
                val hu = ss["httpupgradeSettings"] as? JsonObject
                if (hu != null) {
                    s.wsPath = str(hu, "path")
                    s.wsHost = firstString(hu["host"])
                }
            }
            Transport.H2 -> {
                val h2 = ss["httpSettings"] as? JsonObject
                if (h2 != null) {
                    s.httpPath = str(h2, "path")
                    s.httpHost = stringList(h2, "host")
                }
            }
            Transport.XHTTP -> {
                val xh = ss["xhttpSettings"] as? JsonObject ?: ss["splithttpSettings"] as? JsonObject
                if (xh != null) {
                    s.wsPath = str(xh, "path")
                    s.wsHost = firstString(xh["host"])
                }
                // xhttp is NOT implemented by the sing-box 1.14 core — mark it so
                // the builder fails with a specific, honest message (same as LinkParser)
                s.unsupportedTransport = "xhttp"
            }
            Transport.TCP -> {
                // http obfuscation: tcpSettings.header.type == "http" carries the
                // request path + Host list (same mapping as a headerType=http link)
                val header = (ss["tcpSettings"] as? JsonObject)?.get("header") as? JsonObject
                if (header != null && str(header, "type") == "http") {
                    val request = header["request"] as? JsonObject
                    s.httpHost = request?.get("headers")
                        ?.let { h -> (h as? JsonObject)?.let { ho -> stringList(ho, "Host") } }
                    s.httpPath = firstString(request?.get("path"))
                }
            }
        }
        // mux at the OUTBOUND level (v2rayN export): {"enabled": true, …}
        (o["mux"] as? JsonObject)?.let { mux ->
            s.muxEnabled = bool(mux, "enabled") == true
        }
        return s
    }

    // ---------- helpers ----------

    private fun str(o: JsonObject, vararg keys: String): String? {
        keys.forEach { k ->
            val v = o[k]
            if (v is JsonPrimitive && v !is JsonNull) return v.content
        }
        return null
    }

    private fun intOrNull(o: JsonObject, key: String): Int? = str(o, key)?.trim()?.toIntOrNull()

    private fun bool(o: JsonObject, key: String): Boolean? = when (str(o, key)?.lowercase()) {
        "true" -> true
        "false" -> false
        else -> null
    }

    /** First string of a JSON string value or string-array (host/path fields accept both). */
    private fun firstString(v: JsonElement?): String? = when (v) {
        is JsonArray -> v.mapNotNull { e -> (e as? JsonPrimitive)?.takeIf { p -> p !is JsonNull }?.content }.firstOrNull()
        is JsonPrimitive -> if (v is JsonNull) null else v.content
        else -> null
    }

    /** String list from a JSON array or a comma-separated string (alpn / host fields). */
    private fun stringList(o: JsonObject, key: String): List<String>? {
        val v = o[key] ?: return null
        val raw = when (v) {
            is JsonArray -> v.mapNotNull { e -> (e as? JsonPrimitive)?.takeIf { p -> p !is JsonNull }?.content }
            is JsonPrimitive -> if (v is JsonNull) return null else v.content.split(',')
            else -> return null
        }
        return raw.map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { null }
    }
}
