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
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Imports sing-box / Xray-style JSON documents: accepts a full sing-box config
 * (takes its first usable outbound/endpoint), a bare outbound object, or an
 * array of outbounds. Real fields are mapped into the internal [ServerConfig].
 */
object JsonConfigParser {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    fun parse(text: String): List<ServerConfig> {
        val element = runCatching { json.parseToJsonElement(text) }.getOrElse {
            throw ParseException("invalid JSON document: ${it.message}")
        }
        val outbounds = mutableListOf<JsonObject>()
        val endpoints = mutableListOf<JsonObject>()
        fun collect(obj: JsonObject) {
            (obj["outbounds"] as? JsonArray)?.forEach { e -> (e as? JsonObject)?.let { outbounds += it } }
            (obj["endpoints"] as? JsonArray)?.forEach { e -> (e as? JsonObject)?.let { endpoints += it } }
            if (obj["type"] != null && obj["server"] != null && obj["outbounds"] == null) outbounds += obj
        }
        when (element) {
            is JsonObject -> collect(element)
            is JsonArray -> element.forEach { e -> (e as? JsonObject)?.let { outbounds += it } }
            else -> throw ParseException("JSON must be an object or an array of outbounds")
        }
        val parsed = mutableListOf<ServerConfig>()
        outbounds.forEach { o -> runCatching { outboundToConfig(o) }.getOrNull()?.let { parsed += it } }
        endpoints.forEach { o -> runCatching { endpointToConfig(o) }.getOrNull()?.let { parsed += it } }
        if (parsed.isEmpty()) throw ParseException("no importable outbound found in JSON")
        return parsed
    }

    private fun str(o: JsonObject, vararg keys: String): String? {
        keys.forEach { k ->
            val v = o[k] as? JsonPrimitive ?: (o[k] as? JsonObject)?.let { null }
            if (v is JsonPrimitive) return v.content
        }
        return null
    }

    private fun intOrNull(o: JsonObject, key: String): Int? = str(o, key)?.toIntOrNull()

    private fun typeOf(type: String?): ConfigType? = when (type?.lowercase()) {
        "vless" -> ConfigType.VLESS
        "vmess" -> ConfigType.VMESS
        "trojan" -> ConfigType.TROJAN
        "shadowsocks" -> ConfigType.SHADOWSOCKS
        "socks" -> ConfigType.SOCKS
        "http" -> ConfigType.HTTP
        "hysteria2", "hy2" -> ConfigType.HYSTERIA2
        "tuic" -> ConfigType.TUIC
        else -> null
    }

    private fun outboundToConfig(o: JsonObject): ServerConfig? {
        val type = typeOf(str(o, "type")) ?: return null
        val server = str(o, "server") ?: return null
        val port = intOrNull(o, "server_port") ?: return null
        val tag = str(o, "tag").orEmpty()
        val tls = o["tls"] as? JsonObject
        val transport = o["transport"] as? JsonObject
        val stream = streamFrom(tls, transport)
        val proxy: ProxyConfig = when (type) {
            ConfigType.VLESS -> ProxyConfig.Vless(
                uuid = str(o, "uuid") ?: return null,
                flow = str(o, "flow")?.takeIf { it.isNotBlank() },
            )
            ConfigType.VMESS -> ProxyConfig.Vmess(
                uuid = str(o, "uuid") ?: return null,
                alterId = intOrNull(o, "alter_id") ?: 0,
                security = str(o, "security") ?: "auto",
            )
            ConfigType.TROJAN -> ProxyConfig.Trojan(password = str(o, "password") ?: return null)
            ConfigType.SHADOWSOCKS -> ProxyConfig.Shadowsocks(
                method = str(o, "method") ?: return null,
                password = str(o, "password") ?: return null,
                plugin = str(o, "plugin"),
                pluginOpts = str(o, "plugin_opts"),
            )
            ConfigType.SOCKS -> ProxyConfig.Socks(str(o, "username"), str(o, "password"))
            ConfigType.HTTP -> ProxyConfig.Http(str(o, "username"), str(o, "password"))
            ConfigType.HYSTERIA2 -> ProxyConfig.Hysteria2(
                password = str(o, "password") ?: "",
                upMbps = intOrNull(o, "up_mbps"),
                downMbps = intOrNull(o, "down_mbps"),
            )
            ConfigType.TUIC -> ProxyConfig.Tuic(
                uuid = str(o, "uuid") ?: return null,
                password = str(o, "password") ?: "",
                congestionControl = str(o, "congestion_control"),
            )
            else -> return null
        }
        return ServerConfig(type, server, port, proxy, stream, tag = tag)
    }

    private fun endpointToConfig(o: JsonObject): ServerConfig? {
        if (str(o, "type")?.lowercase() != "wireguard") return null
        val peers = (o["peers"] as? JsonArray)?.firstOrNull() as? JsonObject ?: return null
        val host = str(peers, "address") ?: return null
        val port = intOrNull(peers, "port") ?: return null
        val proxy = ProxyConfig.Wireguard(
            privateKey = str(o, "private_key") ?: return null,
            peerPublicKey = str(peers, "public_key") ?: return null,
            peerEndpoint = "$host:$port",
            addresses = (o["address"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content } ?: emptyList(),
            reserved = (peers["reserved"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content?.toIntOrNull() } ?: emptyList(),
            preSharedKey = str(peers, "pre_shared_key"),
            mtu = intOrNull(o, "mtu") ?: 1420,
        )
        return ServerConfig(ConfigType.WIREGUARD, host, port, proxy, StreamSettings(), tag = str(o, "tag").orEmpty())
    }

    private fun streamFrom(tls: JsonObject?, transport: JsonObject?): StreamSettings {
        val s = StreamSettings()
        s.transport = Transport.from(str(transport ?: JsonObject(emptyMap()), "type"))
        if (tls != null) {
            val reality = tls["reality"] as? JsonObject
            s.security = if (reality != null) Security.REALITY else Security.TLS
            s.sni = str(tls, "server_name")
            s.allowInsecure = (tls["insecure"] as? JsonPrimitive)?.content == "true"
            s.fingerprint = ((tls["utls"] as? JsonObject)?.get("fingerprint") as? JsonPrimitive)?.content
            if (reality != null) {
                s.realityPublicKey = str(reality, "public_key")
                s.realityShortId = str(reality, "short_id")
            }
        }
        when (s.transport) {
            Transport.WS -> {
                s.wsPath = str(transport ?: JsonObject(emptyMap()), "path")
                val headers = transport?.get("headers") as? JsonObject
                s.wsHost = headers?.let { str(it, "Host") }
                s.maxEarlyData = intOrNull(transport ?: JsonObject(emptyMap()), "max_early_data") ?: 0
                s.earlyDataHeaderName = str(transport ?: JsonObject(emptyMap()), "early_data_header_name")
            }
            Transport.GRPC -> s.grpcServiceName = str(transport ?: JsonObject(emptyMap()), "service_name")
            Transport.HTTPUPGRADE, Transport.XHTTP -> {
                s.wsPath = str(transport ?: JsonObject(emptyMap()), "path")
                s.wsHost = str(transport ?: JsonObject(emptyMap()), "host")
                if (s.transport == Transport.XHTTP) s.unsupportedTransport = "xhttp"
            }
            Transport.H2 -> {
                s.httpPath = str(transport ?: JsonObject(emptyMap()), "path")
                s.httpHost = (transport?.get("host") as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }
            }
            else -> {}
        }
        return s
    }
}
