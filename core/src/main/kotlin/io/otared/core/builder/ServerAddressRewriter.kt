package io.otared.core.builder

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject

/**
 * v2.6.3: puts the RESOLVED server IP into the config — the v2.6.2 core log
 * proved the vless outbound dying on "lookup s2t.satar.sbs: deadline exceeded"
 * (direct resolver UDP filtered on Iranian mobile networks). With the IP in
 * place, establishing the proxy needs NO DNS at all; the domain stays in
 * tls.server_name / ws Host (this rewriter ONLY touches the "server" field).
 *
 * When the resolver answers nothing (DNS dead, offline profile), the config
 * is returned unchanged — the engine still tries the domain path.
 */
object ServerAddressRewriter {

    private val STREAM_TYPES = setOf("vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria2", "tuic")

    fun applyResolvedServers(json: JsonObject, resolve: (host: String) -> List<String>?): JsonObject {
        val outbounds = json["outbounds"] ?: return json
        val array = runCatching { outbounds.jsonArray }.getOrNull() ?: return json
        val rewritten = array.map { element ->
            val obj = runCatching { element.jsonObject }.getOrNull() ?: return@map element
            val type = (obj["type"] as? JsonPrimitive)?.content ?: return@map obj
            if (type.lowercase() !in STREAM_TYPES) return@map obj
            val host = (obj["server"] as? JsonPrimitive)?.content ?: return@map obj
            val ip = resolve(host)?.firstOrNull() ?: return@map obj
            JsonObject(obj.toMap() + ("server" to JsonPrimitive(ip)))
        }
        return JsonObject(json.toMap() + ("outbounds" to kotlinx.serialization.json.JsonArray(rewritten)))
    }
}
