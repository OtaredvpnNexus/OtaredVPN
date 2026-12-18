package io.otared.core.protocol

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.parser.LinkParser
import io.otared.core.parser.ParseException
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * v128 (MULTI_ENGINE_AUDIT audit — PROTOCOL_CAPABILITY_MATRIX companion): a
 * parse→build ROUNDTRIP matrix over every importable protocol type. Guard
 * against the audit's core failure mode: "do not claim support merely
 * because a config parser accepts it" — each accepted link must also BUILD
 * the correct sing-box outbound.
 *
 * This test documents verified behavior; runtime acceptance inside the
 * vendored libbox (device) remains UNVERIFIED for exotic types — the
 * builder emits standard sing-box outbound JSON only.
 */
class ProtocolMatrixRoundTripTest {

    private val uuid = "11111111-2222-3333-4444-555555555555"
    private val wgPriv = Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
    private val wgPub = Base64.getEncoder().encodeToString(ByteArray(32) { 4 })

    /** representative share link → expected core outbound "type" string */
    private val matrix: Map<String, String> = mapOf(
        "vless://$uuid@srv.example.com:443?type=ws&security=tls&sni=cdn.example.com#v1" to "vless",
        vmessLink() to "vmess",
        "trojan://hunter2@srv.example.com:443?security=tls&sni=srv.example.com#t1" to "trojan",
        ssLink() to "shadowsocks",
        "socks5://u:p@127.0.0.1:1080#s1" to "socks",
        "http://u:p@127.0.0.1:8080#h1" to "http",
        "hysteria2://hunter2@srv.example.com:443?obfs=salamander&obfs-password=xy#hy2" to "hysteria2",
        "hy2://hunter2@srv.example.com:443#alias" to "hysteria2",
        "tuic://$uuid:hunter2@srv.example.com:443?congestion_control=bbr&alpn=h3#tu1" to "tuic",
        "anytls://hunter2@srv.example.com:443#at1" to "anytls",
        "hysteria://srv.example.com:443?auth=xyz&upmbps=100&downmbps=500&alpn=h3#hy1" to "hysteria",
        "wireguard://$wgPriv@edge.example.com:51820?peerPublicKey=$wgPub&address=10.7.0.2/32#wg1" to "wireguard",
        "ssh://root@srv.example.com:22#ssh1" to "ssh",
        // tor:// is a config convenience mapped to a local SOCKS outbound
        "tor://127.0.0.1:9050#tor1" to "socks",
        // (naive:// parses but the builder HONESTLY rejects it — see the
        // core-capability test below; SNELL has no import path at all.)
    )

    private fun vmessLink(): String {
        val obj = "{\"v\":\"2\",\"ps\":\"vm1\",\"add\":\"srv.example.com\",\"port\":\"443\"," +
            "\"id\":\"$uuid\",\"aid\":\"0\",\"net\":\"ws\",\"type\":\"none\"," +
            "\"host\":\"cdn.example.com\",\"path\":\"/w\",\"tls\":\"tls\",\"sni\":\"cdn.example.com\"}"
        return "vmess://" + Base64.getEncoder().encodeToString(obj.toByteArray())
    }

    private fun ssLink(): String {
        val userinfo = Base64.getEncoder().encodeToString("aes-256-gcm:testpass123".toByteArray())
        return "ss://$userinfo@127.0.0.1:8388#ss1"
    }

    /** Core proxy entries: sing-box 1.11+ puts WireGuard under `endpoints`, everything else under `outbounds`. */
    private fun coreTypes(configJson: kotlinx.serialization.json.JsonObject): List<String> {
        val out = configJson["outbounds"]?.jsonArray
            ?.map { it.jsonObject["type"]!!.jsonPrimitive.content } ?: emptyList()
        val end = configJson["endpoints"]?.jsonArray
            ?.map { it.jsonObject["type"]!!.jsonPrimitive.content } ?: emptyList()
        return out + end
    }

    @Test
    fun `every importable protocol link parses AND builds the correct sing-box outbound`() {
        for ((link, expectedOutbound) in matrix) {
            val config = LinkParser.parse(link)
            val json = SingBoxConfigBuilder.build(config, EngineSettings())
            val types = coreTypes(json)
            assertTrue(
                "link=$link — expected outbound type '$expectedOutbound', built: $types",
                expectedOutbound in types,
            )
        }
    }

    @Test
    fun `parsed config types match the matrix (protocol config layer, not an engine per type)`() {
        assertEquals(ConfigType.HYSTERIA2, LinkParser.parse("hy2://hunter2@srv.example.com:443#alias").type)
        assertEquals(ConfigType.TOR, LinkParser.parse("tor://127.0.0.1:9050#tor1").type)
        assertEquals(ConfigType.VLESS, LinkParser.parse(matrix.keys.first()).type)
        assertEquals(ConfigType.SHADOWSOCKS, LinkParser.parse(ssLink()).type)
    }

    @Test
    fun `reality link builds reality tls settings (transport-security config, NOT a separate engine)`() {
        val link = "vless://$uuid@srv.example.com:443?type=tcp&security=reality" +
            "&pbk=$wgPub&sid=abcd&sni=www.example.com#r1"
        val config = LinkParser.parse(link)
        assertEquals(ConfigType.VLESS, config.type) // Reality is a TLS-transport variant of VLESS, not a type
        val json = SingBoxConfigBuilder.build(config, EngineSettings())
        val vless = json["outbounds"]!!.jsonArray
            .map { it.jsonObject }
            .first { it["type"]!!.jsonPrimitive.content == "vless" }
        val tls = vless["tls"]?.jsonObject
        assertTrue("reality settings must be emitted", tls?.get("reality") != null)
        assertEquals(
            wgPub,
            tls!!["reality"]!!.jsonObject["public_key"]!!.jsonPrimitive.content,
        )
        assertEquals("abcd", tls["reality"]!!.jsonObject["short_id"]!!.jsonPrimitive.content)
    }

    @Test
    fun `reality link without pbk is REJECTED (no weakened or silent fallback)`() {
        val link = "vless://$uuid@srv.example.com:443?type=tcp&security=reality&sni=www.example.com#r2"
        val result = runCatching { LinkParser.parse(link) }
        assertTrue("missing pbk must throw", result.exceptionOrNull() is ParseException)
    }

    @Test
    fun `unsupported schemes and snell have NO import path (documented NOT APPLICABLE)`() {
        // SNELL exists in the ConfigType enum but has no share-link scheme and
        // no sing-box core outbound — the import path must not pretend support.
        assertTrue(runCatching { LinkParser.parse("snell://psk@host:1234#x") }.exceptionOrNull() is ParseException)
        assertTrue(runCatching { LinkParser.parse("gopher://host:1#x") }.exceptionOrNull() is ParseException)
    }

    @Test
    fun `naive parses but the builder HONESTLY rejects it against the bundled core`() {
        // PARTIAL status pinned by test: parse accepts naive://, the builder
        // refuses to emit an outbound the vendored sing-box 1.14 core cannot
        // run — no silent fake support, a clear user-facing reason instead.
        val config = LinkParser.parse("naive://u:p@srv.example.com:443#nv1")
        val result = runCatching { SingBoxConfigBuilder.build(config, EngineSettings()) }
        val e = result.exceptionOrNull()
        assertTrue("build must reject naive", e is ParseException)
        assertTrue("rejection must name the core limitation", e!!.message!!.contains("1.14"))
    }
}
