package io.otared.core.protocol

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.parser.LinkParser
import io.otared.core.parser.ParseException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v130 (Otared Core continuation — parameter-mapping roundtrip): the v128 matrix
 * proved protocol TYPES parse AND build; this test proves the PARAMETERS of
 * Reality / Hysteria2 / TUIC survive parse → model → built outbound JSON.
 * Each case pins a defect found in the v130 trace:
 *  - D1  a `pbk`-bearing link without security=reality was classified TLS,
 *        silently dropping pbk/sid → plain-TLS handshake a Reality server
 *        always rejects (accepted-but-mismapped).
 *  - D2  hy2 obfs-password without obfs=salamander was accepted and dropped.
 *  - D3  hy2 upmbps=/downmbps= aliases were unparsed.
 *  - D4  tuic udp_relay_mode had a model field + builder emission but no parser.
 *  - D5  hy2 mport (port hopping, supported by the bundled core) was dropped.
 *  - D7  vless encryption!=none built a broken outbound instead of failing honestly.
 */
class RealityHy2TuicParameterMappingTest {

    private val uuid = "11111111-2222-3333-4444-555555555555"

    /** parse → build → the outbound JSON of the given core type. */
    private fun outbound(link: String, type: String): JsonObject {
        val json = SingBoxConfigBuilder.build(LinkParser.parse(link), EngineSettings())
        return json["outbounds"]!!.jsonArray.map { it.jsonObject }
            .first { it["type"]!!.jsonPrimitive.content == type }
    }

    // ---------- D1: pbk ⇒ REALITY ----------

    @Test
    fun `pbk without security= param builds a REALITY outbound (was silently plain TLS)`() {
        val link = "vless://$uuid@srv.example.com:443?type=tcp&flow=xtls-rprx-vision" +
            "&pbk=BASE64PUBLICKEY&sid=abcd1234&fp=chrome&sni=www.example.com#r1"
        val config = LinkParser.parse(link)
        assertEquals(Security.REALITY, config.stream.security)
        assertEquals("BASE64PUBLICKEY", config.stream.realityPublicKey)
        assertEquals("abcd1234", config.stream.realityShortId)
        val tls = outbound(link, "vless")["tls"]!!.jsonObject
        val reality = tls["reality"]!!.jsonObject
        assertEquals(true, reality["enabled"]!!.jsonPrimitive.boolean)
        assertEquals("BASE64PUBLICKEY", reality["public_key"]!!.jsonPrimitive.content)
        assertEquals("abcd1234", reality["short_id"]!!.jsonPrimitive.content)
        assertEquals("chrome", tls["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content)
        assertEquals("xtls-rprx-vision", outbound(link, "vless")["flow"]!!.jsonPrimitive.content)
    }

    @Test
    fun `security=tls mislabel with pbk is still Reality (pbk is the stronger signal)`() {
        val link = "vless://$uuid@srv.example.com:443?type=tcp&security=tls&pbk=KEY2&sid=01#r2"
        assertEquals(Security.REALITY, LinkParser.parse(link).stream.security)
        assertEquals("KEY2", outbound(link, "vless")["tls"]!!.jsonObject["reality"]!!.jsonObject["public_key"]!!.jsonPrimitive.content)
    }

    // ---------- D2/D3/D5: hysteria2 parameter fidelity ----------

    @Test
    fun `hy2 obfs-password without obfs= still obfuscates (salamander implied)`() {
        val link = "hysteria2://hunter2@srv.example.com:443?obfs-password=secret#h"
        val obfs = outbound(link, "hysteria2")["obfs"]!!.jsonObject
        assertEquals("salamander", obfs["type"]!!.jsonPrimitive.content)
        assertEquals("secret", obfs["password"]!!.jsonPrimitive.content)
    }

    @Test
    fun `hy2 obfs=none suppresses obfuscation despite obfs-password`() {
        val link = "hysteria2://hunter2@srv.example.com:443?obfs=none&obfs-password=secret#h"
        assertNull(outbound(link, "hysteria2")["obfs"])
    }

    @Test
    fun `hy2 upmbps and downmbps aliases plus mport port hopping reach the outbound`() {
        val link = "hysteria2://hunter2@srv.example.com:443" +
            "?upmbps=100&downmbps=500&mport=20000-50000,30000:40000&hopInterval=30#h"
        val out = outbound(link, "hysteria2")
        assertEquals(100, out["up_mbps"]!!.jsonPrimitive.content.toInt())
        assertEquals(500, out["down_mbps"]!!.jsonPrimitive.content.toInt())
        val ports = out["server_ports"] as JsonArray
        assertEquals(listOf("20000:50000", "30000:40000"), ports.map { it.jsonPrimitive.content })
        assertEquals("30s", out["hop_interval"]!!.jsonPrimitive.content)
    }

    // ---------- D4: tuic parameter fidelity ----------

    @Test
    fun `tuic udp_relay_mode, congestion_control and alpn all reach the outbound`() {
        val link = "tuic://$uuid:hunter2@srv.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3#t"
        val out = outbound(link, "tuic")
        assertEquals("bbr", out["congestion_control"]!!.jsonPrimitive.content)
        assertEquals("native", out["udp_relay_mode"]!!.jsonPrimitive.content)
        assertEquals(listOf("h3"), (out["tls"]!!.jsonObject["alpn"] as JsonArray).map { it.jsonPrimitive.content })
    }

    // ---------- D7: honest vless encryption handling ----------

    @Test
    fun `vless encryption auto fails honestly at import while none parses`() {
        val bad = "vless://$uuid@srv.example.com:443?encryption=auto#v"
        val err = runCatching { LinkParser.parse(bad) }.exceptionOrNull()
        assertTrue("must reject non-none vless encryption", err is ParseException)
        assertTrue(err!!.message!!.contains("not supported"))
        val ok = LinkParser.parse("vless://$uuid@srv.example.com:443?encryption=none&type=tcp#v")
        assertEquals("none", (ok.proxy as ProxyConfig.Vless).encryption)
    }
}
