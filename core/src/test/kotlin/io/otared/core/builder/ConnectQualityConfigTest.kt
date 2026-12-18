package io.otared.core.builder

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v78 CONNECT-QUALITY CONFIG PINNING — the config-level guarantees behind the
 * three user priorities (fast initial connect, strong long sessions, and the
 * "YouTube opens but videos never play / Instagram stalls" VLESS fix):
 *
 *  - TUN MTU caps: WG → 1420 (encapsulation headroom), stream → 1400 (MSS
 *    small enough for every PMTU-black-hole path).
 *  - QUIC reject (UDP/443) on stream protocols ONLY — native-UDP engines
 *    (WireGuard/Hysteria/TUIC) keep working HTTP/3.
 *  - sniff + hijack-dns route rules always present (correct routing + DNS
 *    captured into the tunnel).
 *  - v4 sink (::/0 reject) for stream protocols with ipv6Protect on, and the
 *    DNS strategy forced to ipv4_only while the sink is active.
 */
class ConnectQualityConfigTest {

    private fun build(cfg: ServerConfig, settings: EngineSettings = EngineSettings()): JsonObject =
        Json.parseToJsonElement(SingBoxConfigBuilder.build(cfg, settings).toString()).jsonObject

    private fun vless(): ServerConfig = ServerConfig(
        type = ConfigType.VLESS,
        server = "198.51.100.10",
        port = 443,
        proxy = ProxyConfig.Vless(uuid = "11111111-2222-3333-4444-555555555555", flow = null),
        stream = StreamSettings(security = Security.TLS, sni = "example.com"),
    )

    private fun wireguard(): ServerConfig =
        io.otared.core.parser.WireguardConfParser.parse(
            """
            [Interface]
            PrivateKey = eC6k8Z7lT5y2wP4qR9sT0uV3wX6y9Z2a4B7cE1fH5gI=
            Address = 10.66.66.2/32
            DNS = 1.1.1.1
            MTU = 1420

            [Peer]
            PublicKey = qP2rS5tU8vW1xY4zA6bC9dE0fG3hJ6kL2mN5pQ8rS1T=
            Endpoint = 192.0.2.10:51820
            AllowedIPs = 0.0.0.0/0
            """.trimIndent(),
        )

    private fun tun(json: JsonObject): JsonObject =
        json["inbounds"]!!.jsonArray.first().jsonObject

    private fun rules(json: JsonObject): List<JsonObject> =
        json["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }

    private fun ruleTexts(json: JsonObject): List<String> =
        rules(json).map { it.toString() }

    // ---------- MTU caps ----------

    @Test
    fun `effectiveMtu caps wireguard at 1420 and stream at 1400`() {
        assertEquals(1420, EngineSettings.effectiveMtu(true, 9000))
        assertEquals(1400, EngineSettings.effectiveMtu(false, 9000))
        assertEquals(1420, EngineSettings.effectiveMtu(true, 1420))
        assertEquals(1400, EngineSettings.effectiveMtu(false, 1400))
        // a deliberately smaller user value always wins (never raised)
        assertEquals(1280, EngineSettings.effectiveMtu(false, 1280))
        assertEquals(1280, EngineSettings.effectiveMtu(true, 1280))
    }

    @Test
    fun `stream tun carries the 1400 mtu`() {
        val t = tun(build(vless(), EngineSettings(mtu = 1400)))
        assertEquals(1400, (t["mtu"] as JsonPrimitive).content.toInt())
    }

    @Test
    fun `wireguard tun carries the 1420 mtu`() {
        val t = tun(build(wireguard(), EngineSettings(mtu = 1420)))
        assertEquals(1420, (t["mtu"] as JsonPrimitive).content.toInt())
    }

    // ---------- QUIC policy ----------

    @Test
    fun `stream config rejects udp 443 so video apps fall back to tcp`() {
        // v153.2: opt-in via the Settings toggle (the old default silently
        // rejected QUIC in every profile).
        val texts = ruleTexts(build(vless(), EngineSettings(blockQuic = true)))
        assertTrue(
            "expected a udp/443 reject rule in stream config",
            texts.any { it.contains("\"udp\"") && it.contains("443") && it.contains("reject") },
        )
    }

    @Test
    fun `wireguard config keeps native udp (no quic reject)`() {
        val texts = ruleTexts(build(wireguard(), EngineSettings()))
        assertTrue(
            "WG carries UDP natively — must NOT reject udp/443",
            texts.none { it.contains("\"udp\"") && it.contains("443") && it.contains("reject") },
        )
    }

    @Test
    fun `blockQuic=false removes the reject rule`() {
        val texts = ruleTexts(build(vless(), EngineSettings(blockQuic = false)))
        assertTrue(texts.none { it.contains("\"udp\"") && it.contains("443") && it.contains("reject") })
    }

    // ---------- sniff + DNS hijack ----------

    @Test
    fun `sniff and hijack-dns rules are always present`() {
        for (cfg in listOf(vless(), wireguard())) {
            val r = rules(build(cfg, EngineSettings()))
            assertNotNull("sniff rule missing", r.firstOrNull { it["action"]?.toString() == "\"sniff\"" })
            val hijack = r.firstOrNull {
                it["action"]?.toString() == "\"hijack-dns\"" && it["protocol"]?.toString() == "\"dns\""
            }
            assertNotNull("dns hijack rule missing", hijack)
        }
    }

    // ---------- v4 sink + DNS strategy ----------

    @Test
    fun `stream config with ipv6Protect rejects v6 and queries ipv4 only`() {
        // v153.2: containment is now EXPLICIT (the EngineSettings default is
        // the verified-era parity — see TradeModeConfigEffectTest).
        val json = build(vless(), EngineSettings(ipv6Protect = true))
        assertTrue(
            "expected ::/0 reject (v4 sink)",
            ruleTexts(json).any { it.contains("::/0") && it.contains("reject") },
        )
        assertEquals("ipv4_only", (json["dns"]!!.jsonObject["strategy"] as JsonPrimitive).content)
    }

    @Test
    fun `default stream config carries NO v6 sink (verified-era parity, v153_2)`() {
        val json = build(vless(), EngineSettings())
        assertTrue(
            "default must not reject ::/0 — IPv6 rides the proxy",
            ruleTexts(json).none { it.contains("::/0") && it.contains("reject") },
        )
        assertEquals("prefer_ipv4", (json["dns"]!!.jsonObject["strategy"] as JsonPrimitive).content)
    }

    @Test
    fun `dns final rides the tunnel by default (no leak)`() {
        val json = build(vless(), EngineSettings())
        assertEquals("dns-remote", (json["dns"]!!.jsonObject["final"] as JsonPrimitive).content)
    }

    // ---------- WireGuard keepalive ----------

    @Test
    fun `wireguard peer keeps a 25s keepalive when the conf is silent`() {
        val json = build(wireguard(), EngineSettings())
        val endpoint = json["endpoints"]!!.jsonArray.first().jsonObject
        val peer = endpoint["peers"]!!.jsonArray.first().jsonObject
        assertEquals(25, (peer["persistent_keepalive_interval"] as JsonPrimitive).content.toInt())
    }

    @Test
    fun `wg-quick DNS lines replace the resolver inside the tunnel`() {
        val json = build(wireguard(), EngineSettings())
        val servers = json["dns"]!!.jsonObject["servers"]!!.jsonArray.map { it.jsonObject }
        val wgDns = servers.firstOrNull { (it["tag"] as? JsonPrimitive)?.content == "dns-wg-0" }
        assertNotNull("conf DNS= line must become a tunnel-internal resolver", wgDns)
        assertEquals("\"proxy\"", wgDns!!["detour"].toString())
        assertNull(servers.firstOrNull { (it["tag"] as? JsonPrimitive)?.content == "dns-wg-9" })
    }
}
