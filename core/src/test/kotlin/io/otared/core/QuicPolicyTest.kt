package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** v2.9.15: QUIC fallback protection — tun-level UDP/443 reject rule. */
class QuicPolicyTest {

    private fun streamConfig(type: ConfigType = ConfigType.VLESS) = ServerConfig(
        type, "promax.example.com", 443,
        ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
        StreamSettings().apply { security = Security.TLS; transport = Transport.WS; wsPath = "/p" },
    )

    private fun rules(cfg: ServerConfig, settings: EngineSettings = EngineSettings()) =
        SingBoxConfigBuilder.build(cfg, settings)
            .get("route")!!.jsonObject.get("rules")!!.jsonArray
            .map { it.jsonObject }

    private fun quicRejectRules(rs: List<JsonObject>) = rs.filter {
        it.get("network")?.jsonPrimitive?.content == "udp" &&
            it.get("port")?.jsonPrimitive?.content == "443" &&
            it.get("action")?.jsonPrimitive?.content == "reject"
    }

    @Test
    fun `stream protocols emit exactly one udp443 reject after hijack-dns`() {
        // v153.2: the reject is OPT-IN via the Settings toggle — tested
        // explicitly here; the DEFAULT config carries NO reject (verified-era
        // parity, see the default-parity test below).
        val rs = rules(streamConfig(), EngineSettings(blockQuic = true))
        val quic = quicRejectRules(rs)
        assertEquals(1, quic.size)
        val hijack = rs.indexOfFirst { it.get("action")?.jsonPrimitive?.content == "hijack-dns" }
        val reject = rs.indexOfFirst { quicRejectRules(listOf(it)).isNotEmpty() }
        assertTrue("reject must come AFTER dns hijack so plaintext DNS is never blocked", reject > hijack)
    }

    @Test
    fun `the toggle disables the rule`() {
        assertTrue(quicRejectRules(rules(streamConfig(), EngineSettings(blockQuic = false))).isEmpty())
    }

    @Test
    fun `default config carries no udp443 reject (v153_2 parity)`() {
        assertTrue(
            "default EngineSettings must match the Settings switch (OFF)",
            quicRejectRules(rules(streamConfig())).isEmpty(),
        )
    }

    @Test
    fun `native-udp engines are exempt`() {
        assertFalse(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.WIREGUARD)))
        assertFalse(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.HYSTERIA)))
        assertFalse(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.HYSTERIA2)))
        assertFalse(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.TUIC)))
        assertTrue(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.VLESS)))
        assertTrue(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.VMESS)))
        assertTrue(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.TROJAN)))
        assertTrue(SingBoxConfigBuilder.quicBlockingApplies(streamConfig(ConfigType.SHADOWSOCKS)))
    }

    @Test
    fun `dns hijack and sniff still lead the rule chain`() {
        val rs = rules(streamConfig())
        assertEquals("sniff", rs[0].get("action")?.jsonPrimitive?.content)
        assertEquals("hijack-dns", rs[1].get("action")?.jsonPrimitive?.content)
    }
}
