package io.otared.core.builder

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.9.22-trade: the config-level Trade Mode switches must produce REAL
 * config differences — and their defaults must reproduce the exact v2.9.22
 * config (Trade Mode OFF or a default-ON switch = historical behavior).
 *
 * These are VALUE-only switches: no new sing-box fields are introduced, so
 * the config stays within the v1.14.4 schema that works on the device.
 */
class TradeModeConfigEffectTest {

    private fun streamConfig() = ServerConfig(
        ConfigType.VLESS, "promax.example.com", 443,
        ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
        StreamSettings().apply { security = Security.TLS; transport = Transport.WS; wsPath = "/p" },
    )

    private fun build(settings: EngineSettings = EngineSettings()) =
        SingBoxConfigBuilder.build(streamConfig(), settings)

    private fun finalTag(cfg: kotlinx.serialization.json.JsonObject) =
        cfg.get("dns")!!.jsonObject.get("final")!!.jsonPrimitive.content

    private fun hasV6Sink(cfg: kotlinx.serialization.json.JsonObject) =
        cfg.get("route")!!.jsonObject.get("rules")!!.jsonArray
            .map { it.jsonObject }.any {
                it.get("ip_cidr")?.jsonArray?.any { c -> c.jsonPrimitive.content == "::/0" } == true &&
                    it.get("action")?.jsonPrimitive?.content == "reject"
            }

    @Test
    fun `defaults reproduce the verified-era config (v153_2 regression fix)`() {
        val cfg = build()
        assertEquals("default final resolver must ride the tunnel", "dns-remote", finalTag(cfg))
        // v153.2: the DEFAULT config is the verified-era shape the user
        // confirmed "connecting with excellent speed" — NO ::/0 sink, so
        // IPv6 rides the proxy (the code153 device regression showed every
        // profile "connected but dead" with the sink forced on by default).
        assertTrue("default config must NOT carry the ::/0 sink", !hasV6Sink(cfg))
        assertEquals(
            "default DNS strategy must be the user setting (prefer_ipv4)",
            "prefer_ipv4",
            cfg.get("dns")!!.jsonObject.get("strategy")!!.jsonPrimitive.content,
        )
        // the containment stays available and explicit:
        assertTrue("explicit ipv6Protect=ON still emits the sink", hasV6Sink(build(EngineSettings(ipv6Protect = true))))
    }

    @Test
    fun `dns guard OFF moves the final resolver to dns-direct`() {
        assertEquals("dns-direct", finalTag(build(EngineSettings(dnsGuardTunnel = false))))
    }

    @Test
    fun `ipv6 protect OFF removes the v6 sink`() {
        assertTrue(!hasV6Sink(build(EngineSettings(ipv6Protect = false))))
    }
}
