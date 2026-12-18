package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.net.TradeHealth
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TradeModeCoreTest {

    // ---------- TradeHealth: documented thresholds, real inputs ----------

    @Test
    fun `tunnel down is always critical`() {
        assertEquals(TradeHealth.Level.CRITICAL, TradeHealth.evaluate(TradeHealth.Input(false, 10.0, 1.0, 0.0)))
    }

    @Test
    fun `excellent requires fast stable lossless link`() {
        assertEquals(TradeHealth.Level.EXCELLENT, TradeHealth.evaluate(TradeHealth.Input(true, 80.0, 12.0, 0.0)))
    }

    @Test
    fun `good band`() {
        assertEquals(TradeHealth.Level.GOOD, TradeHealth.evaluate(TradeHealth.Input(true, 250.0, 60.0, 3.0)))
    }

    @Test
    fun `unstable band`() {
        assertEquals(TradeHealth.Level.UNSTABLE, TradeHealth.evaluate(TradeHealth.Input(true, 500.0, 120.0, 8.0)))
    }

    @Test
    fun `critical on heavy loss or extreme latency`() {
        assertEquals(TradeHealth.Level.CRITICAL, TradeHealth.evaluate(TradeHealth.Input(true, 300.0, 50.0, 45.0)))
        assertEquals(TradeHealth.Level.CRITICAL, TradeHealth.evaluate(TradeHealth.Input(true, 1500.0, 50.0, 0.0)))
    }

    @Test
    fun `unavailable when ping not measurable while tunnel up`() {
        assertEquals(TradeHealth.Level.UNAVAILABLE, TradeHealth.evaluate(TradeHealth.Input(true, null, null, null)))
    }

    // ---------- Kill-switch config: genuine blackhole structure ----------

    private val ks = SingBoxConfigBuilder.buildKillSwitchConfig(EngineSettings(mtu = 8500))
    private val root = Json.parseToJsonElement(ks.toString()).jsonObject

    @Test
    fun `tun inbound keeps auto_route and strict_route`() {
        val tun = root["inbounds"]!!.jsonArray.first().jsonObject
        assertEquals("tun", (tun["type"] as kotlinx.serialization.json.JsonPrimitive).content)
        assertTrue(tun["auto_route"]!!.toString() == "true")
        assertTrue(tun["strict_route"]!!.toString() == "true")
        assertEquals(8500, tun["mtu"]!!.toString().toInt())
    }

    @Test
    fun `reject rule matches the tun inbound`() {
        val rules = root["route"]!!.jsonObject["rules"]!!.jsonArray
        val reject = rules.map { it.jsonObject }.firstOrNull { it["action"]?.toString() == "\"reject\"" }
        assertTrue("reject rule must exist", reject != null)
        assertTrue(
            "reject must match tun-in",
            reject!!["inbound"]!!.jsonArray.any { it.toString().contains("tun-in") },
        )
    }

    @Test
    fun `no proxy outbound exists in the blackhole config`() {
        val outbounds = root["outbounds"]!!.jsonArray.map { it.jsonObject["type"].toString() }
        assertFalse("no vless/vmess/trojan/ss/hy2/tuic outbounds allowed", outbounds.any {
            it.contains("vless") || it.contains("vmess") || it.contains("trojan") ||
                it.contains("shadowsocks") || it.contains("hysteria") || it.contains("tuic") || it.contains("wireguard")
        })
    }

    @Test
    fun `regular config is untouched by kill-switch builder`() {
        val cfg = SingBoxConfigBuilder.build(RegularConfigFixtures.vlessProxy(), EngineSettings())
        val json = Json.parseToJsonElement(cfg.toString()).jsonObject
        val rules = json["route"]!!.jsonObject["rules"]!!.jsonArray
        assertTrue("normal config has no reject-all rule", rules.none {
            it.jsonObject["action"]?.toString() == "\"reject\"" && it.jsonObject.containsKey("inbound")
        })
        assertTrue("cache_file enabled for fast reconnects", json["experimental"]!!.jsonObject["cache_file"]!!.jsonObject["enabled"].toString() == "true")
    }
}

/** Minimal valid ServerConfig fixture (vless, no TLS) for builder tests. */
private object RegularConfigFixtures {
    fun vlessProxy(): io.otared.core.model.ServerConfig {
        val proxy = io.otared.core.model.ProxyConfig.Vless(
            uuid = "11111111-2222-3333-4444-555555555555", flow = null,
        )
        val stream = io.otared.core.model.StreamSettings(security = io.otared.core.model.Security.NONE)
        return io.otared.core.model.ServerConfig(
            type = io.otared.core.model.ConfigType.VLESS,
            server = "example.example",
            port = 443,
            proxy = proxy,
            stream = stream,
        )
    }
}
