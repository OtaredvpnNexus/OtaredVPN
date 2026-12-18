package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.6.1: the Settings screen's per-app switch was wired to nothing (a dead
 * switch). These tests pin the REAL wire-up: EngineSettings now carries the
 * user's include/exclude lists into the sing-box tun config, which libbox maps
 * to VpnService.addAllowedApplication/addDisallowedApplication via TunOptions.
 * Default (off) must stay FULL DEVICE tunneling.
 */
class SplitTunnelConfigTest {

    private val profile = ServerConfig(
        ConfigType.VLESS,
        server = "192.0.2.10",
        port = 443,
        proxy = ProxyConfig.Vless(
            uuid = "b831381d-6324-4d53-ad4f-8cda48b30811",
            flow = "",
        ),
        stream = StreamSettings(security = io.otared.core.model.Security.NONE),
        tag = "test",
    )

    private fun tun(settings: EngineSettings) =
        Json.parseToJsonElement(SingBoxConfigBuilder.build(profile, settings).toString())
            .jsonObject["inbounds"]!!.jsonArray.map { it.jsonObject }
            .first { it["type"].toString().contains("tun") }

    @Test
    fun `default settings keep full-device tunneling (no per-app lists)`() {
        val inbound = tun(EngineSettings())
        assertFalse(inbound.containsKey("include_package"))
        assertFalse(inbound.containsKey("exclude_package"))
    }

    @Test
    fun `exclude mode emits exclude_package only`() {
        val inbound = tun(EngineSettings(perAppProxyEnabled = true, perAppProxyMode = 1,
            perAppProxyList = listOf("com.example.app1", "com.example.app2")))
        assertEquals(listOf("com.example.app1", "com.example.app2"),
            inbound["exclude_package"]!!.jsonArray.map { it.toString().trim('"') })
        assertFalse(inbound.containsKey("include_package"))
    }

    @Test
    fun `include mode emits include_package only`() {
        val inbound = tun(EngineSettings(perAppProxyEnabled = true, perAppProxyMode = 0,
            perAppProxyList = listOf("com.example.browser")))
        assertEquals(listOf("com.example.browser"),
            inbound["include_package"]!!.jsonArray.map { it.toString().trim('"') })
        assertFalse(inbound.containsKey("exclude_package"))
    }

    @Test
    fun `tun mtu is emitted from EngineSettings (v2_6_1 regression guard)`() {
        val inbound = tun(EngineSettings(mtu = 1420))
        assertEquals(1420.0, (inbound["mtu"]!!.toString()).toDoubleOrNull() ?: 0.0, 0.0)
    }

    @Test
    fun `empty package list emits nothing even when enabled`() {
        val inbound = tun(EngineSettings(perAppProxyEnabled = true, perAppProxyMode = 1, perAppProxyList = emptyList()))
        assertFalse(inbound.containsKey("include_package"))
        assertFalse(inbound.containsKey("exclude_package"))
    }
}
