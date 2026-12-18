package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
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
 * v2.9.0 — v4-only WireGuard IPv6 sink: the TUN owns ::/0 and sing-box rejects
 * all IPv6 instantly, so dual-stack apps (YouTube & co) fall back to IPv4
 * instead of hanging, nothing bypasses the VPN over physical v6, and the
 * wireguard endpoint never sees a v6 packet.
 */
class WgV6SinkTest {

    private fun wgConfig(v6: Boolean) = ServerConfig(
        ConfigType.WIREGUARD, "81.28.254.73", 51820,
        ProxyConfig.Wireguard(
            privateKey = "qF1Yv2Gp7QnK9W3XzT5RmNb8cV0sLdJhE4uIaO6gHkM=",
            peerPublicKey = "8Fx2mQbN5wT7vKcR1yZsJdLeUhE4uIaO6gHkM9pXnQ=",
            peerEndpoint = "81.28.254.73:51820",
            addresses = if (v6) listOf("10.7.0.2/32", "fd42::2/128") else listOf("10.7.0.2/32"),
            allowedIps = if (v6) listOf("0.0.0.0/0", "::/0") else listOf("0.0.0.0/0"),
        ),
        StreamSettings().apply {
            transport = Transport.TCP
            security = Security.NONE
        },
    )

    private fun vlessConfig() = ServerConfig(
        ConfigType.VLESS, "srv.example.com", 443,
        ProxyConfig.Vless(uuid = "11111111-2222-3333-4444-555555555555"),
        StreamSettings().apply {
            transport = Transport.WS
            security = Security.TLS
            wsPath = "/ws"
            sni = "srv.example.com"
        },
    )

    private fun rejectRulesCount(root: kotlinx.serialization.json.JsonObject): Int =
        root["route"]!!.jsonObject["rules"]!!.jsonArray.count { it.jsonObject.containsKey("ip_cidr") }

    private fun tunAddresses(root: kotlinx.serialization.json.JsonObject): List<String> =
        root["inbounds"]!!.jsonArray[0].jsonObject["address"]!!.jsonArray.map { it.jsonPrimitive.content }

    @Test
    fun v4OnlyWireGuardRejectsAllIpv6AndOwnsTheRoute() {
        val root = SingBoxConfigBuilder.build(wgConfig(v6 = false), EngineSettings())
        assertEquals(1, rejectRulesCount(root))
        val rule = root["route"]!!.jsonObject["rules"]!!.jsonArray
            .first { it.jsonObject.containsKey("ip_cidr") }.jsonObject
        assertEquals("reject", rule["action"]!!.jsonPrimitive.content)
        assertEquals("::/0", rule["ip_cidr"]!!.jsonArray[0].jsonPrimitive.content)
        // the TUN must still take the v6 address so ::/0 routes INTO the tunnel
        assertTrue(tunAddresses(root).any { it.contains(":") })
    }

    @Test
    fun wireGuardWithIpv6KeepsNormalRoutingWithoutReject() {
        val root = SingBoxConfigBuilder.build(wgConfig(v6 = true), EngineSettings())
        assertEquals(0, rejectRulesCount(root))
        assertTrue(tunAddresses(root).any { it.contains(":") })
    }

    @Test
    fun proxyProtocolsAreUnchangedWhenIpv6ProtectIsOff() {
        // v2.9.22-trade: stream protocols get the ::/0 containment sink only
        // through the Trade Mode "IPv6 protection" toggle (app default ON,
        // ProfileRepository). With the toggle OFF the config is untouched.
        assertEquals(0, rejectRulesCount(SingBoxConfigBuilder.build(vlessConfig(), EngineSettings(ipv6Protect = false))))
        assertEquals(1, rejectRulesCount(SingBoxConfigBuilder.build(vlessConfig(), EngineSettings(ipv6Protect = true))))
    }
}
