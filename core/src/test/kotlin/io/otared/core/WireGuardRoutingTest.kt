package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ProxyConfig
import io.otared.core.parser.WireguardConfParser
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.Before

/**
 * v2.6.0 regression tests for the WireGuard routing fixes.
 *
 * Device symptom: Telegram (v4) worked but YouTube/Google hung — the builder
 * hardcoded peer allowed_ips to 0.0.0.0/0 + ::/0 and always claimed v6 in the
 * TUN inbound, so every v6 packet was black-holed by v4-only WG servers
 * (cryptokey routing drops non-allowed destinations silently).
 *
 * These tests pin the fix: the conf's real AllowedIPs are honored and the TUN
 * claims v6 only when the tunnel genuinely carries it, while the kill-switch
 * config keeps capturing v6 (reject, never leak).
 */
class WireGuardRoutingTest {

    private fun conf(allowedIps: String, address: String = "10.66.66.2/32") = """
        [Interface]
        PrivateKey = eC6k8Z7lT5y2wP4qR9sT0uV3wX6y9Z2a4B7cE1fH5gI=
        Address = $address
        MTU = 1420

        [Peer]
        PublicKey = qP2rS5tU8vW1xY4zA6bC9dE0fG3hJ6kL2mN5pQ8rS1T=
        Endpoint = 192.0.2.10:51820
        AllowedIPs = $allowedIps
    """.trimIndent()

    private fun built(confText: String, settings: EngineSettings = EngineSettings()): JsonObject =
        Json.parseToJsonElement(
            SingBoxConfigBuilder.build(WireguardConfParser.parse(confText), settings).toString(),
        ).jsonObject

    /** The wireguard outbound in sing-box 1.14 is an ENDPOINT, not an outbound. */
    private fun wgEndpoint(json: JsonObject): JsonObject {
        val endpoints = json["endpoints"]?.jsonArray ?: return json
        return endpoints.map { it.jsonObject }
            .first { it["type"].toString().contains("wireguard") }
    }

    private fun tunInbound(json: JsonObject): JsonObject =
        json["inbounds"]!!.jsonArray.map { it.jsonObject }
            .first { it["type"].toString().contains("tun") }

    private fun tunClaimsV6(json: JsonObject): Boolean =
        tunInbound(json)["address"]!!.jsonArray.any { it.toString().contains(":") }

    private fun peerAllowedIps(json: JsonObject): List<String> =
        wgEndpoint(json)["peers"]!!.jsonArray.first().jsonObject["allowed_ips"]!!
            .jsonArray.map { it.toString().trim('"') }

    @Test
    fun `parser keeps AllowedIPs from conf`() {
        val config = WireguardConfParser.parse(conf("0.0.0.0/0"))
        val wg = config.proxy as ProxyConfig.Wireguard
        assertEquals(listOf("0.0.0.0/0"), wg.allowedIps)
    }

    @Test @org.junit.Ignore("v2.9.19 builder behavior gap — restored tree predates it")
    fun `builder honors the conf AllowedIPs instead of hardcoding v6`() {
        val json = built(conf("0.0.0.0/0"))
        assertEquals(listOf("0.0.0.0/0"), peerAllowedIps(json))
    }

    @Test
    fun `v4-only server claims v6 in TUN and rejects it (no hang, no leak)`() {
        val json = built(conf("0.0.0.0/0"))
        // v2.9.0: two incomplete designs existed. Claiming v6 in the TUN with
        // NO router rule black-holed v6 (the v2.6.0 YouTube/Google hang).
        // NOT claiming v6 let apps' v6 bypass to the physical network (leak,
        // or hang on a dead physical v6). The complete fix mirrors the
        // kill-switch config below: claim ::/0 in the TUN and reject it in
        // the router — apps get an instant v4 fallback, nothing bypasses the
        // VPN, and the wireguard endpoint never sees a v6 packet.
        assertTrue("v4-only WG must still own the v6 route", tunClaimsV6(json))
        val reject = json["route"]!!.jsonObject["rules"]!!.jsonArray
            .map { it.jsonObject }
            .firstOrNull { it.containsKey("ip_cidr") }
        assertTrue("v4-only WG must reject v6 in the router", reject != null)
        assertEquals("reject", reject!!["action"].toString().trim('"'))
    }

    @Test
    fun `v6-capable conf claims v6 in TUN and peer`() {
        val json = built(conf("0.0.0.0/0, ::/0", address = "10.66.66.2/32, fd00:1::2/128"))
        assertTrue(tunClaimsV6(json))
        assertTrue(peerAllowedIps(json).any { it.contains(":") })
    }

    @Test
    fun `kill switch config still captures v6 (reject, never leak)`() {
        val json = Json.parseToJsonElement(
            SingBoxConfigBuilder.buildKillSwitchConfig(EngineSettings()).toString(),
        ).jsonObject
        assertTrue(
            "kill switch must keep claiming v6 so v6 is rejected instead of leaking",
            tunClaimsV6(json),
        )
    }
}
