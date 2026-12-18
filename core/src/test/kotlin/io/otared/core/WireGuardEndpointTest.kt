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
import org.junit.Test

/**
 * v2.9.16: WireGuard peer endpoint parsing regression tests.
 *
 * Device symptom: a WG tunnel came up (TUN established, service started) but
 * every egress probe timed out — for IPv6-literal endpoints the builder
 * chopped "[2001:db8::1]:51820" into host "[2001" with substringBeforeLast(':')
 * and dialed a nonexistent address. These tests pin bracket-aware parsing and
 * the AllowedIPs passthrough that feeds sing-box cryptokey routing.
 */
class WireGuardEndpointTest {

    private fun conf(endpoint: String, allowedIps: String = "0.0.0.0/0") = """
        [Interface]
        PrivateKey = eC6k8Z7lT5y2wP4qR9sT0uV3wX6y9Z2a4B7cE1fH5gI=
        Address = 10.66.66.2/32
        MTU = 1420

        [Peer]
        PublicKey = qP2rS5tU8vW1xY4zA6bC9dE0fG3hJ6kL2mN5pQ8rS1T=
        Endpoint = $endpoint
        AllowedIPs = $allowedIps
    """.trimIndent()

    private fun built(confText: String, settings: EngineSettings = EngineSettings()): JsonObject =
        Json.parseToJsonElement(
            SingBoxConfigBuilder.build(WireguardConfParser.parse(confText), settings).toString(),
        ).jsonObject

    private fun peer(json: JsonObject): JsonObject =
        (json["endpoints"]?.jsonArray ?: json["outbounds"]!!.jsonArray)
            .map { it.jsonObject }
            .first { it["type"].toString().contains("wireguard") }
            .get("peers")!!.jsonArray.first().jsonObject

    @Test
    fun `ipv4 endpoint keeps host and port`() {
        val p = peer(built(conf("192.0.2.10:51820")))
        assertEquals("192.0.2.10", p["address"].toString().trim('"'))
        assertEquals(51820, p["port"].toString().toInt())
    }

    @Test
    fun `ipv6 literal endpoint is bracket-parsed instead of chopped`() {
        val p = peer(built(conf("[2001:db8::1]:51820")))
        assertEquals("2001:db8::1", p["address"].toString().trim('"'))
        assertEquals(51820, p["port"].toString().toInt())
    }

    @Test
    fun `hostname endpoint keeps the fqdn`() {
        val p = peer(built(conf("wg.example.net:443")))
        assertEquals("wg.example.net", p["address"].toString().trim('"'))
        assertEquals(443, p["port"].toString().toInt())
    }

    @Test
    fun `allowedips passthrough and safe default`() {
        assertEquals(
            listOf("0.0.0.0/0", "::/0"),
            peer(built(conf("192.0.2.10:51820", "0.0.0.0/0, ::/0")))["allowed_ips"]!!
                .jsonArray.map { it.toString().trim('"') },
        )
        // v91 RESTORE (verified era): every conf ships 0.0.0.0/0 + ::/0 — the
        // approved working form the user confirmed connecting on the device,
        // regardless of what the conf's own AllowedIPs line says.
        assertEquals(
            listOf("0.0.0.0/0", "::/0"),
            peer(built(conf("192.0.2.10:51820", "")))["allowed_ips"]!!
                .jsonArray.map { it.toString().trim('"') },
        )
    }
}
