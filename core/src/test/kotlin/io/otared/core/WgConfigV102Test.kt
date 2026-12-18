package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.parser.WireguardConfParser
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v104: guards for the CODE100-PARITY restoration (the user's explicit
 * restoration order after WG kept failing on newer builds).
 *
 * The dex of BOTH verified builds (code100 and code101) contains NO
 * "domain_resolver" string — the config that actually connected never
 * carried route.default_domain_resolver; on-device sing-box v1.14.4 runs
 * fine without it (only the standalone `sing-box check` FATALs). So the
 * v102 DDR emission is flipped to an ABSENCE guard.
 *
 * Kept from v102 (still true, still valuable):
 * 2. bypassLan emits exactly ONE ip_is_private rule (the v102 dedupe).
 * 3. The WG endpoint keeps the verified-era shape (tag=proxy, peers[].address
 *    /port — the 1.14 endpoint schema, NOT the legacy outbound).
 */
class WgConfigV102Test {

    private fun build(bypassLan: Boolean = true, wg: Boolean = true): JsonObject {
        val conf = """
            [Interface]
            Address = 10.7.0.2/32
            PrivateKey = ODBkOGJhZjA4OGQ4YmFmMDhkOGJhZjA4OGQ4YmFmMDg=

            [Peer]
            Endpoint = s107dl.andromobile.online:443
            PublicKey = NDU3YmI4ZDQ0NTdiYjhkNDQ1N2JiOGQ0NDU3YmI4ZDQ=
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val parsed = if (wg) WireguardConfParser.parse(conf) else {
            io.otared.core.parser.LinkParser.parse("vless://8f2e3a11-2233-4455-6677-8899aabbccdd@example.com:443?sni=example.com&type=ws&path=%2F#test")
        }
        return SingBoxConfigBuilder.build(
            parsed,
            EngineSettings(
                mtu = 9000,
                bypassLan = bypassLan,
                tunStack = "mixed",
                clashApiEnabled = true,
            ),
        ).jsonObject
    }

    @Test
    fun `config stays in the code100 shape — no default_domain_resolver`() {
        val root = build()
        val resolver = root["route"]!!.jsonObject["default_domain_resolver"]
        assertTrue(
            "route.default_domain_resolver must stay ABSENT — the code100/101 dex (the builds that connected) has no domain_resolver string; v104 restored that exact shape",
            resolver == null || resolver.toString() == "null",
        )
    }

    @Test
    fun `bypassLan emits exactly one ip_is_private rule`() {
        val rules = build(bypassLan = true)["route"]!!.jsonObject["rules"] as JsonArray
        val count = rules.count {
            (it as? JsonObject)?.get("ip_is_private") != null
        }
        assertEquals(1, count)
    }

    @Test
    fun `wireguard endpoint keeps the 1_14 endpoint shape`() {
        val root = build()
        val endpoints = root["endpoints"] as? JsonArray
        assertNotNull("wireguard must ride the endpoints array (legacy outbound removed in 1.14)", endpoints)
        val ep = endpoints!!.first() as JsonObject
        assertEquals("wireguard", ep["type"]?.toString()?.trim('"'))
        assertEquals("proxy", ep["tag"]?.toString()?.trim('"'))
        val peer = (ep["peers"] as JsonArray).first() as JsonObject
        // address/port — the endpoint schema; server/server_port is the removed outbound schema
        assertNotNull(peer["address"])
        assertNotNull(peer["port"])
        assertNotNull(peer["allowed_ips"])
    }

    @Test
    fun `wg tun mtu is clamped to 1420 regardless of the user setting`() {
        assertEquals(1420, EngineSettings.effectiveMtu(isWireguard = true, tunMtuSetting = 9000))
        assertEquals(1400, EngineSettings.effectiveMtu(isWireguard = false, tunMtuSetting = 9000))
    }

    @Test
    fun `wireguard sessions log at debug so handshake markers reach core log`() {
        val log = build()["log"]!!.jsonObject
        assertEquals("debug", log["level"]?.toString()?.trim('"'))
        // v102: the WG engine wires coreLogFile — the builder emits "output".
    }

    @Test
    fun `xray sessions keep info-level logs and route through the proxy final`() {
        val root = build(wg = false)
        assertEquals("info", root["log"]!!.jsonObject["level"]?.toString()?.trim('"'))
        assertTrue(root["route"]!!.jsonObject["final"]?.toString()?.contains("proxy") == true)
    }
}
