package io.otared.core.builder

import io.otared.core.engine.CoreProcessSpec
import io.otared.core.parser.LinkParser
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v137 CORE EGRESS wiring: when a vendored tunnel core is active
 * (coreSocksEndpoint != null) the config carries the SECONDARY socks inbound
 * the core dials its own tunnel through, and the FIRST route rule sends that
 * inbound's flows out through the PROTECTED direct outbound — the child
 * process can never loop into its own listener via the TUN. Without a core
 * the config carries neither.
 */
class BuilderCoreEgressTest {

    private val vless = "vless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:443#N"

    @Test
    fun `core mode adds the core-egress inbound on the secondary port`() {
        val json = SingBoxConfigBuilder.build(
            LinkParser.parse(vless),
            EngineSettings(coreSocksEndpoint = "127.0.0.1:1819"),
        )
        val inbounds = json["inbounds"]!!.jsonArray
        val egress = inbounds.firstOrNull {
            (it as? JsonObject)?.get("tag")?.jsonPrimitive?.content == SingBoxConfigBuilder.CORE_EGRESS_INBOUND_TAG
        } as? JsonObject
        assertTrue("core-egress inbound missing", egress != null)
        assertEquals("socks", egress!!["type"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", egress["listen"]!!.jsonPrimitive.content)
        assertEquals(CoreProcessSpec.CORE_EGRESS_PORT, egress["listen_port"]!!.jsonPrimitive.content.toInt())
    }

    @Test
    fun `core mode routes the core-egress inbound FIRST to the protected direct outbound`() {
        val json = SingBoxConfigBuilder.build(
            LinkParser.parse(vless),
            EngineSettings(coreSocksEndpoint = "127.0.0.1:1819"),
        )
        val rules = json["route"]!!.jsonObject["rules"]!!.jsonArray
        val first = rules[0] as JsonObject
        assertEquals(SingBoxConfigBuilder.CORE_EGRESS_INBOUND_TAG, first["inbound"]!!.jsonArray.first().jsonPrimitive.content)
        assertEquals("direct", first["outbound"]!!.jsonPrimitive.content)
        // v140 DEVICE-PROVEN SCHEMA (code139 log: "decode config:
        // route.rules[1].server: json: unknown field \"server\""): the v138
        // second rule carried `server` inside a ROUTE rule — a DNS-RULE-ONLY
        // field the strict decoder rejects, so EVERY chain start fell back to
        // the direct path. The override now lives in dns.rules (the inbound →
        // dns-direct rule); NO route rule may carry `server`, and sniff
        // follows the single egress rule.
        rules.forEachIndexed { i, r ->
            assertTrue(
                "route.rules[$i] must not carry the invalid `server` field",
                (r as JsonObject)["server"] == null,
            )
        }
        assertEquals("sniff", (rules[1] as JsonObject)["action"]!!.jsonPrimitive.content)
        val dnsRules = json["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it as JsonObject }
        val egressDns = dnsRules.first { it.containsKey("inbound") }
        assertEquals(SingBoxConfigBuilder.CORE_EGRESS_INBOUND_TAG, egressDns["inbound"]!!.jsonArray.first().jsonPrimitive.content)
        assertEquals("dns-direct", egressDns["server"]!!.jsonPrimitive.content)
    }

    @Test
    fun `direct mode (no core) carries neither the egress inbound nor its rules`() {
        val json = SingBoxConfigBuilder.build(LinkParser.parse(vless), EngineSettings())
        val inbounds = json["inbounds"]!!.jsonArray
        assertTrue(inbounds.none { (it as? JsonObject)?.get("tag")?.jsonPrimitive?.content == SingBoxConfigBuilder.CORE_EGRESS_INBOUND_TAG })
        val rules = json["route"]!!.jsonObject["rules"]!!.jsonArray
        assertTrue(rules.none { (it as? JsonObject)?.get("inbound") != null })
        assertTrue(rules.none { (it as? JsonObject)?.get("action")?.jsonPrimitive?.content == "route" })
    }

    @Test
    fun `core mode replaces the proxy outbound with the socks dial into the core`() {
        val json = SingBoxConfigBuilder.build(
            LinkParser.parse(vless),
            EngineSettings(coreSocksEndpoint = "127.0.0.1:1819"),
        )
        val outbounds = json["outbounds"]!!.jsonArray
        val proxy = outbounds.firstOrNull { (it as? JsonObject)?.get("tag")?.jsonPrimitive?.content == "proxy" } as? JsonObject
        assertEquals("socks", proxy!!["type"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", proxy["server"]!!.jsonPrimitive.content)
        assertEquals(1819, proxy["server_port"]!!.jsonPrimitive.content.toInt())
    }
}
