package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v140 DEVICE-PROVEN REGRESSION (the code139 log, 16:58:23): with a Otared Core core
 * selected (AETHER/PSIPHON/AUTO→core), the chain config failed to decode —
 * `decode config: route.rules[1].server: json: unknown field "server"` — the
 * v138 DNS-deadlock override had been written as a ROUTE rule carrying
 * `server`, a DNS-RULE-ONLY field. Every core start fell back to the direct
 * path, so the two Otared Core cores AND AUTO never ran the chain. These tests pin
 * the fixed schema: `server` lives ONLY in dns.rules; the core-egress inbound
 * keeps its direct route AND its dns-direct resolution.
 */
class CoreChainConfigTest {

    private fun config(server: String) = ServerConfig(
        ConfigType.VLESS, server, 443,
        ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
        StreamSettings().apply { security = Security.TLS; transport = Transport.WS; wsPath = "/p" },
    )

    private val chain = EngineSettings(coreSocksEndpoint = "127.0.0.1:1822")

    private fun build(server: String, settings: EngineSettings = chain) =
        SingBoxConfigBuilder.build(config(server), settings)

    @Test
    fun `no route rule carries the invalid server field`() {
        val routeRules = build("s2t.satar.sbs")
            .get("route")!!.jsonObject.get("rules")!!.jsonArray.map { it.jsonObject }
        assertTrue("chain config must contain route rules", routeRules.isNotEmpty())
        routeRules.forEachIndexed { i, rule ->
            assertFalse(
                "route.rules[$i] carries the invalid `server` field (decode breaker)",
                rule.containsKey("server"),
            )
        }
    }

    @Test
    fun `core-egress inbound routes direct`() {
        val routeRules = build("s2t.satar.sbs")
            .get("route")!!.jsonObject.get("rules")!!.jsonArray.map { it.jsonObject }
        val direct = routeRules.firstOrNull {
            (it.get("inbound") as? JsonArray)?.any { v ->
                v is JsonPrimitive && v.content == SingBoxConfigBuilder.CORE_EGRESS_INBOUND_TAG
            } == true
        }
        assertNotNull("core-egress route rule missing", direct)
        assertEquals("direct", direct!!["outbound"]?.jsonPrimitive?.content)
    }

    @Test
    fun `core-egress dials resolve via dns-direct in dns rules`() {
        val dnsRules = build("s2t.satar.sbs")
            .get("dns")!!.jsonObject.get("rules")!!.jsonArray.map { it.jsonObject }
        val inboundRule = dnsRules.firstOrNull {
            (it.get("inbound") as? JsonArray)?.any { v ->
                v is JsonPrimitive && v.content == SingBoxConfigBuilder.CORE_EGRESS_INBOUND_TAG
            } == true
        }
        assertNotNull("core-egress dns rule missing (v138 deadlock would return)", inboundRule)
        assertEquals("dns-direct", inboundRule!!["server"]?.jsonPrimitive?.content)
    }

    @Test
    fun `aether masque registration host resolves direct when chained`() {
        val dnsRules = build("s2t.satar.sbs")
            .get("dns")!!.jsonObject.get("rules")!!.jsonArray.map { it.jsonObject }
        val bootstrap = dnsRules.filter {
            (it.get("domain_suffix") as? JsonArray)?.any { v ->
                v is JsonPrimitive && v.content == "api.cloudflareclient.com"
            } == true
        }
        assertTrue("masque registration host missing from bootstrap dns rules", bootstrap.isNotEmpty())
        bootstrap.forEach { assertEquals("dns-direct", it["server"]?.jsonPrimitive?.content) }
    }

    @Test
    fun `direct path stays untouched — no chain artifacts without the socks endpoint`() {
        val plain = build("s2t.satar.sbs", EngineSettings())
        val dnsRules = plain.get("dns")!!.jsonObject.get("rules")!!.jsonArray.map { it.jsonObject }
        val chainRules = dnsRules.filter { it.containsKey("inbound") }
        assertTrue("chain dns rule leaked into the direct path", chainRules.isEmpty())
    }
}
