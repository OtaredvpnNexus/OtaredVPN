package io.otared.core

import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.builder.EngineSettings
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

/**
 * v118 (master-prompt item 7): DNS BOOTSTRAP rule — the engine's own server
 * domains must never be resolved through the tunnel resolver, or sing-box
 * detects "DNS query loopback in transport[dns-remote]" (the 11-27 SAFE MODE
 * log: lookup s2t.satar.sbs from 172.19.0.1) and the outbound never dials.
 */
class DnsBootstrapTest {

    private fun config(server: String) = ServerConfig(
        ConfigType.VLESS, server, 443,
        ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
        StreamSettings().apply { security = Security.TLS; transport = Transport.WS; wsPath = "/p" },
    )

    private fun dnsRules(server: String, settings: EngineSettings = EngineSettings()) =
        SingBoxConfigBuilder.build(config(server), settings)
            .get("dns")!!.jsonObject.get("rules")!!.jsonArray.map { it.jsonObject }

    private fun bootstrapRules(rs: List<JsonObject>) = rs.filter {
        it.get("domain_suffix") != null && it.get("server")?.jsonPrimitive?.content == "dns-direct"
    }

    @Test
    fun `domain server gets a bootstrap dns rule`() {
        val rules = bootstrapRules(dnsRules("s2t.satar.sbs"))
        assertTrue("bootstrap rule missing for a domain server", rules.isNotEmpty())
        val domains = rules.flatMap { it.get("domain_suffix")!!.jsonArray }
            .map { it.jsonPrimitive.content }
        assertTrue(domains.contains("s2t.satar.sbs"))
    }

    @Test
    fun `doH domain is bootstrapped too`() {
        val settings = EngineSettings(remoteDns = "dns.example.org")
        val domains = bootstrapRules(dnsRules("s2t.satar.sbs", settings))
            .flatMap { it.get("domain_suffix")!!.jsonArray }.map { it.jsonPrimitive.content }
        assertTrue(domains.contains("dns.example.org"))
    }

    @Test
    fun `ip-literal server needs no bootstrap rule`() {
        val rules = bootstrapRules(dnsRules("81.28.254.71"))
        assertTrue(
            "an IP-literal server must not produce a bootstrap rule",
            rules.isEmpty(),
        )
    }

    @Test
    fun `clash direct rule stays first`() {
        val rs = dnsRules("s2t.satar.sbs")
        assertEquals("dns-direct", rs.first().get("server")?.jsonPrimitive?.content)
        assertTrue(rs.first().get("clash_mode") != null)
    }

    @Test
    fun `ip literal detector is exact`() {
        val f = SingBoxConfigBuilder::isIpLiteral
        assertTrue(f("81.28.254.71"))
        assertTrue(f("fdfe:dcba:9876::1"))
        assertFalse(f("s2t.satar.sbs"))
        assertFalse(f("1.1.1.1.1"))
        assertFalse(f("1.1.1.256"))
        assertFalse(f(""))
    }
}
