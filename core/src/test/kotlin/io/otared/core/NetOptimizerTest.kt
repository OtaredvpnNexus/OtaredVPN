package io.otared.core

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import io.otared.core.net.NetIntel
import io.otared.core.net.NetworkLearning
import io.otared.core.net.TransportCompatibility
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v2.9.14: transport × security combination rules — Promax-style configs. */
class TransportCompatibilityTest {

    private fun vless(
        security: Security,
        transport: Transport,
        flow: String? = null,
        pbk: String? = "k".repeat(43),
        mux: Boolean = false,
    ) = ServerConfig(
        ConfigType.VLESS, "promax.example.com", 443,
        ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", flow),
        StreamSettings().apply {
            this.security = security
            this.transport = transport
            if (pbk != null) realityPublicKey = pbk
            realityShortId = "0123abcd"
            muxEnabled = mux
        },
    )

    @Test
    fun `promax reality over tcp and grpc is accepted`() {
        assertNull(TransportCompatibility.blockingError(vless(Security.REALITY, Transport.TCP)))
        assertNull(TransportCompatibility.blockingError(vless(Security.REALITY, Transport.GRPC)))
    }

    @Test
    fun `promax reality over ws is rejected with an accurate message`() {
        val err = TransportCompatibility.blockingError(vless(Security.REALITY, Transport.WS))
        assertTrue(err!!.contains("REALITY") && err.contains("ws"))
    }

    @Test
    fun `reality requires a public key`() {
        val err = TransportCompatibility.blockingError(vless(Security.REALITY, Transport.TCP, pbk = null))
        assertTrue(err!!.contains("public key"))
    }

    @Test
    fun `vision flow requires raw tcp`() {
        assertNull(TransportCompatibility.blockingError(vless(Security.REALITY, Transport.TCP, flow = "xtls-rprx-vision")))
        val err = TransportCompatibility.blockingError(vless(Security.REALITY, Transport.GRPC, flow = "xtls-rprx-vision"))
        assertTrue(err!!.contains("flow") && err.contains("tcp"))
    }

    @Test
    fun `vision flow with mux is rejected`() {
        val err = TransportCompatibility.blockingError(
            vless(Security.REALITY, Transport.TCP, flow = "xtls-rprx-vision", mux = true),
        )
        assertTrue(err!!.contains("multiplex"))
    }

    @Test
    fun `standard tls combos stay accepted`() {
        assertNull(TransportCompatibility.blockingError(vless(Security.TLS, Transport.WS)))
        assertNull(TransportCompatibility.blockingError(vless(Security.TLS, Transport.TCP)))
        assertNull(TransportCompatibility.blockingError(vless(Security.TLS, Transport.GRPC)))
        assertNull(TransportCompatibility.blockingError(vless(Security.TLS, Transport.HTTPUPGRADE)))
    }
}

/** v2.9.14: Local Smart Network Optimizer — learning + Fast Connect lookup. */
class NetIntelTest {

    private val NOW = 1_700_000_000_000L

    @Test
    fun `classify maps network types`() {
        assertEquals("WIFI", NetIntel.classify("wifi"))
        assertEquals("CELLULAR", NetIntel.classify("MOBILE"))
        assertEquals("OTHER", NetIntel.classify(null))
    }

    @Test
    fun `no learning keeps the configured strategy`() {
        assertEquals("prefer_ipv4", NetIntel.dnsStrategyFor("prefer_ipv4", null, NOW))
    }

    @Test
    fun `explicit user choice is always respected`() {
        val l = NetworkLearning("WIFI", false, 30, 5, NOW - 1_000)
        assertEquals("ipv4_only", NetIntel.dnsStrategyFor("ipv4_only", l, NOW))
        assertEquals("prefer_ipv6", NetIntel.dnsStrategyFor("prefer_ipv6", l, NOW))
    }

    @Test
    fun `learned broken v6 adapts prefer_ipv4 to ipv4_only`() {
        val l = NetworkLearning("WIFI", false, 30, 3, NOW - 1_000)
        assertEquals("ipv4_only", NetIntel.dnsStrategyFor("prefer_ipv4", l, NOW))
    }

    @Test
    fun `thin or stale evidence never adapts`() {
        val thin = NetworkLearning("WIFI", false, 30, 1, NOW - 1_000)
        val stale = NetworkLearning("WIFI", false, 30, 5, NOW - 8L * 24 * 3600 * 1000)
        assertEquals("prefer_ipv4", NetIntel.dnsStrategyFor("prefer_ipv4", thin, NOW))
        assertEquals("prefer_ipv4", NetIntel.dnsStrategyFor("prefer_ipv4", stale, NOW))
    }

    @Test
    fun `working v6 keeps the configured strategy`() {
        val l = NetworkLearning("WIFI", true, 30, 3, NOW - 1_000)
        assertEquals("prefer_ipv4", NetIntel.dnsStrategyFor("prefer_ipv4", l, NOW))
    }

    @Test
    fun `note accumulates samples and smooths dns latency`() {
        val l1 = NetIntel.note(null, "WIFI", true, 100, NOW)
        assertEquals(1, l1.samples)
        assertEquals(100, l1.dnsMs)
        val l2 = NetIntel.note(l1, "WIFI", true, 200, NOW + 1_000)
        assertEquals(2, l2.samples)
        assertEquals(130, l2.dnsMs) // 100*0.7 + 200*0.3
        // a null verdict keeps the previous one (no evidence != contradiction)
        val l3 = NetIntel.note(l2, "WIFI", null, null, NOW + 2_000)
        assertEquals(true, l3.v6Usable)
        assertEquals(3, l3.samples)
    }

    @Test
    fun `a different network class starts a fresh learning`() {
        val l = NetIntel.note(NetworkLearning("WIFI", true, 100, 5, NOW), "CELLULAR", false, 50, NOW + 1)
        assertEquals("CELLULAR", l.networkClass)
        assertEquals(1, l.samples)
        assertEquals(false, l.v6Usable)
    }
}
