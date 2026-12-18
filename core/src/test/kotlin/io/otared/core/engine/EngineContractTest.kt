package io.otared.core.engine

import io.otared.core.model.ConnectionPhase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Connectivity-parity audit (Phase 3): contract tests for the unified engine
 * contract — registry discovery, validation routing through the REAL parsers,
 * and consistency with CompatibilityMatrix.ENGINE_AVAILABILITY.
 */
class EngineContractTest {

    // valid wg-quick conf (44-char base64 keys, 32 raw bytes each)
    private val wgPriv = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
    private val wgPub = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
    private val wgConf = buildString {
        addLine("[Interface]")
        addLine("PrivateKey = $wgPriv")
        addLine("Address = 10.7.0.2/32")
        addLine("DNS = 1.1.1.1")
        addLine("")
        addLine("[Peer]")
        addLine("PublicKey = $wgPub")
        addLine("AllowedIPs = 0.0.0.0/0, ::/0")
        addLine("Endpoint = wg.example.com:51820")
    }

    private fun StringBuilder.addLine(s: String) { append(s); append("\n") }

    private val ovpnConf = """
        client
        dev tun
        proto udp
        remote vpn.example.com 1194
        auth-user-pass
        <ca>
        -----BEGIN CERTIFICATE-----
        MIIBkTCB+wIJAKkKZqYWnUPKMA0GCSqGSIb3DQEBCwUAMB0xGzAZBgNVBAMM
        EnRlc3QuZXhhbXBsZS5jb20wIBcNMTkwMTAxMDAwMDAwWhgPMjExODAxMDEw
        -----END CERTIFICATE-----
        </ca>
    """.trimIndent()

    private val vlessLink = "vless://11111111-2222-3333-4444-555555555555@srv.example.com:443?type=ws&security=tls#node1"

    @Before fun cleanRegistry() = EngineRegistry.clear()

    // ---------- registry ----------

    @Test
    fun `registry discovers registered engines and replaces by id`() {
        val fake = FakeEngine(EngineId.SINGBOX)
        EngineRegistry.register(fake)
        assertEquals(1, EngineRegistry.count())
        val other = FakeEngine(EngineId.SINGBOX)
        EngineRegistry.register(other)
        assertEquals(1, EngineRegistry.count()) // replaced, not duplicated
        assertEquals(other, EngineRegistry.byId(EngineId.SINGBOX))
        assertNull(EngineRegistry.byId(EngineId.AETHER))
    }

    @Test
    fun `bundled engine availability matches CompatibilityMatrix`() {
        val entries = CompatibilityMatrix.ENGINE_AVAILABILITY
        assertTrue(entries.first { it.id == "singbox" }.available)
        assertTrue(entries.first { it.id == "wireguard" }.available)
        assertTrue(entries.first { it.id == "openvpn" }.available)
        assertTrue(entries.none { it.id == "xray" })
        assertTrue(!entries.first { it.id == "v2fly" }.available)
        assertEquals(EngineId.V2FLY.bundled, entries.first { it.id == "v2fly" }.available)
        assertEquals(EngineId.SINGBOX.bundled, entries.first { it.id == "singbox" }.available)
    }

    // ---------- validation routing ----------

    @Test
    fun `empty payload is rejected for every engine with a hint`() {
        EngineId.values().forEach { id ->
            val out = EngineValidator.validate(id, "   ")
            assertTrue("empty must be Invalid for $id", out is ValidationOutcome.Invalid)
            assertTrue((out as ValidationOutcome.Invalid).hint.isNotBlank())
        }
    }

    @Test
    fun `vless link validates on the singbox engine`() {
        val out = EngineValidator.validate(EngineId.SINGBOX, vlessLink)
        val valid = out as ValidationOutcome.Valid
        assertEquals(EngineId.SINGBOX, valid.engine)
        assertEquals("VLESS", valid.protocol)
    }

    @Test
    fun `wg-quick conf validates on the wireguard engine`() {
        val out = EngineValidator.validate(EngineId.WIREGUARD, wgConf)
        val valid = out as ValidationOutcome.Valid
        assertEquals(EngineId.WIREGUARD, valid.engine)
        assertEquals("WireGuard", valid.protocol)
    }

    @Test
    fun `wg-quick conf routed to singbox is rejected with engine-ownership hint`() {
        val out = EngineValidator.validate(EngineId.SINGBOX, wgConf)
        val invalid = out as ValidationOutcome.Invalid
        assertTrue("hint must point at the owning engine", invalid.hint.contains("WIREGUARD"))
    }

    @Test
    fun `garbage is rejected as unrecognized`() {
        val out = EngineValidator.validate(EngineId.SINGBOX, "definitely not a vpn config")
        assertTrue(out is ValidationOutcome.Invalid)
        assertTrue((out as ValidationOutcome.Invalid).reason.contains("unrecognized"))
    }

    @Test
    fun `openvpn conf validates with host and port`() {
        val out = EngineValidator.validate(EngineId.OPENVPN, ovpnConf)
        val valid = out as ValidationOutcome.Valid
        assertEquals(EngineId.OPENVPN, valid.engine)
        assertTrue("protocol should carry the endpoint", valid.protocol.contains("vpn.example.com:1194"))
    }

    @Test
    fun `openvpn garbage is rejected with recovery hint`() {
        val out = EngineValidator.validate(EngineId.OPENVPN, "hello world")
        assertTrue(out is ValidationOutcome.Invalid)
        assertTrue((out as ValidationOutcome.Invalid).hint.contains(".ovpn"))
    }

    @Test
    fun `v2fly reports unsupported honestly and recommends sing-box`() {
        val v2flyOut = EngineValidator.validate(EngineId.V2FLY, vlessLink)
        val invalid = v2flyOut as ValidationOutcome.Invalid
        assertTrue(invalid.reason.contains("v2fly"))
        assertTrue(invalid.hint.contains("sing-box"))
    }

    @Test
    fun `interface default delegates validate to EngineValidator`() {
        EngineRegistry.register(FakeEngine(EngineId.SINGBOX))
        val out = EngineRegistry.byId(EngineId.SINGBOX)!!.validate(vlessLink)
        assertEquals(EngineId.SINGBOX, (out as ValidationOutcome.Valid).engine)
    }

    /** Minimal contract implementation for registry tests. */
    private class FakeEngine(id: EngineId) : EngineContract {
        override val capabilities = EngineCapabilities(
            id = id, available = true, tunModel = TunModel.LIBBOX_SHARED_TUN,
            protocols = emptySet(), importFormats = emptyList(), cancelDuringStart = true,
            boundedDisconnect = true, reconnectAttempts = 3,
        )
        override fun currentPhase(): ConnectionPhase = ConnectionPhase.DISCONNECTED
    }
}
