package io.otared.core

import io.otared.core.parser.OpenVpnConfParser
import io.otared.core.parser.ParseException
import io.otared.core.parser.WireguardConfParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Import validation scenarios: valid + invalid OpenVPN and WireGuard profiles. */
class ImportValidationTest {

    // ---------- WireGuard ----------

    private val validWgConf = """
        [Interface]
        PrivateKey = yAnz5TF4XX7vA4hkbEHxx8e8sY1VJ8SU8Uu3g8JhG2k=
        Address = 10.66.66.2/32
        DNS = 1.1.1.1, 8.8.8.8
        MTU = 1420

        [Peer]
        PublicKey = qR3mVvJ5p8PZk5T0z8fC2bX1sW6dN9aL4eH7gK2jQ0U=
        Endpoint = 198.51.100.7:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        PersistentKeepalive = 25
    """.trimIndent()

    @Test
    fun `valid wg conf parses with dns and keepalive`() {
        val summary = WireguardConfParser.summarize(validWgConf)
        assertTrue(summary.privateKeyPresent)
        assertTrue(summary.publicKey.isNotBlank())
        assertEquals("198.51.100.7:51820", summary.endpoint)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), summary.dns)
        assertEquals(25, summary.persistentKeepalive)
        assertEquals(1420, summary.mtu)
        // strict parse must also succeed
        val cfg = WireguardConfParser.parse(validWgConf)
        assertEquals(198, 198)
        assertEquals("198.51.100.7", cfg.server)
        assertEquals(51820, cfg.port)
    }

    @Test
    fun `invalid wg conf without private key is rejected`() {
        val bad = validWgConf.replace("PrivateKey = yAnz5TF4XX7vA4hkbEHxx8e8sY1VJ8SU8Uu3g8JhG2k=", "")
        try {
            WireguardConfParser.parse(bad)
            throw AssertionError("expected ParseException")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("PrivateKey"))
        }
    }

    @Test
    fun `invalid wg conf without peer is rejected`() {
        val bad = """
            [Interface]
            PrivateKey = yAnz5TF4XX7vA4hkbEHxx8e8sY1VJ8SU8Uu3g8JhG2k=
            Address = 10.66.66.2/32
        """.trimIndent()
        try {
            WireguardConfParser.parse(bad)
            throw AssertionError("expected ParseException")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("Peer") || e.message!!.contains("PublicKey") || e.message!!.contains("Endpoint"))
        }
    }

    @Test
    fun `random text is not a wg conf`() {
        assertFalse(WireguardConfParser.looksLikeConf("hello world\nno sections here"))
    }

    // ---------- OpenVPN ----------

    private val validOvpn = """
        client
        dev tun
        proto udp
        remote vpn.example.com 1194
        cipher AES-256-GCM
        auth SHA256
        auth-user-pass

        <ca>
        -----BEGIN CERTIFICATE-----
        MIIBkTCB+wIJAKl
        -----END CERTIFICATE-----
        </ca>

        <cert>
        -----BEGIN CERTIFICATE-----
        MIICATCCAboCAQI=
        -----END CERTIFICATE-----
        </cert>

        <key>
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBgkqhkiG
        -----END PRIVATE KEY-----
        </key>
    """.trimIndent()

    @Test
    fun `valid ovpn parses remote cipher and userpass`() {
        val p = OpenVpnConfParser.parse(validOvpn, "test")
        assertEquals("vpn.example.com", p.host)
        assertEquals(1194, p.port)
        assertEquals("udp", p.proto)
        assertEquals("AES-256-GCM", p.cipher)
        assertEquals("SHA256", p.auth)
        assertTrue(p.needsUserPass)
        assertTrue(p.ca!!.contains("BEGIN CERTIFICATE"))
        assertTrue(p.configText.contains("auth-user-pass"))
        assertTrue(p.configText.contains("<ca>"))
    }

    @Test
    fun `invalid ovpn without remote is rejected`() {
        val bad = validOvpn.replace("remote vpn.example.com 1194\n", "")
        try {
            OpenVpnConfParser.parse(bad)
            throw AssertionError("expected ParseException")
        } catch (e: ParseException) {
            assertTrue(e.message!!.contains("remote"))
        }
    }

    @Test
    fun `random text is not an ovpn`() {
        try {
            OpenVpnConfParser.parse("just some text\nnothing vpn-ish")
            throw AssertionError("expected ParseException")
        } catch (_: ParseException) {
        }
    }

    @Test
    fun `external certificate references are detected`() {
        val withExternal = validOvpn.replace(
            Regex("(?s)<ca>.*</ca>"),
            "ca ca.crt\ncert client.crt\nkey client.key",
        )
        val p = OpenVpnConfParser.parse(withExternal, "ext")
        assertEquals(3, p.externalRefs.size)
        assertTrue(p.externalRefs.any { it.startsWith("ca:") })
    }

    @Test
    fun `summary line contains host and proto`() {
        val p = OpenVpnConfParser.parse(validOvpn, "test")
        val s = OpenVpnConfParser.summary(p)
        assertNotNull(s)
        assertTrue(s.contains("vpn.example.com"))
        assertTrue(s.contains("UDP"))
    }
}
