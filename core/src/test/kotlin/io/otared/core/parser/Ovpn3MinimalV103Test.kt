package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v135 reconstruction (the sandbox recycle lost the file): pins the
 * Ovpn3Minimal WHITELIST contract — v1.0.3 semantics kept.
 */
class Ovpn3MinimalV103Test {

    private val ca = "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>"

    @Test
    fun `pinned coords come first and source remotes are deduped`() {
        val profile = """
            client
            dev tun
            remote fallback1.example.com 1194 udp
            remote fallback2.example.com 1194 udp
            $ca
        """.trimIndent()
        val out = Ovpn3Minimal.build(profile, "pinned.example.com", 443, "tcp")!!
        val lines = out.lines()
        // synthesis then the pinned triple
        assertEquals("client", lines[0])
        assertEquals("dev tun", lines[1])
        assertEquals("remote pinned.example.com 443 tcp", lines[2])
        // provider failover order preserved; pinned coords not repeated
        assertTrue("remote fallback1.example.com 1194 udp" in lines)
        assertTrue("remote fallback2.example.com 1194 udp" in lines)
        assertFalse(out.contains("remote pinned.example.com 443 tcp\nremote pinned.example.com"))
    }

    @Test
    fun `2x-only junk is dropped and whitelist survives`() {
        val profile = """
            client
            dev tun
            user nobody
            group nogroup
            script-security 2
            up /bin/up
            down /bin/down
            tun-mtu 1400
            cipher AES-256-GCM
            verb 3
            $ca
        """.trimIndent()
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertFalse(out.contains("user nobody"))
        assertFalse(out.contains("group nogroup"))
        assertFalse(out.contains("script-security"))
        assertFalse(out.contains("/bin/up"))
        assertTrue(out.contains("tun-mtu 1400"))
        assertTrue(out.contains("cipher AES-256-GCM"))
    }

    @Test
    fun `tls blocks carried verbatim and full-tunnel guarantees always appended`() {
        val profile = "client\nremote h 1194 udp\n$ca\n<key>\nPRIVATE\n</key>"
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertTrue(out.contains("<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>"))
        assertTrue(out.contains("<key>\nPRIVATE\n</key>"))
        assertTrue(out.contains("redirect-gateway def1"))
        assertTrue(out.contains("dhcp-option DNS 1.1.1.1"))
        assertTrue(out.trimEnd().endsWith("verb 4"))
    }

    @Test
    fun `no inline ca block returns null`() {
        assertNull(Ovpn3Minimal.build("client\ndev tun\nremote h 1194 udp", "h", 1194, "udp"))
    }

    @Test
    fun `otared markers pass through the transform`() {
        val profile = "client\ndev tun\n#otared-user: dXNlcg==\n#otared-pass: cGFzcw==\n$ca"
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertTrue(out.contains("#otared-user: dXNlcg=="))
        assertTrue(out.contains("#otared-pass: cGFzcw=="))
    }

    @Test
    fun `remote normalize strips udp4-udp6 and maps tcp-client`() {
        val profile = "client\nremote a 1194 udp4\nremote b 1194 udp6\nremote c 443 tcp-client\n$ca"
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertTrue(out.contains("remote a 1194 udp"))
        assertTrue(out.contains("remote b 1194 udp"))
        assertTrue(out.contains("remote c 443 tcp"))
        assertFalse(out.contains("udp4") || out.contains("udp6") || out.contains("tcp-client"))
    }
}
