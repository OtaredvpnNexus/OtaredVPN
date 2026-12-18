package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v89: the ovpn3-minimal whitelist generator must keep the TLS material and
 *  the negotiated parameters, and drop everything the strict OpenVPN3 parser
 *  may reject (the bytecode-proven silent-death cause). */
class Ovpn3MinimalTest {

    private val profile = """
client
dev tun
proto udp
remote s4dl.example 8080
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name otared name
cipher AES-256-CBC
auth SHA256
comp-lzo adaptive
tun-mtu 1500
reneg-sec 0
user nobody
group nogroup
mute-replay-warnings
mssfix 1400
socket-flags TCP_NODELAY=1
float
<ca>
-----BEGIN CERTIFICATE-----
CA-BODY-LINE
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
CERT-BODY-LINE
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
KEY-BODY-LINE
-----END PRIVATE KEY-----
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
TLSCRYPT-BODY-LINE
-----END OpenVPN Static key V1-----
</tls-crypt>
""".trimIndent()

    @Test
    fun `keeps tls material and negotiated params`() {
        val out = Ovpn3Minimal.build(profile, "81.28.254.71", 8080, "tcp")!!
        assertTrue(out.contains("proto tcp"))
        assertTrue(out.contains("remote 81.28.254.71 8080"))
        assertTrue(out.contains("<ca>\n-----BEGIN CERTIFICATE-----"))
        assertTrue(out.contains("<cert>"))
        assertTrue(out.contains("<key>"))
        assertTrue(out.contains("<tls-crypt>"))
        assertTrue(out.contains("cipher AES-256-CBC"))
        assertFalse("libovpn3 unsupported data-ciphers must not be emitted", out.contains("data-ciphers"))
        assertFalse("libovpn3 unsupported persist-key must not be emitted", out.contains("persist-key"))
        assertFalse("libovpn3 unsupported persist-tun must not be emitted", out.contains("persist-tun"))
        assertTrue(out.contains("auth SHA256"))
        assertTrue(out.contains("remote-cert-tls server"))
        assertTrue(out.contains("verify-x509-name otared name"))
        assertTrue(out.contains("tun-mtu 1500"))
        assertTrue(out.contains("redirect-gateway def1"))
        assertTrue(out.contains("verb 4"))
    }

    @Test
    fun `drops openvpn2-only directives`() {
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertFalse(out.contains("user nobody"))
        assertFalse(out.contains("group"))
        assertFalse(out.contains("mute-replay-warnings"))
        assertFalse(out.contains("mssfix"))
        assertFalse(out.contains("socket-flags"))
        assertFalse(out.contains("float"))
        // v95: the pinned coordinates come FIRST; the config's own remote
        // entries intentionally REMAIN as the core's failover tail
        // (multi-remote, official-app behavior) — assert the pinned entry
        // leads instead of asserting the source host is gone.
        val firstRemote = out.lineSequence().first { it.startsWith("remote ") }
        assertTrue(firstRemote.startsWith("remote h 1194 "))
    }

    @Test
    fun `tls-auth keeps key-direction`() {
        val p = profile
            .replace("<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\nTLSCRYPT-BODY-LINE\n-----END OpenVPN Static key V1-----\n</tls-crypt>", "")
            .replace("cipher AES-256-CBC\n", "cipher AES-256-CBC\nkey-direction 1\n")
            .plus("\n<tls-auth>\nTA-BODY\n</tls-auth>")
        val out = Ovpn3Minimal.build(p, "h", 1194, "udp")!!
        assertTrue(out.contains("<tls-auth>"))
        assertTrue(out.contains("key-direction 1"))
        assertFalse(out.contains("<tls-crypt>"))
    }

    @Test
    fun `missing ca returns null`() {
        val p = profile.replace(Regex("(?s)<ca>.*?</ca>"), "")
        assertNull(Ovpn3Minimal.build(p, "h", 1194, "udp"))
    }

    @Test
    fun `data-ciphers without explicit cipher adapts to strong cipher without emitting unsupported directives`() {
        val p = profile.replace("cipher AES-256-CBC", "data-ciphers AES-128-GCM:AES-256-GCM\ndata-ciphers-fallback AES-256-CBC")
        val out = Ovpn3Minimal.build(p, "h", 1194, "udp")!!
        assertFalse(out.contains("data-ciphers"))
        assertFalse(out.contains("data-ciphers-fallback"))
        assertTrue(out.contains("cipher AES-256-GCM"))
        assertNotNull(out)
    }
}
