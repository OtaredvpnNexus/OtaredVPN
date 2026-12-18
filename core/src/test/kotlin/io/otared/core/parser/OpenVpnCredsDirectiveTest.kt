package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v135 reconstruction (recycle lost the file): pins the auth-user-pass
 * DIRECTIVE contract — detection with or without an argument, and the
 * canonical `auth-user-pass /dev/null` rewrite (exactly once, arguments gone).
 */
class OpenVpnCredsDirectiveTest {

    @Test
    fun `detection works with and without an argument and case-insensitively`() {
        assertTrue(OpenVpnConfParser.hasAuthUserPass("client\nauth-user-pass"))
        assertTrue(OpenVpnConfParser.hasAuthUserPass("client\nauth-user-pass creds.txt"))
        assertTrue(OpenVpnConfParser.hasAuthUserPass("client\n  AUTH-USER-PASS"))
        assertFalse(OpenVpnConfParser.hasAuthUserPass("client\ndev tun"))
    }

    @Test
    fun `existing directive is rewritten to devnull exactly once with arguments gone`() {
        val profile = "client\nauth-user-pass /sdcard/creds.txt\ndev tun"
        val out = OpenVpnConfParser.withCredentials(profile, "u", "p", java.io.File("/nonexistent"))
        assertEquals(1, Regex("(?m)^auth-user-pass /dev/null$").findAll(out).count())
        assertFalse(out.contains("/sdcard/creds.txt"))
    }

    @Test
    fun `profiles without the directive get devnull appended`() {
        val out = OpenVpnConfParser.withCredentials("client\ndev tun", "", "", java.io.File("/nonexistent"))
        assertTrue(out.contains("auth-user-pass /dev/null"))
    }

    @Test
    fun `summary keeps host port proto and optional cipher`() {
        val parsed = OpenVpnConfParser.parse("client\nremote vpn.example.com 1194 udp\ncipher AES-256-GCM")
        assertEquals("OpenVPN · vpn.example.com:1194 · UDP · AES-256-GCM", OpenVpnConfParser.summary(parsed))
    }
}
