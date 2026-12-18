package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.util.Base64

/**
 * v135 reconstruction (recycle lost the file): pins the v114 creds-marker
 * contract — credentials ride the profile TEXT as base64 markers, the core
 * never reads a credential file, and NOTHING is written to disk.
 */
class CredsMarkersTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun b64(s: String) = Base64.getEncoder().encodeToString(s.toByteArray(Charsets.UTF_8))

    @Test
    fun `markers are base64 of the exact credentials`() {
        val out = OpenVpnConfParser.withCredentials("client\nauth-user-pass", "ali", "s3cret", tmp.root)
        assertTrue(out.contains("\n#otared-user: ${b64("ali")}"))
        assertTrue(out.contains("\n#otared-pass: ${b64("s3cret")}"))
    }

    @Test
    fun `nothing is written to the given directory`() {
        OpenVpnConfParser.withCredentials("client\nauth-user-pass", "u", "p", tmp.root)
        val files = tmp.root.listFiles() ?: emptyArray()
        assertEquals(0, files.size)
    }

    @Test
    fun `blank credentials produce no markers`() {
        val out = OpenVpnConfParser.withCredentials("client\nauth-user-pass", "", "", tmp.root)
        assertFalse(out.contains("#otared-user:"))
        assertFalse(out.contains("#otared-pass:"))
        assertTrue(out.contains("auth-user-pass /dev/null"))
    }

    @Test
    fun `markers survive the Ovpn3Minimal whitelist transform`() {
        val credentialed = OpenVpnConfParser.withCredentials(
            "client\ndev tun\nauth-user-pass auth.txt\n<ca>\nX\n</ca>", "u", "p", tmp.root,
        )
        val minimal = Ovpn3Minimal.build(credentialed, "h", 1194, "udp")!!
        assertTrue(minimal.contains("auth-user-pass /dev/null"))
        assertTrue(minimal.contains("#otared-user: ${b64("u")}"))
        assertTrue(minimal.contains("#otared-pass: ${b64("p")}"))
        // the original file-path argument must NOT survive
        assertFalse(minimal.contains("auth.txt"))
    }
}
