package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v135 reconstruction (recycle lost the file): pins that the TUN device
 * synthesis (`dev tun` exactly once) and the creds markers both survive the
 * Ovpn3Minimal whitelist transform together.
 */
class TunPrefixAndCredsTest {

    @Test
    fun `dev tun is synthesized exactly once even when the source repeats it`() {
        val profile = "client\ndev tun\ndev tun\n<ca>\nX\n</ca>"
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertEquals(1, Regex("(?m)^dev tun$").findAll(out).count())
    }

    @Test
    fun `tun-mtu and dev survive while dev-node and dev-type junk does not`() {
        val profile = "client\ndev tun\ndev-node /dev/tun\ndev-type tun\ntun-mtu 1400\n<ca>\nX\n</ca>"
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertTrue(out.contains("dev tun"))
        assertTrue(out.contains("tun-mtu 1400"))
        assertFalse(out.contains("dev-node"))
        assertFalse(out.contains("dev-type"))
    }

    @Test
    fun `creds markers ride the minimal profile untouched`() {
        val profile = "client\ndev tun\n#otared-user: dQ==\n#otared-pass: cA==\n<ca>\nX\n</ca>"
        val out = Ovpn3Minimal.build(profile, "h", 1194, "udp")!!
        assertTrue(out.contains("#otared-user: dQ=="))
        assertTrue(out.contains("#otared-pass: cA=="))
    }
}
