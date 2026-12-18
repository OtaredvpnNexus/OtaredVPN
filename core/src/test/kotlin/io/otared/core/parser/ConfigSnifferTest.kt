package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * v135 reconstruction (recycle lost the file): pins the sniffer contract —
 * lowercase protocol names, the `.text` field is the DECODED body a parser
 * consumes, and normalize strips BOM/zero-width/control noise while keeping
 * markers and case.
 */
class ConfigSnifferTest {

    @Test
    fun `wireguard conf detected case-insensitively`() {
        val s = ConfigSniffer.sniff("[Interface]\nPrivateKey = AAA\n[Peer]\nAllowedIPs = 0.0.0.0/0")
        assertEquals(ConfigSniffer.Kind.WIREGUARD_CONF, s.kind)
        assertEquals("wireguard", s.protocol)
        assertTrue(s.text.contains("PrivateKey"))
    }

    @Test
    fun `openvpn conf detected via client plus ca or remote`() {
        val s = ConfigSniffer.sniff("client\ndev tun\n<ca>\nX\n</ca>\nremote h 1194 udp")
        assertEquals(ConfigSniffer.Kind.OPENVPN_CONF, s.kind)
        assertEquals("openvpn", s.protocol)
    }

    @Test
    fun `share link yields lowercase scheme protocol and text is the link`() {
        val s = ConfigSniffer.sniff("vless://uuid@host:443?security=tls#name")
        assertEquals(ConfigSniffer.Kind.SHARE_LINK, s.kind)
        assertEquals("vless", s.protocol)
        assertEquals("vless://uuid@host:443?security=tls#name", s.text)
    }

    @Test
    fun `multi-line link list reports the count`() {
        val s = ConfigSniffer.sniff("vless://a\nvmess://b\ntrojan://c")
        assertEquals(ConfigSniffer.Kind.LINK_LIST, s.kind)
        assertEquals(3, s.count)
    }

    @Test
    fun `base64 subscription text is the DECODED link list`() {
        val body = "vless://one\nvless://two"
        val wrapped = Base64.getEncoder().encodeToString(body.toByteArray(Charsets.UTF_8))
        val s = ConfigSniffer.sniff(wrapped)
        assertEquals(ConfigSniffer.Kind.LINK_LIST, s.kind)
        assertEquals(body, s.text)
        assertEquals(2, s.count)
    }

    @Test
    fun `https url is NOT a vpn link`() {
        val s = ConfigSniffer.sniff("https://example.com/sub?token=x")
        assertTrue(
            s.kind == ConfigSniffer.Kind.UNKNOWN ||
                (s.kind == ConfigSniffer.Kind.JSON_CONFIG),
        )
        assertFalse(s.kind == ConfigSniffer.Kind.SHARE_LINK)
    }

    @Test
    fun `json config detected`() {
        val s = ConfigSniffer.sniff("{\"outbounds\":[],\"inbounds\":[]}")
        assertEquals(ConfigSniffer.Kind.JSON_CONFIG, s.kind)
        assertEquals("json", s.protocol)
    }

    @Test
    fun `normalize strips bom zwsp crlf and control chars but keeps case and markers`() {
        val raw = "\uFEFFclie\u200Bnt\r\n#otared-USER: dQ==\u0007\ndev tun"
        val n = ConfigSniffer.normalize(raw)
        assertFalse(n.contains('\uFEFF'))
        assertFalse(n.contains('\u200B'))
        assertFalse(n.contains('\u0007'))
        assertFalse(n.contains('\r'))
        assertTrue(n.contains("client"))
        assertTrue(n.contains("#otared-USER: dQ=="))
    }

    @Test
    fun `protocolName maps display names`() {
        assertEquals("VMess", ConfigSniffer.protocolName("vmess"))
        assertEquals("Hysteria 2", ConfigSniffer.protocolName("hy2"))
        assertEquals("WireGuard", ConfigSniffer.protocolName("wg"))
    }
}
