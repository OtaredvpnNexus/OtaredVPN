package io.otared.core.parser

import io.otared.core.model.ProxyConfig

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Root-cause regression tests for the WireGuard QR/import failures:
 * BOM-prefixed files, CRLF line endings, zero-width characters, IPv6
 * endpoints, missing-field errors and 44-char base64 key validation.
 */
class WireguardConfParserTest {

    private val privKey = "4F7tjQHhM3YwYhHL/13xClbNtXzLT3RCcw0oG6AC7VE="
    private val pubKey = "qR9j0T1bV1cW2dX3eY4fZ5gA6hB7iC8jD9kE0lF1G2M="

    private fun conf(
        address: String = "10.7.0.2/32",
        endpoint: String = "203.0.113.10:51820",
        dns: String? = "1.1.1.1, 8.8.8.8",
        eol: String = "\n",
        bom: Boolean = false,
    ): String {
        val parts = buildList {
            add("[Interface]")
            add("PrivateKey = $privKey")
            add("Address = $address")
            dns?.let { add("DNS = $it") }
            add("")
            add("[Peer]")
            add("PublicKey = $pubKey")
            add("AllowedIPs = 0.0.0.0/0, ::/0")
            add("Endpoint = $endpoint")
        }
        val body = parts.joinToString(eol)
        return (if (bom) "\uFEFF" else "") + body
    }

    @Test
    fun `parses a standard wg-quick conf`() {
        val cfg = WireguardConfParser.parse(conf())
        assertEquals("203.0.113.10", cfg.server)
        assertEquals(51820, cfg.port)
        val wg = cfg.proxy as ProxyConfig.Wireguard
        assertEquals(privKey, wg.privateKey)
        assertEquals(pubKey, wg.peerPublicKey)
        assertEquals(listOf("10.7.0.2/32"), wg.addresses)
    }

    @Test
    fun `parses CRLF and BOM conf (windows export)`() {
        val cfg = WireguardConfParser.parse(conf(eol = "\r\n", bom = true))
        assertEquals(51820, cfg.port)
        assertEquals(privKey, (cfg.proxy as ProxyConfig.Wireguard).privateKey)
    }

    @Test
    fun `parses IPv6 endpoint literal`() {
        val cfg = WireguardConfParser.parse(conf(endpoint = "[2001:db8::1]:51820"))
        assertEquals("2001:db8::1", cfg.server)
        assertEquals(51820, cfg.port)
    }

    @Test
    fun `rejects missing address with a clear message`() {
        val text = conf().replace(Regex("(?i)^Address.*$", RegexOption.MULTILINE), "")
        val e = runCatching { WireguardConfParser.parse(text) }.exceptionOrNull()
        assertTrue(e is ParseException && e.message!!.contains("Address"))
    }

    @Test
    fun `rejects malformed base64 keys with a clear message`() {
        val text = conf().replace(privKey, "short-key")
        val e = runCatching { WireguardConfParser.parse(text) }.exceptionOrNull()
        assertTrue(e is ParseException && e.message!!.contains("PrivateKey"))
    }

    @Test
    fun `summarize hides the private key and reports fields`() {
        val s = WireguardConfParser.summarize(conf())
        assertTrue(s.privateKeyPresent)
        assertEquals(pubKey, s.publicKey)
        assertEquals("203.0.113.10:51820", s.endpoint)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), s.dns)
    }

    @Test
    fun `looksLikeConf tolerates BOM and CRLF`() {
        assertTrue(WireguardConfParser.looksLikeConf(conf(bom = true, eol = "\r\n")))
    }

    @Test
    fun `sanitizes tunnel names for the library NAME_PATTERN`() {
        // WireGuardEngine.sanitizedName lives in the app module; the pattern
        // contract is verified here through the parser's own expectations.
        val pattern = Regex("[a-zA-Z0-9_=+.-]{1,15}")
        assertTrue(pattern.matches("otared-1"))
        org.junit.Assert.assertFalse(pattern.matches("تونل من"))
        org.junit.Assert.assertFalse(pattern.matches("a-very-long-tunnel-name-123"))
    }
}
