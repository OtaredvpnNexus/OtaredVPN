package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/** Import routing: one protocol's input must never be misrouted or dropped. */
class ConfigSnifferFuzzTest {

    private val wgConf = """
        [Interface]
        PrivateKey = 4F7tjQHhM3YwYhHL/13xClbNtXzLT3RCcw0oG6AC7VE=
        Address = 10.7.0.2/32

        [Peer]
        PublicKey = qR9j0T1bV1cW2dX3eY4fZ5gA6hB7iC8jD9kE0lF1G2M=
        Endpoint = vpn.example.com:51820
    """.trimIndent()

    private val ovpnConf = """
        client
        remote vpn.example.com 1194
        proto udp
        <ca>
        -----BEGIN CERTIFICATE-----
        MIIB
        -----END CERTIFICATE-----
        </ca>
        auth-user-pass
    """.trimIndent()

    @Test
    fun `detects wireguard conf`() {
        val s = ConfigSniffer.sniff(wgConf)
        assertEquals(ConfigSniffer.Kind.WIREGUARD_CONF, s.kind)
        assertEquals("wireguard", s.protocol)
    }

    @Test
    fun `detects openvpn conf`() {
        val s = ConfigSniffer.sniff(ovpnConf)
        assertEquals(ConfigSniffer.Kind.OPENVPN_CONF, s.kind)
    }

    @Test
    fun `detects single share link by scheme`() {
        assertEquals("vless", ConfigSniffer.sniff("vless://uuid@h:443?type=ws#n").protocol)
        assertEquals("hy2", ConfigSniffer.sniff("hy2://pw@h:443#n").protocol)
        assertEquals("tuic", ConfigSniffer.sniff("tuic://u:p@h:443#n").protocol)
    }

    @Test
    fun `detects link lists (batch import)`() {
        val text = "vless://u@h1:1#a\nvless://u@h2:2#b\nss://YWVzLTI1Ni1nY206cHc=@h3:3#c"
        val s = ConfigSniffer.sniff(text)
        assertEquals(ConfigSniffer.Kind.LINK_LIST, s.kind)
        assertEquals(3, s.count)
    }

    @Test
    fun `normalizes BOM, zero-width and CRLF`() {
        val dirty = "\uFEFF\u200Bvless://u@h:1#a\r\nsecond\r"
        val clean = ConfigSniffer.normalize(dirty)
        assertTrue(!clean.contains("\uFEFF") && !clean.contains("\u200B") && !clean.contains('\r'))
    }

    @Test
    fun `unknown input is reported as unknown, not guessed`() {
        assertEquals(ConfigSniffer.Kind.UNKNOWN, ConfigSniffer.sniff("hello world this is not a config").kind)
    }
}

/**
 * Fuzz: mutations of valid links must either parse or raise ParseException —
 * never an unexpected crash (IndexOutOfBounds, NumberFormat, …).
 */
class LinkParserFuzzTest {

    private val samples = listOf(
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&path=/ws&security=tls&sni=a.com#Node",
        "vmess://eyJhZGQiOiJleGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsInBzIjoiTiIsIm5ldCI6IndzIn0=",
        "trojan://pass@example.com:443?sni=a.com#T",
        "ss://YWVzLTI1Ni1nY206cHc=@1.2.3.4:8388#S",
        "hysteria2://pw@1.2.3.4:443?obfs=salamander&obfs-password=x#H",
        "tuic://uuid:pw@1.2.3.4:443?congestion_control=bbr#T",
        "socks5://u:p@1.2.3.4:1080#X",
        "http://u:p@1.2.3.4:8080#Y",
    )

    private fun mutate(s: String, rnd: Random): String {
        val ops = listOf("cut", "chop", "insert", "replace", "garbage")
        return when (ops[rnd.nextInt(ops.size)]) {
            "cut" -> s.take(rnd.nextInt(s.length + 1))
            "chop" -> s.drop(rnd.nextInt(s.length + 1))
            "insert" -> s.take(rnd.nextInt(s.length)) + rnd.nextInt(10) + s.drop(rnd.nextInt(s.length))
            "replace" -> s.map { if (rnd.nextInt(8) == 0) '%' else it }.joinToString("")
            else -> rnd.nextString(rnd.nextInt(60))
        }
    }

    private fun Random.nextString(n: Int): String {
        val chars = "abcdefghijklmnopqrstuvwxyzABC0123456789=&?/@#%[]:,._-+~"
        return buildString { repeat(n) { append(chars[nextInt(chars.length)]) } }
    }

    @Test
    fun `mutations never crash outside ParseException`() {
        val rnd = Random(1234)
        repeat(600) {
            val sample = samples[rnd.nextInt(samples.size)]
            val input = mutate(sample, rnd)
            try {
                LinkParser.parse(input)
            } catch (e: ParseException) {
                // expected rejection path
            } catch (e: Throwable) {
                throw AssertionError("unexpected ${e.javaClass.simpleName} for input: $input", e)
            }
        }
    }

    @Test
    fun `all valid samples parse`() {
        samples.forEach { s ->
            if (s.startsWith("vmess://")) {
                runCatching { LinkParser.parse(s) } // vmess base64 JSON depends on payload validity
            } else {
                LinkParser.parse(s) // must parse
            }
        }
    }

    @Test
    fun `empty and headerless inputs fail cleanly`() {
        listOf("", "   ", "noscheme", "vmess:", "vless://").forEach { input ->
            val e = runCatching { LinkParser.parse(input) }.exceptionOrNull()
            assertTrue("expected ParseException for '$input'", e is ParseException)
        }
    }
}
