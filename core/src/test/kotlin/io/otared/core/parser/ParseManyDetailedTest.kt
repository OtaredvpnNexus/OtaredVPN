package io.otared.core.parser

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v129: per-line error REPORTING for multi-line payloads. Previously the
 * errors list was collected but discarded unless EVERY line failed — a
 * subscription with 30 malformed entries out of 100 imported 70 with zero
 * feedback. parseManyDetailed surfaces the failures; parseMany keeps its
 * exact historical behavior (delegating to the detailed variant).
 */
class ParseManyDetailedTest {

    private val good1 = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?type=ws&security=tls#s1"
    private val good2 = "ss://" + java.util.Base64.getEncoder()
        .encodeToString("aes-256-gcm:testpass123".toByteArray()) + "@127.0.0.1:8388#ss1"

    @Test
    fun `mixed payload reports per-line errors instead of dropping them silently`() {
        val payload = listOf(good1, "not a link", good2, "unknown://x", "").joinToString("\n")
        val r = LinkParser.parseManyDetailed(payload)
        assertEquals(2, r.configs.size)
        assertEquals(2, r.errors.size)
        // and parseMany still returns exactly the valid subset
        assertEquals(r.configs, LinkParser.parseMany(payload))
    }

    @Test
    fun `clean payload has zero errors and identical configs`() {
        val payload = listOf(good1, good2).joinToString("\n")
        val r = LinkParser.parseManyDetailed(payload)
        assertEquals(2, r.configs.size)
        assertTrue(r.errors.isEmpty())
    }

    @Test
    fun `all-invalid payload - detailed reports errors, parseMany still throws`() {
        val payload = "not a link\nunknown://x"
        val r = LinkParser.parseManyDetailed(payload)
        assertEquals(0, r.configs.size)
        assertEquals(2, r.errors.size)
        val thrown = runCatching { LinkParser.parseMany(payload) }.exceptionOrNull()
        assertTrue("parseMany must keep its throw-on-all-invalid behavior", thrown is ParseException)
        assertTrue(thrown!!.message!!.contains("no valid configs"))
    }
}
