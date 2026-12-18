package io.otared.core.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsMessageParserTest {

    /** Builds a real wire-format TXT response for whoami-style resolvers. */
    private fun txtResponse(id: Int, rcode: Int = 0, ips: List<String>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val d = java.io.DataOutputStream(out)
        d.writeShort(id)
        d.writeShort(0x8180 or rcode)
        d.writeShort(1); d.writeShort(ips.size); d.writeShort(0); d.writeShort(0)
        // question
        "abc123.whoami.ds.akahelp.net".split('.').forEach { l -> d.writeByte(l.length); d.write(l.toByteArray()); }
        d.writeByte(0); d.writeShort(16); d.writeShort(1)
        ips.forEach { ip ->
            d.writeByte(0xC0); d.writeByte(12) // name pointer to question
            d.writeShort(16); d.writeShort(1); d.writeInt(30)
            val txt = ip.toByteArray(Charsets.US_ASCII)
            d.writeShort(txt.size + 1)
            d.writeByte(txt.size); d.write(txt)
        }
        return out.toByteArray()
    }

    @Test
    fun `round trips a TXT response`() {
        val resp = txtResponse(0x4a1d, ips = listOf("1.2.3.4:53"))
        val answers = DnsMessageParser.parseTxtResponse(resp, 0x4a1d)
        assertEquals(1, answers.size)
        assertEquals(listOf("1.2.3.4:53"), answers[0].texts)
    }

    @Test
    fun `mismatched id rejected and error rcodes return empty`() {
        assertTrue(runCatching { DnsMessageParser.parseTxtResponse(txtResponse(1, ips = listOf("x")), 0x4a1d) }.isFailure)
        // v2.5.3: error rcodes are normal DNS outcomes → empty answers, no throw
        assertTrue(DnsMessageParser.parseTxtResponse(txtResponse(0x4a1d, rcode = 2, ips = listOf("x")), 0x4a1d).isEmpty())
        assertTrue(runCatching { DnsMessageParser.parseTxtResponse(ByteArray(4), 0x4a1d) }.isFailure)
    }

    @Test
    fun `query builder produces a well-formed packet`() {
        val q = DnsMessageParser.buildTxtQuery("a.b.c", 7)
        val id = ((q[0].toInt() and 0xFF) shl 8) or (q[1].toInt() and 0xFF)
        assertEquals(7, id)
        assertTrue(DnsMessageParser.randomQueryLabel().startsWith("otared-"))
    }
}

class QualityStatsTest {

    @Test
    fun `jitter loss and averages are exact`() {
        val s = QualityStats.summarize(listOf(20.0, 30.0, 40.0), attempts = 4)
        assertEquals(30.0, s.avgMs, 0.0001)
        assertEquals(10.0, s.jitterMs, 0.0001)
        assertEquals(1, s.lost)
        assertEquals(25.0, s.lossPercent, 0.0001)
        assertEquals(20.0, s.minMs, 0.0001)
        assertEquals(40.0, s.maxMs, 0.0001)
    }

    @Test
    fun `all lost yields honest empty summary`() {
        val s = QualityStats.summarize(emptyList(), attempts = 5)
        assertEquals(100.0, s.lossPercent, 0.0001)
        assertEquals(0, s.successful)
    }

    @Test
    fun `single sample has zero jitter`() {
        assertEquals(0.0, QualityStats.summarize(listOf(42.0), attempts = 1).jitterMs, 0.0)
    }
}
