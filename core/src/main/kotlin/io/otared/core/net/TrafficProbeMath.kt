package io.otared.core.net

import java.security.SecureRandom

/**
 * Minimal wire-format DNS: builds a TXT query and parses the response far
 * enough to extract TXT strings (used to identify the DNS resolver that
 * actually answered — the base of the real DNS-leak check).
 */
object DnsMessageParser {

    data class TxtAnswer(val domain: String, val texts: List<String>)

    fun randomQueryLabel(prefix: String = "otared"): String {
        val rnd = SecureRandom()
        val chars = "abcdefghijklmnopqrstuvwxyz0123456789"
        val suffix = buildString { repeat(10) { append(chars[rnd.nextInt(chars.length)]) } }
        return "$prefix-$suffix"
    }

    /** Builds a DNS query packet for a TXT record. */
    fun buildTxtQuery(domain: String, id: Int = 0x4a1d): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val data = java.io.DataOutputStream(out)
        data.writeShort(id)
        data.writeShort(0x0100) // RD=1
        data.writeShort(1); data.writeShort(0); data.writeShort(0); data.writeShort(0)
        domain.split('.').filter { it.isNotBlank() }.forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.size in 1..63) { "invalid dns label" }
            data.writeByte(bytes.size); data.write(bytes)
        }
        data.writeByte(0)
        data.writeShort(16) // TXT
        data.writeShort(1)  // IN
        return out.toByteArray()
    }

    /** Parses a DNS response; returns the TXT answers (empty when none). */
    fun parseTxtResponse(packet: ByteArray, queryId: Int): List<TxtAnswer> {
        if (packet.size < 12) throw IllegalArgumentException("dns packet too short")
        val buf = java.nio.ByteBuffer.wrap(packet)
        val id = buf.short.toInt() and 0xFFFF
        if (id != queryId) throw IllegalArgumentException("dns id mismatch")
        val flags = buf.short.toInt() and 0xFFFF
        if (flags and 0x8000 == 0) throw IllegalArgumentException("dns response flag missing")
        val rcode = flags and 0x000F
        // v2.5.3: a non-zero rcode (NXDOMAIN=3, SERVFAIL=2, ...) is a NORMAL DNS
        // outcome — the name simply has no TXT answers. Throwing here crashed
        // the whole app from a probe (FATAL IllegalArgumentException: dns
        // rcode=3 on the reported device). A probe returns "no answers"; it
        // never kills the process. Genuinely malformed packets still throw.
        if (rcode != 0) return emptyList()
        val qd = buf.short.toInt() and 0xFFFF
        val an = buf.short.toInt() and 0xFFFF
        buf.short // NSCOUNT
        buf.short // ARCOUNT
        repeat(qd) { skipName(buf); buf.short; buf.short }
        val answers = mutableListOf<TxtAnswer>()
        repeat(an) {
            val name = readName(buf, packet)
            val type = buf.short.toInt() and 0xFFFF
            buf.short // class
            buf.int    // ttl
            val rdLength = buf.short.toInt() and 0xFFFF
            if (type == 16) { // TXT
                val end = buf.position() + rdLength
                val texts = mutableListOf<String>()
                while (buf.position() < end) {
                    val len = buf.get().toInt() and 0xFF
                    val bytes = ByteArray(len)
                    buf.get(bytes)
                    texts.add(String(bytes, Charsets.UTF_8))
                }
                buf.position(end)
                answers.add(TxtAnswer(name, texts))
            } else {
                buf.position(buf.position() + rdLength)
            }
        }
        return answers
    }

    private fun skipName(buf: java.nio.ByteBuffer) {
        while (true) {
            val len = buf.get().toInt() and 0xFF
            if (len == 0) return
            if (len and 0xC0 != 0) { buf.get(); return } // compression pointer
            buf.position(buf.position() + len)
        }
    }

    private fun readName(buf: java.nio.ByteBuffer, packet: ByteArray): String {
        val sb = StringBuilder()
        var jumped = false
        var restore = -1
        var guard = 0
        while (guard++ < 128) {
            val len = buf.get().toInt() and 0xFF
            if (len == 0) break
            if (len and 0xC0 != 0) {
                val low = buf.get().toInt() and 0xFF
                if (!jumped) { restore = buf.position(); jumped = true }
                val ptr = ((len and 0x3F) shl 8) or low
                buf.position(ptr)
                continue
            }
            val bytes = ByteArray(len)
            buf.get(bytes)
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(bytes, Charsets.US_ASCII))
        }
        if (restore >= 0) buf.position(restore)
        return sb.toString()
    }
}

/**
 * Network quality math over real latency samples: mean, minimum, jitter
 * (mean absolute consecutive difference, RFC-ish) and loss ratio.
 */
object QualityStats {

    data class LatencySummary(
        val samples: Int,
        val successful: Int,
        val lost: Int,
        val lossPercent: Double,
        val avgMs: Double,
        val minMs: Double,
        val maxMs: Double,
        val jitterMs: Double,
        val stdDevMs: Double,
    )

    /**
     * [latencies] holds successful round-trip times in ms; [attempts] is the
     * total number of tries so losses can be counted.
     */
    fun summarize(latencies: List<Double>, attempts: Int): LatencySummary {
        require(attempts >= latencies.size) { "attempts must include failures" }
        if (latencies.isEmpty()) {
            return LatencySummary(attempts, 0, attempts, 100.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        }
        val n = latencies.size
        val avg = latencies.average()
        val jitter = if (n >= 2) {
            var acc = 0.0
            for (i in 1 until n) acc += kotlin.math.abs(latencies[i] - latencies[i - 1])
            acc / (n - 1)
        } else 0.0
        val variance = latencies.fold(0.0) { acc, v -> acc + (v - avg) * (v - avg) } / n
        return LatencySummary(
            samples = attempts,
            successful = n,
            lost = attempts - n,
            lossPercent = (attempts - n) * 100.0 / attempts,
            avgMs = avg,
            minMs = latencies.min(),
            maxMs = latencies.max(),
            jitterMs = jitter,
            stdDevMs = kotlin.math.sqrt(variance),
        )
    }
}
