package io.otared.core.subscription

import io.otared.core.model.fingerprint
import io.otared.core.parser.LinkParser
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * v129: measurement harness for the subscription pipeline (fetch excluded —
 * network is device-bound). Prints medians over repeated runs; numbers land
 * in AUDIT/V129_IMPLEMENTATION/TEST_AND_BENCHMARK_REPORT.md. JVM-only, no
 * device claim. Methodology mirrors the v126/v127 benchmark tests: repeat,
 * sort, take median, print raw numbers (no fabricated speed claims).
 */
class SubscriptionPipelineBenchmarkTest {

    private fun payload(n: Int): String = (0 until n).joinToString("\n") { i ->
        "vless://11111111-2222-3333-4444-${"%012d".format(i)}@srv$i.example.com:443" +
            "?type=ws&security=tls&sni=cdn.example.com#srv$i"
    }

    private fun medianOf(runs: Int, block: () -> Unit): Long {
        val samples = mutableListOf<Long>()
        repeat(runs) {
            val t0 = System.nanoTime()
            block()
            samples += System.nanoTime() - t0
        }
        return samples.sorted()[samples.size / 2]
    }

    @Test
    fun `parse-and-merge pipeline cost on a 300-entry subscription over 1000 existing profiles`() {
        val body = payload(300)
        val parsed = LinkParser.parseMany(body)
        assertEquals(300, parsed.size)
        val existing: List<Pair<Long, io.otared.core.model.ServerConfig>> =
            (parsed + parsed + parsed + parsed.take(100)).mapIndexed { i, c -> i.toLong() to c }

        val parseOld = medianOf(9) { LinkParser.parseMany(body) }
        val parseNew = medianOf(9) { SubscriptionParser.parseDocumentDetailed(body) }
        val mergeMs = medianOf(9) { SubscriptionParser.merge(existing, parsed) }

        println("BENCH v129 parseMany        (300 links): ${parseOld / 1000} us")
        println("BENCH v129 parseDetailed    (300 links): ${parseNew / 1000} us")
        println("BENCH v129 merge            (300 fresh x 1000 existing): ${mergeMs / 1000} us")
        // sanity, not a perf gate
        assertEquals(300, SubscriptionParser.merge(existing, parsed).merged.size)
        // fingerprint stability for the merge key (dedupe correctness depends on it)
        assertEquals(parsed[0].fingerprint(), parsed[0].fingerprint())
    }
}
