package io.otared.core.engine

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.net.RecoveryBackoff
import io.otared.core.parser.ConfigSniffer
import io.otared.core.parser.LinkParser
import io.otared.core.parser.WireguardConfParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Connectivity-parity audit (Phase 4): REPEATABLE parse-layer throughput
 * benchmarks. "Measure first, optimize second" — these establish the
 * baseline numbers for the config/import layer on the plain JVM so any
 * future optimization has a before/after reference.
 *
 * Methodology: each op runs 2 warmup iterations then 7 measured iterations;
 * the MEDIAN is reported (robust against JIT/GC outliers). No timing
 * assertions (CI must never flake) — correctness asserts keep the work real.
 *
 * Caveat (documented in PERFORMANCE_TEST_REPORT.md): JVM-desktop numbers,
 * NOT Android-device numbers — they measure relative parse cost, useful for
 * spotting regressions and hot paths, not for user-facing latency claims.
 */
class ParseThroughputBenchmarkTest {

    private val wgPriv = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
    private val wgPub = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
    private val wgConf = buildString {
        append("[Interface]\n")
        append("PrivateKey = $wgPriv\n")
        append("Address = 10.7.0.2/32\n")
        append("DNS = 1.1.1.1\n\n")
        append("[Peer]\n")
        append("PublicKey = $wgPub\n")
        append("AllowedIPs = 0.0.0.0/0, ::/0\n")
        append("Endpoint = wg.example.com:51820\n")
    }

    private val link500 = (1..500).joinToString("\n") {
        "vless://11111111-2222-3333-4444-555555555555@srv$it.example.com:443?type=ws&security=tls&sni=cdn$it.example.com#node$it"
    }
    private val singleLink =
        "vless://11111111-2222-3333-4444-555555555555@srv.example.com:443?type=ws&security=tls#node1"

    /** Median of 7 measured runs after 2 warmups, printed for the report. */
    private fun bench(label: String, block: () -> Unit): Double {
        repeat(2) { block() }
        val times = (1..7).map {
            val t0 = System.nanoTime(); block(); System.nanoTime() - t0
        }
        val medianUs = times.sorted()[3] / 1_000.0
        println(String.format("BENCH %-44s median = %10.1f µs/op", label, medianUs))
        return medianUs
    }

    @Test
    fun parseLayerThroughputBaseline() {
        // correctness first — the benchmarked work must be real
        assertEquals(500, LinkParser.parseMany(link500).size)
        assertEquals("vless", ConfigSniffer.sniff(singleLink).protocol)
        assertEquals("WireGuard", WireguardConfParser.parse(wgConf).type.displayName)
        // v127 (D4): the per-start config path is benchmarked too
        val parsedVless = LinkParser.parse(singleLink)
        val builtConfig = SingBoxConfigBuilder.build(parsedVless, EngineSettings())
        assertTrue("built config must contain outbounds", builtConfig.toString().contains("outbounds"))

        bench("ConfigSniffer.sniff 500-link subscription") { ConfigSniffer.sniff(link500) }
        bench("LinkParser.parseMany 500 links") { LinkParser.parseMany(link500) }
        bench("EngineValidator.validate single vless link") {
            EngineValidator.validate(EngineId.SINGBOX, singleLink)
        }
        bench("WireguardConfParser.parse wg-quick conf") { WireguardConfParser.parse(wgConf) }
        bench("SingBoxConfigBuilder.build vless profile") { SingBoxConfigBuilder.build(parsedVless, EngineSettings()) }
        bench("RecoveryBackoff.delayMs x10k samples") {
            repeat(10_000) { RecoveryBackoff.delayMs(it % 3, listOf(2_000L, 5_000L, 10_000L)) }
        }
    }
}
