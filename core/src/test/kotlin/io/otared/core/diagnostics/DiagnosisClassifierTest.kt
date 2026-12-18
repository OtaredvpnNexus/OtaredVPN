package io.otared.core.diagnostics

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v131: exhaustive classifier tests — every failure layer's precedence,
 * skipped-probe semantics (ok=null never counts as failure) and the EN+FA
 * message contract (both non-empty, FA is actually Persian).
 */
class DiagnosisClassifierTest {

    private val up = listOf(
        ProbeRecord(FailureLayer.ENGINE_STARTUP, true),
        ProbeRecord(FailureLayer.TUN_NETWORK, true),
    )

    @Test
    fun `engine startup failure wins over every later layer`() {
        val r = DiagnosisClassifier.classify(
            up.map { it.copy(ok = false) } + ProbeRecord(FailureLayer.PROXY_TCP, false),
        )
        assertEquals(FailureLayer.ENGINE_STARTUP, r.primary)
    }

    @Test
    fun `tun failure wins over endpoint probes`() {
        val r = DiagnosisClassifier.classify(
            listOf(ProbeRecord(FailureLayer.ENGINE_STARTUP, true)) +
                ProbeRecord(FailureLayer.TUN_NETWORK, false) +
                ProbeRecord(FailureLayer.PROXY_TCP, false),
        )
        assertEquals(FailureLayer.TUN_NETWORK, r.primary)
    }

    @Test
    fun `tcp failure to proxy is reported with detail`() {
        val r = DiagnosisClassifier.classify(
            up + ProbeRecord(FailureLayer.DNS, true) +
                ProbeRecord(FailureLayer.PROXY_TCP, false, "tcp 1.2.3.4:443 → connect refused"),
        )
        assertEquals(FailureLayer.PROXY_TCP, r.primary)
        assertTrue(r.summaryEn.contains("TCP"))
        assertTrue(r.summaryFa.contains("TCP"))
    }

    @Test
    fun `tls timeout is classified as the MTU fragmentation hint`() {
        val r = DiagnosisClassifier.classify(
            up + ProbeRecord(FailureLayer.DNS, true) +
                ProbeRecord(FailureLayer.PROXY_TCP, true, "connected") +
                ProbeRecord(FailureLayer.PROXY_TLS, false, "tls → SocketTimeoutException: handshake"),
        )
        assertEquals(FailureLayer.MTU_HINT, r.primary)
        assertTrue(r.suggestionEn.contains("MTU"))
        assertTrue(r.suggestionFa.contains("MTU"))
    }

    @Test
    fun `tls handshake exception (non-timeout) is the TLS layer`() {
        val r = DiagnosisClassifier.classify(
            up + ProbeRecord(FailureLayer.DNS, true) +
                ProbeRecord(FailureLayer.PROXY_TCP, true, "connected") +
                ProbeRecord(FailureLayer.PROXY_TLS, false, "tls → SSLHandshakeException: certificate"),
        )
        assertEquals(FailureLayer.PROXY_TLS, r.primary)
    }

    @Test
    fun `dns failure with reachable proxy is the DNS layer`() {
        val r = DiagnosisClassifier.classify(
            up + ProbeRecord(FailureLayer.DNS, false) +
                ProbeRecord(FailureLayer.PROXY_TCP, true, "connected"),
        )
        assertEquals(FailureLayer.DNS, r.primary)
    }

    @Test
    fun `skipped dns record (null) never masquerades as failure`() {
        val r = DiagnosisClassifier.classify(
            up + ProbeRecord(FailureLayer.DNS, null) +
                ProbeRecord(FailureLayer.PROXY_TCP, false, "refused"),
        )
        assertEquals(FailureLayer.PROXY_TCP, r.primary)
    }

    @Test
    fun `ipv6-only break is the IPV6 layer when ipv4 dns works`() {
        val r = DiagnosisClassifier.classify(
            up + ProbeRecord(FailureLayer.DNS, true) +
                ProbeRecord(FailureLayer.PROXY_TCP, true, "connected") +
                ProbeRecord(FailureLayer.IPV6, false, "AAAA route blackhole"),
        )
        assertEquals(FailureLayer.IPV6, r.primary)
        assertTrue(r.suggestionEn.contains("IPv4"))
    }

    @Test
    fun `all probes ok yet verification failed means server does not forward`() {
        val r = DiagnosisClassifier.classify(
            up +
                ProbeRecord(FailureLayer.DNS, true, "resolved") +
                ProbeRecord(FailureLayer.PROXY_TCP, true, "connected") +
                ProbeRecord(FailureLayer.PROXY_TLS, true, "handshake ok"),
        )
        assertEquals(FailureLayer.TRAFFIC_FORWARDING, r.primary)
        assertTrue(r.summaryFa.contains("فوروارد"))
    }

    @Test
    fun `no evidence at all falls back to honest UNKNOWN`() {
        val r = DiagnosisClassifier.classify(up)
        assertEquals(FailureLayer.UNKNOWN, r.primary)
    }

    @Test
    fun `empty probe list also falls back to UNKNOWN`() {
        val r = DiagnosisClassifier.classify(emptyList())
        assertEquals(FailureLayer.UNKNOWN, r.primary)
    }

    @Test
    fun `every report carries non-empty EN and FA messages`() {
        val layers = FailureLayer.entries
        for (target in layers) {
            val probes = when (target) {
                FailureLayer.ENGINE_STARTUP -> up.map { it.copy(ok = false) }
                FailureLayer.TUN_NETWORK -> listOf(ProbeRecord(FailureLayer.ENGINE_STARTUP, true)) +
                    ProbeRecord(FailureLayer.TUN_NETWORK, false)
                FailureLayer.PROXY_TCP -> up + ProbeRecord(FailureLayer.PROXY_TCP, false, "refused")
                FailureLayer.PROXY_TLS -> up + ProbeRecord(FailureLayer.PROXY_TCP, true, "connected") +
                    ProbeRecord(FailureLayer.PROXY_TLS, false, "SSLHandshakeException")
                FailureLayer.MTU_HINT -> up + ProbeRecord(FailureLayer.PROXY_TCP, true, "connected") +
                    ProbeRecord(FailureLayer.PROXY_TLS, false, "SocketTimeoutException")
                FailureLayer.DNS -> up + ProbeRecord(FailureLayer.DNS, false)
                FailureLayer.IPV6 -> up + ProbeRecord(FailureLayer.DNS, true) +
                    ProbeRecord(FailureLayer.IPV6, false, "blackhole")
                FailureLayer.TRAFFIC_FORWARDING -> up +
                    ProbeRecord(FailureLayer.DNS, true) + ProbeRecord(FailureLayer.PROXY_TCP, true, "connected") +
                    ProbeRecord(FailureLayer.PROXY_TLS, true, "ok")
                FailureLayer.UNKNOWN -> emptyList()
            }
            val r = DiagnosisClassifier.classify(probes)
            assertEquals("layer $target precedence", target, r.primary)
            assertTrue(r.summaryEn.isNotBlank())
            assertTrue(r.summaryFa.isNotBlank())
            assertTrue(r.suggestionEn.isNotBlank())
            assertTrue(r.suggestionFa.isNotBlank())
            assertTrue(r.displayMessage().contains("·"))
        }
    }
}
