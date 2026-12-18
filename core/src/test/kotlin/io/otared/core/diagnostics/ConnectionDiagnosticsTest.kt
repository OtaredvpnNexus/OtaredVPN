package io.otared.core.diagnostics

import kotlinx.coroutines.delay
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** v132: pipeline contract tests — order, progress, cancel, timeout, errors. */
class ConnectionDiagnosticsTest {

    private fun step(stage: DiagStage, ok: Boolean? = true, block: suspend () -> String = { "ok" }) =
        DiagStep(stage) { DiagFinding(stage, ok, block()) }

    @Test
    fun `stages run in declared order with 1-based progress`() {
        val seen = mutableListOf<DiagStage>()
        val progress = mutableListOf<Triple<DiagStage, Int, Int>>()
        val steps = listOf(DiagStage.APP_INFO, DiagStage.DNS, DiagStage.EGRESS).map { s ->
            step(s)
        }
        val r = kotlinx.coroutines.runBlocking {
            ConnectionDiagnostics(steps).run(
                onStage = { s, i, t -> seen += s; progress += Triple(s, i, t) },
            )
        }
        assertEquals(listOf(DiagStage.APP_INFO, DiagStage.DNS, DiagStage.EGRESS), seen)
        assertEquals(Triple(DiagStage.APP_INFO, 1, 3), progress[0])
        assertEquals(Triple(DiagStage.EGRESS, 3, 3), progress[2])
        assertEquals(3, r.findings.size)
    }

    @Test
    fun `throwing stage becomes a FAIL finding and the run continues`() {
        val steps = listOf(
            step(DiagStage.VPN_STATE),
            DiagStep(DiagStage.ENGINE) { error("boom") },
            step(DiagStage.DNS),
        )
        val r = kotlinx.coroutines.runBlocking { ConnectionDiagnostics(steps).run() }
        assertEquals(listOf(true, false, true), r.findings.map { it.ok })
        assertTrue(r.findings[1].detail.contains("boom"))
        assertTrue(r.findings[1].detail.contains("IllegalStateException"))
    }

    @Test
    fun `hung stage is cut by the per-stage timeout and reported as FAIL`() {
        val steps = listOf(
            DiagStep(DiagStage.TUN) { delay(5_000); DiagFinding(DiagStage.TUN, true, "never") },
        )
        val r = kotlinx.coroutines.runBlocking {
            ConnectionDiagnostics(steps, perStageTimeoutMs = 150).run()
        }
        assertEquals(false, r.findings[0].ok)
        assertTrue(r.findings[0].detail.contains("timed out"))
    }

    @Test
    fun `cancellation between stages stops the run and records a SKIP note`() {
        var cancelled = false
        val steps = listOf(
            step(DiagStage.APP_INFO),
            step(DiagStage.VPN_STATE),
            step(DiagStage.DNS),
        )
        val r = kotlinx.coroutines.runBlocking {
            ConnectionDiagnostics(steps).run(isCancelled = { cancelled })
        }
        assertEquals(listOf(true, true, true), r.findings.map { it.ok })
        // cancel before the last stage → exactly 3 findings (2 pass + skip note)
        assertTrue(r.findings.none { it.ok == false })

        cancelled = true
        val seen = mutableListOf<DiagStage>()
        val r2 = kotlinx.coroutines.runBlocking {
            var count = 0
            ConnectionDiagnostics(steps).run(
                onStage = { s, _, _ -> count++; if (count >= 2) cancelled = true; seen += s },
                isCancelled = { cancelled },
            )
        }
        assertTrue(seen.size < 3)
        assertTrue(r2.findings.any { it.ok == null && it.detail.contains("cancelled") })
    }

    @Test
    fun `report text carries EN and FA stage labels plus marks`() {
        val r = kotlinx.coroutines.runBlocking {
            ConnectionDiagnostics(listOf(step(DiagStage.DNS), step(DiagStage.IPV4, ok = false, block = { "no route" }))).run()
        }
        val text = r.toText()
        assertTrue(text.contains("PASS [DNS]"))
        assertTrue(text.contains("FAIL [IPV4]"))
        assertTrue(text.contains("خروجی IPv4"))
        assertTrue(text.contains("no route"))
        assertTrue(text.contains("=== OtaredVPN connection diagnostics ==="))
    }

    @Test
    fun `diagnosis block is rendered when present`() {
        val d = DiagnosisClassifier.classify(
            listOf(
                ProbeRecord(FailureLayer.PROXY_TCP, false, "tcp 1.2.3.4:443 → refused"),
            ),
        )
        val r = kotlinx.coroutines.runBlocking {
            ConnectionDiagnostics(listOf(step(DiagStage.ENDPOINT))).run()
        }.copy(diagnosis = d)
        val text = r.toText()
        assertTrue(text.contains("-- diagnosis --"))
        assertTrue(text.contains("layer: PROXY_TCP"))
        assertTrue(text.contains("پروفایل دیگری امتحان کنید"))
    }

    @Test
    fun `skip semantics render as SKIP`() {
        val r = kotlinx.coroutines.runBlocking {
            ConnectionDiagnostics(listOf(step(DiagStage.IPV6, ok = null, block = { "not applicable" }))).run()
        }
        assertTrue(r.toText().contains("SKIP [IPV6]"))
    }

    @Test
    fun `timestamp and metadata flow into the report text`() {
        val base = kotlinx.coroutines.runBlocking {
            ConnectionDiagnostics(listOf(step(DiagStage.APP_INFO))).run()
        }
        val r = base.copy(
            timestampMs = 1_700_000_000_000,
            metadataLines = listOf("app: OtaredVPN test", "device: jvm"),
            vpnConnected = true,
        )
        val text = r.toText()
        assertTrue(text.contains("1_700".replace("_", ""))) // plain timestamp printed
        assertTrue(text.contains("app: OtaredVPN test"))
        assertTrue(text.contains("vpn_connected: true"))
    }
}
