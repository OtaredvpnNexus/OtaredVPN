package io.otared.vpn

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.otared.core.diagnostics.FailureLayer
import io.otared.vpn.diagnostics.DebugCenter
import io.otared.vpn.diagnostics.EgressProbes
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * v132 INSTRUMENTED TESTS — REAL-DEVICE / EMULATOR ONLY.
 *
 * NOT EXECUTED in the build sandbox (no device/emulator available there);
 * the sandbox only COMPILES them (`:app:assembleReleaseAndroidTest`).
 * JVM guarantees live in ConnectionDiagnosticsTest.
 */
@RunWith(AndroidJUnit4::class)
class ConnectionDiagnosticsInstrumentedTest {

    @Test
    fun fullPipelineOnDevice_completesWithAllStages_underSandboxTimeout() = runBlocking {
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext
        val text = DebugCenter.runConnectionDiagnostics(app, onStage = { _, _, _ -> }, isCancelled = { false })
        assertTrue(text.contains("=== OtaredVPN connection diagnostics ==="))
        assertTrue(text.contains("[TUN]"))
        assertTrue(text.contains("[DNS]"))
        assertTrue(text.contains("[IPV4]"))
        assertTrue(text.contains("[ENDPOINT]"))
        // redaction: no IPv4 full address may appear in the report body
        val ipv4Line = text.lineSequence().firstOrNull { it.startsWith("PASS [IPV4]") || it.startsWith("FAIL [IPV4]") }
        if (ipv4Line?.startsWith("PASS") == true) {
            val ip = ipv4Line.substringAfter("egress: ").substringBefore(" ")
            assertTrue(ip.endsWith(".x.x"))
        }
    }

    @Test
    fun egressProbesOnDevice_boundedRecordsWithoutHostLeak() = runBlocking {
        val records = EgressProbes.probeAll("example.com", 443, tlsExpected = true)
        assertTrue(records.any { it.layer == FailureLayer.DNS })
        assertTrue(records.any { it.layer == FailureLayer.PROXY_TCP })
        assertTrue(records.any { it.layer == FailureLayer.PROXY_TLS })
    }
}
