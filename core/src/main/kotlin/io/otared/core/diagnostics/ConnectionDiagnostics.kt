package io.otared.core.diagnostics

/**
 * v132 (Debug Center → real connection diagnostics): pure orchestration model
 * for the staged diagnostic pipeline. The app layer supplies REAL steps
 * (engine state, network, TUN, DNS, IPv4/IPv6, endpoint TCP/TLS, egress HTTP);
 * this class guarantees the run contract:
 *  - fixed stage order + progress callbacks (index/total),
 *  - per-stage timeout (a hung stage becomes a FAILED finding, never a hang),
 *  - cancellation between stages (user pressed stop / left the screen),
 *  - a stage that throws becomes a FAILED finding, never a crash,
 *  - an EN+FA text report the UI can copy/share after SupportRedactor masking.
 *
 * Pure Kotlin — no Android imports. JVM tests cover order, progress,
 * cancellation, timeout, error capture and the report contract.
 */
enum class DiagStage(val labelEn: String, val labelFa: String) {
    APP_INFO("App & device", "اپ و دستگاه"),
    VPN_STATE("VPN state", "وضعیت VPN"),
    ENGINE("Engine", "موتور"),
    NETWORK("Network", "شبکه"),
    TUN("TUN interface", "رابط TUN"),
    DNS("DNS", "DNS"),
    IPV4("IPv4 egress", "خروجی IPv4"),
    IPV6("IPv6 egress", "خروجی IPv6"),
    ENDPOINT("Proxy endpoint", "نقطهٔ اتصال"),
    EGRESS("Egress check", "بررسی خروجی"),
}

data class DiagFinding(
    val stage: DiagStage,
    /** true = passed, false = failed, null = skipped / not applicable. */
    val ok: Boolean?,
    val detail: String,
)

data class DiagStep(val stage: DiagStage, val run: suspend () -> DiagFinding)

data class DiagReport(
    val findings: List<DiagFinding>,
    val diagnosis: DiagnosisReport?,
    val timestampMs: Long,
    val metadataLines: List<String>,
    val vpnConnected: Boolean,
) {
    private fun mark(ok: Boolean?) = when (ok) {
        true -> "PASS"
        false -> "FAIL"
        null -> "SKIP"
    }

    /** EN + FA rendered report; caller applies SupportRedactor before display. */
    fun toText(): String = buildString {
        appendLine("=== OtaredVPN connection diagnostics ===")
        appendLine("timestamp: ${timestampMs}")
        metadataLines.forEach { appendLine(it) }
        appendLine("vpn_connected: $vpnConnected")
        appendLine()
        appendLine("-- stages --")
        findings.forEach { f ->
            appendLine("${mark(f.ok)} [${f.stage.name}] ${f.stage.labelEn} / ${f.stage.labelFa}: ${f.detail}")
        }
        diagnosis?.let { d ->
            appendLine()
            appendLine("-- diagnosis --")
            appendLine("layer: ${d.primary.name}")
            appendLine("EN: ${d.summaryEn}")
            appendLine("FA: ${d.summaryFa}")
            appendLine("suggestion EN: ${d.suggestionEn}")
            appendLine("suggestion FA: ${d.suggestionFa}")
        }
    }
}

class ConnectionDiagnostics(
    private val steps: List<DiagStep>,
    private val perStageTimeoutMs: Long = 8_000,
) {

    /**
     * Runs every step in order. Never throws: a throwing or hung stage is
     * recorded as a FAIL finding and the run continues. [onStage] fires
     * BEFORE each step with (stage, index1Based, total) — safe for UI updates
     * from the caller's context. [isCancelled] is polled between stages.
     */
    suspend fun run(
        onStage: (DiagStage, Int, Int) -> Unit = { _, _, _ -> },
        isCancelled: () -> Boolean = { false },
    ): DiagReport {
        val total = steps.size
        val findings = mutableListOf<DiagFinding>()
        var cancelledAfter = -1
        for ((index, step) in steps.withIndex()) {
            if (isCancelled()) {
                cancelledAfter = index
                break
            }
            onStage(step.stage, index + 1, total)
            val finding = kotlinx.coroutines.withTimeoutOrNull(perStageTimeoutMs) {
                runCatching { step.run() }
                    .getOrElse {
                        DiagFinding(
                            step.stage, false,
                            "error: ${it.javaClass.simpleName}: ${it.message?.take(90) ?: ""}",
                        )
                    }
            } ?: DiagFinding(step.stage, false, "stage timed out after ${perStageTimeoutMs}ms")
            findings += finding
        }
        if (cancelledAfter >= 0) {
            findings += DiagFinding(
                steps[cancelledAfter.coerceAtMost(steps.size - 1)].stage,
                null,
                "cancelled by user after $cancelledAfter of $total stages",
            )
        }
        return DiagReport(
            findings = findings,
            diagnosis = null, // caller classifies from its own probe records
            timestampMs = System.currentTimeMillis(),
            metadataLines = emptyList(),
            vpnConnected = false,
        )
    }
}
