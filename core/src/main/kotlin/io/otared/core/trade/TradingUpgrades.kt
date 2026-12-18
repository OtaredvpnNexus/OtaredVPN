package io.otared.core.trade

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * v2.7.0 Trading Mode upgrades — pure, deterministic decision models.
 * No I/O, no Android imports: the app layer (engine/trade/TradingMonitors)
 * feeds REAL measurements in and applies the decided outputs. Everything
 * here is unit-tested (TradeUpgradesTest).
 */

// ---------------------------------------------------------------------------
// Part 2 — Protection modes (STANDARD / STRICT IP / MAXIMUM)
// ---------------------------------------------------------------------------

data class ModePolicy(
    val ipLockOn: Boolean,
    val ipLockPolicy: String,     // alert | recover | blackhole
    val killSwitchArmed: Boolean,
    val auditRequired: Boolean,
    val recorderOn: Boolean,
    val leakChecksOn: Boolean,
    val routingWatchOn: Boolean,
    val notes: List<String>,
)

data class RiskFactor(val name: String, val weight: Double, val score: Double, val detail: String)

@Serializable
data class TradingProfile(
    val id: String,
    val name: String,
    val profileId: Long?,          // preferred VPN configuration (ProfileRepository id)
    val protocol: String,          // preferred protocol label (informational)
    val ipPolicy: String,          // expected exit IP: "" = none, otherwise the pinned IP
    val dnsProvider: String,       // cloudflare|google|quad9|adguard|custom
    val mtu: Int,                  // 0 = keep the profile default
    val latencyWarnMs: Int,        // 0 = default thresholds
    val brokerEndpoint: String,    // host:port
    val failoverEnabled: Boolean,
    val killSwitchArmed: Boolean,
    val protectionMode: String,    // STANDARD|STRICT_IP|MAXIMUM
    val createdAt: Long,
)

object TradingProfileCodec {
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = true }

    fun encode(profiles: List<TradingProfile>): String = json.encodeToString(profiles)

    fun decode(text: String): List<TradingProfile> =
        runCatching { json.decodeFromString<List<TradingProfile>>(text) }.getOrDefault(emptyList())
}


/**
 * v117 rebuild: the session recorder's report model. The defining file was
 * lost in the tree-recovery gap; the surviving TradeIntelProTest pins the
 * exact constructor shape, the report section names and the compact JSON
 * contract below, so it is restored to precisely that API.
 */
data class TradeSessionRecord(
    val startedAt: Long,
    val endedAt: Long,
    val initialExitIp: String,
    val finalExitIp: String,
    val serverTag: String,
    val protocol: String,
    val latencyMs: List<Double> = emptyList(),
    val jitterMs: List<Double> = emptyList(),
    val lossPct: List<Double> = emptyList(),
    val rxBytes: Long = 0,
    val txBytes: Long = 0,
    val reconnectionEvents: Int = 0,
    val ipChanges: Int = 0,
    val dnsIncidents: Int = 0,
    val failoverEvents: Int = 0,
    val securityAlerts: List<String> = emptyList(),
    val riskScoreEnd: Int = 0,
) {
    private fun key(label: String) = label.padEnd(14) // "Latency avg   : " alignment

    private fun avg(list: List<Double>): String =
        if (list.isEmpty()) "-" else "%.1f".format(list.average())

    /** Human-readable export; every section header the test pins is present. */
    fun buildReport(): String = buildString {
        appendLine(key("Period") + ": $startedAt .. $endedAt")
        appendLine(key("Server") + ": $serverTag ($protocol)")
        appendLine(key("Exit IP") + ": ${initialExitIp.ifBlank { "-" }} -> ${finalExitIp.ifBlank { "-" }}")
        appendLine(key("Latency avg") + ": ${avg(latencyMs)}")
        appendLine(key("Jitter avg") + ": ${avg(jitterMs)}")
        appendLine(key("Loss avg") + ": ${avg(lossPct)}%")
        appendLine(key("Traffic") + ": rx $rxBytes B / tx $txBytes B")
        appendLine(key("Reconnects") + ": $reconnectionEvents")
        appendLine(key("IP changes") + ": $ipChanges")
        appendLine(key("DNS incidents") + ": $dnsIncidents")
        appendLine(key("Failovers") + ": $failoverEvents")
        appendLine(key("Security") + ": " + (if (securityAlerts.isEmpty()) "none" else securityAlerts.joinToString("; ")))
        appendLine(key("Risk score") + ": $riskScoreEnd/100")
        appendLine()
        appendLine("This is a CONNECTION quality report — NOT financial risk.")
    }

    /** Compact JSON (no spaces after separators) — never contains secrets. */
    fun buildJson(): String {
        fun esc(v: String) = v.replace("\\", "\\\\").replace("\"", "\\\"")
        return buildString {
            append("{")
            append("\"startedAt\":$startedAt,")
            append("\"endedAt\":$endedAt,")
            append("\"initialExitIp\":\"${esc(initialExitIp)}\",")
            append("\"finalExitIp\":\"${esc(finalExitIp)}\",")
            append("\"serverTag\":\"${esc(serverTag)}\",")
            append("\"protocol\":\"${esc(protocol)}\",")
            append("\"latencyMs\":[${latencyMs.joinToString(",")}],")
            append("\"jitterMs\":[${jitterMs.joinToString(",")}],")
            append("\"lossPct\":[${lossPct.joinToString(",")}],")
            append("\"rxBytes\":$rxBytes,")
            append("\"txBytes\":$txBytes,")
            append("\"reconnectionEvents\":$reconnectionEvents,")
            append("\"ipChanges\":$ipChanges,")
            append("\"dnsIncidents\":$dnsIncidents,")
            append("\"failoverEvents\":$failoverEvents,")
            append("\"riskScoreEnd\":$riskScoreEnd")
            append("}")
        }
    }
}
