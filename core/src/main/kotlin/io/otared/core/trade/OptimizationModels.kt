package io.otared.core.trade

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * v2.8.0 Trading Mode optimizations — pure, deterministic models fed by REAL
 * measurements from the app layer (engine/trade/TradingOptimizations).
 * Nothing here performs network I/O; everything is unit-tested.
 */

// ---------------------------------------------------------------------------
// Feature 11 — WebSocket Optimization: classify a real upgrade response
// ---------------------------------------------------------------------------

enum class WsUpgradeVerdict {
    UPGRADED,         // 101 Switching Protocols — the WS path speaks WebSocket
    SERVER_RESPONDS,  // non-101 HTTP answer — path reachable, server rejects an
                      // unauthenticated probe (expected without proxy creds)
    UNREACHABLE;      // no HTTP answer / connect failure

    companion object {
        /**
         * [statusLine] is the first line of the HTTP response ("HTTP/1.1 101
         * Switching Protocols"). Null or malformed → UNREACHABLE, never guessed.
         */
        fun classify(statusLine: String?): WsUpgradeVerdict {
            if (statusLine.isNullOrBlank()) return UNREACHABLE
            val m = Regex("^HTTP/[0-9.]+\\s+(\\d{3})").find(statusLine.trim()) ?: return UNREACHABLE
            return when (m.groupValues[1].toInt()) {
                101 -> UPGRADED
                else -> SERVER_RESPONDS
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Feature 16 — Trading Connection Diagnostics: throughput math
// ---------------------------------------------------------------------------

object ThroughputMath {
    /**
     * Real bytes over a real elapsed time — megabits per second. Any
     * non-positive duration returns null instead of an invented number.
     */
    fun mbps(bytes: Long, elapsedMs: Long): Double? {
        if (elapsedMs <= 0 || bytes < 0) return null
        return bytes * 8.0 / elapsedMs / 1000.0
    }
}

// ---------------------------------------------------------------------------
// Feature 15 — Trading App Split Tunneling: curated, deduplicated lists
// ---------------------------------------------------------------------------

object TradingAppSuggestions {

    @Serializable
    data class PackageHint(val label: String, val packageName: String)

    /** Well-known trading/broker app packages (editable — never a blocklist). */
    val HINTS: List<PackageHint> = listOf(
        PackageHint("MetaTrader 4", "net.metaquotes.metatrader4"),
        PackageHint("MetaTrader 5", "net.metaquotes.metatrader5"),
        PackageHint("Binance", "com.binance.dev"),
        PackageHint("Bybit", "com.bybit.app"),
        PackageHint("TradingView", "com.tradingview.tradingview.android"),
        PackageHint("BingX", "com.bingbon.pro"),
    )

    fun allPackageNames(): List<String> = HINTS.map { it.packageName }

    /** Union preserving order; the user's own entries always stay first. */
    fun merge(existing: List<String>, add: List<String>): List<String> {
        val seen = LinkedHashSet<String>()
        existing.forEach { if (it.isNotBlank()) seen.add(it.trim()) }
        add.forEach { if (it.isNotBlank()) seen.add(it.trim()) }
        return seen.toList()
    }

    fun remove(existing: List<String>, drop: List<String>): List<String> =
        existing.filter { it.trim() !in drop.map { d -> d.trim() } }
}

// ---------------------------------------------------------------------------
// Feature 15 — persistence codec for the app-level quick-set (display only;
// the authoritative store stays the engine's per-app settings)
// ---------------------------------------------------------------------------

object TradingAppListCodec {
    private val json = Json { ignoreUnknownKeys = true }

    fun encode(packages: List<String>): String = json.encodeToString(packages)
    fun decode(text: String): List<String> =
        runCatching { json.decodeFromString<List<String>>(text) }.getOrDefault(emptyList())
}
