package io.otared.core.net

import kotlinx.serialization.Serializable

/**
 * v2.9.14 — Local Smart Network Optimizer (pure logic, fully unit-testable).
 *
 * Learns, PER NETWORK CLASS (Wi-Fi / cellular), only what is verifiable and
 * useful:
 *  - whether IPv6 egress actually works on that network class,
 *  - the typical verification DNS latency.
 *
 * HARD CONSTRAINTS (Fast Connect):
 *  - Every query below is a pure in-memory lookup over cached data — the
 *    connect path can call it synchronously in microseconds. NO diagnostics,
 *    no I/O and no network happen here.
 *  - Evidence is only trusted when it is recent (default 7 days) and has
 *    enough samples (default 2) — stale or thin data never changes settings.
 *  - The optimizer NEVER silently rewrites credentials, servers, ports or
 *    security layers. Its only adaptation is the DNS address-family
 *    strategy, and only when the engine supports it (sing-box).
 */
@Serializable
data class NetworkLearning(
    val networkClass: String,          // WIFI | CELLULAR | OTHER
    val v6Usable: Boolean? = null,     // null = not measured yet
    val dnsMs: Int? = null,            // rolling average of verification DNS RTT
    val samples: Int = 0,
    val updatedAt: Long = 0,
)

object NetIntel {

    const val MAX_AGE_MS: Long = 7L * 24 * 60 * 60 * 1000   // 7 days
    const val MIN_SAMPLES: Int = 2
    private const val DNS_SMOOTHING = 0.3                   // new sample weight

    fun classify(networkTypeName: String?): String = when (networkTypeName?.uppercase()) {
        "WIFI", "WI-FI", "ETHERNET" -> "WIFI"
        "CELLULAR", "MOBILE", "MOBILE_DATA" -> "CELLULAR"
        else -> "OTHER"
    }

    /** Fresh + sufficiently sampled evidence only. */
    fun isTrustworthy(l: NetworkLearning?, nowMs: Long): Boolean =
        l != null && l.samples >= MIN_SAMPLES && (nowMs - l.updatedAt) <= MAX_AGE_MS

    /**
     * DNS strategy to use for THIS network class. Overrides the user's
     * configured value only with fresh, repeated evidence that IPv6 egress
     * is unusable — switching prefer_ipv4 → ipv4_only skips the dead v6
     * path entirely (no v6 TUN address, no ::/0 route, instant v4 fallback).
     * Never upgrades toward IPv6 on its own.
     */
    fun dnsStrategyFor(configured: String, learning: NetworkLearning?, nowMs: Long): String {
        if (configured != "prefer_ipv4") return configured // respect explicit user choice
        val l = learning
        if (l == null || !isTrustworthy(l, nowMs)) return configured
        return if (l.v6Usable == false) "ipv4_only" else configured
    }

    /** Rolls a new measurement into the learning (exponential smoothing). */
    fun note(
        previous: NetworkLearning?,
        networkClass: String,
        v6Usable: Boolean?,
        dnsMs: Int?,
        nowMs: Long,
    ): NetworkLearning {
        if (previous == null || previous.networkClass != networkClass) {
            return NetworkLearning(
                networkClass = networkClass,
                v6Usable = v6Usable,
                dnsMs = dnsMs,
                samples = 1,
                updatedAt = nowMs,
            )
        }
        val newDns = when {
            dnsMs == null -> previous.dnsMs
            previous.dnsMs == null -> dnsMs
            else -> (previous.dnsMs * (1 - DNS_SMOOTHING) + dnsMs * DNS_SMOOTHING).toInt()
        }
        // v6 verdict: first definitive measurement wins; ties keep old verdict
        val v6 = v6Usable ?: previous.v6Usable
        return previous.copy(v6Usable = v6, dnsMs = newDns, samples = previous.samples + 1, updatedAt = nowMs)
    }

    /**
     * Should a learned adaptation be re-validated? True when conditions
     * changed enough that blindly applying old results would be wrong —
     * callers use this to schedule a light background probe, never a
     * pre-connect block.
     */
    fun needsRevalidation(l: NetworkLearning?, nowMs: Long): Boolean =
        l == null || !isTrustworthy(l, nowMs)
}
