package io.otared.core.subscription

import kotlinx.serialization.Serializable

/**
 * Parsed `subscription-userinfo` header (v2ray/x-ui/3x-ui/marzban convention):
 * `upload=0; download=1234567; total=107374182400; expire=1700000000`
 */
@Serializable
data class SubscriptionUsage(
    val uploadBytes: Long = 0,
    val downloadBytes: Long = 0,
    val totalBytes: Long = 0,
    val expireEpochSeconds: Long = 0, // 0 = unknown / unlimited
) {
    val usedBytes: Long get() = uploadBytes + downloadBytes
    val remainingBytes: Long get() = if (totalBytes > 0) (totalBytes - usedBytes).coerceAtLeast(0) else -1
    val usedPercent: Double get() = if (totalBytes > 0) usedBytes * 100.0 / totalBytes else 0.0
    val isExpired: Boolean get() = expireEpochSeconds in 1..(System.currentTimeMillis() / 1000)
}

/** Result of fetching a subscription document. */
data class SubscriptionFetchResult(
    val body: String,
    val usage: SubscriptionUsage?,
    val headers: Map<String, String>,
)
