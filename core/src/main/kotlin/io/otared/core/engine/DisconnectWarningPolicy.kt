package io.otared.core.engine

/**
 * Structured, honest disconnect cause classification (v2.2.0 Section 4).
 * Separates user-initiated stops, permanent auth/cert rejections (which must
 * NEVER trigger auto-reconnect), and transient network/server drops.
 */
enum class DisconnectCause(val retryable: Boolean) {
    NONE(retryable = false),
    USER_STOP(retryable = false),
    AUTH_FAILURE(retryable = false),
    CONCURRENT_SESSION(retryable = false),
    CERT_ERROR(retryable = false),
    PERMISSION_DENIED(retryable = false),
    SCHEDULED_LIMIT(retryable = false),
    NETWORK_LOSS(retryable = true),
    SERVER_CLOSED(retryable = true),
    SERVER_UNREACHABLE(retryable = true),
    OS_OR_SERVICE_STOP(retryable = true),
}

/**
 * Pure policy for the 10-second pre-disconnect warning (v2.2.0 Section 4).
 *
 * Rules:
 *  - Fires ONLY when a genuine, predictable disconnect timestamp (e.g. a
 *    user-configured session time limit or server-scheduled expiry) is known
 *    in advance and is within [WARNING_LEAD_MS] (10 seconds).
 *  - NEVER synthesizes an artificial disconnect timer just to display a warning.
 *  - Fires at most once per scheduled deadline.
 *  - Sudden / external disconnects (network drop, server kick, auth failure,
 *    OS kill) cannot be predicted 10 seconds ahead and must notify immediately
 *    after real detection instead.
 */
object DisconnectWarningPolicy {

    const val WARNING_LEAD_MS = 10_000L

    const val MESSAGE_FA = "اتصال VPN شما تا 10 ثانیه دیگر قطع خواهد شد."
    const val MESSAGE_EN = "Your VPN connection will disconnect in 10 seconds."

    /**
     * Returns true strictly when [scheduledDisconnectAtMs] is a real future
     * deadline within (0, 10_000ms] from [nowMs] and no warning has yet been
     * emitted for that deadline.
     */
    fun shouldWarnBeforeScheduledDisconnect(
        scheduledDisconnectAtMs: Long?,
        nowMs: Long,
        alreadyWarnedForDeadlineMs: Long?,
    ): Boolean {
        if (scheduledDisconnectAtMs == null || scheduledDisconnectAtMs <= 0L) return false
        if (alreadyWarnedForDeadlineMs == scheduledDisconnectAtMs) return false
        val remaining = scheduledDisconnectAtMs - nowMs
        return remaining in 1L..WARNING_LEAD_MS
    }

    /**
     * True when [cause] represents a permanent rejection that must NOT be
     * auto-reconnected (preventing retry storms and concurrent-session loops).
     */
    fun isNonRetryable(cause: DisconnectCause): Boolean = !cause.retryable
}
