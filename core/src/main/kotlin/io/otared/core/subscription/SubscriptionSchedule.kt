package io.otared.core.subscription

/**
 * v129: staleness scheduling for subscription auto-update — the pure logic
 * behind the app's "Auto-update subscriptions" setting. That toggle (and its
 * hint "Refreshes stale subscriptions when the app starts") existed without
 * any consumer: an inert setting, which the v129 implementation prompt
 * forbids. The app's SubscriptionAutoUpdate maps its Subscription models to
 * [SubInfo] and refreshes whatever [due] returns.
 */
object SubscriptionSchedule {

    /** Minimal per-subscription facts the scheduler needs. */
    data class SubInfo(val lastUpdated: Long, val hasUrl: Boolean)

    /**
     * Indices of subscriptions that need a refresh right now.
     *
     * @param enabled   the user's auto-update toggle
     * @param maxAgeHours  refresh interval in hours (SettingsRepository.subAutoUpdateHours)
     * @param now       wall clock in milliseconds
     *
     * A subscription is DUE when it has a fetchable URL and either was never
     * fetched (lastUpdated <= 0) or is older than maxAgeHours. The age bound
     * is strictly greater — at exactly maxAgeHours old it is NOT due, so
     * maxAgeHours = 0 does not degenerate into "refresh every launch".
     */
    fun due(subs: List<SubInfo>, enabled: Boolean, maxAgeHours: Int, now: Long): List<Int> {
        if (!enabled) return emptyList()
        val maxAgeMs = maxAgeHours.toLong() * 3_600_000L
        return subs.withIndex()
            .filter { (_, s) -> s.hasUrl && (s.lastUpdated <= 0L || now - s.lastUpdated > maxAgeMs) }
            .map { it.index }
    }
}
