package io.otared.vpn.data

import io.otared.core.diagnostics.ImportDiagnostics

/**
 * Stale-subscription auto refresh: on a schedule the app refreshes only the
 * subscriptions older than the configured window, counting successes and
 * per-subscription errors for the Analytics screen.
 * Recovered from the release DEX (v1.1.1-153).
 */
object SubscriptionAutoUpdate {

    data class AutoResult(
        val refreshed: Int,
        val failed: Int,
        val due: Int,
        val errors: List<String> = emptyList(),
    )

    private data class Stale(val lastUpdated: Long, val hasUrl: Boolean)

    suspend fun refreshDue(now: Long = System.currentTimeMillis()): AutoResult {
        val subs = ProfileRepository.store.value.subscriptions
        if (subs.isEmpty()) return AutoResult(0, 0, 0)
        val staleInfo = subs.map { Stale(it.lastUpdated, ProfileRepository.subscriptionUrl(it).isNotBlank()) }
        val dueIndexes: List<Int> = if (!SettingsRepository.subAutoUpdate) {
            emptyList()
        } else {
            staleInfo.mapIndexedNotNull { index, info ->
                if (info.hasUrl && (info.lastUpdated <= 0L || now - info.lastUpdated > SettingsRepository.subAutoUpdateHours * 3_600_000L)) {
                    index
                } else {
                    null
                }
            }
        }
        if (dueIndexes.isEmpty()) return AutoResult(0, 0, 0)

        ImportDiagnostics.record(
            ImportDiagnostics.Severity.INFO,
            "SUBSCRIPTION",
            "AUTO_UPDATE",
            "stale-refresh",
            "${dueIndexes.size} stale subscription(s) due (maxAge=${SettingsRepository.subAutoUpdateHours}h)",
        )
        var refreshed = 0
        val errors = mutableListOf<String>()
        dueIndexes.forEach { index ->
            val sub = subs[index]
            val result = SubscriptionManager.update(sub, ProfileRepository.subscriptionUrl(sub))
            if (result.error == null) {
                refreshed++
            } else {
                errors.add("${sub.name}: ${result.error}")
            }
        }
        ImportDiagnostics.record(
            ImportDiagnostics.Severity.INFO,
            "SUBSCRIPTION",
            "AUTO_UPDATE",
            "stale-refresh",
            "refreshed=$refreshed failed=${dueIndexes.size - refreshed}",
        )
        return AutoResult(refreshed, dueIndexes.size - refreshed, dueIndexes.size, errors)
    }
}
