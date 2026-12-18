package io.otared.vpn.data

import io.otared.core.model.fingerprint
import io.otared.core.subscription.SubscriptionParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Orchestrates subscription updates: fetch → parse → merge → persist. */
object SubscriptionManager {

    data class UpdateResult(
        val added: Int,
        val removed: Int,
        val kept: Int,
        val error: String? = null,
    )

    suspend fun update(sub: Subscription, url: String): UpdateResult = withContext(Dispatchers.IO) {
        try {
            val fetch = SubscriptionFetcher.fetch(url)
            val fresh = SubscriptionParser.parseDocument(fetch.body)
            if (fresh.isEmpty()) {
                throw RuntimeException("subscription contains no configurations")
            }
            val existing = ProfileRepository.store.value.profiles
                .filter { it.subscriptionId == sub.id }
                .map { it.id to it.serverConfig }
            val merge = SubscriptionParser.merge(existing, fresh)
            // Persist: update existing profiles' config, add new ones.
            for (m in merge.merged) {
                val existingId = m.existingId
                if (existingId != null) {
                    ProfileRepository.updateProfile(existingId) { p ->
                        p.serverConfig = m.server
                        p.name = m.name
                    }
                } else {
                    ProfileRepository.addConfig(m.server, m.name).also { p ->
                        ProfileRepository.updateProfile(p.id) { it.subscriptionId = sub.id }
                    }
                }
            }
            // Remove profiles that no longer exist on the panel.
            val freshFingerprints = fresh.map { it.fingerprint() }.toSet()
            ProfileRepository.store.value.profiles
                .filter { it.subscriptionId == sub.id && it.fingerprint !in freshFingerprints }
                .forEach { ProfileRepository.removeProfile(it.id) }
            ProfileRepository.updateSubscription(sub.id) {
                it.usage = fetch.usage
                it.lastUpdated = System.currentTimeMillis()
                it.lastError = null
            }
            UpdateResult(added = merge.added, removed = merge.removed, kept = merge.merged.size - merge.added)
        } catch (e: Exception) {
            val msg = e.message ?: e.javaClass.simpleName
            ProfileRepository.updateSubscription(sub.id) {
                it.lastError = msg
            }
            UpdateResult(0, 0, 0, error = msg)
        }
    }
}
