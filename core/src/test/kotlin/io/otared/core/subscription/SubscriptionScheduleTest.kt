package io.otared.core.subscription

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v129: pure staleness scheduling for the subscription auto-update — the
 * logic that makes the previously inert "Auto-update subscriptions" setting
 * real. Boundaries are pinned here so the app wiring cannot drift.
 */
class SubscriptionScheduleTest {

    private val now = 1_700_000_000_000L
    private val hour = 3_600_000L

    private fun sub(lastUpdated: Long, hasUrl: Boolean = true) = SubscriptionSchedule.SubInfo(lastUpdated, hasUrl)

    @Test
    fun `disabled toggle never refreshes`() {
        assertTrue(SubscriptionSchedule.due(listOf(sub(0L)), enabled = false, maxAgeHours = 12, now = now).isEmpty())
    }

    @Test
    fun `never-fetched subscription is due`() {
        assertEquals(listOf(0), SubscriptionSchedule.due(listOf(sub(0L)), enabled = true, maxAgeHours = 12, now = now))
    }

    @Test
    fun `fresh subscription is not due - stale one is`() {
        val subs = listOf(sub(now - 11 * hour), sub(now - 13 * hour))
        assertEquals(listOf(1), SubscriptionSchedule.due(subs, enabled = true, maxAgeHours = 12, now = now))
    }

    @Test
    fun `exactly maxAge old is NOT due (strictly-greater boundary, so 0h is not refresh-every-launch)`() {
        val subs = listOf(sub(now - 12 * hour))
        assertTrue(SubscriptionSchedule.due(subs, enabled = true, maxAgeHours = 12, now = now).isEmpty())
        // hours=0: only never-fetched subscriptions are due
        assertEquals(
            listOf(0),
            SubscriptionSchedule.due(listOf(sub(0L), sub(now)), enabled = true, maxAgeHours = 0, now = now),
        )
    }

    @Test
    fun `missing URL is never due and index order is preserved`() {
        val subs = listOf(sub(0L, hasUrl = false), sub(now - 99 * hour))
        assertEquals(listOf(1), SubscriptionSchedule.due(subs, enabled = true, maxAgeHours = 12, now = now))
    }
}
