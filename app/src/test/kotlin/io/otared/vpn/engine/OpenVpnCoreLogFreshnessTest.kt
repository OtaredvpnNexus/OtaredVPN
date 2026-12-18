package io.otared.vpn.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v152 CODE151-LOG FIX (master brief PART 3: "Determine whether the auth
 * failure belongs to a previous session"): the per-tick AUTH verdict scan
 * reads the SHARED core engine.log — a stale previous-session AUTH_FAILED
 * tail was re-witnessed ~235ms into a healthy new session (code151 log
 * 22:57:47.571, +235ms after the START intent; the session went CONNECTED at
 * T+6164ms). The verdict now runs only on THIS session's lines. Pins the
 * shared freshness rule ([OpenVpnEngine.isFreshCoreLine]) that both the AUTH
 * verdict and the v149 CONNECTED adoption use.
 */
class OpenVpnCoreLogFreshnessTest {

    /** Realistic stamped core-log line (logcat `-v time` format). */
    private val stamped = "12-04 23:05:41.974 VERIFY TCP_CONNECT_NONBLOCK 0ms=81.28.254.71:8080"

    @Test
    fun `a line stamped at-or-after the session start is fresh`() {
        // 1s render-skew slack: exactly startAt-1000 counts as fresh
        val cal = java.util.Calendar.getInstance()
        cal.set(java.util.Calendar.MONTH, java.util.Calendar.DECEMBER)
        cal.set(java.util.Calendar.DAY_OF_MONTH, 4)
        cal.set(java.util.Calendar.HOUR_OF_DAY, 23)
        cal.set(java.util.Calendar.MINUTE, 5)
        cal.set(java.util.Calendar.SECOND, 41)
        cal.set(java.util.Calendar.MILLISECOND, 974)
        val startAt = cal.timeInMillis + 500 // line is 500ms BEFORE start → within the 1s slack
        assertTrue(OpenVpnEngine.isFreshCoreLine(stamped, startAt, keepUnstamped = false))
    }

    @Test
    fun `a line stamped BEFORE the previous session is never fresh`() {
        // yesterday's stamp → always older than startAt minus the 1s slack
        val cal = java.util.Calendar.getInstance()
        cal.set(java.util.Calendar.MONTH, java.util.Calendar.DECEMBER)
        cal.set(java.util.Calendar.DAY_OF_MONTH, 4)
        cal.set(java.util.Calendar.HOUR_OF_DAY, 23)
        cal.set(java.util.Calendar.MINUTE, 5)
        cal.set(java.util.Calendar.SECOND, 41)
        cal.set(java.util.Calendar.MILLISECOND, 974)
        val startAt = cal.timeInMillis + 60_000 // session starts 60s later
        assertFalse(OpenVpnEngine.isFreshCoreLine(stamped, startAt, keepUnstamped = true))
        assertFalse(OpenVpnEngine.isFreshCoreLine(stamped, startAt, keepUnstamped = false))
    }

    @Test
    fun `an unstamped line follows the keepUnstamped policy`() {
        val line = "VERIFY success (no parseable timestamp)"
        val startAt = System.currentTimeMillis()
        // AUTH path keeps unstamped lines (defence against a stamp-less core)
        assertTrue(OpenVpnEngine.isFreshCoreLine(line, startAt, keepUnstamped = true))
        // v149 CONNECTED adoption NEVER trusts an unstamped line
        assertFalse(OpenVpnEngine.isFreshCoreLine(line, startAt, keepUnstamped = false))
    }

    @Test
    fun `the previous-session AUTH tail is dropped from a fresh session scan`() {
        // the EXACT code151 stale scenario: old AUTH_FAILED + new session start
        val stale = "12-04 22:41:02.513 VERIFY FAILED AUTH_FAILED: AUTH_FAILED"
        val cal = java.util.Calendar.getInstance()
        cal.set(java.util.Calendar.MONTH, java.util.Calendar.DECEMBER)
        cal.set(java.util.Calendar.DAY_OF_MONTH, 4)
        cal.set(java.util.Calendar.HOUR_OF_DAY, 22)
        cal.set(java.util.Calendar.MINUTE, 41)
        cal.set(java.util.Calendar.SECOND, 2)
        cal.set(java.util.Calendar.MILLISECOND, 513)
        val startAt = cal.timeInMillis + 999_000 // new session ~16.5 min later
        assertFalse(OpenVpnEngine.isFreshCoreLine(stale, startAt, keepUnstamped = true))
    }
}
