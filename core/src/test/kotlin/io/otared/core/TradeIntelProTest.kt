package io.otared.core.trade

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v2.6.0 Trading Mode Pro rules: risk score, time integrity, session report. */
class TradeIntelProTest {

    private fun cleanFactors() = RiskScoreEngine.Factors(
        tunnelUp = true, ipConsistent = true, leaksConfirmed = 0,
        brokerVerdict = "healthy", avgLatencyMs = 40.0, jitterMs = 10.0, lossPct = 0.5,
        dnsConsistent = true, recentDisconnects = 0, handovers = 0, criticalFailure = false,
    )

    // ---------- 6) Risk Score ----------

    @Test
    fun `clean measured session scores very low risk`() {
        val r = RiskScoreEngine.score(cleanFactors())
        assertTrue("got ${r.score}", r.score in 1..20)
        assertEquals("Very Low Connection Risk", r.band)
    }

    @Test
    fun `critical failure forces worst band regardless of other factors`() {
        val r = RiskScoreEngine.score(cleanFactors().copy(criticalFailure = true))
        assertEquals(100, r.score)
        assertEquals("Critical Connection Risk", r.band)
        assertTrue(r.contributions.first().contains("critical"))
    }

    @Test
    fun `every leak adds weight and unverified ip is never free`() {
        val clean = RiskScoreEngine.score(cleanFactors())
        val one = RiskScoreEngine.score(cleanFactors().copy(ipConsistent = null))
        val leaks = RiskScoreEngine.score(cleanFactors().copy(leaksConfirmed = 2))
        assertTrue("one=${one.score} clean=${clean.score}", one.score - clean.score >= 7)
        assertTrue("leaks=${leaks.score}", leaks.score - clean.score >= 49)  // 2×25 minus the 1-point floor
        assertTrue(leaks.contributions.any { it.contains("2 confirmed leak") })
    }

    @Test
    fun `disconnects and broker degradation accumulate`() {
        val f = cleanFactors().copy(recentDisconnects = 4, brokerVerdict = "unreachable", lossPct = 6.0)
        val r = RiskScoreEngine.score(f)
        // disconnects cap +15, unreachable +15, heavy loss +10 → 40+
        assertTrue("got ${r.score}", r.score >= 40)
        assertTrue(RiskScoreEngine.band(r.score).contains("Low") || RiskScoreEngine.band(r.score).contains("Moderate"))
        // escalation: same factors on top of a changed exit IP cross the High band
        val worse = RiskScoreEngine.score(f.copy(ipConsistent = false, handovers = 4))
        assertTrue("got ${worse.score}", worse.score >= 61)
    }

    @Test
    fun `bands follow the defined 1-100 interpretation`() {
        assertEquals("Very Low Connection Risk", RiskScoreEngine.band(1))
        assertEquals("Very Low Connection Risk", RiskScoreEngine.band(20))
        assertEquals("Low Connection Risk", RiskScoreEngine.band(21))
        assertEquals("Moderate Connection Risk", RiskScoreEngine.band(60))
        assertEquals("High Connection Risk", RiskScoreEngine.band(61))
        assertEquals("Critical Connection Risk", RiskScoreEngine.band(81))
        assertEquals("Critical Connection Risk", RiskScoreEngine.band(100))
    }

    // ---------- 11b) Time Integrity ----------

    @Test
    fun `http date parses and deviation is honest`() {
        val t = TimeIntegrity.parseHttpDate("Wed, 01 Jan 2025 00:00:00 GMT")
        assertNotNull(t)
        val dev = TimeIntegrity.evaluate(deviceEpochSec = t!! + 30, trustedEpochSec = t)
        assertEquals(30L, dev.deviationSec)
        assertTrue(dev.acceptable)
        val drift = TimeIntegrity.evaluate(deviceEpochSec = t - 200, trustedEpochSec = t)
        assertFalse(drift.acceptable)
    }

    @Test
    fun `unparseable date is null not zero`() {
        assertNull(TimeIntegrity.parseHttpDate("not a date"))
    }

    // ---------- 12) Session Recorder ----------

    @Test
    fun `session report contains all required sections and no credentials`() {
        val rec = TradeSessionRecord(
            startedAt = 1000, endedAt = 2000,
            initialExitIp = "1.2.3.4", finalExitIp = "1.2.3.4",
            serverTag = "WG-DE-01", protocol = "WireGuard",
            latencyMs = listOf(40.0, 42.0), jitterMs = listOf(8.0),
            lossPct = listOf(0.4), rxBytes = 1024, txBytes = 512,
            reconnectionEvents = 1, ipChanges = 0, dnsIncidents = 0, failoverEvents = 0,
            securityAlerts = listOf("handover verified"),
            riskScoreEnd = 12,
        )
        val text = rec.buildReport()
        listOf("Period", "Server", "Exit IP", "Latency", "Jitter", "Loss", "Traffic", "Reconnects", "Risk score")
            .forEach { assertTrue("missing $it", text.contains(it)) }
        assertTrue(text.contains("NOT financial risk"))
        val json = rec.buildJson()
        assertTrue(json.contains("\"serverTag\":\"WG-DE-01\""))
        assertFalse(json.contains("private", ignoreCase = false) && json.contains("key"))
    }

    @Test
    fun `empty measurement lists render as dash`() {
        val rec = TradeSessionRecord(1, 2, "", "", "s", "p", riskScoreEnd = 0)
        assertTrue(rec.buildReport().contains("Latency avg   : -"))
    }
}
