package io.otared.core.trade

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Automated tests for the OTARED Trading Network Intelligence decision rules.
 * These are pure JVM tests: every rule is exercised with real inputs and the
 * exact expected decisions (no simulation of measurements).
 */
class TradeIntelTest {

    // ---------- 5) Trading Network Timeline ----------

    @Test
    fun `timeline caps at the configured size and keeps newest`() {
        val t = TradeTimelineModel(cap = 5)
        repeat(8) { t.add(TradeTimelineEvent(it.toLong(), "K", "INFO", "e$it")) }
        assertEquals(5, t.size())
        val all = t.all()
        assertEquals(listOf("e3", "e4", "e5", "e6", "e7"), all.map { it.title })
    }

    @Test
    fun `timeline round-trips through JSON export and parse`() {
        val t = TradeTimelineModel()
        t.add(TradeTimelineEvent(1_000L, "HANDOVER", "WARNING", "wifi→cell", "egress re-verified in 210ms"))
        t.add(TradeTimelineEvent(2_000L, "IP_LOCK", "CRITICAL", "exit IP changed", "1.2.3.4 → 5.6.7.8"))
        val parsed = TradeTimelineModel.parse(t.exportJson())
        assertEquals(2, parsed.size)
        assertEquals("HANDOVER", parsed[0].kind)
        assertEquals("1.2.3.4 → 5.6.7.8", parsed[1].detail)
    }

    @Test
    fun `timeline filter honors kind and minimum severity`() {
        val t = TradeTimelineModel()
        t.add(TradeTimelineEvent(1, "BROKER", "INFO", "probe ok"))
        t.add(TradeTimelineEvent(2, "BROKER", "CRITICAL", "unreachable"))
        t.add(TradeTimelineEvent(3, "MTU", "WARNING", "capped"))
        assertEquals(1, t.filter(kind = "MTU").size)
        val criticalUp = t.filter(minSeverity = "CRITICAL")
        assertEquals(1, criticalUp.size)
        assertEquals("unreachable", criticalUp[0].title)
    }

    @Test
    fun `timeline parse of garbage is empty, never throws`() {
        assertTrue(TradeTimelineModel.parse("not json {").isEmpty())
    }

    // ---------- 1) IP Identity Lock ----------

    @Test
    fun `ip lock default policy alerts only and never changes path silently`() {
        val d = IpLockDecisionEngine.decide(IpLockPolicy.ALERT_ONLY, changed = true, approvedSet = true)
        assertTrue(d.alert); assertFalse(d.recover); assertFalse(d.blackhole)
        assertTrue(d.note.contains("approved IP"))
    }

    @Test
    fun `ip lock recover policy requests bounded recovery, not a new exit path`() {
        val d = IpLockDecisionEngine.decide(IpLockPolicy.RECOVER_TUNNEL, changed = true, approvedSet = false)
        assertTrue(d.alert && d.recover && !d.blackhole)
    }

    @Test
    fun `ip lock blackhole policy engages blackhole on mismatch`() {
        val d = IpLockDecisionEngine.decide(IpLockPolicy.BLACKHOLE, changed = true, approvedSet = true)
        assertTrue(d.blackhole && d.alert && !d.recover)
    }

    @Test
    fun `ip lock matching ip produces no action`() {
        val d = IpLockDecisionEngine.decide(IpLockPolicy.BLACKHOLE, changed = false, approvedSet = true)
        assertFalse(d.alert || d.recover || d.blackhole)
    }

    @Test
    fun `ip lock policy parsing is case-tolerant with safe default`() {
        assertEquals(IpLockPolicy.BLACKHOLE, IpLockPolicy.from("blackhole"))
        assertEquals(IpLockPolicy.RECOVER_TUNNEL, IpLockPolicy.from("recover_tunnel"))
        assertEquals(IpLockPolicy.ALERT_ONLY, IpLockPolicy.from("bogus"))
    }

    // ---------- 3) Broker Connection Monitor ----------

    @Test
    fun `broker stats compute loss average and jitter over real samples`() {
        val s = listOf(
            BrokerSample(true, 100, 1), BrokerSample(true, 110, 2),
            BrokerSample(true, 130, 3), BrokerSample(false, 0, 4),
        )
        val st = BrokerQuality.evaluate(s)
        assertEquals(4, st.samples)
        assertEquals(3, st.okCount)
        assertEquals(25.0, st.lossPct, 0.01)
        assertEquals(113.33, st.avgOkMs!!, 0.01)
        assertTrue(st.jitterMs!! > 0)
        assertEquals(130L, st.lastOkMs)
    }

    @Test
    fun `broker verdict degrades honestly with the measured window`() {
        val healthy = BrokerQuality.evaluate(listOf(BrokerSample(true, 40, 1)))
        val warning = BrokerQuality.evaluate(listOf(BrokerSample(true, 400, 1)))
        val degraded = BrokerQuality.evaluate(listOf(BrokerSample(true, 950, 1)))
        val unreachable = BrokerQuality.evaluate(listOf(BrokerSample(false, 0, 1), BrokerSample(false, 0, 2)))
        assertEquals("healthy", BrokerQuality.verdict(healthy))
        assertEquals("warning", BrokerQuality.verdict(warning))
        assertEquals("degraded", BrokerQuality.verdict(degraded))
        assertEquals("unreachable", BrokerQuality.verdict(unreachable))
        assertEquals("no_data", BrokerQuality.verdict(BrokerQuality.evaluate(emptyList())))
    }

    @Test
    fun `broker all-success window has zero loss and null jitter for single sample`() {
        val st = BrokerQuality.evaluate(listOf(BrokerSample(true, 50, 1)))
        assertEquals(0.0, st.lossPct, 0.01)
        assertNull(st.jitterMs)
    }

    // ---------- 4) Pre-Trade Readiness ----------

    @Test
    fun `readiness is READY only when every row passed`() {
        val rows = listOf(
            ReadinessRow("egress", "egress", "PASS", ""),
            ReadinessRow("broker", "broker", "PASS", ""),
        )
        assertEquals("READY", ReadinessRules.evaluate(rows).first)
    }

    @Test
    fun `readiness reports NOT_READY on any failure and UNKNOWN rows degrade honestly`() {
        val withFail = listOf(
            ReadinessRow("egress", "egress", "PASS", ""),
            ReadinessRow("broker", "broker", "FAIL", "unreachable"),
        )
        assertEquals("NOT_READY", ReadinessRules.evaluate(withFail).first)
        val withUnknown = listOf(
            ReadinessRow("egress", "egress", "PASS", ""),
            ReadinessRow("broker", "broker", "UNKNOWN", "endpoint not configured"),
        )
        assertEquals("PARTIALLY_READY", ReadinessRules.evaluate(withUnknown).first)
    }

    // ---------- 6) Smart Recovery ----------

    @Test
    fun `recovery is bounded and backs off between attempts`() {
        assertTrue(RecoveryPolicy.shouldAttempt(1))
        assertTrue(RecoveryPolicy.shouldAttempt(3))
        assertFalse(RecoveryPolicy.shouldAttempt(4))
        assertTrue(RecoveryPolicy.shouldGiveUp(3))
        assertFalse(RecoveryPolicy.shouldGiveUp(2))
        assertTrue(RecoveryPolicy.backoffMs(2) > RecoveryPolicy.backoffMs(1))
        assertTrue(RecoveryPolicy.backoffMs(3) > RecoveryPolicy.backoffMs(2))
    }

    // ---------- 7) MTU Optimizer ----------

    @Test
    fun `mtu advisor caps oversized TUN to the WG interface`() {
        val (eff, changed, why) = MtuAdvisor.recommend(wgMtu = 1420, tunMtu = 9000)
        assertEquals(1420, eff)
        assertTrue(changed)
        assertTrue(why.contains("9000") && why.contains("1420"))
    }

    @Test
    fun `mtu advisor keeps a compliant setting untouched`() {
        val (eff, changed, _) = MtuAdvisor.recommend(wgMtu = 1420, tunMtu = 1400)
        assertEquals(1400, eff)
        assertFalse(changed)
    }

    // ---------- 8) DNS Consistency Guard ----------

    @Test
    fun `dns consistency requires overlap and treats probe failure as inconclusive`() {
        assertEquals(
            DnsConsistency.Verdict.CONSISTENT,
            DnsConsistency.compare(setOf("1.1.1.1", "2.2.2.2"), setOf("2.2.2.2", "9.9.9.9")),
        )
        assertEquals(
            DnsConsistency.Verdict.DIFFERENT,
            DnsConsistency.compare(setOf("1.1.1.1"), setOf("9.9.9.9")),
        )
        assertEquals(
            DnsConsistency.Verdict.INCONCLUSIVE,
            DnsConsistency.compare(emptySet(), setOf("9.9.9.9")),
        )
    }

    // ---------- 10) Session Integrity ----------

    @Test
    fun `integrity rows fail when claimed state contradicts engine reality`() {
        val rows = IntegrityRules.evaluate(
            IntegrityRules.Input(
                tunnelClaimedUp = true, engineStatusConnected = false,
                tunFdValid = true, killSwitchConsistent = true,
            ),
        )
        assertEquals("FAIL", rows.first { it.id == "integ_engine" }.state)
        assertEquals("PASS", rows.first { it.id == "integ_tunfd" }.state)
    }

    @Test
    fun `integrity unknown fd is honest UNKNOWN not a fake pass`() {
        val rows = IntegrityRules.evaluate(
            IntegrityRules.Input(true, true, tunFdValid = null, killSwitchConsistent = true),
        )
        assertEquals("UNKNOWN", rows.first { it.id == "integ_tunfd" }.state)
    }
}
