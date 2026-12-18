package io.otared.core.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** v127: ConnectTimeline — marks, deltas, cap, sanitization, reset (JVM, deterministic clock). */
class ConnectTimelineTest {

    private var now = 1_000L
    private val timeline = ConnectTimeline(clock = { now })

    @Before fun fresh() { timeline.reset(); now = 1_000L }

    @Test
    fun `first mark defines t0`() {
        now = 5_000
        timeline.mark("user_start")
        assertEquals(0L, timeline.totalMs())
    }

    @Test
    fun `marks are monotonic relative to t0`() {
        timeline.mark("user_start")
        now = 1_150; timeline.mark("engine_started")
        now = 1_700; timeline.mark("egress_verified")
        assertEquals(3, timeline.count())
        assertEquals(700L, timeline.totalMs())
    }

    @Test
    fun `deltaBetween measures tap to engine start`() {
        timeline.mark("user_start")
        now = 1_123; timeline.mark("engine_started")
        now = 1_800; timeline.mark("egress_verified")
        assertEquals(123L, timeline.deltaBetween("user_start", "engine_started"))
        assertEquals(800L, timeline.deltaBetween("user_start", "egress_verified"))
        assertEquals(677L, timeline.deltaBetween("engine_started", "egress_verified"))
    }

    @Test
    fun `deltaBetween returns null for missing marks`() {
        timeline.mark("user_start")
        assertNull(timeline.deltaBetween("user_start", "engine_started"))
        assertNull(timeline.deltaBetween("nope", "user_start"))
    }

    @Test
    fun `mark count is capped at 32 (reconnect storm safe)`() {
        repeat(50) { timeline.mark("reconnect_attempt_$it") }
        assertEquals(32, timeline.count())
    }

    @Test
    fun `labels are sanitized (no config content can leak through)`() {
        timeline.mark("user_start")
        now = 1_100
        timeline.mark("w;x=secret\npassword=hunter2 🎉")
        val line = timeline.summaryLine()
        assertTrue(!line.contains("hunter2"))          // secret value neutralized
        assertTrue(line.contains("redacted"))          // recognized secret keys → redacted
        assertTrue(!line.contains(";"))                // punctuation noise stripped
        assertTrue(!line.contains("\n"))
    }

    @Test
    fun `summaryLine format is stable for the log export`() {
        timeline.mark("user_start")
        now = 1_123; timeline.mark("engine_started")
        assertEquals("t+0 user_start | t+123 engine_started", timeline.summaryLine())
    }

    @Test
    fun `reset clears everything`() {
        timeline.mark("user_start")
        now = 1_500; timeline.mark("engine_started")
        timeline.reset()
        assertEquals(0, timeline.count())
        assertEquals(0L, timeline.totalMs())
        assertEquals("", timeline.summaryLine())
        // after reset the next mark starts a fresh t0
        now = 9_000
        timeline.mark("user_start")
        assertEquals(0L, timeline.deltaBetween("user_start", "user_start"))
    }

    @Test
    fun `empty summary is blank not null`() {
        assertEquals("", timeline.summaryLine())
    }
}
