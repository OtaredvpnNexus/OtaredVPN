package io.otared.vpn.engine

import io.otared.vpn.engine.UiStatusMapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v141 ENGINE TRUTH (locked prompt §5): the app must report the engine that
 * REALLY carries the traffic, never the merely-selected one, and fallback
 * must be explicit and greppable. Pins the pure truth matrix consumed by
 * DebugCenter's ENGINE diagnostics step.
 */
class UiStatusMapperCoreTruthTest {

    @Test
    fun `sing-box selection is stated plainly`() {
        assertEquals(
            "SELECTED=SINGBOX RUNNING=sing-box",
            UiStatusMapper.coreEngineTruth("SINGBOX", "SINGBOX", fallbackActive = false),
        )
        assertEquals(
            "SELECTED=SINGBOX RUNNING=sing-box",
            UiStatusMapper.coreEngineTruth(null, null, fallbackActive = false),
        )
    }

    @Test
    fun `a running core is reported as the RUNNING carrier`() {
        assertEquals(
            "SELECTED=AETHER RUNNING=AETHER",
            UiStatusMapper.coreEngineTruth("AETHER", "AETHER", fallbackActive = false),
        )
        assertEquals(
            "SELECTED=PSIPHON RUNNING=PSIPHON",
            UiStatusMapper.coreEngineTruth("PSIPHON", "PSIPHON", fallbackActive = false),
        )
    }

    @Test
    fun `fallback names BOTH the selection and the real carrier`() {
        val truth = UiStatusMapper.coreEngineTruth("AETHER", "AETHER", fallbackActive = true)
        assertEquals("SELECTED=AETHER RUNNING=sing-box FALLBACK_ACTIVE", truth)
        assertTrue(truth.contains("FALLBACK_ACTIVE"))
    }

    @Test
    fun `auto reports the resolved winner, not the AUTO keyword`() {
        assertEquals(
            "SELECTED=AUTO RUNNING=PSIPHON",
            UiStatusMapper.coreEngineTruth("AUTO", "PSIPHON", fallbackActive = false),
        )
        assertEquals(
            "SELECTED=AUTO RUNNING=sing-box FALLBACK_ACTIVE",
            UiStatusMapper.coreEngineTruth("AUTO", "AETHER", fallbackActive = true),
        )
    }
}
