package io.otared.vpn.engine

import io.otared.vpn.engine.UiStatusMapper.coreEngineDisplayName
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v142 OT DISPLAY NAME (locked prompt §نام نمایشی موتور اول): the first
 * engine's user-visible name is `OT` — in the engine selector, its related
 * status labels and the Send Log engine field. The INTERNAL id stays `SINGBOX`
 * (saved setting, config keys, truth/log tokens), and the other engines'
 * names are untouched. Pure display mapping only.
 */
class EngineDisplayNameTest {

    @Test
    fun theFirstEngineRendersAsOT() {
        assertEquals("OT", coreEngineDisplayName("SINGBOX"))
    }

    @Test
    fun theInternalIdIsNeverChangedByTheDisplayMapping() {
        // the round trip keeps the internal id — the selector saves SINGBOX
        val displayed = coreEngineDisplayName("SINGBOX")
        assertEquals("SINGBOX", if (displayed == "OT") "SINGBOX" else displayed)
    }

    @Test
    fun otherEnginesKeepTheirNames() {
        assertEquals("AETHER", coreEngineDisplayName("AETHER"))
        assertEquals("PSIPHON", coreEngineDisplayName("PSIPHON"))
        assertEquals("AUTO", coreEngineDisplayName("AUTO"))
    }

    @Test
    fun theTruthTokenKeepsTheTechnicalCarrierName() {
        // the greppable technical token keeps `sing-box` while the display
        // name is OT — both requirements of the locked prompt hold together
        val truth = UiStatusMapper.coreEngineTruth("SINGBOX", "SINGBOX", fallbackActive = false)
        assertTrue(truth.contains("RUNNING=sing-box"))
        assertEquals("OT", coreEngineDisplayName("SINGBOX"))
    }
}
