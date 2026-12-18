package io.otared.core.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** v133: catalog contract — classification, provenance, honest runtime probes. */
class EngineCatalogTest {

    @Test
    fun `exactly the three production engines are IMPLEMENTED in v2_2_0`() {
        assertEquals(
            listOf(
                EngineCatalog.SINGBOX,
                EngineCatalog.WIREGUARD,
                EngineCatalog.OPENVPN,
            ),
            EngineCatalog.implemented().map { it.id },
        )
    }

    @Test
    fun `aether psiphon tor and v2fly are UNAVAILABLE_TECHNICAL Coming Soon in v2_2_0`() {
        for (id in listOf(EngineCatalog.AETHER, EngineCatalog.PSIPHON, EngineCatalog.TOR, EngineCatalog.V2FLY)) {
            val entry = EngineCatalog.byId(id)!!
            assertEquals(EngineAvailability.UNAVAILABLE_TECHNICAL, entry.availability)
            assertTrue(entry.blockerEn.contains("under development"))
            assertTrue(entry.blockerFa.contains("در حال توسعه"))
            assertNull(EngineCatalog.runtimeAvailability(id))
            assertNotNull(entry.provenance)
        }
        assertNull(EngineCatalog.byId("XRAY"))
    }

    @Test
    fun `no engine is scope-excluded - the scope bucket is empty`() {
        assertTrue(EngineCatalog.unsupported().isEmpty())
    }

    @Test
    fun `every entry has provenance and non-empty bilingual blockers when not implemented`() {
        EngineCatalog.ENTRIES.forEach { e ->
            assertNotNull("${e.id} provenance", e.provenance)
            assertTrue("${e.id} verifiedOn", e.provenance!!.verifiedOn.matches(Regex("\\d{4}-\\d{2}-\\d{2}")))
            if (e.availability != EngineAvailability.IMPLEMENTED) {
                assertTrue("${e.id} blockerEn", e.blockerEn.length > 40)
                assertTrue("${e.id} blockerFa", e.blockerFa.length > 20)
            }
        }
    }

    @Test
    fun `runtimeAvailability is null for every Coming Soon engine - never a fake false`() {
        assertNull(EngineCatalog.runtimeAvailability(EngineCatalog.AETHER))
        assertNull(EngineCatalog.runtimeAvailability(EngineCatalog.PSIPHON))
        assertNull(EngineCatalog.runtimeAvailability(EngineCatalog.TOR))
        assertNull(EngineCatalog.runtimeAvailability(EngineCatalog.V2FLY))
    }

    @Test
    fun `runtimeAvailability probes the REAL registry - empty registry means false`() {
        EngineRegistry.clear()
        try {
            // honest: with no adapter registered the probe reports false, not true
            assertEquals(false, EngineCatalog.runtimeAvailability(EngineCatalog.SINGBOX))
            EngineRegistry.register(object : EngineContract {
                override val capabilities = EngineCapabilities(
                    id = EngineId.SINGBOX, available = true,
                    tunModel = TunModel.LIBBOX_SHARED_TUN,
                    protocols = emptySet(), importFormats = emptyList(),
                    cancelDuringStart = true, boundedDisconnect = true, reconnectAttempts = 3,
                )
                override fun currentPhase() = io.otared.core.model.ConnectionPhase.DISCONNECTED
            })
            assertEquals(true, EngineCatalog.runtimeAvailability(EngineCatalog.SINGBOX))
        } finally {
            EngineRegistry.clear()
        }
    }

    @Test
    fun `summaryLine is single-line, complete and redaction-safe`() {
        val s = EngineCatalog.summaryLine()
        assertFalse(s.contains('\n'))
        assertTrue(s.contains("IMPLEMENTED"))
        assertTrue(s.contains("UNAVAILABLE(technical)"))
        assertTrue(s.contains("aether") && s.contains("psiphon") && s.contains("tor") && s.contains("v2fly"))
        assertFalse(s.contains("xray"))
        assertFalse(s.contains("UNSUPPORTED(scope)"))
        // no credentials ever live in catalog text
        assertFalse(s.contains("uuid") || s.contains("password") || s.contains("key ="))
    }
}
