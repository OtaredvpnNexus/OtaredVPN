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
    fun `exactly the six real engines and transports are IMPLEMENTED`() {
        assertEquals(
            listOf(
                EngineCatalog.SINGBOX,
                EngineCatalog.WIREGUARD,
                EngineCatalog.OPENVPN,
                EngineCatalog.AETHER,
                EngineCatalog.PSIPHON,
                EngineCatalog.TOR,
            ),
            EngineCatalog.implemented().map { it.id },
        )
    }

    @Test
    fun `aether and psiphon are IMPLEMENTED with pinned-APK provenance in v134`() {
        val aether = EngineCatalog.byId(EngineCatalog.AETHER)!!
        assertEquals(EngineAvailability.IMPLEMENTED, aether.availability)
        assertTrue(aether.provenance!!.artifactPolicy.contains("2.4.1-P76"))
        assertTrue(aether.integrationNote.contains("IMPLEMENTED"))
        val psiphon = EngineCatalog.byId(EngineCatalog.PSIPHON)!!
        assertEquals(EngineAvailability.IMPLEMENTED, psiphon.availability)
        assertTrue(psiphon.provenance!!.repoUrl.contains("Psiphon-Labs"))
        assertTrue(psiphon.integrationNote.contains("scope change"))
    }

    @Test
    fun `v2fly is UNAVAILABLE_TECHNICAL and xray is removed`() {
        assertNull(EngineCatalog.byId("XRAY"))
        val v2fly = EngineCatalog.byId(EngineCatalog.V2FLY)!!
        assertEquals(EngineAvailability.UNAVAILABLE_TECHNICAL, v2fly.availability)
        assertTrue(v2fly.blockerEn.contains("sing-box"))
        assertTrue(v2fly.blockerFa.contains("sing-box"))
        assertNotNull(v2fly.provenance)
    }

    @Test
    fun `no engine is scope-excluded anymore in v134 - the scope bucket is empty`() {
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
    fun `runtimeAvailability is null for the only non-implemented engine - never a fake false`() {
        assertNull(EngineCatalog.runtimeAvailability(EngineCatalog.V2FLY))
    }

    @Test
    fun `v134 cores have runtime probes that honestly report false with an empty registry`() {
        EngineRegistry.clear()
        try {
            assertEquals(false, EngineCatalog.runtimeAvailability(EngineCatalog.AETHER))
            assertEquals(false, EngineCatalog.runtimeAvailability(EngineCatalog.PSIPHON))
        } finally {
            EngineRegistry.clear()
        }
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
        assertTrue(s.contains("v2fly UNAVAILABLE(technical)"))
        assertTrue(s.contains("aether") && s.contains("psiphon") && s.contains("tor"))
        assertFalse(s.contains("xray"))
        assertFalse(s.contains("UNSUPPORTED(scope)"))
        // no credentials ever live in catalog text
        assertFalse(s.contains("uuid") || s.contains("password") || s.contains("key ="))
    }
}
