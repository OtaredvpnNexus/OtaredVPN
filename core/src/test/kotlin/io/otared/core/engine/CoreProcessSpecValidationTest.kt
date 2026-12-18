package io.otared.core.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v141 ENGINE-REPAIR VALIDATION (locked prompt §2/§4): pure pre-flight for a
 * core candidate. FAIL-BEFORE evidence: the pre-fix buildSpec checked ONLY the
 * aether binary — a PSIPHON selection with libpsiphon-tunnel-core.so absent
 * built a --psiphon-only spec WITHOUT AETHER_PSIPHON_BIN (CoreProcessSpec.
 * forEngine only sets the env var when psiphonBinPath != null), a spec the
 * core can never satisfy; the session then burned the full ready budget and
 * failed with a vague timeout. The validator makes that precise blocker fail
 * FAST. These tests pin the matrix.
 */
class CoreProcessSpecValidationTest {

    @Test
    fun `aether passes with its binary present`() {
        assertNull(CoreProcessSpec.validate(CoreProcessSpec.ENGINE_AETHER, aetherOk = true, psiphonOk = false))
    }

    @Test
    fun `psiphon passes only with BOTH binaries - the aether core hosts the psiphon client`() {
        assertNull(CoreProcessSpec.validate(CoreProcessSpec.ENGINE_PSIPHON, aetherOk = true, psiphonOk = true))
    }

    @Test
    fun `psiphon without the psiphon binary fails FAST with the precise blocker`() {
        val blocker = CoreProcessSpec.validate(CoreProcessSpec.ENGINE_PSIPHON, aetherOk = true, psiphonOk = false)
        assertNotNull("the doomed psiphon spec must be rejected before any spawn", blocker)
        assertTrue(blocker!!.contains("libpsiphon-tunnel-core.so"))
        assertTrue(blocker.contains("useLegacyPackaging"))
    }

    @Test
    fun `missing aether binary is the packaging blocker - named exactly`() {
        val blocker = CoreProcessSpec.validate(CoreProcessSpec.ENGINE_AETHER, aetherOk = false, psiphonOk = true)
        assertNotNull(blocker)
        assertTrue(blocker!!.contains("libaether.so"))
    }

    @Test
    fun `unknown engines are rejected - no silent conversion to another engine`() {
        assertTrue(CoreProcessSpec.validate("SINGBOX", true, true) != null)
        assertTrue(CoreProcessSpec.validate("AUTO", true, true) != null)
        assertTrue(CoreProcessSpec.validate("XRAY", true, true) != null)
        assertTrue(CoreProcessSpec.validate("", true, true) != null)
    }

    @Test
    fun `validator agrees with the spec builder on engine ids`() {
        // forEngine accepts exactly the ids validate accepts — dispatch and
        // validation cannot drift apart.
        for (id in listOf(CoreProcessSpec.ENGINE_AETHER, CoreProcessSpec.ENGINE_PSIPHON)) {
            assertNull(CoreProcessSpec.validate(id, true, true))
            assertEquals(
                "forEngine must accept every engine validate accepts",
                CoreProcessSpec.AETHER_BINARY,
                CoreProcessSpec.forEngine(id, "/w", "/c", null, "/p", null)!!.binaryName,
            )
        }
    }
}
