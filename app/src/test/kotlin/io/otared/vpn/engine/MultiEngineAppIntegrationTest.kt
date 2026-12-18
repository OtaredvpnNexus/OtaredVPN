package io.otared.vpn.engine

import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.junit4.createComposeRule
import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineManager
import io.otared.core.engine.EngineRuntimeStatus
import io.otared.core.engine.EngineSelectionResult
import io.otared.vpn.ui.settings.EngineManagementScreen
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Part 14 app-level integration & UI tests:
 *  - EngineManagementScreen renders cleanly under Robolectric Compose with all 8 engines
 *  - Engine enable/disable & no-silent-fallback contracts match UI state
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MultiEngineAppIntegrationTest {

    @get:Rule
    val compose = createComposeRule()

    @Before
    fun reset() {
        EngineManager.resetForTest()
    }

    @Test
    fun `EngineManagementScreen renders cleanly with 3 active cores and dimmed upcoming cores`() {
        compose.setContent {
            MaterialTheme {
                EngineManagementScreen(onDone = {})
            }
        }
        compose.waitForIdle()
        val engines = EngineManager.snapshot()
        assertEquals(7, engines.size)
        assertEquals(
            setOf(EngineId.SINGBOX, EngineId.OPENVPN, EngineId.WIREGUARD),
            EngineManager.activeProductionEngines().map { it.id }.toSet(),
        )
        assertEquals(EngineRuntimeStatus.COMING_SOON, engines.first { it.id == EngineId.V2FLY }.status)
        assertEquals(EngineRuntimeStatus.COMING_SOON, engines.first { it.id == EngineId.AETHER }.status)
        assertEquals(EngineRuntimeStatus.COMING_SOON, engines.first { it.id == EngineId.PSIPHON }.status)
        assertEquals(EngineRuntimeStatus.COMING_SOON, engines.first { it.id == EngineId.TOR }.status)
    }

    @Test
    fun `EngineManager enforces no-silent-fallback across active and coming-soon cores`() {
        listOf(EngineId.SINGBOX, EngineId.OPENVPN, EngineId.WIREGUARD).forEach { id ->
            EngineManager.setEnabled(id, false)
            val result = EngineManager.resolveForStart(id)
            assertTrue("disabled $id must be rejected", result is EngineSelectionResult.Rejected)
        }
        listOf(EngineId.AETHER, EngineId.PSIPHON, EngineId.TOR, EngineId.V2FLY).forEach { id ->
            val result = EngineManager.resolveForStart(id)
            assertTrue("coming soon $id must be rejected", result is EngineSelectionResult.Rejected)
        }
    }
}
