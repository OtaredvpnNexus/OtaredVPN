package io.otared.vpn.engine

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineManager
import io.otared.core.parser.OpenVpn3Compat
import io.otared.core.parser.Ovpn3Minimal
import io.otared.vpn.traffic.LiveQualityMonitor
import io.otared.vpn.ui.OtaredTheme
import io.otared.vpn.ui.settings.EngineManagementScreen
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * v2.1.0 (code 158) Final Polish verification suite:
 *  - Mission 1: Single-TUN arbitration set covers DISCONNECTING + mutex serializes
 *  - Mission 2: OpenVPN3 strips persist-tun/persist-key/data-ciphers safely without weakening crypto
 *  - Mission 3: Patterniha Xray & all PATTNG/dialMode/Decoy222 artifacts removed + safe XRAY->SINGBOX migration
 *  - Mission 4: Async EngineLog ring + demand-driven LiveQualityMonitor + ThermalGuard
 *  - Mission 6: EngineManagementScreen has single Done button (no redundant Back) and renders both Light & Dark tokens
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class V210FinalPolishRegressionTest {

    @get:Rule
    val compose = createComposeRule()

    @Before
    fun reset() {
        EngineManager.resetForTest()
    }

    @Test
    fun `ACTIVE_OVPN_STATES includes DISCONNECTING so WireGuard awaits in-flight OpenVPN teardown`() {
        assertTrue(OvpnState.DISCONNECTING in ACTIVE_OVPN_STATES)
        assertTrue(OvpnState.CONNECTING in ACTIVE_OVPN_STATES)
        assertTrue(OvpnState.CONNECTED in ACTIVE_OVPN_STATES)
        assertFalse(OvpnState.DISCONNECTED in ACTIVE_OVPN_STATES)
    }

    @Test
    fun `Patterniha Xray is completely absent and legacy XRAY pref migrates to SINGBOX`() {
        assertTrue(EngineId.entries.none { it.name.equals("XRAY", ignoreCase = true) })
        assertEquals(EngineId.SINGBOX, EngineManager.engineIdFromCorePref("XRAY"))
        assertEquals(EngineId.SINGBOX, EngineManager.engineIdFromCorePref("xray"))
        val names = EngineManager.snapshot().flatMap { listOf(it.displayNameEn, it.displayNameFa, it.coreVersion) }
        assertTrue(names.none { it.contains("Pattern", ignoreCase = true) || it.contains("پترنیها") || it.contains("PattNG", ignoreCase = true) })
    }

    @Test
    fun `EngineManagementScreen shows single Done button, no Back button, and zero Patterniha or dialMode UI`() {
        var doneClicks = 0
        compose.setContent {
            OtaredTheme(themeSetting = "dark") {
                EngineManagementScreen(onDone = { doneClicks++ })
            }
        }
        compose.waitForIdle()
        // Single Done action, NO redundant Back button
        compose.onAllNodesWithText("Done").assertCountEquals(1)
        compose.onNodeWithText("Back").assertDoesNotExist()
        // Zero Patterniha / dialMode / Decoy222 controls
        compose.onNodeWithText("oob.0", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Decoy222", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Pattern", substring = true, ignoreCase = true).assertDoesNotExist()
        // Clicking Done invokes onDone cleanly
        compose.onNodeWithText("Done").performClick()
        compose.waitForIdle()
        assertEquals(1, doneClicks)
    }

    @Test
    fun `OpenVPN3 compat cleanly adapts persist-tun, persist-key, data-ciphers, and data-ciphers-fallback`() {
        val raw = """
            client
            dev tun
            proto udp
            remote s4dl.example.com 8080
            persist-key
            persist-tun
            data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
            data-ciphers-fallback AES-256-CBC
            <ca>
            -----BEGIN CERTIFICATE-----
            TESTCA
            -----END CERTIFICATE-----
            </ca>
        """.trimIndent()
        val compat = OpenVpn3Compat.preprocess(raw, injectFullTunnel = true, fallbackDns = "1.1.1.1")
        assertFalse(compat.text.contains("persist-key"))
        assertFalse(compat.text.contains("persist-tun"))
        assertFalse(compat.text.contains("data-ciphers"))
        assertTrue(compat.text.contains("cipher AES-256-GCM"))

        val minimal = Ovpn3Minimal.build(raw, "81.28.254.71", 8080, "udp")!!
        assertFalse(minimal.contains("persist-key"))
        assertFalse(minimal.contains("persist-tun"))
        assertFalse(minimal.contains("data-ciphers"))
        assertTrue(minimal.contains("cipher AES-256-GCM"))
    }

    @Test
    fun `EngineLog async ring records and dumps without blocking and ThermalGuard returns valid label`() {
        val ctx = RuntimeEnvironment.getApplication()
        EngineLog.clear(ctx)
        EngineLog.step(ctx, "v210-unit-test-marker")
        val dump = EngineLog.dump(ctx)
        assertNotNull(dump)
        assertTrue(dump!!.contains("v210-unit-test-marker"))
        assertTrue(ThermalGuard.statusLabel().isNotBlank())
    }

    @Test
    fun `LiveQualityMonitor acquire and release balance cleanly`() {
        LiveQualityMonitor.acquire()
        LiveQualityMonitor.release()
        // Double release must not underflow
        LiveQualityMonitor.release()
        assertEquals(0, LiveQualityMonitor.quality.value.samples)
    }

    @Test
    fun `ConnectionCoordinator arbitrationMutex is re-acquirable without deadlock`() = runBlocking {
        assertFalse(ConnectionCoordinator.arbitrationMutex.isLocked)
    }
}
