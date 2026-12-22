package io.otared.vpn

import io.otared.core.engine.TlsSettingsValidator
import io.otared.core.parser.LinkParser
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.VpnConflictDetector
import io.otared.vpn.ui.DisplayRefreshRateHelper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for the Production Release & Universal Compatibility pass:
 *  - Plaintext VLESS/Trojan enabled by default across SettingsRepository & TlsSettingsValidator
 *  - 144Hz / 120Hz / 90Hz / 60Hz DisplayRefreshRateHelper selection without forcing unsupported Hz
 *  - VpnConflictDetector honest external & internal conflict evaluation
 */
class V220CompatibilityAndUxTest {

    @Test
    fun `plaintext VLESS and Trojan are enabled by default and can be disabled manually`() {
        assertTrue(
            "SettingsRepository.allowPlaintextVlessTrojan must default to true on fresh install",
            SettingsRepository.allowPlaintextVlessTrojan,
        )
        val plainVless = LinkParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@plain.example.com:80?type=tcp&security=none#plain",
        )
        assertTrue(TlsSettingsValidator.isPlaintextVlessOrTrojan(plainVless))
        // Default parameter allows plaintext immediately
        assertNull(TlsSettingsValidator.validate(plainVless))
        // Explicit manual disable blocks plaintext immediately
        assertEquals(
            TlsSettingsValidator.TlsValidationError.PLAINTEXT_TRANSPORT_NOT_ALLOWED,
            TlsSettingsValidator.validate(plainVless, allowPlaintextVlessTrojan = false),
        )
    }

    @Test
    fun `DisplayRefreshRateHelper selects native 144Hz on 144Hz panel and respects 120Hz 90Hz 60Hz`() {
        val modes144 = listOf(
            DisplayRefreshRateHelper.ModeSpec(1, 1220, 2712, 60f),
            DisplayRefreshRateHelper.ModeSpec(2, 1220, 2712, 90f),
            DisplayRefreshRateHelper.ModeSpec(3, 1220, 2712, 120f),
            DisplayRefreshRateHelper.ModeSpec(4, 1220, 2712, 144f),
        )
        val picked144 = DisplayRefreshRateHelper.selectOptimalMode(
            modes144, 1220, 2712, powerSaveMode = false, underThermalPressure = false,
        )
        assertNotNull(picked144)
        assertEquals(4, picked144!!.modeId)
        assertEquals(144f, picked144.refreshRate, 0.01f)

        val pickedSave = DisplayRefreshRateHelper.selectOptimalMode(
            modes144, 1220, 2712, powerSaveMode = true, underThermalPressure = false,
        )
        assertNull(pickedSave)

        val modes60 = listOf(DisplayRefreshRateHelper.ModeSpec(1, 1080, 2400, 60f))
        assertNull(
            DisplayRefreshRateHelper.selectOptimalMode(
                modes60, 1080, 2400, powerSaveMode = false, underThermalPressure = false,
            ),
        )
    }

    @Test
    fun `VpnConflictDetector distinguishes external VPN, internal engine switch, and idle state`() {
        val none = VpnConflictDetector.evaluate(hasExternalVpnTransport = false, activeOwnEngine = null, requestedEngine = "sing-box")
        assertEquals(VpnConflictDetector.ConflictKind.NONE, none.kind)

        val external = VpnConflictDetector.evaluate(hasExternalVpnTransport = true, activeOwnEngine = null, requestedEngine = "sing-box")
        assertEquals(VpnConflictDetector.ConflictKind.EXTERNAL_VPN_ACTIVE, external.kind)
        assertNull(external.activeInternalEngine)

        val internal = VpnConflictDetector.evaluate(hasExternalVpnTransport = true, activeOwnEngine = "OpenVPN", requestedEngine = "WireGuard")
        assertEquals(VpnConflictDetector.ConflictKind.INTERNAL_ENGINE_ACTIVE, internal.kind)
        assertEquals("OpenVPN", internal.activeInternalEngine)

        // When our own engine is active, TRANSPORT_VPN is NOT an external conflict
        val selfActive = VpnConflictDetector.evaluate(hasExternalVpnTransport = true, activeOwnEngine = "sing-box", requestedEngine = "sing-box")
        assertEquals(VpnConflictDetector.ConflictKind.NONE, selfActive.kind)

        // During our own 10s post-stop teardown grace window, stale TRANSPORT_VPN is ignored
        val duringGrace = VpnConflictDetector.evaluate(
            hasExternalVpnTransport = true,
            activeOwnEngine = null,
            requestedEngine = "sing-box",
            inOwnTeardownGrace = true,
        )
        assertEquals(VpnConflictDetector.ConflictKind.NONE, duringGrace.kind)
        assertTrue(VpnConflictDetector.isWithinOwnTeardownGrace(nowElapsedMs = 5_000L, closedAtElapsedMs = 2_000L))
        assertTrue(!VpnConflictDetector.isWithinOwnTeardownGrace(nowElapsedMs = 15_000L, closedAtElapsedMs = 2_000L))
    }
}
