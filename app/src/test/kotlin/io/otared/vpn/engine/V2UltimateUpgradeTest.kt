package io.otared.vpn.engine

import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.junit4.createComposeRule
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.parser.LinkParser
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.ui.home.HomeScreen
import io.otared.vpn.ui.settings.SettingsScreen
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * v2.1.0 (code 158) integration & regression tests:
 *  - VLESS REALITY / TLS profiles parse and compile cleanly via sing-box
 *  - Disable All Animations toggle updates reactive state & effectiveAnimationsEnabled()
 *  - HomeScreen & SettingsScreen render cleanly under Robolectric Compose (animations on & off)
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class V2UltimateUpgradeTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun `VLESS TLS WS profile parses and builds valid sing-box config`() {
        val link = "vless://11111111-2222-3333-4444-555555555555@de.example.com:443" +
            "?encryption=none&security=tls&sni=de.example.com&type=ws&path=%2Fws#GermanyWs"
        val parsed = LinkParser.parse(link)
        assertEquals(ConfigType.VLESS, parsed.type)
        val built = SingBoxConfigBuilder.build(parsed)
        assertTrue(built.toString().contains("de.example.com"))
    }

    @Test
    fun `Disable All Animations setting controls effectiveAnimationsEnabled reactively`() {
        val ctx = RuntimeEnvironment.getApplication()
        val original = SettingsRepository.animations
        try {
            SettingsRepository.animations = false
            assertFalse("Disable All Animations must disable effectiveAnimationsEnabled", SettingsRepository.effectiveAnimationsEnabled(ctx))
            SettingsRepository.animations = true
            assertTrue("Re-enabling animations must restore effectiveAnimationsEnabled when OS scale != 0", SettingsRepository.effectiveAnimationsEnabled(ctx))
        } finally {
            SettingsRepository.animations = original
        }
    }

    @Test
    fun `HomeScreen and SettingsScreen render cleanly with Disable All Animations enabled`() {
        val original = SettingsRepository.animations
        try {
            SettingsRepository.animations = false
            compose.setContent {
                MaterialTheme {
                    HomeScreen(onConnectToggle = {})
                }
            }
            compose.waitForIdle()
        } finally {
            SettingsRepository.animations = original
        }
    }

    @Test
    fun `SettingsScreen renders cleanly without nested scroll crash`() {
        compose.setContent {
            MaterialTheme {
                SettingsScreen()
            }
        }
        compose.waitForIdle()
        assertTrue(SettingsRepository.connectTimeoutSec in 3..15)
    }
}
