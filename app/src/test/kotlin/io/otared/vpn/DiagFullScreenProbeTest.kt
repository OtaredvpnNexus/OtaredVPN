package io.otared.vpn

import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.geometry.Rect
import io.otared.vpn.ui.settings.SettingsScreen
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Full-screen render of the real SettingsScreen in a LARGE Robolectric window
 * so the "Diagnostics & report" card is INSIDE the viewport (the default
 * 320x470 window culls below-fold semantics and hid this bug from the v140
 * probe). Dumps every text node with real bounds.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "+w800dp-h2400dp")
class DiagFullScreenProbeTest {

    @get:Rule
    val compose = createComposeRule()

    private fun dump(node: SemanticsNode, depth: Int, out: MutableList<String>) {
        val texts = node.config.getOrNull(SemanticsProperties.Text)?.joinToString(" | ") { it.text } ?: ""
        val b: Rect = node.boundsInRoot
        if (texts.isNotBlank()) {
            out.add("d=$depth y=[${b.top.toInt()}..${b.bottom.toInt()}] h=${b.height.toInt()} text='$texts'")
        }
        node.children.forEach { dump(it, depth + 1, out) }
    }

    private fun <T> androidx.compose.ui.semantics.SemanticsConfiguration.getOrNull(key: androidx.compose.ui.semantics.SemanticsPropertyKey<T>): T? =
        if (contains(key)) this[key] else null

    @Test
    fun probeFullSettingsScreen() {
        val result = runCatching {
            compose.setContent { MaterialTheme { SettingsScreen() } }
            compose.waitForIdle()
            val out = mutableListOf<String>()
            dump(compose.onRoot().fetchSemanticsNode(), 0, out)
            out
        }
        println("FULLPROBE-BEGIN ok=${result.isSuccess}")
        result.getOrNull()?.forEach { println("FULLPROBE: $it") }
        result.exceptionOrNull()?.let { println("FULLPROBE-ERROR: $it") }
        println("FULLPROBE-END")
    }
}
