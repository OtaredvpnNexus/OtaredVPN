package io.otared.vpn

import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.geometry.Rect
import io.otared.vpn.ui.settings.SettingsScreen
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * v140 PROBE (user report: a tall blank area still renders inside the
 * Diagnostics & report card). Renders the real SettingsScreen on Robolectric
 * and dumps every text node's bounds so the element that stretches the card
 * is identified by measurement, not by guesswork.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SettingsLayoutProbeTest {

    @get:Rule
    val compose = createComposeRule()

    private fun dump(node: androidx.compose.ui.semantics.SemanticsNode, depth: Int, out: MutableList<String>) {
        val texts = node.config.getOrNull(SemanticsProperties.Text)?.joinToString(" | ") { it.text } ?: ""
        val b: Rect = node.boundsInRoot
        out.add("depth=$depth y=[${b.top.toInt()}..${b.bottom.toInt()}] h=${b.height.toInt()} x=[${b.left.toInt()}..${b.right.toInt()}] text='$texts'")
        node.children.forEach { dump(it, depth + 1, out) }
    }

    private fun <T> androidx.compose.ui.semantics.SemanticsConfiguration.getOrNull(key: androidx.compose.ui.semantics.SemanticsPropertyKey<T>): T? =
        if (contains(key)) this[key] else null

    @Test
    fun probeDiagnosticsCard() {
        val result = runCatching {
            compose.setContent { MaterialTheme { SettingsScreen() } }
            compose.waitForIdle()
            val out = mutableListOf<String>()
            dump(compose.onRoot().fetchSemanticsNode(), 0, out)
            out
        }
        println("LAYOUTPROBE-BEGIN ok=${result.isSuccess}")
        result.getOrNull()?.forEach { println("LAYOUTPROBE: $it") }
        result.exceptionOrNull()?.let { println("LAYOUTPROBE-ERROR: $it") }
        println("LAYOUTPROBE-END")
    }

    /** v140 (user report: "opening the Traffic tab crashed") — render the real
     *  TrafficScreen in its disconnected default state; if any composition-time
     *  crash exists, this reproduces it with a stack trace on the JVM. */
    @Test
    fun probeTrafficScreenRenders() {
        val result = runCatching {
            compose.setContent { MaterialTheme { io.otared.vpn.ui.traffic.TrafficScreen() } }
            compose.waitForIdle()
            val out = mutableListOf<String>()
            dump(compose.onRoot().fetchSemanticsNode(), 0, out)
            out
        }
        println("TRAFFICPROBE-BEGIN ok=${result.isSuccess}")
        result.getOrNull()?.forEach { println("TRAFFICPROBE: $it") }
        result.exceptionOrNull()?.let { println("TRAFFICPROBE-ERROR: $it") }
        println("TRAFFICPROBE-END")
    }
}
