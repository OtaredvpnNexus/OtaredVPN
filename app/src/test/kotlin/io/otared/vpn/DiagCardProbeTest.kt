package io.otared.vpn

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.Composable
import io.otared.vpn.ui.SectionCard
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Isolated measurement probe for the "Diagnostics & report" card blankness
 * (user screenshot code153: the card renders as an empty surface on-device).
 * Renders the card alone inside a bounded Box — no outer settings scroll —
 * so the modifier chain under test is the only variable.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DiagCardProbeTest {

    @get:Rule
    val compose = createComposeRule()

    private fun dump(node: SemanticsNode, depth: Int, out: MutableList<String>) {
        val texts = node.config.getOrNull(SemanticsProperties.Text)?.joinToString(" | ") { it.text } ?: ""
        val b: Rect = node.boundsInRoot
        if (texts.isNotBlank()) out.add("d=$depth y=[${b.top.toInt()}..${b.bottom.toInt()}] h=${b.height.toInt()} text='$texts'")
        node.children.forEach { dump(it, depth + 1, out) }
    }

    private fun <T> androidx.compose.ui.semantics.SemanticsConfiguration.getOrNull(key: androidx.compose.ui.semantics.SemanticsPropertyKey<T>): T? =
        if (contains(key)) this[key] else null

    private fun dumpAll(tag: String) {
        compose.waitForIdle()
        val out = mutableListOf<String>()
        dump(compose.onRoot().fetchSemanticsNode(), 0, out)
        println("PROBE-$tag-BEGIN")
        out.forEach { println("PROBE-$tag: $it") }
        println("PROBE-$tag-END")
    }

    @Composable
    private fun card(modifier: Modifier) {
        SectionCard(title = "Diagnostics & report", modifier = modifier) {
            Text("HINT-TEXT-Captures the full connect timeline.")
            Row { TextButton(onClick = {}) { Text("Copy report") }; TextButton(onClick = {}) { Text("Share report") } }
        }
    }
    /** Current production chain: heightIn(max) + verticalScroll on the card. */
    @Test
    fun currentChain() {
        compose.setContent {
            MaterialTheme {
                Box(Modifier.size(320.dp, 800.dp)) {
                    card(Modifier.heightIn(max = 250.dp).verticalScroll(rememberScrollState()))
                }
            }
        }
        dumpAll("CURRENT")
    }

    /** Variant A: no cap, no scroll — plain card. */
    @Test
    fun plainCard() {
        compose.setContent {
            MaterialTheme {
                Box(Modifier.size(320.dp, 800.dp)) {
                    card(Modifier)
                }
            }
        }
        dumpAll("PLAIN")
    }

    /** Variant B: heightIn cap only, no inner scroll. */
    @Test
    fun cappedOnly() {
        compose.setContent {
            MaterialTheme {
                Box(Modifier.size(320.dp, 800.dp)) {
                    card(Modifier.heightIn(max = 250.dp))
                }
            }
        }
        dumpAll("CAPPED")
    }

    /** Variant C: the card scrollable moves INSIDE the content (title stays fixed). */
    @Test
    fun innerScroll() {
        compose.setContent {
            MaterialTheme {
                Box(Modifier.size(320.dp, 800.dp)) {
                    SectionCard(title = "Diagnostics & report") {
                        Column(
                            Modifier
                                .heightIn(max = 220.dp)
                                .verticalScroll(rememberScrollState())
                                .fillMaxWidth(),
                        ) {
                            Text("HINT-TEXT-Captures the full connect timeline.")
                            Row { TextButton(onClick = {}) { Text("Copy report") }; TextButton(onClick = {}) { Text("Share report") } }
                        }
                    }
                }
            }
        }
        dumpAll("INNER")
    }
}
