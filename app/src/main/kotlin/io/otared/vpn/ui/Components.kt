package io.otared.vpn.ui

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** Typography-only brand identity — "OTARED", no symbol of any kind. */
@Composable
fun OtaredWordmark(large: Boolean = false) {
    val style = if (large) OtaredTypography.wordmarkLarge else OtaredTypography.wordmark
    val color = MaterialTheme.colorScheme.onBackground
    Text(
        text = "OTARED",
        style = style.copy(letterSpacing = 10.sp),
        color = color,
    )
}

/** Soft breathing pulse used behind idle states. One lightweight animation. */
@Composable
fun BreathingBox(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    // v2.1.0: honors Disable All Animations, OS Reduce Motion, AND ThermalGuard;
    // applies animated alpha via graphicsLayer (draw-only, ZERO 120Hz recomposition).
    val ctx = androidx.compose.ui.platform.LocalContext.current
    if (!io.otared.vpn.data.SettingsRepository.effectiveAnimationsEnabled(ctx) ||
        io.otared.vpn.engine.ThermalGuard.isUnderThermalPressure()
    ) {
        Box(modifier = modifier) { content() }
        return
    }
    val transition = rememberInfiniteTransition(label = "breathe")
    val alphaState = transition.animateFloat(
        initialValue = 0.55f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(2600, easing = LinearEasing), RepeatMode.Reverse),
        label = "alpha",
    )
    Box(modifier = modifier.graphicsLayer { alpha = alphaState.value }) { content() }
}

/** Minimal section card: soft surface, hairline corners, precise padding. */
@Composable
fun SectionCard(
    modifier: Modifier = Modifier,
    title: String? = null,
    content: @Composable () -> Unit,
) {
    val tokens = LocalOtaredTokens.current
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(tokens.surface, shape)
            .border(1.dp, tokens.border, shape)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        title?.let {
            Text(it, style = OtaredTypography.label, color = tokens.textSecondary)
        }
        content()
    }
}

// v139: EmptyState lives in ui/EmptyState.kt — the duplicate definition here
// made the two overloads ambiguous at every call site.

/** Small status chip. */
@Composable
fun StatusChip(text: String, color: androidx.compose.ui.graphics.Color, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .background(color.copy(alpha = 0.12f), RoundedCornerShape(50))
            .padding(horizontal = 12.dp, vertical = 4.dp),
    ) {
        Text(text, style = OtaredTypography.label, color = color)
    }
}
