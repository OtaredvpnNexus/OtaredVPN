package io.otared.vpn.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign

/**
 * RECONSTRUCTED v98 — the defining file was lost from the working tree
 * (sandbox recycle); rebuilt from its call site (ServersScreen's empty-list
 * placeholder, both the "no servers yet" and the "no matches" variants).
 */
@Composable
fun EmptyState(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = OtaredTypography.body,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = modifier,
    )
}
