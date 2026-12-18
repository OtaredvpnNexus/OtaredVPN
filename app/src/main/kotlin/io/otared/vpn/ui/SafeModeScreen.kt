package io.otared.vpn.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.otared.vpn.R
import io.otared.vpn.ui.OtaredTypography

/** v78 SAFE-MODE: the minimal screen a crash-streak boot gets INSTEAD of the normal UI. */
@Composable
fun SafeModeScreen(
    onLaunchNormal: () -> Unit,
    onFactoryReset: () -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(stringResource(R.string.safe_mode_title), style = OtaredTypography.title)
        Spacer(Modifier.height(12.dp))
        Text(
            stringResource(R.string.safe_mode_body),
            style = OtaredTypography.label,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
        Button(onClick = onLaunchNormal, modifier = Modifier.padding(vertical = 4.dp)) {
            Text(stringResource(R.string.safe_mode_launch))
        }
        OutlinedButton(onClick = onFactoryReset, modifier = Modifier.padding(vertical = 4.dp)) {
            Text(stringResource(R.string.safe_mode_reset))
        }
    }
}
