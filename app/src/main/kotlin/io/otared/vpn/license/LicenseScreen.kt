package io.otared.vpn.license

import androidx.compose.animation.core.EaseOutBack
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.otared.vpn.R
import io.otared.vpn.ui.OtaredColors
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.OtaredWordmark
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * The activation gate — an unlicensed device sees ONLY this screen (the
 * routing lived in OtaredApp). After a validated key the screen holds its
 * success animation for 1.9 s and only then fires [onFinished]: the v120
 * LICENSE-TICK FIX — LicenseGate.activate sets its activation state the
 * MOMENT the key validates, so the screen itself owns when the app UI takes
 * over (the tick animation must finish before the swap).
 */
@Composable
fun LicenseScreen(onFinished: () -> Unit) {
    var key by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var activated by remember { mutableStateOf(false) }
    var rejectedCode by remember { mutableStateOf<String?>(null) }
    var netError by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    LaunchedEffect(activated) {
        if (activated) {
            delay(1_900) // the 1.9s success animation, then the app UI takes over
            onFinished()
        }
    }

    Box(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            OtaredWordmark(large = true)
            Text(
                text = stringResource(R.string.license_title),
                style = OtaredTypography.display,
                color = MaterialTheme.colorScheme.onBackground,
                textAlign = TextAlign.Center,
            )
            Text(
                text = stringResource(R.string.license_subtitle),
                style = OtaredTypography.body,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = key,
                onValueChange = {
                    key = it
                    rejectedCode = null
                    netError = null
                },
                label = { Text(stringResource(R.string.license_key_label)) },
                singleLine = true,
                enabled = !busy && !activated,
                modifier = Modifier.fillMaxWidth(),
            )
            TextButton(
                onClick = {
                    // Paste the key exactly as provided — never mangled by typing
                    runCatching {
                        val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE)
                            as android.content.ClipboardManager
                        cm.primaryClip?.getItemAt(0)?.text?.takeIf { it.isNotBlank() }?.let { pasted ->
                            key = pasted.toString()
                            rejectedCode = null
                            netError = null
                        }
                    }
                },
                enabled = !busy && !activated,
            ) {
                Text(stringResource(R.string.license_paste_hint), style = OtaredTypography.label)
            }

            val successAlpha by animateFloatAsState(if (activated) 1f else 0f, label = "licenseSuccess")
            // V1.1.1 (Part 9): the green success CHECK returns — it scales in
            // with the existing success state only (LicenseGate sets `activated`
            // after genuine server verification; the flow logic is unchanged).
            val checkScale by animateFloatAsState(
                targetValue = if (activated) 1f else 0.55f,
                animationSpec = tween(380, easing = EaseOutBack),
                label = "licenseCheckScale",
            )
            if (busy) {
                // V1.1.1 (Part 9): the ROTATING verification indicator — the
                // spinner rides the existing busy/verifying state, no new logic.
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    Text(
                        text = stringResource(R.string.license_verifying),
                        style = OtaredTypography.body,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (activated) {
                Text(
                    text = "✓",
                    style = OtaredTypography.display,
                    color = OtaredColors.Live,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.alpha(successAlpha).scale(checkScale),
                )
                Text(
                    text = stringResource(R.string.license_activated),
                    style = OtaredTypography.title,
                    color = OtaredColors.Live,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.alpha(successAlpha),
                )
            }
            rejectedCode?.let { code ->
                Text(
                    text = stringResource(R.string.license_invalid),
                    style = OtaredTypography.body,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center,
                )
                Text(
                    text = stringResource(R.string.license_error_code, code),
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }
            netError?.let { message ->
                Text(
                    text = stringResource(R.string.support_error, message),
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center,
                )
            }
            if (!activated) {
                Button(
                    onClick = {
                        busy = true
                        rejectedCode = null
                        netError = null
                        scope.launch {
                            val result = runCatching { LicenseGate.activate(key) }
                                .getOrElse {
                                    LicenseGate.ActivateResult.Error(it.message ?: "activation failed")
                                }
                            busy = false
                            when (result) {
                                is LicenseGate.ActivateResult.Success -> activated = true
                                is LicenseGate.ActivateResult.Rejected -> rejectedCode = result.errorCode
                                is LicenseGate.ActivateResult.Error -> netError = result.message
                            }
                        }
                    },
                    enabled = !busy && key.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.license_activate))
                }
            }
        }
    }
}
