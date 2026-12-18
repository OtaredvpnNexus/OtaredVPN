package io.otared.vpn.support

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import androidx.activity.compose.BackHandler
import io.otared.vpn.R
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.EngineController
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.SectionCard
import kotlinx.coroutines.launch

private val SupportBlue = Color(0xFF3B82F6)

/**
 * v2.9.23 (73): the Support section. Real, functional options only — each
 * builds the standard localized template with the user's own issue text and
 * opens the t.me/Otaredwp private chat. The message is NEVER sent
 * automatically; the user reviews it and presses Send. A clipboard-only
 * fallback stays available when Telegram is not installed.
 */
@Composable
fun SupportScreen(onClose: () -> Unit, onBack: (() -> Unit)? = null) {
    // code154 item 6: step-by-step Back — when opened from Settings the caller
    // provides [onBack]; the screen then shows a Back button (next to the
    // unchanged Close) and routes the HARDWARE back key the same way, so the
    // user returns one level (to Settings) without losing its state. Close
    // keeps its previous behavior exactly.
    BackHandler(enabled = onBack != null) { onBack?.invoke() }
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    var statusLine by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    // v2.9.23 (73): the user's free-text issue description — included in the
    // "Issue:" line of the prepared message (the topic default applies when
    // this is blank).
    var issueText by remember { mutableStateOf("") }
    val userId = remember { UserIdManager.getUserId(context) }
    val serviceStatus by EngineController.serviceStatus.collectAsState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.support_title), style = OtaredTypography.title, modifier = Modifier.weight(1f))
            TextButton(onClick = { (onBack ?: onClose).invoke() }) { Text(stringResource(R.string.done)) }
        }

        // profile card: the unique 4-digit ID — assigned once, never changes
        SectionCard(title = stringResource(R.string.user_id_title)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    userId,
                    style = OtaredTypography.display,
                    color = SupportBlue,
                    modifier = Modifier.weight(1f),
                )
                Box(
                    modifier = Modifier
                        .padding(end = 6.dp)
                        .size(10.dp)
                        .background(
                            color = if (serviceStatus == ServiceStatus.STARTED) TmGreenDot else TmGrayDot,
                            shape = CircleShape,
                        ),
                )
            }
            Text(
                stringResource(R.string.user_id_hint),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        SectionCard(title = stringResource(R.string.support_options_title)) {
            // v2.9.23 (73): the user describes the problem in their own words;
            // it lands verbatim in the Issue line of the prepared message.
            OutlinedTextField(
                value = issueText,
                onValueChange = { issueText = it },
                label = { Text(stringResource(R.string.support_issue_label)) },
                placeholder = { Text(stringResource(R.string.support_issue_placeholder)) },
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
            )
            SupportMessages.Topic.entries.forEach { topic ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !busy) {
                            busy = true
                            scope.launch {
                                runCatching {
                                    // current plumbing (v138 split): the
                                    // redacted message goes to the clipboard,
                                    // then the t.me chat opens — never auto-sent
                                    val message = SupportMessages.buildMessage(context, topic, issueText)
                                    clipboard.setText(AnnotatedString(message))
                                    if (SupportMessages.openTelegram(context)) {
                                        context.getString(R.string.support_status_copied)
                                    } else {
                                        context.getString(R.string.support_status_no_tg, SupportMessages.SUPPORT_TELEGRAM)
                                    }
                                }.onSuccess { statusLine = it }
                                    .onFailure { statusLine = context.getString(R.string.support_error, it.message ?: "") }
                                busy = false
                            }
                        }
                        .padding(vertical = 10.dp),
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(topic.titleRes), style = OtaredTypography.body)
                        Text(
                            stringResource(topic.subtitleRes),
                            style = OtaredTypography.label,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Text("›", style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            AnimatedVisibility(visible = statusLine != null) {
                Text(
                    statusLine.orEmpty(),
                    style = OtaredTypography.label,
                    color = SupportBlue,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            // v2.9.23 / v2.2.0: clipboard-only fallback — Telegram may be missing
            // or the deep link may not prefill on some builds; the safe redacted
            // message is always on the clipboard and can be pasted anywhere.
            OutlinedButton(
                enabled = !busy,
                onClick = {
                    busy = true
                    scope.launch {
                        runCatching {
                            val message = SupportMessages.buildMessage(context, SupportMessages.Topic.CONNECTION_ISSUE, issueText)
                            clipboard.setText(AnnotatedString(message))
                            context.getString(R.string.support_status_copied_only)
                        }.onSuccess { statusLine = it }
                            .onFailure { statusLine = context.getString(R.string.support_error, it.message ?: "") }
                        busy = false
                    }
                },
                modifier = Modifier.padding(top = 4.dp),
            ) { Text(stringResource(R.string.support_copy_only)) }
            Text(
                stringResource(R.string.support_autosend_note),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        Spacer(Modifier.height(14.dp))
    }
}

private val TmGreenDot = Color(0xFF22C55E)
private val TmGrayDot = Color(0xFF94A3B8)
