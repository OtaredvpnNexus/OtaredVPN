package io.otared.vpn.ui.openvpn

import androidx.lifecycle.repeatOnLifecycle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.otared.core.parser.OpenVpnConfParser
import io.otared.vpn.R
import io.otared.vpn.data.OvpnProfile
import io.otared.vpn.data.OvpnRepository
import io.otared.vpn.engine.OpenVpnEngine
import io.otared.vpn.engine.OvpnState
import io.otared.vpn.ui.EmptyState
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.SectionCard
import io.otared.vpn.ui.StatusChip
import io.otared.vpn.ui.home.formatBytes
import io.otared.vpn.ui.home.formatDuration
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * OpenVPN tab — dedicated profile management with the real OpenVPN3 core
 * running in its own process. Fully independent from sing-box and WireGuard.
 */
@Composable
fun OpenVpnScreen() {
    val context = LocalContext.current
    val profiles by OvpnRepository.profiles.collectAsState()
    val state by OpenVpnEngine.state.collectAsState()
    val lastError by OpenVpnEngine.lastError.collectAsState()

    var importText by remember { mutableStateOf<String?>(null) }
    var importName by remember { mutableStateOf("") }
    var toast by remember { mutableStateOf<String?>(null) }
    var activeProfileId by remember { mutableStateOf<Long?>(null) }
    var pendingPermissionProfile by remember { mutableStateOf<OvpnProfile?>(null) }
    // v147: credentials typed in the dialog survive the VPN-permission
    // roundtrip — code146's launcher callback connected with null/null and
    // the core ran Creds: UsernameEmpty/PasswordEmpty.
    var pendingPermissionCreds by remember { mutableStateOf<Pair<String, String>?>(null) }
    var credsProfile by remember { mutableStateOf<OvpnProfile?>(null) }
    var resetCredsProfile by remember { mutableStateOf<OvpnProfile?>(null) }

    val fileLauncher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: ""
        }.onSuccess { text ->
            importText = text
            importName = uri.lastPathSegment?.substringBeforeLast('.') ?: ""
        }.onFailure { toast = it.message ?: "error" }
    }
    var showUrlImport by remember { mutableStateOf(false) }

    // configurations arriving from outside (share / VIEW intents)
    val pendingImport by io.otared.vpn.data.SharedImportHub.pending.collectAsState()
    LaunchedEffect(pendingImport) {
        val pending = pendingImport ?: return@LaunchedEffect
        if (pending.kind == io.otared.core.parser.ConfigSniffer.Kind.OPENVPN_CONF) {
            io.otared.vpn.data.SharedImportHub.consume()
            importText = pending.text
            importName = ""
        }
    }
    val ovpnPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val p = pendingPermissionProfile
        val creds = pendingPermissionCreds
        pendingPermissionProfile = null
        pendingPermissionCreds = null
        if (result.resultCode == android.app.Activity.RESULT_OK && p != null) {
            activeProfileId = p.id
            OpenVpnEngine.connect(context, p, creds?.first, creds?.second)
        } else {
            OpenVpnEngine.onConnectionState(com.tim.basevpn.state.ConnectionState.PERMISSION_NOT_GRANTED)
        }
    }
    LaunchedEffect(state) {
        if (state == OvpnState.DISCONNECTED) activeProfileId = null
    }
    LaunchedEffect(toast) {
        if (toast != null) {
            delay(2600)
            toast = null
        }
    }

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(14.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.ovpn_title), style = OtaredTypography.display, color = MaterialTheme.colorScheme.onBackground)
                Text(stringResource(R.string.ovpn_subtitle), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            StatusChip(
                when (state) {
                    OvpnState.CONNECTED -> stringResource(R.string.status_started)
                    OvpnState.PREPARING -> stringResource(R.string.state_preparing)
                    OvpnState.CONNECTING -> stringResource(R.string.status_connecting)
                    OvpnState.ESTABLISHING_TUNNEL -> stringResource(R.string.status_connecting)
                    OvpnState.VERIFYING_CONNECTION -> stringResource(R.string.status_verifying)
                    OvpnState.DISCONNECTING -> stringResource(R.string.status_stopping)
                    OvpnState.ERROR, OvpnState.PERMISSION_NOT_GRANTED -> stringResource(R.string.status_failed)
                    else -> stringResource(R.string.status_stopped)
                },
                when (state) {
                    OvpnState.CONNECTED -> MaterialTheme.colorScheme.secondary
                    OvpnState.ERROR, OvpnState.PERMISSION_NOT_GRANTED -> MaterialTheme.colorScheme.error
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        }
        lastError?.let {
            Spacer(Modifier.height(6.dp))
            // V1.1.1 (Part 4): the engine reports the STRUCTURED single-user
            // conflict marker; the UI resolves the LANGUAGE-DEPENDENT string
            // (English text while the app language is English, Persian while
            // Persian — the raw engine constant is never rendered directly).
            // Only a genuine server-side conflict produces the marker; generic
            // auth/TLS/timeout failures are NOT mapped to it (v115 classifier).
            val text = if (it == io.otared.vpn.engine.OpenVpnEngine.CONCURRENT_SESSION_MESSAGE) {
                stringResource(R.string.err_concurrent_session)
            } else it
            Text(text, style = OtaredTypography.label, color = MaterialTheme.colorScheme.error)
        }
        toast?.let { msg ->
            Spacer(Modifier.height(6.dp))
            Text(msg, style = OtaredTypography.label, color = MaterialTheme.colorScheme.secondary)
        }
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { fileLauncher.launch("*/*") }) { Text(stringResource(R.string.ovpn_import_file)) }
            OutlinedButton(onClick = { showUrlImport = true }) { Text(stringResource(R.string.import_from_url)) }
            Button(onClick = { importText = ""; importName = "" }) { Text(stringResource(R.string.ovpn_add_paste)) }
        }
        if (state == OvpnState.CONNECTED) {
            Spacer(Modifier.height(10.dp))
            OvpnConnectedStatsCard()
        }
        Spacer(Modifier.height(10.dp))

        if (profiles.isEmpty()) {
            EmptyState(stringResource(R.string.ovpn_empty))
        }
        val engagedStates = remember {
            setOf(
                OvpnState.CONNECTED, OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL,
                OvpnState.VERIFYING_CONNECTION, OvpnState.PREPARING,
            )
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
            items(profiles, key = { it.id }, contentType = { "ovpn_profile" }) { profile ->
                val engineProfileId = OpenVpnEngine.activeProfile?.id
                val effectiveProfileId = activeProfileId ?: engineProfileId
                val isConnected = state == OvpnState.CONNECTED && effectiveProfileId == profile.id
                val isEngaged = effectiveProfileId == profile.id && state in engagedStates
                OvpnProfileCardRow(
                    profile = profile,
                    isConnected = isConnected,
                    engaged = isEngaged && !isConnected,
                    onToggle = {
                        when {
                            isEngaged -> OpenVpnEngine.disconnect()
                            state == OvpnState.DISCONNECTED || state == OvpnState.ERROR || state == OvpnState.PERMISSION_NOT_GRANTED -> {
                                // v147: ask for credentials on FIRST use even when the
                                // config file carries no auth-user-pass directive (this
                                // provider's server still requires them — code146's log
                                // ran Creds: UsernameEmpty/PasswordEmpty straight into
                                // TCP EOF). Once stored, the connect rides them silently.
                                val stored = runCatching { io.otared.vpn.data.OvpnCredentialsStore.get(profile.id) }.getOrNull()
                                if (profile.needsUserPass || stored == null || stored.first.isBlank()) {
                                    credsProfile = profile
                                } else {
                                    val intent = android.net.VpnService.prepare(context)
                                    if (intent == null) {
                                        activeProfileId = profile.id
                                        OpenVpnEngine.connect(context, profile, null, null)
                                    } else {
                                        pendingPermissionProfile = profile
                                        pendingPermissionCreds = null
                                        ovpnPermissionLauncher.launch(intent)
                                    }
                                }
                            }
                        }
                    },
                    onResetPassword = {
                        resetCredsProfile = profile
                    },
                    onDelete = {
                        if (isEngaged) OpenVpnEngine.disconnect()
                        OvpnRepository.remove(profile.id)
                    },
                )
            }
        }
        Spacer(Modifier.height(12.dp))
    }

    if (showUrlImport) {
        var url by remember { mutableStateOf("") }
        val scope = rememberCoroutineScope()
        AlertDialog(
            onDismissRequest = { showUrlImport = false },
            title = { Text(stringResource(R.string.import_from_url)) },
            text = {
                OutlinedTextField(value = url, onValueChange = { url = it }, placeholder = { Text("https://…") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            },
            confirmButton = {
                TextButton(onClick = {
                    showUrlImport = false
                    scope.launch {
                        runCatching { io.otared.vpn.data.SmartImport.importUrl(url, "URL") }
                            .onSuccess { toast = context.getString(R.string.import_ok) }
                            .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
                    }
                }) { Text(stringResource(R.string.import_url_fetch)) }
            },
            dismissButton = { TextButton(onClick = { showUrlImport = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    if (importText != null) {
        var name by remember(importText) { mutableStateOf(importName) }
        // Live validation: parse and surface a meaningful error or a summary.
        val parsed = remember(importText) {
            runCatching { OpenVpnConfParser.parse(importText ?: "", name) }.getOrNull()
        }
        val validationError = remember(importText) {
            val t = importText ?: ""
            if (t.isBlank()) context.getString(R.string.ovpn_invalid_empty)
            else runCatching { OpenVpnConfParser.parse(t); null }.getOrElse { it.message }
        }
        AlertDialog(
            onDismissRequest = { importText = null },
            title = { Text(stringResource(R.string.ovpn_save_profile)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = name, onValueChange = { name = it }, placeholder = { Text(stringResource(R.string.name)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(
                        value = importText ?: "",
                        onValueChange = { importText = it },
                        placeholder = { Text("client\nremote host 1194\n<ca>...</ca>") },
                        modifier = Modifier.fillMaxWidth().height(180.dp),
                    )
                    if (validationError != null) {
                        Text(validationError, style = OtaredTypography.label, color = MaterialTheme.colorScheme.error)
                    } else if (parsed != null) {
                        Text(
                            io.otared.core.parser.OpenVpnConfParser.summary(parsed),
                            style = OtaredTypography.label,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (parsed.needsUserPass) {
                            Text(stringResource(R.string.ovpn_auth_userpass), style = OtaredTypography.label, color = MaterialTheme.colorScheme.secondary)
                        }
                        if (parsed.externalRefs.isNotEmpty()) {
                            Text(
                                stringResource(R.string.ovpn_external_refs) + "\n" + parsed.externalRefs.joinToString("\n"),
                                style = OtaredTypography.label,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                val crossKind = importText?.let { io.otared.core.parser.ConfigSniffer.sniff(it).kind }
                    ?: io.otared.core.parser.ConfigSniffer.Kind.UNKNOWN
                val isCross = validationError != null && crossKind != io.otared.core.parser.ConfigSniffer.Kind.OPENVPN_CONF &&
                    crossKind != io.otared.core.parser.ConfigSniffer.Kind.UNKNOWN
                TextButton(
                    enabled = validationError == null || isCross,
                    onClick = {
                        val text = importText ?: return@TextButton
                        if (isCross) {
                            runCatching { io.otared.vpn.data.SmartImport.importText(text, "QR-CROSS", name) }
                                .onSuccess {
                                    toast = context.getString(R.string.imported, it.summary)
                                    importText = null
                                }
                                .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
                            return@TextButton
                        }
                        runCatching { OpenVpnConfParser.parse(text, name) }
                            .onSuccess { p ->
                                val profile = OvpnRepository.add(
                                    p.name.ifBlank { name.ifBlank { p.host } }, p.configText,
                                    p.host, p.port, p.proto, p.needsUserPass,
                                )
                                toast = context.getString(R.string.imported, profile.name)
                                importText = null
                            }
                            .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
                    },
                ) { Text(stringResource(R.string.save)) }
            },
            dismissButton = { TextButton(onClick = { importText = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    credsProfile?.let { profile ->
        // v147: prefill from the encrypted store so re-entering edits rather
        // than blanks out; remember(profile.id) resets per profile.
        val storedCreds = remember(profile.id) {
            runCatching { io.otared.vpn.data.OvpnCredentialsStore.get(profile.id) }.getOrNull()
        }
        var user by remember(profile.id) { mutableStateOf(storedCreds?.first ?: "") }
        var pass by remember(profile.id) { mutableStateOf(storedCreds?.second ?: "") }
        AlertDialog(
            onDismissRequest = { credsProfile = null },
            title = { Text(stringResource(R.string.ovpn_credentials)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = user, onValueChange = { user = it }, placeholder = { Text(stringResource(R.string.username)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = pass, onValueChange = { pass = it }, placeholder = { Text(stringResource(R.string.password)) }, singleLine = true, visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    // v147: a blank username would repeat the code146 empty-creds
                    // failure — ask instead of connecting doomed.
                    if (user.isBlank()) {
                        toast = context.getString(R.string.ovpn_credentials_required)
                        return@TextButton
                    }
                    val intent = android.net.VpnService.prepare(context)
                    if (intent == null) {
                        activeProfileId = profile.id
                        OpenVpnEngine.connect(context, profile, user, pass)
                    } else {
                        pendingPermissionProfile = profile
                        pendingPermissionCreds = user to pass
                        ovpnPermissionLauncher.launch(intent)
                    }
                    credsProfile = null
                }) { Text(stringResource(R.string.connect)) }
            },
            dismissButton = { TextButton(onClick = { credsProfile = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    resetCredsProfile?.let { profile ->
        val storedCreds = remember(profile.id) {
            runCatching { io.otared.vpn.data.OvpnCredentialsStore.get(profile.id) }.getOrNull()
        }
        var newUser by remember(profile.id) { mutableStateOf(storedCreds?.first ?: "") }
        var newPass by remember(profile.id) { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { resetCredsProfile = null },
            title = { Text(stringResource(R.string.ovpn_reset_password)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        stringResource(R.string.ovpn_reset_password_hint),
                        style = OtaredTypography.label,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = newUser,
                        onValueChange = { newUser = it },
                        placeholder = { Text(stringResource(R.string.username)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = newPass,
                        onValueChange = { newPass = it },
                        placeholder = { Text(stringResource(R.string.password)) },
                        singleLine = true,
                        visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    if (newUser.isBlank()) {
                        toast = context.getString(R.string.ovpn_credentials_required)
                        return@TextButton
                    }
                    OpenVpnEngine.updateCredentials(context, profile, newUser, newPass)
                    toast = context.getString(R.string.ovpn_credentials_updated)
                    resetCredsProfile = null
                }) { Text(stringResource(R.string.save)) }
            },
            dismissButton = {
                TextButton(onClick = { resetCredsProfile = null }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }
}

@Composable
private fun OvpnProfileCardRow(
    profile: OvpnProfile,
    isConnected: Boolean,
    engaged: Boolean,
    onToggle: () -> Unit,
    onResetPassword: () -> Unit,
    onDelete: () -> Unit,
) {
    if (isConnected) {
        val stats by OpenVpnEngine.stats.collectAsState()
        ProfileCard(
            profile = profile,
            active = true,
            engaged = false,
            rxBytes = stats.rxBytes,
            txBytes = stats.txBytes,
            durationMs = io.otared.core.util.SessionClock.since(stats.connectedAt),
            onToggle = onToggle,
            onResetPassword = onResetPassword,
            onDelete = onDelete,
        )
    } else {
        ProfileCard(
            profile = profile,
            active = false,
            engaged = engaged,
            rxBytes = 0,
            txBytes = 0,
            durationMs = 0,
            onToggle = onToggle,
            onResetPassword = onResetPassword,
            onDelete = onDelete,
        )
    }
}

@Composable
private fun OvpnConnectedStatsCard() {
    val stats by OpenVpnEngine.stats.collectAsState()
    SectionCard {
        Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            OvpnStat(stringResource(R.string.download_speed), formatBytes(stats.rxBytes))
            OvpnStat(stringResource(R.string.upload_speed), formatBytes(stats.txBytes))
            OvpnDurationStat(connectedAt = stats.connectedAt)
        }
    }
}

@Composable
private fun OvpnDurationStat(connectedAt: Long) {
    val lifecycleOwner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    var nowTick by remember { mutableStateOf(io.otared.core.util.SessionClock.now()) }
    LaunchedEffect(connectedAt, lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.STARTED) {
            while (true) {
                nowTick = io.otared.core.util.SessionClock.now()
                delay(1000)
            }
        }
    }
    OvpnStat(
        stringResource(R.string.session_duration),
        formatDuration((nowTick - connectedAt).coerceAtLeast(0)),
    )
}

@Composable
private fun OvpnStat(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurface)
        Text(label, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ProfileCard(
    profile: OvpnProfile,
    active: Boolean,
    engaged: Boolean,
    rxBytes: Long,
    txBytes: Long,
    durationMs: Long,
    onToggle: () -> Unit,
    onResetPassword: () -> Unit,
    onDelete: () -> Unit,
) {
    Column(
        Modifier
            .fillMaxWidth()
            .background(
                if (active) MaterialTheme.colorScheme.secondary.copy(alpha = 0.10f) else MaterialTheme.colorScheme.surface,
                RoundedCornerShape(18.dp),
            )
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f)) {
                Text(profile.name, style = OtaredTypography.title, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    "OpenVPN · ${profile.host}:${profile.port} · ${profile.proto.uppercase()}" +
                        if (profile.needsUserPass) " · " + stringResource(R.string.ovpn_auth_userpass) else "",
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(checked = active, onCheckedChange = { onToggle() })
        }
        if (active) {
            // live tunnel volume + duration — only while the engine reports CONNECTED
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Text(
                    stringResource(R.string.card_usage, formatBytes(rxBytes), formatBytes(txBytes)),
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.secondary,
                )
                Text(
                    formatDuration(durationMs),
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else if (engaged) {
            Spacer(Modifier.height(4.dp))
            Text(
                if (OpenVpnEngine.state.value == OvpnState.PREPARING) stringResource(R.string.state_preparing)
                else stringResource(R.string.status_connecting),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = onResetPassword) {
                Text(stringResource(R.string.ovpn_reset_password), color = MaterialTheme.colorScheme.secondary)
            }
            TextButton(onClick = onDelete) {
                Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
            }
        }
    }
}
