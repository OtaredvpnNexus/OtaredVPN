package io.otared.vpn.ui.settings

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.otared.core.engine.CoreProcessSpec
import io.otared.core.engine.EngineCategory
import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineManager
import io.otared.core.engine.EngineRuntimeStatus
import io.otared.core.engine.ManagedEngineInfo
import io.otared.vpn.R
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.ConnectionCoordinator
import io.otared.vpn.engine.CoreProcessHost
import io.otared.vpn.engine.UiStatusMapper
import io.otared.vpn.ui.LocalOtaredTokens
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

/**
 * Redesigned Engine Management screen (v2.1.0 Mission 3 + Mission 6.5):
 *  - Single clean "Done" button in the top bar (redundant separate Back removed);
 *    validates/persists any pending edits and returns one step cleanly.
 *  - Hardware BackHandler aligned with Done.
 *  - Clean advanced engine options without legacy fork presets.
 *  - Semantic color tokens from [LocalOtaredTokens] for consistent Light/Dark polish.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EngineManagementScreen(
    onDone: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val tokens = LocalOtaredTokens.current
    val engines by EngineManager.engines.collectAsState()
    val coordState by EngineManager.coordinatorState.collectAsState()
    val isPersian = remember { Locale.getDefault().language.equals("fa", ignoreCase = true) }

    var activeCorePref by remember { mutableStateOf(SettingsRepository.coreEngine) }
    var allowPlaintext by remember { mutableStateOf(SettingsRepository.allowPlaintextVlessTrojan) }
    var aetherMasqueSni by remember { mutableStateOf(SettingsRepository.aetherMasqueSni) }
    var psiphonRegion by remember { mutableStateOf(SettingsRepository.psiphonRegion) }

    var bannerMessage by remember { mutableStateOf<String?>(null) }
    var logDialogEngine by remember { mutableStateOf<ManagedEngineInfo?>(null) }
    var showPlaintextWarning by remember { mutableStateOf(false) }

    fun confirmAndExit() {
        val cleanSni = aetherMasqueSni.trim().ifEmpty { CoreProcessSpec.AETHER_DEFAULT_MASQUE_SNI }
        val cleanRegion = psiphonRegion.trim().uppercase(Locale.ROOT).take(2)
        if (cleanSni != SettingsRepository.aetherMasqueSni || cleanRegion != SettingsRepository.psiphonRegion) {
            scope.launch {
                SettingsRepository.update(context) {
                    setStr("aetherMasqueSni", cleanSni)
                    setStr("psiphonRegion", cleanRegion)
                }
            }
        }
        onDone()
    }

    BackHandler(onBack = { confirmAndExit() })

    val activeCoreEngines = remember(engines) {
        engines.filter { it.category == EngineCategory.CORE_ENGINE && it.canToggle }
    }
    val transportProviders = remember(engines) {
        engines.filter { it.category == EngineCategory.TRANSPORT_PROVIDER }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(tokens.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(14.dp))

        // Clean single-action top bar: Title + single Done action (no redundant Back button)
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.engine_mgmt_title),
                    style = OtaredTypography.display,
                    color = tokens.textPrimary,
                )
                Text(
                    text = stringResource(
                        R.string.engine_mgmt_subtitle,
                        UiStatusMapper.coreEngineDisplayName(activeCorePref),
                        coordState.name,
                    ),
                    style = OtaredTypography.label,
                    color = tokens.textSecondary,
                )
            }
            Button(
                onClick = { confirmAndExit() },
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = tokens.buttonPrimary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                ),
            ) {
                Text(stringResource(R.string.done), style = OtaredTypography.label)
            }
        }

        if (bannerMessage != null) {
            Surface(
                color = tokens.selectedBackground,
                border = BorderStroke(1.dp, tokens.accent.copy(alpha = 0.4f)),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = bannerMessage!!,
                    style = OtaredTypography.label,
                    color = tokens.textPrimary,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                )
            }
        }

        // Section 1: Core VPN Engines
        SectionCard(title = stringResource(R.string.engine_section_cores)) {
            activeCoreEngines.forEachIndexed { index, info ->
                EngineEntryCard(
                    info = info,
                    isPersian = isPersian,
                    isDefaultProxyCore = info.selectableAsProxyCore && activeCorePref.equals(info.id.name, ignoreCase = true),
                    onToggle = { enabled ->
                        scope.launch {
                            SettingsRepository.setEngineEnabled(context, info.id, enabled)
                            bannerMessage = if (enabled) {
                                context.getString(R.string.engine_msg_enabled, if (isPersian) info.displayNameFa else info.displayNameEn)
                            } else {
                                context.getString(R.string.engine_msg_disabled, if (isPersian) info.displayNameFa else info.displayNameEn)
                            }
                        }
                    },
                    onSelectDefault = {
                        scope.launch {
                            val ok = ConnectionCoordinator.switchDefaultCoreEngine(context, info.id)
                            if (ok) {
                                activeCorePref = info.id.name
                                bannerMessage = context.getString(
                                    R.string.engine_msg_selected,
                                    if (isPersian) info.displayNameFa else info.displayNameEn,
                                )
                            } else {
                                bannerMessage = context.getString(
                                    R.string.engine_msg_select_failed,
                                    if (isPersian) info.displayNameFa else info.displayNameEn,
                                )
                            }
                        }
                    },
                    onTest = {
                        scope.launch(Dispatchers.IO) {
                            val (ok, detail) = CoreProcessHost.testEngineAvailability(context, info.id)
                            withContext(Dispatchers.Main) {
                                bannerMessage = "${if (ok) "OK" else "FAIL"} — ${info.id.name}: $detail"
                            }
                        }
                    },
                    onReset = {
                        scope.launch {
                            SettingsRepository.resetEngineSettings(context, info.id)
                            if (info.id == EngineId.SINGBOX) {
                                allowPlaintext = SettingsRepository.allowPlaintextVlessTrojan
                            } else if (info.id == EngineId.AETHER) {
                                aetherMasqueSni = SettingsRepository.aetherMasqueSni
                            }
                            bannerMessage = context.getString(
                                R.string.engine_msg_reset,
                                if (isPersian) info.displayNameFa else info.displayNameEn,
                            )
                        }
                    },
                    onShowLogs = { logDialogEngine = info },
                )
                if (index < activeCoreEngines.lastIndex) {
                    HorizontalDivider(color = tokens.divider, modifier = Modifier.padding(vertical = 8.dp))
                }
            }
        }

        // Section 2: Optional Transport Providers
        SectionCard(title = stringResource(R.string.engine_section_transports)) {
            Text(
                stringResource(R.string.engine_transports_note),
                style = OtaredTypography.label,
                color = tokens.textSecondary,
                modifier = Modifier.padding(bottom = 4.dp),
            )
            transportProviders.forEachIndexed { index, info ->
                EngineEntryCard(
                    info = info,
                    isPersian = isPersian,
                    isDefaultProxyCore = info.selectableAsProxyCore && activeCorePref.equals(info.id.name, ignoreCase = true),
                    onToggle = { enabled ->
                        scope.launch {
                            SettingsRepository.setEngineEnabled(context, info.id, enabled)
                            bannerMessage = if (enabled) {
                                context.getString(R.string.engine_msg_enabled, if (isPersian) info.displayNameFa else info.displayNameEn)
                            } else {
                                context.getString(R.string.engine_msg_disabled, if (isPersian) info.displayNameFa else info.displayNameEn)
                            }
                        }
                    },
                    onSelectDefault = {
                        scope.launch {
                            val ok = ConnectionCoordinator.switchDefaultCoreEngine(context, info.id)
                            if (ok) {
                                activeCorePref = info.id.name
                                bannerMessage = context.getString(
                                    R.string.engine_msg_selected,
                                    if (isPersian) info.displayNameFa else info.displayNameEn,
                                )
                            } else {
                                bannerMessage = context.getString(
                                    R.string.engine_msg_select_failed,
                                    if (isPersian) info.displayNameFa else info.displayNameEn,
                                )
                            }
                        }
                    },
                    onTest = {
                        scope.launch(Dispatchers.IO) {
                            val (ok, detail) = CoreProcessHost.testEngineAvailability(context, info.id)
                            withContext(Dispatchers.Main) {
                                bannerMessage = "${if (ok) "OK" else "FAIL"} — ${info.id.name}: $detail"
                            }
                        }
                    },
                    onReset = {
                        scope.launch {
                            SettingsRepository.resetEngineSettings(context, info.id)
                            if (info.id == EngineId.PSIPHON) psiphonRegion = SettingsRepository.psiphonRegion
                            bannerMessage = context.getString(
                                R.string.engine_msg_reset,
                                if (isPersian) info.displayNameFa else info.displayNameEn,
                            )
                        }
                    },
                    onShowLogs = { logDialogEngine = info },
                )
                if (index < transportProviders.lastIndex) {
                    HorizontalDivider(color = tokens.divider, modifier = Modifier.padding(vertical = 8.dp))
                }
            }
        }

        // Section 3: Advanced Engine Settings
        SectionCard(title = stringResource(R.string.engine_section_advanced)) {
            OutlinedTextField(
                value = aetherMasqueSni,
                onValueChange = { aetherMasqueSni = it },
                label = { Text(stringResource(R.string.engine_adv_masque_sni)) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
                onClick = {
                    val clean = aetherMasqueSni.trim().ifEmpty { CoreProcessSpec.AETHER_DEFAULT_MASQUE_SNI }
                    aetherMasqueSni = clean
                    scope.launch {
                        SettingsRepository.update(context) { setStr("aetherMasqueSni", clean) }
                        bannerMessage = "Aether MASQUE SNI: $clean"
                    }
                },
                shape = RoundedCornerShape(10.dp),
            ) { Text(stringResource(R.string.save), style = OtaredTypography.label) }

            Spacer(Modifier.height(4.dp))
            OutlinedTextField(
                value = psiphonRegion,
                onValueChange = { psiphonRegion = it.uppercase(Locale.ROOT).take(2) },
                label = { Text(stringResource(R.string.engine_adv_psiphon_region)) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedButton(
                onClick = {
                    val clean = psiphonRegion.trim().uppercase(Locale.ROOT)
                    psiphonRegion = clean
                    scope.launch {
                        SettingsRepository.update(context) { setStr("psiphonRegion", clean) }
                        bannerMessage = "Psiphon region: ${clean.ifEmpty { "Auto" }}"
                    }
                },
                shape = RoundedCornerShape(10.dp),
            ) { Text(stringResource(R.string.save), style = OtaredTypography.label) }

            HorizontalDivider(color = tokens.divider, modifier = Modifier.padding(vertical = 8.dp))

            // Explicit opt-in for plaintext VLESS/Trojan with mandatory warning dialog
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f).padding(end = 8.dp)) {
                    Text(stringResource(R.string.engine_adv_plaintext_title), style = OtaredTypography.body, color = tokens.textPrimary)
                    Text(
                        stringResource(R.string.engine_adv_plaintext_warning),
                        style = OtaredTypography.label,
                        color = tokens.warning,
                    )
                }
                Switch(
                    checked = allowPlaintext,
                    onCheckedChange = { wantEnable ->
                        if (wantEnable) {
                            showPlaintextWarning = true
                        } else {
                            allowPlaintext = false
                            scope.launch {
                                SettingsRepository.update(context) { setBool("allowPlaintextVlessTrojan", false) }
                            }
                        }
                    },
                )
            }
        }

        Spacer(Modifier.height(24.dp))
    }

    if (showPlaintextWarning) {
        AlertDialog(
            onDismissRequest = { showPlaintextWarning = false },
            title = { Text(stringResource(R.string.engine_adv_plaintext_dialog_title)) },
            text = { Text(stringResource(R.string.engine_adv_plaintext_dialog_body)) },
            confirmButton = {
                TextButton(onClick = {
                    showPlaintextWarning = false
                    allowPlaintext = true
                    scope.launch {
                        SettingsRepository.update(context) { setBool("allowPlaintextVlessTrojan", true) }
                    }
                }) { Text(stringResource(R.string.engine_adv_plaintext_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { showPlaintextWarning = false }) { Text(stringResource(R.string.cancel)) }
            },
        )
    }

    logDialogEngine?.let { eng ->
        AlertDialog(
            onDismissRequest = { logDialogEngine = null },
            title = { Text("${if (isPersian) eng.displayNameFa else eng.displayNameEn} — Logs") },
            text = {
                Text(
                    if (eng.logs.isEmpty()) stringResource(R.string.engine_logs_empty)
                    else eng.logs.joinToString("\n"),
                    style = OtaredTypography.label,
                    modifier = Modifier
                        .heightIn(max = 260.dp)
                        .verticalScroll(rememberScrollState()),
                )
            },
            confirmButton = {
                TextButton(onClick = { logDialogEngine = null }) { Text(stringResource(R.string.done)) }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EngineEntryCard(
    info: ManagedEngineInfo,
    isPersian: Boolean,
    isDefaultProxyCore: Boolean,
    onToggle: (Boolean) -> Unit,
    onSelectDefault: () -> Unit,
    onTest: () -> Unit,
    onReset: () -> Unit,
    onShowLogs: () -> Unit,
) {
    val tokens = LocalOtaredTokens.current
    val statusText = when (info.status) {
        EngineRuntimeStatus.INSTALLED -> stringResource(R.string.engine_status_installed)
        EngineRuntimeStatus.AVAILABLE -> stringResource(R.string.engine_status_available)
        EngineRuntimeStatus.ENABLED -> stringResource(R.string.engine_status_enabled)
        EngineRuntimeStatus.DISABLED -> stringResource(R.string.engine_status_disabled)
        EngineRuntimeStatus.UNSUPPORTED -> stringResource(R.string.engine_status_unsupported)
        EngineRuntimeStatus.INITIALIZATION_FAILED -> stringResource(R.string.engine_status_init_failed)
        EngineRuntimeStatus.OPERATIONAL -> stringResource(R.string.engine_status_operational)
        EngineRuntimeStatus.CONNECTION_FAILED -> stringResource(R.string.engine_status_conn_failed)
    }
    val statusColor = when (info.status) {
        EngineRuntimeStatus.OPERATIONAL -> tokens.connected
        EngineRuntimeStatus.ENABLED, EngineRuntimeStatus.AVAILABLE, EngineRuntimeStatus.INSTALLED -> tokens.accent
        EngineRuntimeStatus.DISABLED, EngineRuntimeStatus.UNSUPPORTED -> tokens.disabled
        EngineRuntimeStatus.INITIALIZATION_FAILED, EngineRuntimeStatus.CONNECTION_FAILED -> tokens.error
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f).padding(end = 8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .background(statusColor, CircleShape),
                    )
                    Text(
                        text = if (isPersian) info.displayNameFa else info.displayNameEn,
                        style = OtaredTypography.title,
                        color = tokens.textPrimary,
                    )
                    if (isDefaultProxyCore) {
                        Surface(
                            color = tokens.selectedBackground,
                            shape = RoundedCornerShape(8.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.engine_btn_default_active),
                                style = OtaredTypography.label,
                                color = tokens.accent,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    "${stringResource(R.string.engine_label_status)}: $statusText",
                    style = OtaredTypography.label,
                    color = statusColor,
                )
            }
            Switch(
                checked = info.enabled,
                enabled = info.canToggle,
                onCheckedChange = onToggle,
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(
            "${stringResource(R.string.engine_label_version)}: ${info.coreVersion}",
            style = OtaredTypography.label,
            color = tokens.textSecondary,
        )
        Text(
            "${stringResource(R.string.engine_label_config)}: ${if (isPersian) info.configStatusFa else info.configStatusEn}",
            style = OtaredTypography.label,
            color = tokens.textSecondary,
        )
        info.lastError?.takeIf { it.isNotBlank() }?.let { err ->
            Text(
                "${stringResource(R.string.engine_label_error)}: $err",
                style = OtaredTypography.label,
                color = tokens.error,
                modifier = Modifier.padding(top = 4.dp),
            )
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.padding(top = 8.dp),
        ) {
            if (info.selectableAsProxyCore && info.canToggle && !isDefaultProxyCore) {
                OutlinedButton(
                    onClick = onSelectDefault,
                    enabled = info.enabled,
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text(stringResource(R.string.engine_btn_set_default), style = OtaredTypography.label)
                }
            }
            OutlinedButton(onClick = onTest, shape = RoundedCornerShape(10.dp)) {
                Text(stringResource(R.string.engine_btn_test), style = OtaredTypography.label)
            }
            OutlinedButton(onClick = onShowLogs, shape = RoundedCornerShape(10.dp)) {
                Text(stringResource(R.string.engine_btn_logs), style = OtaredTypography.label)
            }
            if (info.canToggle) {
                OutlinedButton(onClick = onReset, shape = RoundedCornerShape(10.dp)) {
                    Text(stringResource(R.string.engine_btn_reset), style = OtaredTypography.label)
                }
            }
        }
    }
}
