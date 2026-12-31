package io.otared.vpn.ui.settings

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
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
 * Production Engine Management screen (v2.2.0 Final Release Policy):
 *  - Section 1: ONLY the 3 active, verified VPN engines (sing-box, OpenVPN, WireGuard).
 *  - Section 2: Upcoming / Future engines listed neatly one after another in dimmed,
 *    disabled visual state with a "Coming Soon / به‌زودی" badge and zero internal errors.
 *    Tapping any upcoming engine displays the standard development notice.
 *  - Section 3: Advanced security options (explicit opt-in plaintext VLESS/Trojan guard).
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
    var allowPlaintext = SettingsRepository.allowPlaintextVlessTrojan

    var bannerMessage by remember { mutableStateOf<String?>(null) }
    var logDialogEngine by remember { mutableStateOf<ManagedEngineInfo?>(null) }
    var comingSoonDialogEngine by remember { mutableStateOf<ManagedEngineInfo?>(null) }
    var showPlaintextWarning by remember { mutableStateOf(false) }
    var doctorRunning by remember { mutableStateOf(false) }
    var doctorReport by remember { mutableStateOf<io.otared.core.diagnostics.DoctorReport?>(null) }

    BackHandler(onBack = onDone)

    val activeCoreEngines = remember(engines) {
        engines.filter { !it.comingSoon && it.canToggle }
    }
    val upcomingEngines = remember(engines) {
        engines.filter { it.comingSoon }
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

        // Clean single-action top bar: Title + single Done action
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
                onClick = onDone,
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

        // Section 0: Offline Connection Doctor (Rule-Based Persian Diagnosis + 1-Tap Fix)
        SectionCard(title = if (isPersian) "دکتر اتصال (عیب‌یابی آفلاین)" else "Connection Doctor (Offline)") {
            Text(
                text = if (isPersian) {
                    "ساعت گوشی، تداخل VPN، هسته، DNS، پینگ سرور، TLS و سرورهای جایگزین را بررسی می‌کند و با تأیید شما خودکار متصل می‌شود."
                } else {
                    "Checks clock, VPN conflicts, core selection, DNS, TCP, TLS and backup servers — then applies the fix & connects on confirmation."
                },
                style = OtaredTypography.label,
                color = tokens.textSecondary,
            )
            Button(
                enabled = !doctorRunning,
                onClick = {
                    doctorRunning = true
                    scope.launch {
                        val store = io.otared.vpn.data.ProfileRepository.store.value
                        val selected = store.selectedProfileId?.let { id -> store.profiles.firstOrNull { it.id == id } }
                        val candidates = store.profiles.map {
                            io.otared.core.diagnostics.DoctorCandidate(it.id.toString(), it.displayName, it.serverConfig)
                        }
                        val conflict = io.otared.vpn.engine.VpnConflictDetector.checkBeforeStart(context)
                        val externalActive = conflict.kind == io.otared.vpn.engine.VpnConflictDetector.ConflictKind.EXTERNAL_VPN_ACTIVE
                        val report = withContext(Dispatchers.IO) {
                            io.otared.core.diagnostics.ConnectionDoctor.diagnose(
                                config = selected?.serverConfig,
                                allowPlaintext = SettingsRepository.allowPlaintextVlessTrojan,
                                blockQuic = SettingsRepository.blockQuic,
                                allCandidates = candidates,
                                currentProfileId = selected?.id?.toString(),
                                externalVpnActive = externalActive,
                            )
                        }
                        doctorReport = report
                        doctorRunning = false
                    }
                },
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = tokens.buttonPrimary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    if (doctorRunning) {
                        if (isPersian) "در حال بررسی..." else "Diagnosing..."
                    } else {
                        if (isPersian) "اجرای دکتر اتصال" else "Run Connection Doctor"
                    },
                    style = OtaredTypography.label,
                )
            }

            doctorReport?.let { rep ->
                HorizontalDivider(color = tokens.border)
                Text(
                    text = if (isPersian) rep.diagnosisFa else rep.diagnosisEn,
                    style = OtaredTypography.body,
                    color = tokens.textPrimary,
                )
                rep.steps.forEach { step ->
                    Text(
                        text = "${if (step.passed) "✓" else "✕"} ${if (isPersian) step.stepNameFa else step.stepNameEn}: ${if (isPersian) step.detailFa else step.detailEn}",
                        style = OtaredTypography.label,
                        color = if (step.passed) tokens.accent else MaterialTheme.colorScheme.error,
                    )
                }
                if (rep.suggestedFix != io.otared.core.diagnostics.DoctorFixAction.NONE) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                when (rep.suggestedFix) {
                                    io.otared.core.diagnostics.DoctorFixAction.SWITCH_SERVER_AND_CONNECT -> {
                                        rep.recommendedProfileId?.toLongOrNull()?.let { recId ->
                                            io.otared.vpn.data.ProfileRepository.setSelected(recId)
                                        }
                                    }
                                    io.otared.core.diagnostics.DoctorFixAction.ENABLE_BLOCK_QUIC -> {
                                        SettingsRepository.setBlockQuic(context, true)
                                    }
                                    io.otared.core.diagnostics.DoctorFixAction.ENABLE_ALLOW_PLAINTEXT -> {
                                        SettingsRepository.setAllowPlaintextVlessTrojan(context, true)
                                    }
                                    else -> Unit
                                }
                                bannerMessage = if (isPersian) "اصلاح اعمال شد — در حال اتصال..." else "Fix applied — connecting..."
                                ConnectionCoordinator.startMain(context)
                                onDone()
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (isPersian) rep.fixLabelFa else rep.fixLabelEn, style = OtaredTypography.label)
                    }
                }
            }
        }

        // Section 1: Active Production VPN Engines (sing-box, OpenVPN, WireGuard ONLY)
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
                                // allowPlaintext reads SettingsRepository.allowPlaintextVlessTrojan directly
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

        // Section 2: Upcoming / Future Engines (dimmed, disabled, "Coming Soon / به‌زودی")
        if (upcomingEngines.isNotEmpty()) {
            SectionCard(title = stringResource(R.string.engine_section_upcoming)) {
                Text(
                    text = stringResource(R.string.engine_upcoming_note),
                    style = OtaredTypography.label,
                    color = tokens.textSecondary,
                    modifier = Modifier.padding(bottom = 6.dp),
                )
                upcomingEngines.forEachIndexed { index, info ->
                    UpcomingEngineRow(
                        info = info,
                        isPersian = isPersian,
                        onClick = {
                            bannerMessage = context.getString(R.string.engine_coming_soon_message)
                            comingSoonDialogEngine = info
                        },
                    )
                    if (index < upcomingEngines.lastIndex) {
                        HorizontalDivider(color = tokens.divider, modifier = Modifier.padding(vertical = 6.dp))
                    }
                }
            }
        }

        // Section 3: Advanced Security Settings
        SectionCard(title = stringResource(R.string.engine_section_advanced)) {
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
                            scope.launch {
                                SettingsRepository.setAllowPlaintextVlessTrojan(context, false)
                            }
                        }
                    },
                )
            }
        }

        Spacer(Modifier.height(24.dp))
    }

    comingSoonDialogEngine?.let { eng ->
        AlertDialog(
            onDismissRequest = { comingSoonDialogEngine = null },
            title = {
                Text(
                    "${if (isPersian) eng.displayNameFa else eng.displayNameEn} · ${stringResource(R.string.engine_coming_soon_badge)}",
                )
            },
            text = { Text(stringResource(R.string.engine_coming_soon_message)) },
            confirmButton = {
                TextButton(onClick = { comingSoonDialogEngine = null }) {
                    Text(stringResource(R.string.done))
                }
            },
        )
    }

    if (showPlaintextWarning) {
        AlertDialog(
            onDismissRequest = { showPlaintextWarning = false },
            title = { Text(stringResource(R.string.engine_adv_plaintext_dialog_title)) },
            text = { Text(stringResource(R.string.engine_adv_plaintext_dialog_body)) },
            confirmButton = {
                TextButton(onClick = {
                    showPlaintextWarning = false
                    scope.launch {
                        SettingsRepository.setAllowPlaintextVlessTrojan(context, true)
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

/**
 * Dimmed, visually disabled row for upcoming cores with "Coming Soon / به‌زودی" badge.
 * Never exposes switches, connect actions, or internal errors.
 */
@Composable
private fun UpcomingEngineRow(
    info: ManagedEngineInfo,
    isPersian: Boolean,
    onClick: () -> Unit,
) {
    val tokens = LocalOtaredTokens.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .alpha(0.58f)
            .padding(vertical = 8.dp),
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .background(tokens.disabled, CircleShape),
        )
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(horizontal = 10.dp),
        ) {
            Text(
                text = if (isPersian) info.displayNameFa else info.displayNameEn,
                style = OtaredTypography.title,
                color = tokens.textSecondary,
            )
            Text(
                text = if (isPersian) info.configStatusFa else info.configStatusEn,
                style = OtaredTypography.label,
                color = tokens.textSecondary,
            )
        }
        Surface(
            color = tokens.disabled.copy(alpha = 0.16f),
            shape = RoundedCornerShape(8.dp),
        ) {
            Text(
                text = stringResource(R.string.engine_coming_soon_badge),
                style = OtaredTypography.label,
                color = tokens.textSecondary,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            )
        }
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
        EngineRuntimeStatus.COMING_SOON -> stringResource(R.string.engine_coming_soon_badge)
        EngineRuntimeStatus.UNSUPPORTED -> stringResource(R.string.engine_status_unsupported)
        EngineRuntimeStatus.INITIALIZATION_FAILED -> stringResource(R.string.engine_status_init_failed)
        EngineRuntimeStatus.OPERATIONAL -> stringResource(R.string.engine_status_operational)
        EngineRuntimeStatus.CONNECTION_FAILED -> stringResource(R.string.engine_status_conn_failed)
    }
    val statusColor = when (info.status) {
        EngineRuntimeStatus.OPERATIONAL -> tokens.connected
        EngineRuntimeStatus.ENABLED, EngineRuntimeStatus.AVAILABLE, EngineRuntimeStatus.INSTALLED -> tokens.accent
        EngineRuntimeStatus.DISABLED, EngineRuntimeStatus.COMING_SOON, EngineRuntimeStatus.UNSUPPORTED -> tokens.disabled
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
