package io.otared.vpn.ui.settings

import android.content.Context
import android.content.pm.ApplicationInfo
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import io.otared.vpn.BuildConfig
import io.otared.vpn.R
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.CrashGuard
import io.otared.vpn.engine.EngineLog
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.OtaredWordmark
import io.otared.vpn.ui.SectionCard
import io.otared.vpn.update.UpdateChecker
import kotlinx.coroutines.launch

/** Settings: network, engine, DNS, per-app proxy (app picker), subscriptions, backup, language/theme, licenses, about. */
@Composable
fun SettingsScreen(
    onLanguageSelected: (String) -> Unit = {},
    onClose: (() -> Unit)? = null,
    onOpenTradeMode: () -> Unit = {},
    onOpenSupport: () -> Unit = {},
    onOpenEngineManagement: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var updateMessage by remember { mutableStateOf<String?>(null) }

    var mtu by remember { mutableStateOf(SettingsRepository.tunMtu) }
    var stack by remember { mutableStateOf(SettingsRepository.tunStack) }
    var dnsStrategy by remember { mutableStateOf(SettingsRepository.dnsStrategy) }
    var remoteDns by remember { mutableStateOf(SettingsRepository.remoteDns) }
    var directDns by remember { mutableStateOf(SettingsRepository.directDns) }
    var blockAds by remember { mutableStateOf(SettingsRepository.blockAds) }
    var blockQuic by remember { mutableStateOf(SettingsRepository.blockQuic) }
    var bypassLan by remember { mutableStateOf(SettingsRepository.bypassLan) }
    var allowBypass by remember { mutableStateOf(SettingsRepository.allowBypass) }
    var perAppEnabled by remember { mutableStateOf(SettingsRepository.perAppProxyEnabled) }
    var perAppMode by remember { mutableStateOf(SettingsRepository.perAppProxyMode) }
    var perAppList by remember { mutableStateOf(SettingsRepository.perAppProxyList.joinToString("\n")) }
    var language by remember { mutableStateOf(SettingsRepository.language) }
    var theme by remember { mutableStateOf(SettingsRepository.theme) }
    var animations by remember { mutableStateOf(SettingsRepository.animations) }
    var autoReconnect by remember { mutableStateOf(SettingsRepository.autoReconnect) }
    var autoConnect by remember { mutableStateOf(SettingsRepository.connectMode == io.otared.core.net.ConnectMode.AUTOMATIC) }
    var connectTimeoutSec by remember { mutableStateOf(SettingsRepository.connectTimeoutSec) }
    var subAutoUpdate by remember { mutableStateOf(SettingsRepository.subAutoUpdate) }
    var showAppPicker by remember { mutableStateOf(false) }
    var showAppAutoRunDialog by remember { mutableStateOf(false) }
    var showLicenses by remember { mutableStateOf(false) }
    var showHistory by remember { mutableStateOf(false) }

    fun save(body: SettingsRepository.Editor.() -> Unit) {
        scope.launch { SettingsRepository.update(context, body) }
    }

    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.openOutputStream(uri)?.use {
                it.write(ProfileRepository.exportStore().toByteArray(Charsets.UTF_8))
            }
        }.onSuccess { updateMessage = context.getString(R.string.backup_done) }
            .onFailure { updateMessage = context.getString(R.string.backup_failed) + ": ${it.message}" }
    }
    val debugExportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(io.otared.core.diagnostics.ImportDiagnostics.exportJson().toByteArray(Charsets.UTF_8))
            }
        }
    }
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: ""
        }.map { ProfileRepository.importStore(it) }
            .onSuccess { updateMessage = context.getString(R.string.restore_done, it) }
            .onFailure { updateMessage = context.getString(R.string.restore_failed) + ": ${it.message}" }
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Spacer(Modifier.height(14.dp))
        androidx.compose.foundation.layout.Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Text(stringResource(R.string.settings_title), style = OtaredTypography.display, color = MaterialTheme.colorScheme.onBackground, modifier = Modifier.weight(1f))
            if (onClose != null) {
                TextButton(onClick = onClose) { Text(stringResource(R.string.done)) }
            }
        }
        Spacer(Modifier.height(4.dp))

        SectionCard(title = stringResource(R.string.settings_network)) {
            NumberRow(stringResource(R.string.mtu_title), mtu) { v ->
                mtu = v
                save { setInt("mtu", v) }
            }
            SwitchRow(stringResource(R.string.block_ads_title), blockAds) { v -> blockAds = v; save { setBool("blockAds", v) } }
            SwitchRow(stringResource(R.string.block_quic_title), blockQuic) { v -> blockQuic = v; save { setBool("blockQuic", v) } }
            SwitchRow(stringResource(R.string.bypass_lan_title), bypassLan) { v -> bypassLan = v; save { setBool("bypassLan", v) } }
            SwitchRow(stringResource(R.string.allow_bypass_title), allowBypass) { v -> allowBypass = v; save { setBool("allowBypass", v) } }
            SwitchRow(stringResource(R.string.auto_reconnect_title), autoReconnect) { v -> autoReconnect = v; save { setBool("autoReconnect", v) } }
            SwitchRow(stringResource(R.string.auto_connect_title), autoConnect) { v ->
                autoConnect = v
                save {
                    setStr(
                        "connectMode",
                        if (v) io.otared.core.net.ConnectMode.AUTOMATIC.name else io.otared.core.net.ConnectMode.MANUAL.name,
                    )
                }
            }
            ChoiceRow(
                stringResource(R.string.connect_timeout_title),
                listOf("3", "5", "8", "12"),
                connectTimeoutSec.toString(),
            ) { v ->
                val secs = v.toIntOrNull() ?: 5
                connectTimeoutSec = secs
                save { setInt("connectTimeoutSec", secs) }
            }
        }

        SectionCard(title = stringResource(R.string.settings_engine)) {
            ChoiceRow(stringResource(R.string.stack_title), listOf("system", "gvisor", "mixed"), stack) { v ->
                stack = v; save { setStr("stack", v) }
            }
            // v155: Dedicated Engine Management entry (Part 4 & Part 8) —
            // replaces the Coming Soon placeholder while preserving OT/sing-box
            // as the default and giving independent control over all engines.
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onOpenEngineManagement() }
                    .padding(top = 6.dp),
            ) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.engine_mgmt_title), style = OtaredTypography.body)
                    Text(
                        "${stringResource(R.string.core_engine_title)}: ${io.otared.vpn.engine.UiStatusMapper.coreEngineDisplayName(SettingsRepository.coreEngine)}",
                        style = OtaredTypography.label,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text("›", style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        // App Auto-Run (اپ‌ران خودکار — ALL filtered apps OFF by default on fresh install)
        val isPersianUi = remember { java.util.Locale.getDefault().language.equals("fa", ignoreCase = true) }
        val autoRunActiveCount = SettingsRepository.appAutoRunPackages.size
        SectionCard(title = if (isPersianUi) "اپ‌ران خودکار (اتصال با باز شدن اپ‌ها)" else "App Auto-Run (Auto-Connect on Launch)") {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { showAppAutoRunDialog = true }
                    .padding(vertical = 4.dp),
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        if (isPersianUi) "انتخاب برنامه‌های فیلترشده (اینستاگرام، تلگرام، صرافی‌ها...)" else "Filtered Apps Auto-Trigger (Instagram, Telegram, Exchanges...)",
                        style = OtaredTypography.body,
                    )
                    Text(
                        if (isPersianUi) {
                            if (autoRunActiveCount == 0) "همه برنامه‌ها خاموش هستند (پیش‌فرض نصب)" else "$autoRunActiveCount برنامه فعال — با باز شدن هرکدام VPN خودکار وصل می‌شود"
                        } else {
                            if (autoRunActiveCount == 0) "All apps OFF (default)" else "$autoRunActiveCount app(s) armed for auto-connect"
                        },
                        style = OtaredTypography.label,
                        color = if (autoRunActiveCount > 0) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text("›", style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        if (showAppAutoRunDialog) {
            val hasUsagePerm = io.otared.vpn.engine.AppAutoRunManager.hasUsageAccess(context)
            val enabledPkgs = SettingsRepository.appAutoRunPackages
            AlertDialog(
                onDismissRequest = { showAppAutoRunDialog = false },
                title = {
                    Text(
                        if (isPersianUi) "اپ‌ران خودکار (برنامه‌های فیلترشده)" else "App Auto-Run (Filtered Apps)",
                        style = OtaredTypography.title,
                    )
                },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (!hasUsagePerm) {
                            OutlinedButton(
                                onClick = { io.otared.vpn.engine.AppAutoRunManager.openUsageAccessSettings(context) },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    if (isPersianUi) "اعطای دسترسی Usage Access (ضروری برای تشخیص باز شدن اپ)" else "Grant Usage Access Permission (Required)",
                                    style = OtaredTypography.label,
                                )
                            }
                        }
                        LazyColumn(modifier = Modifier.heightIn(max = 360.dp)) {
                            items(io.otared.vpn.engine.AppAutoRunManager.catalog, key = { it.packageName }) { app ->
                                val isOn = app.packageName in enabledPkgs
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 4.dp),
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            if (isPersianUi) app.nameFa else app.nameEn,
                                            style = OtaredTypography.body,
                                        )
                                        Text(
                                            "${app.categoryFa} · ${app.nameEn}",
                                            style = OtaredTypography.label,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    Switch(
                                        checked = isOn,
                                        onCheckedChange = { checked ->
                                            scope.launch {
                                                SettingsRepository.toggleAppAutoRunPackage(context, app.packageName, checked)
                                            }
                                        },
                                    )
                                }
                            }
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = { showAppAutoRunDialog = false }) {
                        Text(stringResource(R.string.done))
                    }
                },
                dismissButton = {
                    if (enabledPkgs.isNotEmpty()) {
                        TextButton(onClick = {
                            scope.launch { SettingsRepository.clearAppAutoRunPackages(context) }
                        }) {
                            Text(if (isPersianUi) "خاموش کردن همه" else "Turn All OFF")
                        }
                    }
                },
            )
        }

        SectionCard(title = stringResource(R.string.tm_title)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth().clickable { onOpenTradeMode() },
            ) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.tm_title), style = OtaredTypography.body)
                    Text(
                        stringResource(R.string.tm_subtitle),
                        style = OtaredTypography.label,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text("›", style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        // v2.9.22-license: Support section entry — logs, traffic request, gift,
        // add-user; opens the administrator's Telegram chat with a prefilled
        // bilingual message (never auto-sent).
        // v2.9.23 (70): hardcoded Persian extracted to string resources — the
        // card is fully localized now.
        SectionCard(title = stringResource(R.string.support_title)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth().clickable { onOpenSupport() },
            ) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.support_subtitle), style = OtaredTypography.body)
                }
                Text("›", style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text(
                // v2.9.23 (73): was a hard-coded English prefix — localized now
                "${stringResource(R.string.user_id_title)}: ${io.otared.vpn.support.UserIdManager.getUserId(context)}",
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(top = 6.dp),
            )
        }

        // v2.9.22-stable (69): the device report showed the whole process being
        // killed seconds after CONNECT (HyperOS battery management) with a
        // healthy tunnel. Give the user the two device settings that stop it,
        // with honest live status — plus process-death self-healing in code.
        // v2.9.23 (70): hardcoded Persian extracted to string resources.
        SectionCard(title = stringResource(R.string.stability_title)) {
            val pm = context.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager
            val exempt = pm.isIgnoringBatteryOptimizations(context.packageName)
            Text(
                stringResource(R.string.stability_hint),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                if (exempt) stringResource(R.string.stability_battery_ok)
                else stringResource(R.string.stability_battery_bad),
                style = OtaredTypography.label,
                color = if (exempt) androidx.compose.ui.graphics.Color(0xFF22C55E)
                else androidx.compose.ui.graphics.Color(0xFFEF4444),
                modifier = Modifier.padding(top = 6.dp),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
                OutlinedButton(onClick = {
                    runCatching {
                        context.startActivity(
                            android.content.Intent(
                                android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                android.net.Uri.parse("package:${context.packageName}"),
                            ),
                        )
                    }
                }) { Text(stringResource(R.string.stability_battery_btn)) }
                OutlinedButton(onClick = { openAutostartSettings(context) }) { Text(stringResource(R.string.stability_autostart_btn)) }
            }
        }

        SectionCard(title = stringResource(R.string.settings_dns)) {
            ChoiceRow(stringResource(R.string.dns_strategy_title), listOf("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"), dnsStrategy) { v ->
                dnsStrategy = v; save { setStr("dnsStrategy", v) }
            }
            TextRow(stringResource(R.string.remote_dns_title), remoteDns) { v -> remoteDns = v; save { setStr("remoteDns", v) } }
            TextRow(stringResource(R.string.direct_dns_title), directDns) { v -> directDns = v; save { setStr("directDns", v) } }
        }

        SectionCard(title = stringResource(R.string.settings_apps)) {
            SwitchRow(stringResource(R.string.per_app_enable), perAppEnabled) { v -> perAppEnabled = v; save { setBool("perAppEnabled", v) } }
            if (perAppEnabled) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = perAppMode == SettingsRepository.MODE_INCLUDE,
                        onClick = { perAppMode = SettingsRepository.MODE_INCLUDE; save { setInt("perAppMode", SettingsRepository.MODE_INCLUDE) } },
                        label = { Text(stringResource(R.string.per_app_mode_include), style = OtaredTypography.label) },
                    )
                    FilterChip(
                        selected = perAppMode == SettingsRepository.MODE_EXCLUDE,
                        onClick = { perAppMode = SettingsRepository.MODE_EXCLUDE; save { setInt("perAppMode", SettingsRepository.MODE_EXCLUDE) } },
                        label = { Text(stringResource(R.string.per_app_mode_exclude), style = OtaredTypography.label) },
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { showAppPicker = true }) { Text(stringResource(R.string.per_app_pick)) }
                    OutlinedButton(onClick = { perAppList = ""; save { setStr("perAppList", "") } }) { Text(stringResource(R.string.per_app_clear)) }
                }
                Text(
                    perAppList.ifBlank { stringResource(R.string.per_app_none_selected) },
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        SectionCard(title = stringResource(R.string.settings_subscriptions)) {
            SwitchRow(stringResource(R.string.sub_auto_update), subAutoUpdate) { v -> subAutoUpdate = v; save { setBool("subAutoUpdate", v) } }
            Text(stringResource(R.string.sub_auto_update_hint), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        SectionCard(title = stringResource(R.string.settings_backup)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { exportLauncher.launch("otared-backup.json") }) { Text(stringResource(R.string.backup_export)) }
                OutlinedButton(onClick = { importLauncher.launch(arrayOf("application/json")) }) { Text(stringResource(R.string.backup_import)) }
            }
        }

        SectionCard(title = stringResource(R.string.debug_title)) {
            val entries by io.otared.core.diagnostics.ImportDiagnostics.entries.collectAsState()
            Text(
                stringResource(R.string.debug_summary, entries.size),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    // v2.9.3: the shared report must show the CONNECT attempt too —
                    // import entries + engine log + sing-box core + OPENVPN CORE LOG
                    // v117 (brief item 4): every report carries the SAME
                    // metadata prefix line and passes the redactor.
                    val full = buildString {
                        appendLine(io.otared.vpn.support.SupportCenter.metadataLine(context))
                        append(io.otared.core.diagnostics.ImportDiagnostics.copyForShare())
                        io.otared.vpn.engine.EngineLog.dump(context)?.let {
                            append("\n\n").append(it)
                        }
                    }.let { io.otared.vpn.support.SupportRedactor.mask(it) }
                    cm.setPrimaryClip(ClipData.newPlainText("otared-debug", full))
                    updateMessage = context.getString(R.string.debug_copied)
                }) { Text(stringResource(R.string.debug_copy)) }
                OutlinedButton(onClick = { debugExportLauncher.launch("otared-import-debug.json") }) { Text(stringResource(R.string.debug_export)) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        val report = io.otared.vpn.diagnostics.DebugCenter.validateAllStores()
                        withContext(Dispatchers.Main) { updateMessage = report }
                    }
                }) { Text(stringResource(R.string.debug_validate)) }
                OutlinedButton(onClick = {
                    io.otared.core.diagnostics.ImportDiagnostics.clear()
                    updateMessage = context.getString(R.string.debug_cleared)
                }) { Text(stringResource(R.string.debug_clear)) }
            }

            // v132: REAL connection diagnostics — staged pipeline over the
            // engine/network/TUN/DNS/IPv4/IPv6/endpoint/egress evidence, redacted
            // EN+FA report with copy + share. Not a decorative button: every run
            // executes DebugCenter.runConnectionDiagnostics (real probes).
            var diagRunning by remember { mutableStateOf(false) }
            var diagCancelled by remember { mutableStateOf(false) }
            var diagStatus by remember { mutableStateOf("") }
            var diagResult by remember { mutableStateOf("") }
            val diagScope = rememberCoroutineScope()
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    diagRunning = true; diagCancelled = false; diagStatus = ""; diagResult = ""
                    diagScope.launch(Dispatchers.IO) {
                        val text = runCatching {
                            io.otared.vpn.diagnostics.DebugCenter.runConnectionDiagnostics(
                                context.applicationContext,
                                onStage = { stage, i, t ->
                                    val label = "${stage.labelEn} / ${stage.labelFa}"
                                    // Compose snapshot writes are thread-safe — no
                                    // withContext needed inside this non-suspend callback.
                                    diagStatus = context.getString(R.string.diag_conn_stage, i, t, label)
                                },
                                isCancelled = { diagCancelled },
                            )
                        }.getOrElse { context.getString(R.string.diag_conn_failed, it.message ?: it.javaClass.simpleName) }
                        diagResult = text
                        diagStatus = context.getString(
                            if (diagCancelled) R.string.diag_conn_cancelled else R.string.diag_conn_done,
                        )
                    }.invokeOnCompletion { diagRunning = false }
                }) { Text(stringResource(R.string.diag_conn_run)) }
                if (diagRunning) {
                    OutlinedButton(onClick = {
                        diagCancelled = true
                    }) { Text(stringResource(R.string.diag_conn_stop)) }
                }
            }
            if (diagStatus.isNotBlank()) {
                Text(diagStatus, style = OtaredTypography.label, color = MaterialTheme.colorScheme.primary)
            }
            if (diagResult.isNotBlank()) {
                // Non-nested clean display so SettingsScreen outer verticalScroll stays 100% smooth
                Text(
                    diagResult.take(2400),
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE)
                            as android.content.ClipboardManager
                        cm.setPrimaryClip(android.content.ClipData.newPlainText("otared-conn-diag", diagResult))
                    }) { Text(stringResource(R.string.diag_conn_copy)) }
                    OutlinedButton(onClick = {
                        runCatching {
                            val send = android.content.Intent(android.content.Intent.ACTION_SEND)
                                .setType("text/plain")
                                .putExtra(android.content.Intent.EXTRA_TEXT, diagResult)
                            context.startActivity(android.content.Intent.createChooser(send, null))
                        }
                    }) { Text(stringResource(R.string.diag_conn_share)) }
                }
            }
        }

        SectionCard(title = stringResource(R.string.settings_language) + " / " + stringResource(R.string.settings_theme)) {
            // v2.9.23 (70): exactly two languages — English (default) and
            // فارسی. Chip labels are written in their own language so the
            // switch stays findable in both UI languages. Selection is
            // INSTANT: the composition provider re-resolves every
            // stringResource and flips RTL/LTR — no restart, no state loss.
            // v116 (brief item 4): the language switch is BACK with the
            // platform per-app locale mechanism — Android 13+ persists and
            // recreates activities itself (no restart), older APIs recreate
            // once from the persisted pref. Chip labels are written in their
            // own language so the switch stays findable in both UI languages.
            // English remains the default for fresh installs ("system"=
            // follow the device language; fresh installs default to "en").
            var lang by remember { mutableStateOf(SettingsRepository.language.ifBlank { "en" }) }
            ChoiceRow(
                stringResource(R.string.settings_language),
                listOf("System", "English", "فارسی"),
                when (lang) { "fa" -> "فارسی"; "en" -> "English"; else -> "System" },
            ) { display ->
                lang = when (display) { "فارسی" -> "fa"; "English" -> "en"; else -> "system" }
                SettingsRepository.language = lang
                save { setStr("language", lang) }
                io.otared.vpn.ui.OtaredLocale.set(context, lang)
            }
            Spacer(Modifier.height(10.dp))
            ChoiceRow(stringResource(R.string.settings_theme), listOf("system", "dark", "light"), theme) { v ->
                // v2.9.19 audit fix (H3): also update the Compose-observable
                // repository field so the change recomposes immediately
                theme = v; SettingsRepository.theme = v; save { setStr("theme", v) }
            }
            Spacer(Modifier.height(10.dp))
            // v2.0.0: Real "Disable All Animations" toggle (inverted over SettingsRepository.animations)
            // + live awareness of Android OS Reduce Motion (ANIMATOR_DURATION_SCALE == 0).
            val osReduceMotion = SettingsRepository.isSystemReduceMotionEnabled(context)
            SwitchRow(stringResource(R.string.disable_all_animations_title), !animations) { disable ->
                animations = !disable
                SettingsRepository.animations = !disable
                save { setBool("animations", !disable) }
            }
            Text(
                if (osReduceMotion) stringResource(R.string.disable_all_animations_os_active)
                else stringResource(R.string.disable_all_animations_hint),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        // v153.1 ROOT-CAUSE FIX (user screenshot code153: the whole card
        // rendered as an EMPTY surface — no title, no hint, no buttons).
        // The v140 workaround put `heightIn(max)+verticalScroll` on the CARD
        // modifier; that chain (applied before fillMaxWidth/background/padding
        // inside SectionCard) is the only structural difference between this
        // card and every card that renders correctly on-device, and the card
        // stayed blank in code139→153. Robolectric cannot reproduce (it culls
        // below-fold semantics), so the fix is structural parity: the card is
        // now a PLAIN SectionCard — exactly like every other card that the
        // same screenshot proves renders correctly. Position and content are
        // UNCHANGED (same place, same rows). The long connection-diagnostics
        // output keeps its own inner cap in the Import Debug card, which
        // renders fine on-device with that pattern.
        SectionCard(title = stringResource(R.string.diagnostics_title)) {
            Text(stringResource(R.string.diagnostics_hint), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            // code154 item 4 (user screenshot): five buttons in ONE Row forced
            // the last ones off-screen ("Clear log" wrapped onto two lines and
            // "Reset network learning" was clipped entirely on the 1220px
            // reference device). Two compact rows keep EVERY button visible
            // with no clipped, wrapped or phantom space — no content is
            // removed, and the card stays content-hugging (no fixed heights
            // anywhere in this card).
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = { showHistory = true }) { Text(stringResource(R.string.history_title)) }
                TextButton(onClick = {
                    // v117 (brief item 4): canonical metadata prefix + redaction
                    val report = buildString {
                        appendLine(io.otared.vpn.support.SupportCenter.metadataLine(context))
                        append(EngineLog.dump(context) ?: return@TextButton)
                    }.let { io.otared.vpn.support.SupportRedactor.mask(it) }
                    runCatching {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                        cm.setPrimaryClip(android.content.ClipData.newPlainText("otared-report", report))
                    }
                }) { Text(stringResource(R.string.diagnostics_copy)) }
                TextButton(onClick = {
                    // v117 (brief item 4): canonical metadata prefix + redaction
                    val report = buildString {
                        appendLine(io.otared.vpn.support.SupportCenter.metadataLine(context))
                        append(EngineLog.dump(context) ?: return@TextButton)
                    }.let { io.otared.vpn.support.SupportRedactor.mask(it) }
                    val send = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(android.content.Intent.EXTRA_TEXT, report)
                    }
                    runCatching { context.startActivity(android.content.Intent.createChooser(send, null)) }
                }) { Text(stringResource(R.string.diagnostics_share)) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = { EngineLog.clear(context) }) {
                    Text(stringResource(R.string.diagnostics_clear))
                }
                TextButton(onClick = {
                    io.otared.vpn.data.NetIntelStore.reset()
                }) {
                    Text(stringResource(R.string.netintel_reset))
                }
                CrashGuard.latest(context)?.let { crash ->
                    TextButton(onClick = {
                        val send = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(android.content.Intent.EXTRA_TEXT, crash)
                        }
                        runCatching { context.startActivity(android.content.Intent.createChooser(send, null)) }
                    }) { Text(stringResource(R.string.share_crash)) }
                }
            }
        }

        SectionCard(title = stringResource(R.string.settings_update)) {
            TextButton(onClick = {
                scope.launch {
                    val state = UpdateChecker.check()
                    updateMessage = state.error
                        ?: if (state.updateAvailable) {
                            "v${state.manifest?.versionName ?: ""}: ${(state.manifest?.changelog ?: "").take(120)}"
                        } else "OK — v${BuildConfig.VERSION_NAME}"
                }
            }) { Text(stringResource(R.string.settings_update)) }
            updateMessage?.let { Text(it, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }

        SectionCard(title = stringResource(R.string.settings_about)) {
            OtaredWordmark()
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.app_info), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("${stringResource(R.string.settings_version)}: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                "Engines: sing-box (libbox) 1.14.4 · wireguard-go (wireguard-android) · OpenVPN3",
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = { showLicenses = true }) { Text(stringResource(R.string.licenses_title)) }
        }
        Spacer(Modifier.height(20.dp))
    }

    if (showAppPicker) {
        AppPickerDialog(
            initial = SettingsRepository.perAppProxyList.toSet(),
            onDismiss = { showAppPicker = false },
            onSave = { packages ->
                perAppList = packages.joinToString("\n")
                save { setStr("perAppList", perAppList) }
                showAppPicker = false
            },
        )
    }
    if (showLicenses) {
        AlertDialog(
            onDismissRequest = { showLicenses = false },
            title = { Text(stringResource(R.string.licenses_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.licenses_body), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            },
            confirmButton = { TextButton(onClick = { showLicenses = false }) { Text(stringResource(R.string.done)) } },
        )
    }
    if (showHistory) {
        val events by ConnectionHistory.events.collectAsState()
        AlertDialog(
            onDismissRequest = { showHistory = false },
            title = { Text(stringResource(R.string.history_title)) },
            text = {
                Column {
                    if (events.isEmpty()) {
                        Text(stringResource(R.string.history_empty), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    // v139 (user report): heightIn instead of a fixed height —
                    // an empty history no longer renders a tall blank area
                    // inside the Diagnostics & report card (same fix pattern
                    // as the v117 AppPickerDialog change).
                    LazyColumn(modifier = Modifier.heightIn(max = 260.dp)) {
                        items(events.take(50)) { e ->
                            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                                Column(Modifier.weight(1f)) {
                                    Text(e.name, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurface, maxLines = 1)
                                    Text(
                                        "${e.engine} · ${e.action}" + if (e.durationMs > 0) " · " + io.otared.vpn.ui.home.formatDuration(e.durationMs) else "",
                                        style = OtaredTypography.label,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                    TextButton(onClick = { ConnectionHistory.clear() }) { Text(stringResource(R.string.history_clear)) }
                }
            },
            confirmButton = { TextButton(onClick = { showHistory = false }) { Text(stringResource(R.string.done)) } },
        )
    }
}

@Composable
private fun AppPickerDialog(initial: Set<String>, onDismiss: () -> Unit, onSave: (Set<String>) -> Unit) {
    val context = LocalContext.current
    val apps = remember {
        runCatching {
            context.packageManager.getInstalledPackages(0).mapNotNull { pkg ->
                val app = pkg.applicationInfo ?: return@mapNotNull null
                val label = try { app.loadLabel(context.packageManager).toString() } catch (_: Exception) { pkg.packageName }
                Triple(pkg.packageName, label, app.flags and ApplicationInfo.FLAG_SYSTEM == 0)
            }.sortedBy { it.second.lowercase() }
        }.getOrDefault(emptyList())
    }
    var selected by remember { mutableStateOf(initial) }
    var filter by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.per_app_pick)) },
        text = {
            Column {
                OutlinedTextField(value = filter, onValueChange = { filter = it }, singleLine = true, modifier = Modifier.fillMaxWidth(), placeholder = { Text(stringResource(R.string.search_servers)) })
                Spacer(Modifier.height(8.dp))
                // v117 (brief item 5): heightIn instead of a fixed height —
                // the dialog no longer shows a tall empty area when the
                // filtered app list is short.
                LazyColumn(modifier = Modifier.heightIn(max = 320.dp)) {
                    items(apps.filter { (pkg, label, _) -> filter.isBlank() || label.contains(filter, true) || pkg.contains(filter, true) }) { (pkg, label, _) ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth().clickable {
                                selected = if (pkg in selected) selected - pkg else selected + pkg
                            }.padding(vertical = 6.dp),
                        ) {
                            Text(label, style = OtaredTypography.body, modifier = Modifier.weight(1f), maxLines = 1)
                            Text(pkg, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                            androidx.compose.material3.Checkbox(checked = pkg in selected, onCheckedChange = {
                                selected = if (it) selected + pkg else selected - pkg
                            })
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = { onSave(selected) }) { Text(stringResource(R.string.save)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun SwitchRow(label: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Text(label, style = OtaredTypography.body, color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
        Switch(checked = value, onCheckedChange = onChange)
    }
}

@Composable
private fun NumberRow(label: String, value: Int, onChange: (Int) -> Unit) {
    var text by remember(value) { mutableStateOf(value.toString()) }
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Text(label, style = OtaredTypography.body, modifier = Modifier.weight(1f))
        OutlinedTextField(
            value = text,
            onValueChange = { text = it.filter { c -> c.isDigit() }.take(5) },
            singleLine = true,
            modifier = Modifier.padding(start = 12.dp).width(110.dp),
        )
        TextButton(onClick = { text.toIntOrNull()?.let { if (it in 1280..65535) onChange(it) } }) { Text(stringResource(R.string.save)) }
    }
}

@Composable
private fun TextRow(label: String, value: String, onChange: (String) -> Unit) {
    var text by remember(value) { mutableStateOf(value) }
    // v121 SETTINGS-GAP FIX (user screenshot): an unconstrained
    // OutlinedTextField expands to the whole row width and squeezes the
    // weighted label to zero width — the DNS rows rendered as a floating
    // field + Save with the label invisible and dead vertical space around
    // them. A bounded, single-line field keeps the label visible and the row
    // compact.
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Text(label, style = OtaredTypography.body, modifier = Modifier.weight(1f))
        OutlinedTextField(
            value = text,
            onValueChange = { text = it },
            singleLine = true,
            modifier = Modifier.padding(start = 12.dp).width(150.dp),
        )
        TextButton(onClick = { onChange(text) }) { Text(stringResource(R.string.save)) }
    }
}

@Composable
private fun ChoiceRow(
    label: String,
    options: List<String>,
    selected: String,
    // v142 OT display name: chips render the user-visible name while the
    // selection/saved value stays the internal id (identity default = every
    // other ChoiceRow usage is untouched). NOTE: display sits BEFORE onSelect
    // so the trailing-lambda call sites keep binding to onSelect.
    display: (String) -> String = { it },
    onSelect: (String) -> Unit,
) {
    Column {
        Text(label, style = OtaredTypography.body, color = MaterialTheme.colorScheme.onSurface)
        Spacer(Modifier.height(4.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            options.forEach { opt ->
                FilterChip(
                    selected = opt == selected,
                    onClick = { onSelect(opt) },
                    label = { Text(display(opt), style = OtaredTypography.label) },
                )
            }
        }
    }
}

/**
 * v2.9.22-stable (69): opens the vendor autostart / permission editor — MIUI
 * first (two editor variants + the dedicated AutoStart screen), then EMUI,
 * then the generic app-details screen. The first resolvable target wins;
 * every attempt is wrapped so the button always stays functional.
 */
private fun openAutostartSettings(context: Context) {
    val candidates = listOf(
        android.content.Intent("miui.intent.action.APP_PERM_EDITOR")
            .setComponent(android.content.ComponentName("com.miui.securitycenter", "com.miui.permcenter.permissions.PermissionsEditorActivity")),
        android.content.Intent("com.miui.securitycenter.action.APP_PERM_EDITOR")
            .setComponent(android.content.ComponentName("com.miui.securitycenter", "com.miui.permcenter.permissions.PermissionsEditorActivity")),
        android.content.Intent()
            .setComponent(android.content.ComponentName("com.miui.securitycenter", "com.miui.permcenter.permissions.AutoStartManagementActivity")),
        android.content.Intent()
            .setComponent(android.content.ComponentName("com.huawei.systemmanager", "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity")),
        android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, android.net.Uri.parse("package:${context.packageName}")),
    )
    for (i in candidates) {
        runCatching { context.startActivity(i) }.onSuccess { return }
    }
    EngineLog.step(context, "stability: no autostart settings screen resolved")
}
