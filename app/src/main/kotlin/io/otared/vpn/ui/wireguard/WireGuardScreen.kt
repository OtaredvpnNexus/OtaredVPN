package io.otared.vpn.ui.wireguard

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import io.otared.core.parser.WireguardConfParser
import io.otared.vpn.R
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.WgTunnelRepository
import io.otared.vpn.data.WgTunnel
import io.otared.vpn.engine.WireGuardEngine
import io.otared.vpn.engine.WgState
import io.otared.vpn.ui.EmptyState
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.SectionCard
import io.otared.vpn.ui.StatusChip
import io.otared.vpn.ui.home.formatBytes
import io.otared.vpn.ui.home.formatDuration
import io.otared.vpn.ui.qr.QrScanLauncher
import io.otared.core.diagnostics.ImportDiagnostics
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberCoroutineScope

/**
 * WireGuard tab — dedicated tunnel management with its own independent engine
 * (official wireguard-go). Nothing here touches the sing-box server profiles.
 */
@Composable
fun WireGuardScreen() {
    val context = LocalContext.current
    val tunnels by WgTunnelRepository.tunnels.collectAsState()
    val state by WireGuardEngine.state.collectAsState()
    val lastError by WireGuardEngine.lastError.collectAsState()
    val engineTunnelId by WireGuardEngine.activeTunnelId.collectAsState()
    val scope = rememberCoroutineScope()

    var showAdd by remember { mutableStateOf(false) }
    var importText by remember { mutableStateOf<String?>(null) }
    var importName by remember { mutableStateOf("") }
    var toast by remember { mutableStateOf<String?>(null) }
    var editTarget by remember { mutableStateOf<WgTunnel?>(null) }
    var activeTunnelId by remember { mutableStateOf<Long?>(null) }
    var pendingPermissionTunnel by remember { mutableStateOf<WgTunnel?>(null) }

    val wgPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val t = pendingPermissionTunnel
        pendingPermissionTunnel = null
        if (result.resultCode == android.app.Activity.RESULT_OK && t != null) {
            activeTunnelId = t.id
            WireGuardEngine.connect(context, t)
        }
    }

    fun connectWithPermission(t: WgTunnel) {
        val intent = android.net.VpnService.prepare(context)
        if (intent == null) {
            activeTunnelId = t.id
            WireGuardEngine.connect(context, t)
        } else {
            pendingPermissionTunnel = t
            wgPermissionLauncher.launch(intent)
        }
    }

    val qrLauncher = QrScanLauncher { scanned ->
        importText = scanned
        importName = ""
    }
    val fileLauncher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            context.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: ""
        }.onSuccess { text ->
            ImportDiagnostics.record(
                ImportDiagnostics.Severity.DEBUG, "DECODE", "FILE",
                if (WireguardConfParser.looksLikeConf(text)) "WireGuard" else "unknown",
                "file content loaded (${text.length} chars)",
            )
            importText = text
            // lastPathSegment can be "raw:/storage/.../file" on some providers —
            // show the actual file name, not the whole URI (real device report)
            val fileName = (uri.lastPathSegment ?: "")
                .substringAfterLast('/').substringBeforeLast('.').take(48)
            importName = fileName
        }.onFailure {
            ImportDiagnostics.error("DECODE", "FILE", "WireGuard", it)
            toast = context.getString(R.string.import_failed) + ": ${it.message}"
        }
    }
    // QR image import from the gallery (decoded off Main Thread on Dispatchers.IO)
    val galleryQrLauncher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val decoded = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                val bitmap = io.otared.vpn.ui.qr.QrImageDecoder.loadBitmap(context, uri)
                bitmap?.let { io.otared.vpn.ui.qr.QrImageDecoder.decode(it) }
            }
            if (decoded == null) {
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.WARNING, "DECODE", "QR_GALLERY", "WireGuard",
                    "no QR code found in the selected image",
                )
                toast = context.getString(R.string.qr_not_found)
            } else {
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.INFO, "DECODE", "QR_GALLERY", "WireGuard",
                    "QR decoded from gallery (${decoded.length} chars)",
                )
                importText = decoded
                importName = ""
            }
        }
    }
    var showUrlImport by remember { mutableStateOf(false) }

    // configurations arriving from outside (share / VIEW intents)
    val pendingImport by io.otared.vpn.data.SharedImportHub.pending.collectAsState()
    LaunchedEffect(pendingImport) {
        val pending = pendingImport ?: return@LaunchedEffect
        if (pending.kind == io.otared.core.parser.ConfigSniffer.Kind.WIREGUARD_CONF) {
            io.otared.vpn.data.SharedImportHub.consume()
            importText = pending.text
            importName = ""
        }
    }

    LaunchedEffect(state) {
        if (state == WgState.DISCONNECTED) activeTunnelId = null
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
                Text(stringResource(R.string.wg_title), style = OtaredTypography.display, color = MaterialTheme.colorScheme.onBackground)
                Text(stringResource(R.string.wg_subtitle), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            StatusChip(
                when (state) {
                    WgState.CONNECTED -> stringResource(R.string.status_started)
                    WgState.PREPARING -> stringResource(R.string.state_preparing)
                    WgState.CONNECTING -> stringResource(R.string.status_connecting)
                    WgState.ESTABLISHING_TUNNEL -> stringResource(R.string.status_connecting)
                    WgState.VERIFYING_CONNECTION -> stringResource(R.string.status_verifying)
                    WgState.RECONNECTING -> stringResource(R.string.status_reconnecting)
                    WgState.DISCONNECTING -> stringResource(R.string.status_stopping)
                    WgState.ERROR -> stringResource(R.string.status_failed)
                    else -> stringResource(R.string.status_stopped)
                },
                when (state) {
                    WgState.CONNECTED -> MaterialTheme.colorScheme.secondary
                    WgState.RECONNECTING -> MaterialTheme.colorScheme.secondary.copy(alpha = 0.7f)
                    WgState.ERROR -> MaterialTheme.colorScheme.error
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        }
        lastError?.let {
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.wg_error_prefix, it), style = OtaredTypography.label, color = MaterialTheme.colorScheme.error)
        }
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { fileLauncher.launch("*/*") }) { Text(stringResource(R.string.import_file)) }
            OutlinedButton(onClick = { qrLauncher() }) { Text(stringResource(R.string.scan_qr)) }
            OutlinedButton(onClick = { galleryQrLauncher.launch("image/*") }) { Text(stringResource(R.string.qr_from_gallery)) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { showUrlImport = true }) { Text(stringResource(R.string.import_from_url)) }
            Button(onClick = { showAdd = true }) { Text(stringResource(R.string.wg_add_manual)) }
        }
        if (state == WgState.CONNECTED) {
            Spacer(Modifier.height(10.dp))
            WgConnectedStatsCard()
        }
        Spacer(Modifier.height(10.dp))

        if (tunnels.isEmpty()) {
            EmptyState(stringResource(R.string.wg_empty))
        }
        val effectiveTunnelId = activeTunnelId ?: engineTunnelId
        val engagedStates = remember {
            setOf(
                WgState.CONNECTED, WgState.CONNECTING, WgState.ESTABLISHING_TUNNEL,
                WgState.VERIFYING_CONNECTION, WgState.PREPARING, WgState.RECONNECTING,
            )
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
            items(tunnels, key = { it.id }, contentType = { "wg_tunnel" }) { tunnel ->
                val isConnected = state == WgState.CONNECTED && effectiveTunnelId == tunnel.id
                val isEngaged = effectiveTunnelId == tunnel.id && state in engagedStates
                TunnelCardRow(
                    tunnel = tunnel,
                    isConnected = isConnected,
                    engaged = isEngaged && !isConnected,
                    onToggle = {
                        when {
                            isEngaged -> WireGuardEngine.disconnect(tunnel)
                            state == WgState.DISCONNECTED || state == WgState.ERROR -> connectWithPermission(tunnel)
                        }
                    },
                    onEdit = { editTarget = tunnel },
                    onDelete = {
                        if (isEngaged) WireGuardEngine.disconnect(tunnel)
                        WgTunnelRepository.remove(tunnel.id)
                    },
                )
            }
        }
        toast?.let {
            Spacer(Modifier.height(6.dp))
            Text(it, style = OtaredTypography.label, color = MaterialTheme.colorScheme.error)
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
        // Live validation: summarize standard fields and try a strict parse.
        val summary = remember(importText) {
            runCatching { WireguardConfParser.summarize(importText ?: "") }.getOrNull()
        }
        val validationError = remember(importText) {
            val t = importText ?: ""
            when {
                t.isBlank() -> context.getString(R.string.wg_invalid_empty)
                !WireguardConfParser.looksLikeConf(t) -> context.getString(R.string.wg_not_a_conf)
                else -> runCatching { WireguardConfParser.parse(t); null }
                    .getOrElse { it.message }
            }
        }
        AlertDialog(
            onDismissRequest = { importText = null },
            title = { Text(stringResource(R.string.wg_save_tunnel)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = name, onValueChange = { name = it }, placeholder = { Text(stringResource(R.string.name)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    if (validationError != null) {
                        Text(validationError, style = OtaredTypography.label, color = MaterialTheme.colorScheme.error)
                    } else if (io.otared.core.parser.ConfigSniffer.sniff(importText ?: "").kind !=
                        io.otared.core.parser.ConfigSniffer.Kind.WIREGUARD_CONF
                    ) {
                        val kind = io.otared.core.parser.ConfigSniffer.sniff(importText ?: "")
                        Text(
                            context.getString(R.string.cross_protocol_note, kind.protocol),
                            style = OtaredTypography.label,
                            color = MaterialTheme.colorScheme.tertiary,
                        )
                    } else if (summary != null) {
                        Text(
                            stringResource(R.string.wg_summary_line, summary.endpoint) +
                                (if (summary.dns.isNotEmpty()) "\nDNS: ${summary.dns.joinToString(", ")}" else "") +
                                (summary.persistentKeepalive?.let { "\nPersistentKeepalive: ${it}s" } ?: "") +
                                "\nMTU: ${summary.mtu}",
                            style = OtaredTypography.label,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            },
            confirmButton = {
                val crossKind = importText?.let {
                    io.otared.core.parser.ConfigSniffer.sniff(it).kind
                } ?: io.otared.core.parser.ConfigSniffer.Kind.UNKNOWN
                val isCross = validationError != null && crossKind != io.otared.core.parser.ConfigSniffer.Kind.WIREGUARD_CONF &&
                    crossKind != io.otared.core.parser.ConfigSniffer.Kind.UNKNOWN
                TextButton(
                    enabled = validationError == null || isCross,
                    onClick = {
                        val text = importText ?: return@TextButton
                        if (isCross) {
                            // protocol-aware routing: nothing valid is ever lost
                            runCatching { io.otared.vpn.data.SmartImport.importText(text, "QR-CROSS", name) }
                                .onSuccess {
                                    toast = context.getString(R.string.imported, it.summary)
                                    importText = null
                                }
                                .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
                        } else {
                            runCatching {
                                val t = WgTunnelRepository.add(name.ifBlank { "tunnel-${tunnels.size + 1}" }, text)
                                toast = context.getString(R.string.imported, t.name)
                                importText = null
                            }.onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
                        }
                    },
                ) { Text(stringResource(if (isCross) R.string.cross_import_button else R.string.save)) }
            },
            dismissButton = { TextButton(onClick = { importText = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    if (showAdd) {
        ManualTunnelDialog(
            onDismiss = { showAdd = false },
            onSave = { name, conf ->
                showAdd = false
                runCatching {
                    WgTunnelRepository.add(name, conf)
                }.onSuccess { toast = context.getString(R.string.imported, it.name) }
                    .onFailure { toast = it.message ?: "error" }
            },
        )
    }
    editTarget?.let { tunnel ->
        var text by remember { mutableStateOf(tunnel.configText) }
        AlertDialog(
            onDismissRequest = { editTarget = null },
            title = { Text(stringResource(R.string.wg_edit_tunnel)) },
            text = {
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    placeholder = { Text("[Interface]\nPrivateKey = ...\n[Peer]\n...") },
                    modifier = Modifier.fillMaxWidth().height(220.dp),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    WgTunnelRepository.update(tunnel.id) { it.configText = text }
                    editTarget = null
                }) { Text(stringResource(R.string.save)) }
            },
            dismissButton = { TextButton(onClick = { editTarget = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun WgConnectedStatsCard() {
    val stats by WireGuardEngine.stats.collectAsState()
    SectionCard {
        Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            WgStat(stringResource(R.string.download_speed), formatBytes(stats.rxBytes))
            WgStat(stringResource(R.string.upload_speed), formatBytes(stats.txBytes))
            WgStat(stringResource(R.string.session_duration), formatDuration(io.otared.core.util.SessionClock.since(stats.connectedAt)))
        }
    }
}

@Composable
private fun TunnelCardRow(
    tunnel: WgTunnel,
    isConnected: Boolean,
    engaged: Boolean,
    onToggle: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    if (isConnected) {
        val stats by WireGuardEngine.stats.collectAsState()
        TunnelCard(
            tunnel = tunnel,
            active = true,
            engaged = false,
            rxBytes = stats.rxBytes,
            txBytes = stats.txBytes,
            durationMs = io.otared.core.util.SessionClock.since(stats.connectedAt),
            onToggle = onToggle,
            onEdit = onEdit,
            onDelete = onDelete,
        )
    } else {
        TunnelCard(
            tunnel = tunnel,
            active = false,
            engaged = engaged,
            rxBytes = 0,
            txBytes = 0,
            durationMs = 0,
            onToggle = onToggle,
            onEdit = onEdit,
            onDelete = onDelete,
        )
    }
}

@Composable
private fun WgStat(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurface)
        Text(label, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun TunnelCard(
    tunnel: WgTunnel,
    active: Boolean,
    engaged: Boolean,
    rxBytes: Long,
    txBytes: Long,
    durationMs: Long,
    onToggle: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val parsed = remember(tunnel.configText) {
        runCatching { WireguardConfParser.parse(tunnel.configText) }.getOrNull()
    }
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
                Text(tunnel.name, style = OtaredTypography.title, maxLines = 1, overflow = TextOverflow.Ellipsis)
                val endpoint = parsed?.proxy?.let { (it as? io.otared.core.model.ProxyConfig.Wireguard)?.peerEndpoint } ?: ""
                Text(
                    if (endpoint.isNotBlank()) "WireGuard · $endpoint" else "WireGuard",
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(checked = active, onCheckedChange = { onToggle() })
        }
        if (active) {
            // live tunnel volume + duration — only while the handshake is real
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
                when {
                    WireGuardEngine.state.value == WgState.PREPARING -> stringResource(R.string.state_preparing)
                    WireGuardEngine.state.value == WgState.RECONNECTING -> stringResource(R.string.status_reconnecting)
                    else -> stringResource(R.string.status_connecting)
                },
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            TextButton(onClick = onEdit) { Text(stringResource(R.string.edit)) }
            TextButton(onClick = onDelete) {
                Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun ManualTunnelDialog(onDismiss: () -> Unit, onSave: (String, String) -> Unit) {
    var name by remember { mutableStateOf("") }
    var conf by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.wg_add_manual)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = name, onValueChange = { name = it }, placeholder = { Text(stringResource(R.string.name)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    value = conf,
                    onValueChange = { conf = it },
                    placeholder = {
                        Text("[Interface]\nPrivateKey = ...\nAddress = 10.x.x.x/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ...\nEndpoint = host:port\nAllowedIPs = 0.0.0.0/0")
                    },
                    modifier = Modifier.fillMaxWidth().height(200.dp),
                )
            }
        },
        confirmButton = { TextButton(onClick = { onSave(name, conf) }) { Text(stringResource(R.string.save)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
