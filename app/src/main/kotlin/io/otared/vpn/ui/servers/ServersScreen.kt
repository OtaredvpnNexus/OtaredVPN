package io.otared.vpn.ui.servers

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.otared.core.net.TcpServerProber
import io.otared.core.parser.JsonConfigParser
import io.otared.vpn.R
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.Profile
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.SubscriptionFetcher
import io.otared.vpn.data.SubscriptionManager
import io.otared.vpn.ui.EmptyState
import io.otared.vpn.ui.OtaredColors
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.qr.QrScanLauncher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Server management: import (link/QR/clipboard/file/JSON), search, favorites, sort, test. */
@Composable
fun ServersScreen(onClose: () -> Unit) {
    val store by ProfileRepository.store.collectAsState()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var showAddLink by remember { mutableStateOf(false) }
    var showAddSub by remember { mutableStateOf(false) }
    var testing by remember { mutableStateOf(false) }
    var toast by remember { mutableStateOf<String?>(null) }
    var search by remember { mutableStateOf("") }
    var onlyFavorites by remember { mutableStateOf(false) }
    var sortMode by remember { mutableStateOf(SortMode.NAME) }
    var editTarget by remember { mutableStateOf<Profile?>(null) }

    val qrLauncher = QrScanLauncher { scanned ->
        runCatching { io.otared.vpn.data.SmartImport.importText(scanned, "QR_CAMERA") }
            .onSuccess { toast = context.getString(R.string.imported, it.summary) }
            .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
    }
    val pendingImport by io.otared.vpn.data.SharedImportHub.pending.collectAsState()
    LaunchedEffect(pendingImport) {
        val pending = pendingImport ?: return@LaunchedEffect
        when (pending.kind) {
            io.otared.core.parser.ConfigSniffer.Kind.SHARE_LINK,
            io.otared.core.parser.ConfigSniffer.Kind.LINK_LIST,
            io.otared.core.parser.ConfigSniffer.Kind.JSON_CONFIG,
            io.otared.core.parser.ConfigSniffer.Kind.CLASH_YAML,
            -> {
                io.otared.vpn.data.SharedImportHub.consume()
                runCatching { io.otared.vpn.data.SmartImport.importText(pending.text, "SHARE") }
                    .onSuccess { toast = context.getString(R.string.imported, it.summary) }
                    .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
            }
            else -> {}
        }
    }
    val fileLauncher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            val text = context.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: ""
            if (text.isBlank()) throw IllegalArgumentException("empty file")
            io.otared.vpn.data.SmartImport.importText(text, "FILE", name = uri.lastPathSegment?.substringBeforeLast('.'))
        }.onSuccess { toast = context.getString(R.string.imported, it.summary) }
            .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
    }

    LaunchedEffect(toast) {
        if (toast != null) {
            kotlinx.coroutines.delay(2600)
            toast = null
        }
    }

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(14.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.servers_title), style = OtaredTypography.display, color = MaterialTheme.colorScheme.onBackground, modifier = Modifier.weight(1f))
            TextButton(onClick = onClose) { Text(stringResource(R.string.done)) }
        }
        Spacer(Modifier.height(8.dp))

        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            placeholder = { Text(stringResource(R.string.search_servers)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = onlyFavorites,
                onClick = { onlyFavorites = !onlyFavorites },
                label = { Text(stringResource(R.string.favorites), style = OtaredTypography.label) },
            )
            SortChip(SortMode.NAME, sortMode) { sortMode = it }
            SortChip(SortMode.LATENCY, sortMode) { sortMode = it }
            SortChip(SortMode.ADDED, sortMode) { sortMode = it }
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { showAddLink = true }) { Text(stringResource(R.string.add_link)) }
            OutlinedButton(onClick = { qrLauncher() }) { Text(stringResource(R.string.scan_qr)) }
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { fileLauncher.launch("*/*") }) { Text(stringResource(R.string.import_file)) }
            OutlinedButton(onClick = {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val text = cm.primaryClip?.getItemAt(0)?.text?.toString() ?: ""
                if (text.isBlank()) {
                    toast = context.getString(R.string.clipboard_empty)
                } else runCatching {
                    io.otared.vpn.data.SmartImport.importText(text, "CLIPBOARD")
                }
                    .onSuccess { toast = context.getString(R.string.imported, it.summary) }
                    .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
            }) { Text(stringResource(R.string.import_clipboard)) }
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { showAddSub = true }) { Text(stringResource(R.string.add_subscription)) }
            Button(
                onClick = {
                    if (testing) return@Button
                    testing = true
                    scope.launch {
                        // code154 item 5 (user directive: faster test start, real
                        // results, no fake success): the old loop probed every
                        // server SEQUENTIALLY (2 attempts × 2.5 s timeout each) and
                        // published all results only after the LAST server — with
                        // dozens of profiles the first result took minutes. Now:
                        //  - ONE real TCP connect per server (same TcpServerProber,
                        //    same genuine reachability semantics — DNS failure,
                        //    timeout and unreachable all still land on the honest
                        //    "unreachable" verdict; nothing is simulated),
                        //  - probes run in PARALLEL, bounded by a semaphore so a
                        //    huge list cannot flood the network or the threads,
                        //  - each result is published the MOMENT it lands (the
                        //    list re-sorts live), and repeated taps are dropped by
                        //    the same `testing` guard as before.
                        // TCP reachability is displayed as reachability (ms /
                        // unreachable) — never as a VPN connection.
                        val semaphore = kotlinx.coroutines.sync.Semaphore(8)
                        val snapshot = store.profiles
                        kotlinx.coroutines.coroutineScope {
                            snapshot.forEach { p ->
                                launch {
                                    semaphore.withPermit {
                                        val r = withContext(Dispatchers.IO) {
                                            runCatching { TcpServerProber().probe(p.serverConfig, attempts = 1, timeoutMs = 2500) }.getOrNull()
                                        }
                                        val ms = if (r != null && r.isReachable) r.avgMs.toInt() else -1
                                        ProfileRepository.updateProfile(p.id) { it.lastLatencyMs = ms }
                                    }
                                }
                            }
                        }
                        testing = false
                    }
                },
                enabled = !testing,
            ) { Text(if (testing) stringResource(R.string.testing) else stringResource(R.string.test_servers)) }
        }
        toast?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, style = OtaredTypography.label, color = MaterialTheme.colorScheme.secondary)
        }
        Spacer(Modifier.height(10.dp))

        val filtered = remember(store.profiles, onlyFavorites, search, sortMode) {
            store.profiles
                .filter { !onlyFavorites || it.favorite }
                .filter { s ->
                    search.isBlank() || s.displayName.contains(search, true) ||
                        s.serverConfig.server.contains(search, true) ||
                        s.serverConfig.type.displayName.contains(search, true)
                }
                .sortedWith(
                    when (sortMode) {
                        SortMode.NAME -> compareBy { it.displayName }
                        SortMode.LATENCY -> compareBy<Profile> { it.lastLatencyMs ?: Int.MAX_VALUE }.thenBy { it.displayName }
                        SortMode.ADDED -> compareByDescending { it.addedAt }
                    }
                )
        }

        if (filtered.isEmpty()) {
            EmptyState(if (store.profiles.isEmpty()) stringResource(R.string.servers_empty) else stringResource(R.string.no_matches))
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.weight(1f)) {
            items(filtered, key = { it.id }, contentType = { "server_row" }) { profile ->
                ServerCard(
                    profile = profile,
                    selected = profile.id == store.selectedProfileId,
                    onSelect = { ProfileRepository.setSelected(profile.id) },
                    onToggleFavorite = { ProfileRepository.updateProfile(profile.id) { it.favorite = !it.favorite } },
                    onEdit = { editTarget = profile },
                    onDelete = {
                        ConnectionHistory.record("SINGBOX", profile.displayName, "DISCONNECT", detail = "profile removed")
                        ProfileRepository.removeProfile(profile.id)
                        if (profile.id == store.selectedProfileId) ProfileRepository.setSelected(null)
                    },
                )
            }
            items(store.subscriptions, key = { "sub" + it.id }, contentType = { "sub_row" }) { sub ->
                SubscriptionCard(
                    subscription = sub,
                    onUpdate = {
                        scope.launch {
                            val url = ProfileRepository.subscriptionUrl(sub)
                            val result = SubscriptionManager.update(sub, url)
                            toast = result.error
                                ?.let { context.getString(R.string.update_failed) + ": $it" }
                                ?: context.getString(R.string.update_ok, result.added, result.removed, result.kept)
                        }
                    },
                    onDelete = { ProfileRepository.removeSubscription(sub.id) },
                )
            }
        }
        Spacer(Modifier.height(12.dp))
    }

    if (showAddLink) {
        TextFieldDialog(
            title = stringResource(R.string.add_link),
            placeholder = stringResource(R.string.link),
            onDismiss = { showAddLink = false },
            onConfirm = { text ->
                showAddLink = false
                runCatching { io.otared.vpn.data.SmartImport.importText(text, "MANUAL") }
                    .onSuccess { toast = context.getString(R.string.imported, it.summary) }
                    .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
            },
        )
    }
    if (showAddSub) {
        TwoFieldDialog(
            title = stringResource(R.string.add_subscription),
            firstLabel = stringResource(R.string.name),
            secondLabel = stringResource(R.string.url),
            onDismiss = { showAddSub = false },
            onConfirm = { name, url ->
                showAddSub = false
                runCatching { ProfileRepository.addSubscription(name, url) }
                    .onSuccess { sub ->
                        scope.launch {
                            val result = SubscriptionManager.update(sub, url)
                            toast = result.error
                                ?.let { context.getString(R.string.update_failed) + ": $it" }
                                ?: context.getString(R.string.update_ok, result.added, result.removed, result.kept)
                        }
                    }
                    .onFailure { toast = context.getString(R.string.import_failed) + ": ${it.message}" }
            },
        )
    }
    editTarget?.let { profile ->
        EditProfileDialog(
            profile = profile,
            onDismiss = { editTarget = null },
            onSave = { newName ->
                ProfileRepository.updateProfile(profile.id) { it.name = newName }
                editTarget = null
            },
        )
    }
}

enum class SortMode { NAME, LATENCY, ADDED }

@Composable
private fun SortChip(mode: SortMode, current: SortMode, onSelect: (SortMode) -> Unit) {
    FilterChip(
        selected = mode == current,
        onClick = { onSelect(mode) },
        label = {
            Text(
                stringResource(
                    when (mode) {
                        SortMode.NAME -> R.string.sort_name
                        SortMode.LATENCY -> R.string.sort_latency
                        SortMode.ADDED -> R.string.sort_added
                    }
                ),
                style = OtaredTypography.label,
            )
        },
    )
}

@Composable
private fun ServerCard(
    profile: Profile,
    selected: Boolean,
    onSelect: () -> Unit,
    onToggleFavorite: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val bg = if (selected) MaterialTheme.colorScheme.secondary.copy(alpha = 0.10f) else MaterialTheme.colorScheme.surface
    Column(
        Modifier
            .fillMaxWidth()
            .background(bg, RoundedCornerShape(18.dp))
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f).clickable { onSelect() }) {
                Text(profile.displayName, style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurface, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(2.dp))
                Text(
                    "${profile.serverConfig.type.displayName} · ${profile.serverConfig.server}:${profile.serverConfig.port}",
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            val latency = profile.lastLatencyMs
            latency?.let {
                Text(
                    if (it < 0) stringResource(R.string.unreachable) else stringResource(R.string.latency_ms, it),
                    style = OtaredTypography.label,
                    color = if (it < 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondary,
                )
            }
        }
        profile.usage?.let { usage ->
            Spacer(Modifier.height(6.dp))
            Text(
                "${stringResource(R.string.usage_remaining)}: ${SubscriptionFetcher.formatBytes(usage.remainingBytes)} · " +
                    "${stringResource(R.string.usage_total)}: ${SubscriptionFetcher.formatBytes(usage.totalBytes)}" +
                    if (usage.expireEpochSeconds > 0) {
                        val expired = usage.isExpired
                        " · " + (if (expired) stringResource(R.string.usage_expired) else
                            stringResource(R.string.usage_expire) + ": " +
                            SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(usage.expireEpochSeconds * 1000)))
                    } else "",
                style = OtaredTypography.label,
                color = if (usage.isExpired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 8.dp)) {
            TextButton(onClick = onSelect, enabled = !selected) {
                Text(if (selected) stringResource(R.string.selected) else stringResource(R.string.select))
            }
            TextButton(onClick = onToggleFavorite) {
                Text(
                    if (profile.favorite) stringResource(R.string.unfavorite) else stringResource(R.string.favorite),
                    color = if (profile.favorite) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = onEdit) { Text(stringResource(R.string.edit)) }
            TextButton(onClick = onDelete) {
                Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun SubscriptionCard(subscription: io.otared.vpn.data.Subscription, onUpdate: () -> Unit, onDelete: () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f), RoundedCornerShape(18.dp))
            .padding(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(subscription.name, style = OtaredTypography.title, modifier = Modifier.weight(1f))
            TextButton(onClick = onUpdate) { Text(stringResource(R.string.update_subscription)) }
            TextButton(onClick = onDelete) {
                Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
            }
        }
        subscription.usage?.let { usage ->
            val pct = usage.usedPercent
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .background(MaterialTheme.colorScheme.surface, RoundedCornerShape(3.dp)),
            ) {
                Box(
                    Modifier
                        .fillMaxWidth(pct.coerceIn(0.0, 1.0).toFloat())
                        .height(6.dp)
                        .background(MaterialTheme.colorScheme.secondary, RoundedCornerShape(3.dp)),
                )
            }
            Spacer(Modifier.height(4.dp))
            Text(
                "${SubscriptionFetcher.formatBytes(usage.usedBytes)} / ${SubscriptionFetcher.formatBytes(usage.totalBytes)}",
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        val df = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }
        Text(
            stringResource(R.string.sub_last_update, if (subscription.lastUpdated == 0L) stringResource(R.string.never) else df.format(Date(subscription.lastUpdated))) +
                (subscription.lastError?.let { "\n" + stringResource(R.string.sub_error, it) } ?: ""),
            style = OtaredTypography.label,
            color = if (subscription.lastError != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun EditProfileDialog(profile: Profile, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    var name by remember { mutableStateOf(profile.name) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.edit_profile)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "${profile.serverConfig.type.displayName} · ${profile.serverConfig.server}:${profile.serverConfig.port}",
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(value = name, onValueChange = { name = it }, placeholder = { Text(stringResource(R.string.name)) }, modifier = Modifier.fillMaxWidth())
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(name) }) { Text(stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun TextFieldDialog(title: String, placeholder: String, onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(value = text, onValueChange = { text = it }, placeholder = { Text(placeholder) }, modifier = Modifier.fillMaxWidth())
        },
        confirmButton = { TextButton(onClick = { onConfirm(text) }) { Text(stringResource(R.string.add)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun TwoFieldDialog(title: String, firstLabel: String, secondLabel: String, onDismiss: () -> Unit, onConfirm: (String, String) -> Unit) {
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = first, onValueChange = { first = it }, placeholder = { Text(firstLabel) }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = second, onValueChange = { second = it }, placeholder = { Text(secondLabel) }, modifier = Modifier.fillMaxWidth())
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(first, second) }) { Text(stringResource(R.string.save)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
