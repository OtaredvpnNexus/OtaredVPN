package io.otared.vpn.ui.traffic

import androidx.lifecycle.repeatOnLifecycle
import android.content.Context
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.otared.core.parser.WireguardConfParser
import io.otared.core.util.SessionClock
import io.otared.vpn.R
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.EngineRef
import io.otared.vpn.data.OvpnRepository
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.WgTunnelRepository
import io.otared.core.diagnostics.ImportDiagnostics
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.OpenVpnEngine
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.engine.WireGuardEngine
import io.otared.vpn.ui.EmptyState
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.SectionCard
import io.otared.vpn.ui.StatusChip
import io.otared.vpn.traffic.LiveQualityMonitor
import io.otared.vpn.ui.home.formatBytes
import io.otared.vpn.ui.home.formatDuration
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Traffic Analysis tab. Every value comes from a real source — engine
 * counters, kernel statistics, live network probes — and anything that
 * cannot be measured is shown as UNABLE TO VERIFY, never faked.
 */
@Composable
fun TrafficScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val wgState by WireGuardEngine.state.collectAsState()
    val ovpnState by OpenVpnEngine.state.collectAsState()
    val serviceStatus by EngineController.serviceStatus.collectAsState()
    val wgStats by WireGuardEngine.stats.collectAsState()
    val ovpnStats by OpenVpnEngine.stats.collectAsState()
    val history by ConnectionHistory.events.collectAsState()
    val liveQuality by LiveQualityMonitor.quality.collectAsState()

    var ipInfo by remember { mutableStateOf<IpRowState?>(null) }
    var dnsState by remember { mutableStateOf<DnsRowState?>(null) }
    var quality by remember { mutableStateOf<io.otared.vpn.traffic.TrafficAnalyzer.QualityResult?>(null) }
    var measuring by remember { mutableStateOf(false) }
    var measuringQuality by remember { mutableStateOf(false) }
    var probeError by remember { mutableStateOf<String?>(null) }

    val speedSamples = remember { mutableStateListOf<Pair<Double, Double>>() } // (dlBps, ulBps)
    var lastRx by remember { mutableStateOf(0L) }
    var lastTx by remember { mutableStateOf(0L) }
    var lastTick by remember { mutableStateOf(0L) }

    // v2.1.0 BATTERY & THERMAL FIX: run live TCP quality probing ONLY while
    // TrafficScreen is actually visible (or Trade Mode is explicitly enabled).
    androidx.compose.runtime.DisposableEffect(Unit) {
        LiveQualityMonitor.acquire()
        onDispose { LiveQualityMonitor.release() }
    }

    val active = EngineRef.active()

    // v139 (user report): the Public IPv4 / IPv6 / Country / ISP rows stayed
    // "—" until the refresh button was pressed, which read as "not working".
    // The same probe now runs automatically once per new connection — the
    // identical pipeline as the manual refresh, with the same honest nulls.
    var probedFor by remember { mutableStateOf<String?>(null) }
    suspend fun probeExitIp() {
        if (active == null) return
        // v140 CRASH FIX (user report: "opening the Traffic tab crashed"): the
        // probes are runBlocking-based — calling them from the main dispatcher
        // (this composable's LaunchedEffect / rememberCoroutineScope) froze the
        // UI thread for the whole network round-trip and the system killed the
        // app as an ANR. The whole probe now runs on Dispatchers.IO; Compose
        // snapshot state writes are thread-safe.
        withContext(Dispatchers.IO) {
            val engine = active ?: return@withContext
            val probeKey = "${engine.engine}|${engine.configName}"
            probedFor = probeKey
            // a new probe means the previous session's answers are no longer
            // evidence — clear them so the card never shows stale data as current
            ipInfo = null
            measuring = true; probeError = null
            try {
                val v4 = io.otared.vpn.traffic.TrafficAnalyzer.fetchPublicIpv4()
                val info = v4?.let { io.otared.vpn.traffic.TrafficAnalyzer.fetchIpInfo(it) }
                ipInfo = IpRowState(v4, null, info?.isp, info?.country)
                // IPv6 leak evidence: does an external v6 path exist beyond the VPN?
                val v6 = io.otared.vpn.traffic.TrafficAnalyzer.fetchPublicIpv6()
                ipInfo = ipInfo?.copy(ipv6 = v6, v6Verdict = LeakVerdictLogic.fromIpv6(engine, v6))
                BaselineStore.recordVpnIp(context, v4, v6)
            } catch (e: Exception) {
                ImportDiagnostics.error("PROBE", "TRAFFIC", engine.protocol, e)
                probeError = e.message
            }
            measuring = false
        }
    }
    LaunchedEffect(active?.engine, active?.configName, active?.connected) {
        val engine = active ?: return@LaunchedEffect
        if (!engine.connected) return@LaunchedEffect
        val probeKey = "${engine.engine}|${engine.configName}"
        if (probedFor != probeKey && !measuring) probeExitIp()
    }

    // live per-second speed sampler ONLY while actively connected AND screen visible (zero idle wakeups)
    val samplerLifecycleOwner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    LaunchedEffect(active?.engine, active?.configName, active?.connected, samplerLifecycleOwner) {
        speedSamples.clear()
        if (active?.connected != true) return@LaunchedEffect
        samplerLifecycleOwner.lifecycle.repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.STARTED) {
            lastRx = EngineRef.currentRx(); lastTx = EngineRef.currentTx(); lastTick = SessionClock.now()
            while (true) {
                delay(1000)
                val rx = EngineRef.currentRx()
                val tx = EngineRef.currentTx()
                val now = SessionClock.now()
                val dt = (now - lastTick).coerceAtLeast(1)
                if (lastTick > 0) {
                    val dl = (rx - lastRx).coerceAtLeast(0) * 1000.0 / dt
                    val ul = (tx - lastTx).coerceAtLeast(0) * 1000.0 / dt
                    if (speedSamples.size >= 60) speedSamples.removeAt(0)
                    speedSamples.add(dl to ul)
                }
                lastRx = rx; lastTx = tx; lastTick = now
            }
        }
    }

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp).verticalScroll(rememberScrollState())) {
        Spacer(Modifier.height(14.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.traffic_title), style = OtaredTypography.display, color = MaterialTheme.colorScheme.onBackground)
                Text(stringResource(R.string.traffic_subtitle), style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            StatusChip(
                if (active != null) EngineRef.phaseLabel(context) else stringResource(R.string.status_stopped),
                if (active?.connected == true) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(10.dp))

        // Live quality: real TCP-connect samples from LiveQualityMonitor.
        // Missing measurement = "—", never a made-up value.
        SectionCard(title = stringResource(R.string.live_quality_title)) {
            Row(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
                QualityCell(stringResource(R.string.live_ping), liveQuality.pingMs?.let { "%.0f ms".format(it) })
                QualityCell(stringResource(R.string.live_jitter), liveQuality.jitterMs?.let { "%.0f ms".format(it) })
                QualityCell(stringResource(R.string.live_loss), liveQuality.lossPct?.let { "%.1f %%".format(it) })
                QualityCell(
                    stringResource(R.string.tm_wg_handshake),
                    if (active?.engine == "WIREGUARD") {
                        WireGuardEngine.stats.value.lastHandshakeAt.takeIf { it > 0 }
                            ?.let { "${(System.currentTimeMillis() - it) / 1000} s" }
                            ?: stringResource(R.string.tm_wg_handshake_never)
                    } else null,
                )
            }
        }
        Spacer(Modifier.height(12.dp))

        if (active == null || !active.connected) {
            // informative disconnected state — no fake statistics
            SectionCard {
                EmptyState(stringResource(R.string.traffic_disconnected))
                Text(
                    stringResource(R.string.traffic_disconnected_hint),
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(12.dp))
        } else {
            VpnIpCard(active, ipInfo, onRefresh = { scope.launch { probeExitIp() } }, measuring = measuring)
            Spacer(Modifier.height(10.dp))
            LeakCard(active, ipInfo, dnsState, onRunDns = {
                scope.launch {
                    withContext(Dispatchers.IO) {
                        measuring = true; probeError = null
                        val probe = io.otared.vpn.traffic.TrafficAnalyzer.dnsLeakProbe(context)
                        val configured = EngineRef.dnsServers(active)
                        dnsState = DnsRowState(probe, configured)
                        measuring = false
                    }
                }
            })
            Spacer(Modifier.height(10.dp))
        }

        QualityCard(quality, measuringQuality, onRun = {
            scope.launch {
                withContext(Dispatchers.IO) {
                    measuringQuality = true; probeError = null
                    val lat = io.otared.vpn.traffic.TrafficAnalyzer.latencyProbe()
                    val dl = io.otared.vpn.traffic.TrafficAnalyzer.downloadSpeedProbe()
                    val ul = io.otared.vpn.traffic.TrafficAnalyzer.uploadSpeedProbe()
                    quality = io.otared.vpn.traffic.TrafficAnalyzer.QualityResult(lat, dl, ul)
                    measuringQuality = false
                }
            }
        })
        Spacer(Modifier.height(10.dp))

        ConsumptionCard(active, wgStats, ovpnStats, history)
        Spacer(Modifier.height(10.dp))

        if (speedSamples.isNotEmpty()) {
            SectionCard(title = stringResource(R.string.traffic_live_graph)) {
                LiveGraph(speedSamples)
                Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                    Text(
                        stringResource(R.string.graph_legend_down, formatBytes(speedSamples.last().first.toLong()) + "/s"),
                        style = OtaredTypography.label, color = MaterialTheme.colorScheme.secondary,
                    )
                    Text(
                        stringResource(R.string.graph_legend_up, formatBytes(speedSamples.last().second.toLong()) + "/s"),
                        style = OtaredTypography.label, color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
        }

        probeError?.let {
            Text(it, style = OtaredTypography.label, color = MaterialTheme.colorScheme.error)
            Spacer(Modifier.height(6.dp))
        }
        Text(
            stringResource(R.string.traffic_disclaimer),
            style = OtaredTypography.label,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(14.dp))
    }
}

// ---------- rows / verdicts ----------

enum class LeakVerdict { PROTECTED, POTENTIAL, LEAK_DETECTED, UNVERIFIED }

@Composable
private fun verdictLabel(v: LeakVerdict): String = stringResource(
    when (v) {
        LeakVerdict.PROTECTED -> R.string.leak_protected
        LeakVerdict.POTENTIAL -> R.string.leak_potential
        LeakVerdict.LEAK_DETECTED -> R.string.leak_detected
        LeakVerdict.UNVERIFIED -> R.string.leak_unverified
    },
)

@Composable
private fun verdictColor(v: LeakVerdict): Color = when (v) {
    LeakVerdict.PROTECTED -> MaterialTheme.colorScheme.secondary
    LeakVerdict.POTENTIAL -> MaterialTheme.colorScheme.onSurfaceVariant
    LeakVerdict.LEAK_DETECTED -> MaterialTheme.colorScheme.error
    LeakVerdict.UNVERIFIED -> MaterialTheme.colorScheme.onSurfaceVariant
}

data class IpRowState(
    val ipv4: String?,
    val ipv6: String?,
    val isp: String?,
    val country: String?,
    val v6Verdict: LeakVerdict = LeakVerdict.UNVERIFIED,
)

data class DnsRowState(
    val probe: io.otared.vpn.traffic.TrafficAnalyzer.DnsProbeResult,
    val configured: List<String>,
) {
    val verdict: LeakVerdict
        get() {
            if (!probe.viaSystem || probe.resolverInfo.isEmpty()) return LeakVerdict.UNVERIFIED
            val resolvers = probe.resolverInfo.flatMap { txt -> txt.split(' ', ',', '|').map { it.trim() } }
                .filter { Regex("\\d{1,3}(\\.\\d{1,3}){3}").matches(it) || it.contains(":") }
            if (resolvers.isEmpty()) return LeakVerdict.UNVERIFIED
            // the answer must come from a resolver the VPN itself configured
            return if (resolvers.any { r -> configured.any { c -> r == c || c.endsWith(r) || r.endsWith(c) } }) LeakVerdict.PROTECTED
            else LeakVerdict.POTENTIAL
        }
}

/** Persists the pre-VPN baseline (public IPs) for the before/after leak comparison. */
object BaselineStore {
    private const val PREFS = "otared_traffic"
    fun recordVpnIp(context: Context, v4: String?, v6: String?) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("vpn_v4", v4 ?: "").putString("vpn_v6", v6 ?: "").apply()
    }
    fun baselineVpnV4(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("vpn_v4", "")?.ifBlank { null }
    fun baselineVpnV6(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("vpn_v6", "")?.ifBlank { null }
}

object LeakVerdictLogic {
    fun fromIpv6(active: EngineRef.ActiveEngine, publicV6: String?): LeakVerdict = when {
        publicV6 == null -> LeakVerdict.PROTECTED // no reachable external v6 path
        else -> LeakVerdict.POTENTIAL // v6 reachable while tunneled — inspect address
    }
}

// ---------- cards ----------

@Composable
private fun VpnIpCard(
    active: EngineRef.ActiveEngine,
    ipInfo: IpRowState?,
    measuring: Boolean,
    onRefresh: () -> Unit,
) {
    SectionCard(title = stringResource(R.string.traffic_vpn_ip)) {
        InfoRow(stringResource(R.string.traffic_protocol), active.protocol)
        InfoRow(stringResource(R.string.traffic_config), active.configName)
        InfoRow(stringResource(R.string.traffic_tunnel_ip), active.tunnelIp ?: "—")
        InfoRow(stringResource(R.string.traffic_public_v4), ipInfo?.ipv4 ?: "—")
        val v6Display = when {
            ipInfo == null || measuring -> "—"
            ipInfo.ipv6.isNullOrBlank() -> stringResource(R.string.traffic_no_ipv6)
            else -> ipInfo.ipv6
        }
        InfoRow(stringResource(R.string.traffic_public_v6), v6Display)
        InfoRow(
            stringResource(R.string.traffic_isp),
            listOfNotNull(ipInfo?.isp, ipInfo?.country).joinToString(" · ").ifBlank { "—" },
        )
        OutlinedButton(onClick = onRefresh, enabled = !measuring) {
            Text(if (measuring) stringResource(R.string.measuring) else stringResource(R.string.refresh))
        }
    }
}

@Composable
private fun LeakCard(
    active: EngineRef.ActiveEngine,
    ipInfo: IpRowState?,
    dnsState: DnsRowState?,
    onRunDns: () -> Unit,
) {
    SectionCard(title = stringResource(R.string.traffic_leaks)) {
        InfoRow(stringResource(R.string.leak_dns), dnsState?.verdict?.let { verdictLabel(it) } ?: verdictLabel(LeakVerdict.UNVERIFIED), verdictColor(dnsState?.verdict ?: LeakVerdict.UNVERIFIED))
        InfoRow(stringResource(R.string.leak_ipv6), verdictLabel(ipInfo?.v6Verdict ?: LeakVerdict.UNVERIFIED), verdictColor(ipInfo?.v6Verdict ?: LeakVerdict.UNVERIFIED))
        InfoRow(
            stringResource(R.string.leak_resolver_seen),
            dnsState?.probe?.resolverInfo?.joinToString(" · ")?.takeIf { it.isNotBlank() } ?: "—",
        )
        dnsState?.probe?.let { probe ->
            Text(
                if (probe.viaSystem) stringResource(R.string.dns_probe_system) else stringResource(R.string.dns_probe_fallback),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        OutlinedButton(onClick = onRunDns) { Text(stringResource(R.string.leak_run_dns_test)) }
    }
}

@Composable
private fun QualityCard(
    quality: io.otared.vpn.traffic.TrafficAnalyzer.QualityResult?,
    measuring: Boolean,
    onRun: () -> Unit,
) {
    SectionCard(title = stringResource(R.string.traffic_quality)) {
        if (quality == null) {
            EmptyState(stringResource(R.string.quality_not_measured))
        } else {
            val s = quality.summary
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatCol(stringResource(R.string.quality_ping), if (s.successful > 0) "%.0f ms".format(s.avgMs) else "—")
                StatCol(stringResource(R.string.quality_jitter), "%.1f ms".format(s.jitterMs))
                StatCol(stringResource(R.string.quality_loss), "%.0f%%".format(s.lossPercent))
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatCol(
                    stringResource(R.string.quality_download),
                    quality.downloadMbps?.let { "%.1f Mbps".format(it) } ?: stringResource(R.string.unverified_short),
                )
                StatCol(
                    stringResource(R.string.quality_upload),
                    quality.uploadMbps?.let { "%.1f Mbps".format(it) } ?: stringResource(R.string.unverified_short),
                )
                StatCol(stringResource(R.string.quality_samples), "${s.successful}/${s.samples}")
            }
            Text(
                stringResource(R.string.quality_uncertainty, "%.0f".format(s.minMs), "%.0f".format(s.maxMs)),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Button(onClick = onRun, enabled = !measuring) {
            Text(if (measuring) stringResource(R.string.measuring) else stringResource(R.string.quality_run))
        }
    }
}

@Composable
private fun ConsumptionCard(
    active: EngineRef.ActiveEngine?,
    wgStats: WireGuardEngine.WgStats,
    ovpnStats: OpenVpnEngine.OvpnStats,
    history: List<io.otared.vpn.data.HistoryEvent>,
) {
    val sessionRx = when (active?.engine) {
        "WIREGUARD" -> wgStats.rxBytes
        "OPENVPN" -> ovpnStats.rxBytes
        "SINGBOX" -> io.otared.vpn.engine.BoxCommandClient.shared().traffic.value.downlinkTotal
        else -> 0L
    }
    val sessionTx = when (active?.engine) {
        "WIREGUARD" -> wgStats.txBytes
        "OPENVPN" -> ovpnStats.txBytes
        "SINGBOX" -> io.otared.vpn.engine.BoxCommandClient.shared().traffic.value.uplinkTotal
        else -> 0L
    }
    val connectedAt = when (active?.engine) {
        "WIREGUARD" -> wgStats.connectedAt
        "OPENVPN" -> ovpnStats.connectedAt
        "SINGBOX" -> EngineController.connectedAt
        else -> 0L
    }
    val totals = remember(history) { io.otared.vpn.traffic.TrafficAnalyzer.usageTotals(history) }
    SectionCard(title = stringResource(R.string.traffic_consumption)) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatCol(stringResource(R.string.total_download), formatBytes(sessionRx))
            StatCol(stringResource(R.string.total_upload), formatBytes(sessionTx))
            TrafficDurationStat(connected = active?.connected == true, connectedAt = connectedAt)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatCol(stringResource(R.string.daily_traffic), formatBytes(totals.today))
            StatCol(stringResource(R.string.monthly_traffic), formatBytes(totals.month))
            StatCol(stringResource(R.string.total_all_traffic), formatBytes(totals.allTime))
        }
    }
}

@Composable
private fun RowScope.TrafficDurationStat(connected: Boolean, connectedAt: Long) {
    var nowTick by remember { mutableStateOf(SessionClock.now()) }
    LaunchedEffect(connected, connectedAt) {
        if (!connected || connectedAt <= 0L) return@LaunchedEffect
        while (true) {
            nowTick = SessionClock.now()
            delay(1000)
        }
    }
    val duration = if (connected && connectedAt > 0L) (nowTick - connectedAt).coerceAtLeast(0) else 0L
    StatCol(stringResource(R.string.session_duration), formatDuration(duration))
}

@Composable
private fun InfoRow(label: String, value: String, valueColor: Color = MaterialTheme.colorScheme.onSurface) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
        Text(value, style = OtaredTypography.label, color = valueColor, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f), textAlign = androidx.compose.ui.text.style.TextAlign.End)
    }
}

@Composable
private fun RowScope.StatCol(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.weight(1f)) {
        Text(value, style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurface, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(label, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** Real-time DL/UL graph from the last 60 one-second samples. */
@Composable
private fun LiveGraph(samples: List<Pair<Double, Double>>) {
    val dlColor = MaterialTheme.colorScheme.secondary
    val ulColor = MaterialTheme.colorScheme.primary
    val pathBuf = remember { Path() }
    val strokeStyle = remember { Stroke(width = 2.5f) }
    Box(
        Modifier
            .fillMaxWidth()
            .height(110.dp)
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f), RoundedCornerShape(14.dp)),
    ) {
        Canvas(Modifier.fillMaxSize().padding(8.dp)) {
            if (samples.size < 2) return@Canvas
            val maxVal = samples.maxOf { maxOf(it.first, it.second) }.coerceAtLeast(1.0)
            fun drawSeries(selector: (Pair<Double, Double>) -> Double, color: Color) {
                pathBuf.reset()
                samples.forEachIndexed { i, s ->
                    val x = i * size.width / (samples.size - 1)
                    val y = size.height - (selector(s) / maxVal * size.height).toFloat()
                    if (i == 0) pathBuf.moveTo(x, y) else pathBuf.lineTo(x, y)
                }
                drawPath(pathBuf, color, style = strokeStyle)
            }
            drawSeries({ it.first }, dlColor)
            drawSeries({ it.second }, ulColor)
        }
    }
}

@Composable
private fun QualityCell(label: String, value: String?) {
    Column {
        Text(label, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            value ?: stringResource(R.string.live_unavailable),
            style = OtaredTypography.title,
            color = if (value == null) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
        )
    }
}
