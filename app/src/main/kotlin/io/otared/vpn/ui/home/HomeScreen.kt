package io.otared.vpn.ui.home

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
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
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.otared.vpn.R
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.BoxCommandClient
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.ui.BreathingBox
import io.otared.vpn.ui.OtaredColors
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.OtaredWordmark
import io.otared.vpn.ui.StatusChip
import io.otared.vpn.ui.servers.ServersScreen
import kotlinx.coroutines.delay
import kotlin.math.sin
import java.util.Locale

/**
 * Home tab. Level 1: the connection hero (brand wordmark, real toggle button,
 * live engine stats). Level 2: server management. Level 3: settings.
 */
@Composable
fun HomeScreen(onConnectToggle: () -> Unit, onLanguageChange: ((String) -> Unit)? = null) {
    var showServers by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var showSupport by remember { mutableStateOf(false) }
    var showTradeMode by remember { mutableStateOf(false) }
    var showEngineManagement by remember { mutableStateOf(false) }

    androidx.activity.compose.BackHandler(
        enabled = showSettings && !showSupport && !showTradeMode && !showEngineManagement && !showServers,
    ) { showSettings = false }

    Box(Modifier.fillMaxSize()) {
        if (showSettings) {
            io.otared.vpn.ui.settings.SettingsScreen(
                onClose = { showSettings = false },
                onOpenTradeMode = { showTradeMode = true },
                onOpenSupport = { showSupport = true },
                onOpenEngineManagement = { showEngineManagement = true },
            )
        }
        if (showServers) {
            ServersScreen(onClose = { showServers = false })
        }
        if (showSupport) {
            Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
                io.otared.vpn.support.SupportScreen(
                    // Close = the old behavior: leave Support AND Settings (hero).
                    onClose = { showSupport = false; showSettings = false },
                    // Back = one level up: Settings, preserved underneath.
                    onBack = { showSupport = false },
                )
            }
        }
        if (showTradeMode) {
            Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
                io.otared.vpn.ui.settings.TradeModeScreen(
                    // Close = the old behavior: leave Trade Mode AND Settings (hero).
                    onClose = { showTradeMode = false; showSettings = false },
                    // Back = one level up: Settings, preserved underneath.
                    onBack = { showTradeMode = false },
                )
            }
        }
        if (showEngineManagement) {
            Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
                io.otared.vpn.ui.settings.EngineManagementScreen(
                    onDone = { showEngineManagement = false },
                )
            }
        }
        if (!showSettings && !showServers && !showSupport && !showTradeMode && !showEngineManagement) {
            ConnectionHero(
                onOpenServers = { showServers = true },
                onOpenSettings = { showSettings = true },
                onOpenEngines = { showEngineManagement = true },
                onConnectToggle = onConnectToggle,
            )
        }
    }
}

@Composable
private fun ConnectionHero(
    onOpenServers: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenEngines: () -> Unit = {},
    onConnectToggle: () -> Unit,
) {
    val status by EngineController.uiStatus.collectAsState()
    val killSwitchActive by EngineController.killSwitchActive.collectAsState()
    val lastFailAlert by EngineController.lastFailAlert.collectAsState()
    val store by ProfileRepository.store.collectAsState()
    val selected = remember(store.selectedProfileId, store.profiles) {
        store.selectedProfileId?.let { id -> store.profiles.firstOrNull { it.id == id } }
    }
    val scope = rememberCoroutineScope()

    val connected = status == ServiceStatus.STARTED
    val connecting = status == ServiceStatus.STARTING || status == ServiceStatus.RECONNECTING || status == ServiceStatus.VERIFYING
    val stopping = status == ServiceStatus.STOPPING
    val busy = connecting || stopping

    var dismissedError by remember(lastFailAlert) { mutableStateOf(false) }
    var measuredPingMs by remember(selected?.id) { mutableStateOf<Int?>(selected?.lastLatencyMs) }
    var pinging by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.SpaceBetween,
    ) {
        // header: brand center, settings top-right
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
            Box(Modifier.fillMaxWidth().padding(top = 22.dp)) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.align(Alignment.TopCenter),
                ) {
                    OtaredWordmark()
                    Spacer(Modifier.height(10.dp))
                    StatusText(status, hasError = lastFailAlert != null && !dismissedError && status == ServiceStatus.STOPPED)
                }
                Box(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .clickable(onClick = onOpenSettings)
                        .padding(6.dp),
                ) {
                    Text(
                        stringResource(R.string.settings_title),
                        style = OtaredTypography.label,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            // Active engine & real TCP ping quick row
            Spacer(Modifier.height(10.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surface,
                    modifier = Modifier.clickable(onClick = onOpenEngines),
                ) {
                    Text(
                        "${stringResource(R.string.home_engine_label)}: ${io.otared.vpn.engine.UiStatusMapper.coreEngineDisplayName(SettingsRepository.coreEngine)}",
                        style = OtaredTypography.label,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    )
                }
                if (selected != null) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surface,
                        modifier = Modifier.clickable(enabled = !pinging) {
                            pinging = true
                            scope.launch {
                                val ms: Int? = withContext(Dispatchers.IO) {
                                    runCatching {
                                        val res = io.otared.core.net.TcpServerProber().probe(
                                            selected.serverConfig,
                                            attempts = 1,
                                            timeoutMs = 3_000,
                                        )
                                        if (res.isReachable) res.avgMs.toInt().coerceAtLeast(1) else null
                                    }.getOrNull()
                                }
                                measuredPingMs = ms
                                pinging = false
                            }
                        },
                    ) {
                        val pingVal = measuredPingMs
                        val pingLabel = when {
                            pinging -> "${stringResource(R.string.home_ping_label)}: …"
                            pingVal != null && pingVal > 0 -> "${stringResource(R.string.home_ping_label)}: ${pingVal}ms"
                            else -> stringResource(R.string.home_ping_tap)
                        }
                        Text(
                            pingLabel,
                            style = OtaredTypography.label,
                            color = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        )
                    }
                }
            }
            // Clear, actionable error card (e.g. plaintext refusal or core failure)
            val errMsg = lastFailAlert?.second?.takeIf { it.isNotBlank() }
            if (!dismissedError && errMsg != null && !connected && !busy) {
                Spacer(Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.25f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(Modifier.padding(12.dp)) {
                        Text(
                            errMsg,
                            style = OtaredTypography.label,
                            color = MaterialTheme.colorScheme.error,
                        )
                        Row(
                            horizontalArrangement = Arrangement.End,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            TextButton(onClick = { dismissedError = true }) {
                                Text(stringResource(R.string.home_dismiss))
                            }
                            TextButton(onClick = onOpenEngines) {
                                Text(stringResource(R.string.home_error_open_engines))
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        // hero button
        Box(contentAlignment = Alignment.Center) {
            val idleRing = MaterialTheme.colorScheme.onSurfaceVariant
            val activeRing = MaterialTheme.colorScheme.secondary
            if (!connected && !busy) {
                BreathingBox { StaticRing(color = idleRing) }
            } else if (connecting) {
                ConnectingArcRing(color = activeRing)
            } else {
                StaticRing(color = if (connected) activeRing else idleRing)
            }
            ConnectButton(connected = connected, connecting = connecting, busy = busy, onClick = onConnectToggle)
        }

        Spacer(Modifier.height(16.dp))

        // bottom: server card + live stats (isolated traffic collector prevents 1Hz ConnectionHero recomposition)
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
            HomeTrafficStatsRow(connected = connected)
            Spacer(Modifier.height(14.dp))
            ServerCard(
                name = selected?.displayName,
                protocol = selected?.serverConfig?.type?.displayName,
                host = selected?.let { "${it.serverConfig.server}:${it.serverConfig.port}" },
                onClick = onOpenServers,
            )
            Spacer(Modifier.height(18.dp))
        }
    }
}

/**
 * Leaf composable for live traffic counters (v2.1.1 120Hz frame-pacing fix):
 * isolates BoxCommandClient.traffic collection so ConnectionHero, ConnectButton,
 * Canvas, and ServerCard NEVER recompose on every traffic stats push.
 */
@Composable
private fun HomeTrafficStatsRow(connected: Boolean) {
    val traffic by BoxCommandClient.shared().traffic.collectAsState()
    if (connected) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatCard(label = stringResource(R.string.download_speed), value = formatSpeed(traffic.downlinkBps))
            StatCard(label = stringResource(R.string.upload_speed), value = formatSpeed(traffic.uplinkBps))
            SessionDurationStat(connected = true)
        }
    } else {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatCard(label = stringResource(R.string.total_download), value = formatBytes(traffic.downlinkTotal))
            StatCard(label = stringResource(R.string.total_upload), value = formatBytes(traffic.uplinkTotal))
        }
    }
}

/**
 * Leaf composable for 1Hz session duration ticker (v2.1.0 UI-lag fix):
 * isolates the per-second state read so ConnectButton, Canvas, ServerCard,
 * and ConnectionHero never recompose every second while connected.
 */
@Composable
private fun SessionDurationStat(connected: Boolean) {
    var nowTick by remember { mutableStateOf(io.otared.core.util.SessionClock.now()) }
    LaunchedEffect(connected) {
        while (connected) {
            nowTick = io.otared.core.util.SessionClock.now()
            delay(1000)
        }
    }
    StatCard(
        label = stringResource(R.string.session_duration),
        value = formatDuration((nowTick - EngineController.uiConnectedAt()).coerceAtLeast(0)),
    )
}

@Composable
private fun StatusText(status: ServiceStatus, hasError: Boolean = false) {
    val killSwitchActive by EngineController.killSwitchActive.collectAsState()
    val text = when {
        killSwitchActive -> stringResource(R.string.tm_kill_switch_active)
        hasError -> stringResource(R.string.status_error)
        status == ServiceStatus.STARTED -> stringResource(R.string.status_started)
        status == ServiceStatus.STARTING -> stringResource(R.string.status_connecting)
        status == ServiceStatus.VERIFYING -> stringResource(R.string.status_verifying)
        status == ServiceStatus.RECONNECTING -> stringResource(R.string.status_reconnecting)
        status == ServiceStatus.STOPPING -> stringResource(R.string.status_stopping)
        else -> stringResource(R.string.status_stopped)
    }
    val color = when {
        killSwitchActive || hasError -> MaterialTheme.colorScheme.error
        status == ServiceStatus.STARTED -> MaterialTheme.colorScheme.secondary
        status == ServiceStatus.RECONNECTING -> MaterialTheme.colorScheme.secondary.copy(alpha = 0.7f)
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    StatusChip(text, color)
}

/**
 * Pure state → liquid-level mapper (unit-tested in LiquidFillStateTest).
 * The fill target ALWAYS derives from the real aggregate engine status —
 * animation completion can never drive connection state (master prompt §6).
 * STARTED (engine-confirmed, post-verification) is the only status that
 * produces the final full level; VERIFYING/STARTING/RECONNECTING stay mid.
 */
fun liquidTargetLevel(status: ServiceStatus): Float = when (status) {
    ServiceStatus.STARTED -> 1f
    ServiceStatus.STARTING, ServiceStatus.VERIFYING, ServiceStatus.RECONNECTING -> 0.55f
    // STOPPED and STOPPING — descend during disconnect, cleared afterwards;
    // a failure path always lands on STOPPED (EngineController.onServiceFailed).
    else -> 0f
}

/** Dark ink that stays readable on the brand gold in both light/dark themes. */
private val LiquidInk = Color(0xFF17130B)

/** The large circular toggle: one control for connect AND disconnect. */
@Composable
fun ConnectButton(connected: Boolean, connecting: Boolean, busy: Boolean, onClick: () -> Unit) {
    // v123: moderately reduced (196dp → 168dp) per the home redesign brief.
    val size = 168.dp
    val interaction = remember { MutableInteractionSource() }
    val ctx = LocalContext.current
    val animationsOn = SettingsRepository.effectiveAnimationsEnabled(ctx)
    val scale = if (animationsOn) {
        animateFloatAsState(if (connected) 0.985f else 1f, label = "heroScale").value
    } else {
        1f
    }
    val face = MaterialTheme.colorScheme.primary
    val iconTint = MaterialTheme.colorScheme.onPrimary
    val gold = MaterialTheme.colorScheme.secondary

    val status by EngineController.uiStatus.collectAsState()
    val level = remember { Animatable(liquidTargetLevel(status)) }
    LaunchedEffect(status, animationsOn) {
        val target = liquidTargetLevel(status)
        if (!animationsOn) {
            // Disable All Animations / OS Reduce Motion: instant zero-frame snap
            level.snapTo(target)
        } else {
            val spec: androidx.compose.animation.core.AnimationSpec<Float> = when {
                target > level.value && target < 1f -> tween(1200, easing = FastOutSlowInEasing)
                target > level.value -> tween(550, easing = FastOutSlowInEasing)
                else -> tween(400, easing = FastOutSlowInEasing)
            }
            level.animateTo(target, spec)
        }
    }
    // Wave shimmer is decorative: only while a transition is in progress AND
    // the animation preference is on. Otherwise the surface stays flat. The
    // phase loop runs in a keyed LaunchedEffect (auto-cancelled when the
    // button is no longer busy) and is read at DRAW time — no recomposition.
    val liquidPhase = remember { Animatable(0f) }
    LaunchedEffect(busy, animationsOn) {
        if (busy && animationsOn) {
            while (true) {
                liquidPhase.snapTo(0f)
                liquidPhase.animateTo((2.0 * Math.PI).toFloat(), tween(1900, easing = LinearEasing))
            }
        } else {
            liquidPhase.snapTo(0f)
        }
    }
    // Label color flips to ink once the gold level covers the text zone
    // (level > 0.55) and back when it drains — driven by the same state.
    val textColor by animateColorAsState(
        if (level.value > 0.55f) LiquidInk else iconTint, label = "heroText")

    Box(
        modifier = Modifier
            .size(size)
            // v124 CANCEL-DURING-CONNECTING: the button is ALWAYS tappable —
            // a tap during Connecting cancels the pending attempt (routed by
            // the coordinator), during Stopping it is an idempotent no-op
            // (the service refuses a second stop). Disabling it during busy
            // trapped the user behind a pending connect with no way out.
            .clickable(interactionSource = interaction, indication = null, enabled = true, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        // colors & reusable draw objects must be hoisted OUTSIDE the draw lambda (zero per-frame Path allocations at 120Hz)
        val accentRing = MaterialTheme.colorScheme.secondary
        val idleRing = MaterialTheme.colorScheme.onSurfaceVariant
        val clipPathBuf = remember { Path() }
        val bodyPathBuf = remember { Path() }
        val hiPathBuf = remember { Path() }
        val radialColors = remember { listOf(Color.White.copy(alpha = 0.06f), Color.Transparent) }
        val goldGradColors = remember(gold) { listOf(gold.copy(alpha = 0.88f), gold) }
        Canvas(modifier = Modifier.size(size)) {
            val d = size.toPx() * scale
            val center = Offset(this.size.width / 2, this.size.height / 2)
            val r = d / 2
            val faceR = r * 0.92f
            drawCircle(
                brush = Brush.radialGradient(
                    colors = radialColors,
                    center = center.copy(y = center.y - r * 0.3f),
                    radius = r,
                ),
                radius = r, center = center,
            )
            drawCircle(color = face, radius = faceR, center = center)
            // ---- gold liquid fill, clipped to the face circle ----
            if (level.value > 0.005f) {
                clipPathBuf.reset()
                clipPathBuf.addOval(Rect(center.x - faceR, center.y - faceR, center.x + faceR, center.y + faceR))
                val top = center.y + faceR - level.value * 2f * faceR
                val amp = if (animationsOn && busy) 2.6.dp.toPx() else 0f
                clipPath(clipPathBuf) {
                    // main body wave (reused Path — zero GC churn at 120Hz)
                    bodyPathBuf.reset()
                    val steps = 24
                    val left = center.x - faceR
                    bodyPathBuf.moveTo(left, top)
                    for (i in 1..steps) {
                        val x = left + (2f * faceR) * i / steps
                        bodyPathBuf.lineTo(x, top + amp * sin(x / faceR * 3f + liquidPhase.value * 2f))
                    }
                    bodyPathBuf.lineTo(center.x + faceR, center.y + faceR)
                    bodyPathBuf.lineTo(left, center.y + faceR)
                    bodyPathBuf.close()
                    drawPath(
                        bodyPathBuf,
                        brush = Brush.verticalGradient(
                            goldGradColors,
                            startY = top, endY = center.y + faceR,
                        ),
                    )
                    // subtle counter-phase highlight for the liquid feel
                    if (amp > 0f) {
                        hiPathBuf.reset()
                        hiPathBuf.moveTo(left, top)
                        for (i in 1..steps) {
                            val x = left + (2f * faceR) * i / steps
                            hiPathBuf.lineTo(x, top + amp * 1.3f * sin(x / faceR * 3f + liquidPhase.value * 2f + 1.5f))
                        }
                        hiPathBuf.lineTo(center.x + faceR, center.y + faceR)
                        hiPathBuf.lineTo(left, center.y + faceR)
                        hiPathBuf.close()
                        drawPath(hiPathBuf, color = Color.White.copy(alpha = 0.14f))
                    }
                }
            }
            drawCircle(
                color = if (level.value > 0.98f) accentRing.copy(alpha = 0.85f) else idleRing.copy(alpha = 0.5f),
                radius = r * 0.72f, center = center, style = Stroke(width = 1.6.dp.toPx()),
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                when {
                    busy -> stringResource(if (connecting) R.string.status_connecting else R.string.status_stopping)
                    connected -> stringResource(R.string.disconnect)
                    else -> stringResource(R.string.connect)
                },
                style = OtaredTypography.title.copy(letterSpacing = 2.sp),
                color = textColor,
            )
            Spacer(Modifier.height(4.dp))
            // v124: honest sub-label — while CONNECTING the tap cancels the
            // pending attempt; while STOPPING there is nothing left to press.
            val hint = when {
                connecting -> stringResource(R.string.tap_to_disconnect)
                busy -> ""
                connected -> stringResource(R.string.tap_to_disconnect)
                else -> stringResource(R.string.tap_to_connect)
            }
            Text(
                hint,
                style = OtaredTypography.label,
                color = textColor.copy(alpha = 0.7f),
                textAlign = TextAlign.Center,
            )
        }
    }
}

/** Static hairline ring behind the hero button (the rotating halo is gone). */
@Composable
private fun StaticRing(color: Color) {
    Canvas(modifier = Modifier.size(200.dp)) {
        val center = Offset(size.width / 2, size.height / 2)
        val radius = size.width / 2 - 7.dp.toPx()
        drawCircle(
            color = color.copy(alpha = 0.25f),
            radius = radius, center = center, style = Stroke(width = 1.4.dp.toPx()),
        )
    }
}

/**
 * Smooth circular progress arc shown around the Connect button strictly while a
 * connection attempt is actively running (stops immediately on success/failure/timeout).
 * Respects Disable All Animations / OS Reduce Motion and allocates zero objects per frame.
 */
@Composable
private fun ConnectingArcRing(color: Color) {
    val ctx = LocalContext.current
    val animationsOn = SettingsRepository.effectiveAnimationsEnabled(ctx)
    val sweepAngle = remember { Animatable(0f) }
    LaunchedEffect(animationsOn) {
        if (animationsOn) {
            while (true) {
                sweepAngle.snapTo(0f)
                sweepAngle.animateTo(360f, tween(1150, easing = LinearEasing))
            }
        } else {
            sweepAngle.snapTo(0f)
        }
    }
    Canvas(modifier = Modifier.size(200.dp)) {
        val strokePx = 3.dp.toPx()
        val inset = 7.dp.toPx()
        val arcSize = androidx.compose.ui.geometry.Size(size.width - inset * 2, size.height - inset * 2)
        val topLeft = Offset(inset, inset)
        drawCircle(
            color = color.copy(alpha = 0.18f),
            radius = size.width / 2 - inset,
            center = Offset(size.width / 2, size.height / 2),
            style = Stroke(width = 1.6.dp.toPx()),
        )
        drawArc(
            color = color,
            startAngle = sweepAngle.value - 90f,
            sweepAngle = 92f,
            useCenter = false,
            topLeft = topLeft,
            size = arcSize,
            style = Stroke(width = strokePx, cap = androidx.compose.ui.graphics.StrokeCap.Round),
        )
    }
}

@Composable
private fun StatCard(label: String, value: String) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier
            .width(108.dp)
            .background(MaterialTheme.colorScheme.surface, RoundedCornerShape(18.dp))
            .padding(vertical = 12.dp),
    ) {
        Text(value, style = OtaredTypography.title, color = MaterialTheme.colorScheme.onSurface)
        Spacer(Modifier.height(2.dp))
        Text(label, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
    }
}

@Composable
private fun ServerCard(name: String?, protocol: String?, host: String?, onClick: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface, RoundedCornerShape(20.dp))
            .clickable(onClick = onClick)
            .padding(16.dp)
            .animateContentSize(),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    name ?: stringResource(R.string.no_server_selected),
                    style = OtaredTypography.title,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    listOfNotNull(protocol, host).joinToString(" · ").ifBlank { stringResource(R.string.servers_empty) },
                    style = OtaredTypography.label,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                stringResource(R.string.manage_servers),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.secondary,
            )
        }
    }
}

fun formatDuration(ms: Long): String {
    val totalSec = ms / 1000
    val h = totalSec / 3600
    val m = (totalSec % 3600) / 60
    val s = totalSec % 60
    return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
}

fun formatSpeed(bytesPerSecond: Long): String {
    val bps = bytesPerSecond.coerceAtLeast(0)
    if (bps < 1024) return "$bps B/s"
    val kbps = bps / 1024.0
    if (kbps < 1024) return String.format(Locale.US, "%.1f KB/s", kbps)
    val mbps = kbps / 1024.0
    return String.format(Locale.US, "%.2f MB/s", mbps)
}

fun formatBytes(bytes: Long): String {
    val b = bytes.coerceAtLeast(0)
    if (b < 1024) return "$b B"
    val kb = b / 1024.0
    if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format(Locale.US, "%.2f MB", mb)
    return String.format(Locale.US, "%.2f GB", mb / 1024.0)
}
