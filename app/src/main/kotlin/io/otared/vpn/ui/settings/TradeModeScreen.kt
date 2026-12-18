package io.otared.vpn.ui.settings

import androidx.compose.animation.Crossfade
import androidx.activity.compose.BackHandler
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.otared.vpn.R
import io.otared.vpn.data.TradeModeRepository
import io.otared.vpn.engine.EngineController
import io.otared.vpn.engine.ServiceStatus
import io.otared.vpn.ui.OtaredTypography
import io.otared.vpn.ui.SectionCard

private val TmGreen = Color(0xFF22C55E)
private val TmAmber = Color(0xFFF59E0B)
private val TmGray = Color(0xFF94A3B8)

/**
 * Trade Mode screen. v2.9.22-trade: every switch reads its value DIRECTLY
 * from TradeModeRepository (recomposed through a tick counter) so the UI
 * always shows the REAL persisted state — including when the protection-mode
 * policy tightens a switch in the background. Each switch is REAL:
 *  - live engine switches (monitors, failover, kill switch, recorder …) act
 *    immediately through TradeModeEngine/TradingMonitors/TradeIntel;
 *  - the three config-level switches (MTU optimizer, DNS guard, IPv6
 *    protection) change the tunnel config built on the NEXT connect
 *    (MTU cap applies on the WireGuard engine paths).
 * The status chip turns GREEN only when Trade Mode is enabled AND the tunnel
 * is actually connected (service-verified egress) — never simulated.
 *
 * v2.9.23 (73): fully localized — the entire screen was hard-coded English
 * and ignored the in-app language setting; every label is a string resource
 * now (English default, Persian when selected).
 */
@Composable
fun TradeModeScreen(onClose: () -> Unit, onBack: (() -> Unit)? = null) {
    // code154 item 6: step-by-step Back from Settings subpages — same contract
    // as SupportScreen: Back returns one level, Close keeps its old behavior,
    // and the hardware back key follows the page path.
    BackHandler(enabled = onBack != null) { onBack?.invoke() }
    val context = androidx.compose.ui.platform.LocalContext.current
    // v2.9.22-trade: single refresh tick — every mutator bumps it and every
    // switch reads TradeModeRepository directly, so the UI can never show a
    // stale value (the old per-field remember{} mirrors missed background
    // changes made by the protection-mode policy).
    var tick by remember { mutableIntStateOf(0) }
    var brokerEndpoint by remember { mutableStateOf(TradeModeRepository.brokerEndpoint) }
    var quotaMb by remember { mutableStateOf(TradeModeRepository.sessionQuotaMb.takeIf { it > 0 }?.toString() ?: "") }
    var approvedIp by remember { mutableStateOf(TradeModeRepository.approvedExitIp) }
    var interval by remember { mutableStateOf(TradeModeRepository.healthIntervalSec) }

    val serviceStatus by EngineController.serviceStatus.collectAsState()
    val tm = TradeModeRepository

    fun toggle(name: String, value: Boolean) {
        TradeModeRepository.setFeature(context, name, value)
        tick++
    }

    // v2.9.23-ui: status as a stable enum target so Crossfade animates the
    // text change smoothly; the dot color crossfades instead of snapping.
    val statusKind = when {
        !tm.enabled -> TmStatus.OFF
        serviceStatus == ServiceStatus.STARTED -> TmStatus.ACTIVE
        serviceStatus == ServiceStatus.STARTING || serviceStatus == ServiceStatus.VERIFYING -> TmStatus.CONNECTING
        else -> TmStatus.ARMED
    }
    val statusColor = when (statusKind) {
        TmStatus.OFF -> TmGray
        TmStatus.ACTIVE -> TmGreen
        else -> TmAmber
    }
    val animationsOn = io.otared.vpn.data.SettingsRepository.effectiveAnimationsEnabled(context) &&
        !io.otared.vpn.engine.ThermalGuard.isUnderThermalPressure()
    val dotColor by animateColorAsState(
        targetValue = statusColor,
        animationSpec = if (animationsOn) tween(450, easing = FastOutSlowInEasing) else tween(0),
        label = "tmDotColor",
    )
    val dotScale by animateFloatAsState(
        targetValue = if (tm.enabled) 1f else 0.85f,
        animationSpec = if (animationsOn) spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = 380f) else tween(0),
        label = "tmDotScale",
    )
    val dotPulse = if (statusKind == TmStatus.ACTIVE && animationsOn) {
        rememberInfiniteTransition(label = "tmPulse").animateFloat(
            initialValue = 0.55f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(tween(1100, easing = FastOutSlowInEasing), RepeatMode.Reverse),
            label = "tmPulseAlpha",
        ).value
    } else 1f

    // v2.9.23-ui smoothness: the scroll state is remembered OUTSIDE the refresh
    // path and the tick is subscribed WITHOUT key(tick){}. The old key block
    // DESTROYED and recreated the whole subtree on every toggle — that was the
    // flicker and the jump-to-top. remember(tick) reads the tick so every
    // tm.* read below re-evaluates in ONE smooth recomposition while every
    // composable node stays alive; switches still always show the REAL
    // persisted state (including background policy changes).
    val scrollState = rememberScrollState()
    remember(tick) { Unit } // subscription anchor: recompose on every toggle
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(scrollState).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.tm_screen_title), style = OtaredTypography.title, modifier = Modifier.weight(1f))
            TextButton(onClick = { (onBack ?: onClose).invoke() }) { Text(stringResource(R.string.done)) }
        }

        // v2.9.22-trade: live status — GREEN only when enabled AND connected.
        SectionCard {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .graphicsLayer {
                            alpha = dotPulse
                            scaleX = dotScale
                            scaleY = dotScale
                        }
                        .background(color = dotColor, shape = CircleShape),
                )
                Crossfade(
                    targetState = statusKind,
                    animationSpec = tween(320, easing = FastOutSlowInEasing),
                    label = "tmStatusText",
                    modifier = Modifier.weight(1f).padding(start = 10.dp),
                ) { kind ->
                    Column {
                        Text(statusLabelFor(kind), style = OtaredTypography.body)
                        Text(
                            stringResource(R.string.tm_status_real_note),
                            style = OtaredTypography.label,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        SectionCard {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.tm_enable_title), style = OtaredTypography.body)
                    Text(
                        stringResource(R.string.tm_enable_subtitle),
                        style = OtaredTypography.label,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(checked = tm.enabled, onCheckedChange = { toggle("enabled", it) })
            }
        }

        SectionCard(title = stringResource(R.string.tm_section_network)) {
            OutlinedTextField(
                value = brokerEndpoint,
                onValueChange = { brokerEndpoint = it },
                label = { Text(stringResource(R.string.tm_broker_label)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(onClick = { TradeModeRepository.setBrokerEndpoint(context, brokerEndpoint) }) {
                Text(stringResource(R.string.tm_broker_save))
            }
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = quotaMb,
                onValueChange = { quotaMb = it.filter { c -> c.isDigit() } },
                label = { Text(stringResource(R.string.tm_quota_label)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(onClick = { TradeModeRepository.setSessionQuotaMb(context, quotaMb.toIntOrNull() ?: 0) }) {
                Text(stringResource(R.string.tm_quota_save))
            }
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.tm_interval_label, interval), style = OtaredTypography.body)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(15, 30, 60, 120).forEach { sec ->
                    FilterChip(
                        selected = interval == sec,
                        onClick = {
                            TradeModeRepository.setHealthIntervalSec(context, sec)
                            interval = TradeModeRepository.healthIntervalSec
                        },
                        label = { Text("$sec") },
                    )
                }
            }
        }

        SectionCard(title = stringResource(R.string.tm_section_handover)) {
            ToggleRow(stringResource(R.string.tm_switch_smart_selection), tm.smartSelection) { toggle("smartSelection", it) }
            ToggleRow(stringResource(R.string.tm_switch_handover_guard), tm.handoverGuard) { toggle("handoverGuard", it) }
            ToggleRow(stringResource(R.string.tm_switch_smart_failback), tm.smartFailback) { toggle("smartFailback", it) }
            ToggleRow(stringResource(R.string.tm_switch_failover), tm.failover) { toggle("failover", it) }
            ToggleRow(stringResource(R.string.tm_switch_smart_recovery), tm.smartRecovery) { toggle("smartRecovery", it) }
        }

        SectionCard(title = stringResource(R.string.tm_section_ip)) {
            ToggleRow(stringResource(R.string.tm_switch_ip_monitor), tm.ipMonitor) { toggle("ipMonitor", it) }
            ToggleRow(stringResource(R.string.tm_switch_ip_lock), tm.ipLock) { toggle("ipLock", it) }
            Text(stringResource(R.string.tm_ip_lock_policy_label, tm.ipLockPolicy), style = OtaredTypography.body)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("alert" to R.string.tm_policy_alert, "recover" to R.string.tm_policy_recover, "blackhole" to R.string.tm_policy_blackhole).forEach { (value, labelRes) ->
                    FilterChip(
                        selected = tm.ipLockPolicy == value,
                        onClick = { TradeModeRepository.setIpLockPolicy(context, value); tick++ },
                        label = { Text(stringResource(labelRes)) },
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = approvedIp,
                onValueChange = { approvedIp = it },
                label = { Text(stringResource(R.string.tm_approved_ip_label)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(onClick = { TradeModeRepository.setApprovedExitIp(context, approvedIp) }) {
                Text(stringResource(R.string.tm_approved_ip_save))
            }
            Spacer(Modifier.height(6.dp))
            ToggleRow(stringResource(R.string.tm_switch_ip_change_alerts), tm.ipChangeAlerts) { toggle("ipChangeAlerts", it) }
            ToggleRow(
                stringResource(R.string.tm_switch_ipv6),
                tm.ipv6Protect,
                subtitle = stringResource(R.string.tm_switch_ipv6_sub),
            ) { toggle("ipv6Protect", it) }
        }

        SectionCard(title = stringResource(R.string.tm_section_monitors)) {
            ToggleRow(stringResource(R.string.tm_switch_broker_monitor), tm.brokerMonitor) { toggle("brokerMonitor", it) }
            ToggleRow(stringResource(R.string.tm_switch_stability_monitor), tm.stabilityMonitor) { toggle("stabilityMonitor", it) }
            ToggleRow(
                stringResource(R.string.tm_switch_mtu_optimizer),
                tm.mtuOptimizer,
                subtitle = stringResource(R.string.tm_switch_mtu_sub),
            ) { toggle("mtuOptimizer", it) }
            ToggleRow(
                stringResource(R.string.tm_switch_dns_guard),
                tm.dnsGuard,
                subtitle = stringResource(R.string.tm_switch_dns_sub),
            ) { toggle("dnsGuard", it) }
            ToggleRow(stringResource(R.string.tm_switch_integrity_monitor), tm.integrityMonitor) { toggle("integrityMonitor", it) }
            ToggleRow(stringResource(R.string.tm_switch_clock_guard), tm.clockGuard) { toggle("clockGuard", it) }
            ToggleRow(stringResource(R.string.tm_switch_interruption_alerts), tm.interruptionAlerts) { toggle("interruptionAlerts", it) }
            ToggleRow(stringResource(R.string.tm_switch_timeline), tm.timelineEnabled) { toggle("timelineEnabled", it) }
            ToggleRow(stringResource(R.string.tm_switch_recorder), tm.recorderEnabled) { toggle("recorderEnabled", it) }
            ToggleRow(stringResource(R.string.tm_switch_audit_gate), tm.auditGate) { toggle("auditGate", it) }
        }

        SectionCard(title = stringResource(R.string.tm_section_kill_switch)) {
            ToggleRow(stringResource(R.string.tm_switch_kill_switch), tm.killSwitchArmed) { toggle("killSwitchArmed", it) }
            Text(
                stringResource(R.string.tm_kill_switch_hint),
                style = OtaredTypography.label,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private enum class TmStatus { OFF, ACTIVE, CONNECTING, ARMED }

/** v2.9.23 (73): the status lines are resources (the old helper returned hard-coded English). */
@Composable
private fun statusLabelFor(kind: TmStatus): String = stringResource(
    when (kind) {
        TmStatus.OFF -> R.string.tm_status_off
        TmStatus.ACTIVE -> R.string.tm_status_active
        TmStatus.CONNECTING -> R.string.tm_status_connecting
        TmStatus.ARMED -> R.string.tm_status_armed
    },
)

@Composable
private fun ToggleRow(label: String, checked: Boolean, subtitle: String? = null, onChange: (Boolean) -> Unit) {
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(modifier = Modifier.weight(1f)) {
            Text(label, style = OtaredTypography.body)
            if (subtitle != null) {
                Text(subtitle, style = OtaredTypography.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
