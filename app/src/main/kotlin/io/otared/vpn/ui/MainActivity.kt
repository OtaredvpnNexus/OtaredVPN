package io.otared.vpn.ui

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import io.otared.core.parser.ConfigSniffer
import io.otared.vpn.OtaredApplication
import io.otared.vpn.R
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.data.SharedImportHub
import io.otared.vpn.engine.BootGuard
import io.otared.vpn.engine.ConnectionCoordinator
import io.otared.vpn.engine.EngineLog
import io.otared.vpn.license.LicenseGate
import io.otared.vpn.license.LicenseScreen
import io.otared.vpn.ui.home.HomeScreen
import io.otared.vpn.ui.openvpn.OpenVpnScreen
import io.otared.vpn.ui.wireguard.WireGuardScreen

class MainActivity : ComponentActivity() {

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                ConnectionCoordinator.startMain(this)
            }
        }

    /**
     * code154-license RESTORATION: the main environment is reachable ONLY
     * with a valid license. A locked device sees ONLY [LicenseScreen]; the
     * swap happens strictly through the screen's onFinished callback — which
     * fires after LicenseGate.activate genuinely validated the key and the
     * green-check animation held for its 1.9 s — never from a UI flag alone.
     * A persisted unlock (validated in LicenseGate.init on process start)
     * skips the screen.
     */
    private var licenseDone by androidx.compose.runtime.mutableStateOf(false)
    private var inSafeMode by androidx.compose.runtime.mutableStateOf(false)

    companion object {
        private val firstColdFrameLogged = java.util.concurrent.atomic.AtomicBoolean(false)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val activityStartElapsedMs = android.os.SystemClock.elapsedRealtime()
        super.onCreate(savedInstanceState)
        DisplayRefreshRateHelper.applyTo(this)
        applyLocale()
        consumeImportIntent(intent)
        licenseDone = LicenseGate.isUnlocked()
        inSafeMode = BootGuard.safeMode
        // Phase 1 BootGuard fix + honest cold vs warm first-frame timing telemetry
        // (fixes the v2.2.0 log bug where recreating MainActivity inside an already-running
        // process subtracted processAttachElapsedMs and logged TTID=51095ms).
        window.decorView.post {
            if (!inSafeMode) BootGuard.markUiAlive(this)
            val now = android.os.SystemClock.elapsedRealtime()
            if (firstColdFrameLogged.compareAndSet(false, true)) {
                val attachAt = OtaredApplication.instance.processAttachElapsedMs
                val base = if (attachAt > 0L) attachAt else activityStartElapsedMs
                EngineLog.step(this, "startup: first frame drawn (TTID=${(now - base).coerceAtLeast(0L)}ms, cold)")
            } else {
                EngineLog.step(this, "startup: activity frame drawn (warm=${(now - activityStartElapsedMs).coerceAtLeast(0L)}ms)")
            }
        }
        setContent {
            val themeSetting = SettingsRepository.theme
            OtaredTheme(themeSetting = themeSetting) {
                when {
                    inSafeMode -> SafeModeScreen(
                        onLaunchNormal = {
                            BootGuard.clearLock(this)
                            OtaredApplication.instance.startDeferredEngines()
                            inSafeMode = false
                        },
                        onFactoryReset = {
                            performFactoryReset(this)
                            BootGuard.clearLock(this)
                            LicenseGate.init(this)
                            licenseDone = LicenseGate.isUnlocked()
                            OtaredApplication.instance.reloadAfterFactoryReset()
                            inSafeMode = false
                        },
                    )
                    licenseDone -> OtaredApp(onConnectToggle = { toggleMainConnection() })
                    else -> LicenseScreen(onFinished = { licenseDone = true })
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        // Resume live command stream only while UI is visible and a tunnel is running (zero background JNI wakeups)
        if (io.otared.vpn.engine.EngineController.serviceStatus.value == io.otared.vpn.engine.ServiceStatus.STARTED ||
            io.otared.vpn.engine.EngineController.serviceStatus.value == io.otared.vpn.engine.ServiceStatus.STARTING
        ) {
            runCatching { io.otared.vpn.engine.BoxCommandClient.shared().start() }
        }
    }

    override fun onStop() {
        super.onStop()
        // Battery & thermal fix: stop JNI status/log polling while app is in background or screen is off
        runCatching { io.otared.vpn.engine.BoxCommandClient.shared().stop() }
    }

    override fun onResume() {
        super.onResume()
        DisplayRefreshRateHelper.applyTo(this)
        io.otared.vpn.engine.AppAutoRunManager.sync(this)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        consumeImportIntent(intent)
        setIntent(intent)
    }

    /**
     * Configurations shared from other apps (ACTION_SEND text or ACTION_VIEW
     * ss:// vmess:// … links) land in [SharedImportHub]; each screen offers to
     * import what belongs to it. No parsing here — just routing.
     */
    private fun consumeImportIntent(intent: Intent?) {
        if (intent == null) return
        val text: String? = when (intent.action) {
            Intent.ACTION_SEND ->
                @Suppress("DEPRECATION")
                intent.getStringExtra(Intent.EXTRA_TEXT)
                    ?: intent.extras?.get(Intent.EXTRA_TEXT)?.toString()
            Intent.ACTION_VIEW -> intent.data?.toString()
            else -> null
        }
        if (!text.isNullOrBlank()) SharedImportHub.offer(text)
    }

    private fun applyLocale() {
        // Android 13+ manages per-app locale natively via LocaleManager — skip redundant work on cold start.
        if (android.os.Build.VERSION.SDK_INT >= 33) return
        val lang = SettingsRepository.language
        if (lang != "system") {
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(lang))
        }
    }

    /**
     * Real toggle: connected/starting -> stop owning engine, stopping -> ignore,
     * stopped -> start. Phase 1 fix: reads the AGGREGATE status ([uiEngineStatus])
     * and delegates stops to [ConnectionCoordinator.stopPrimary] so an active
     * OpenVPN session (where the shared sing-box service is STOPPED) disconnects
     * cleanly from the Home hero button — matching QS tile and Widget behavior.
     */
    private fun toggleMainConnection() {
        when (ConnectionCoordinator.decidePrimaryToggle(ConnectionCoordinator.uiEngineStatus())) {
            ConnectionCoordinator.ToggleAction.STOP -> ConnectionCoordinator.stopPrimary(this)
            ConnectionCoordinator.ToggleAction.IGNORE -> Unit
            ConnectionCoordinator.ToggleAction.START -> {
                if (!LicenseGate.isUnlocked()) {
                    EngineLog.step(this, "license: LOCKED — connect refused (main toggle)")
                    return
                }
                val conflict = io.otared.vpn.engine.VpnConflictDetector.checkBeforeStart(this)
                if (conflict.kind == io.otared.vpn.engine.VpnConflictDetector.ConflictKind.EXTERNAL_VPN_ACTIVE) {
                    io.otared.vpn.engine.EngineController.onServiceFailed(
                        io.otared.vpn.engine.Alert.CREATE_SERVICE,
                        getString(R.string.vpn_conflict_external_body),
                    )
                    return
                }
                val intent = VpnService.prepare(this)
                if (intent != null) {
                    vpnPermissionLauncher.launch(intent)
                } else {
                    ConnectionCoordinator.startMain(this)
                }
            }
        }
    }
}

private data class TabSpec(val route: String, val iconRes: Int, val labelRes: Int)

private val tabs = listOf(
    TabSpec("home", R.drawable.ic_wordmark, R.string.nav_home),
    TabSpec("openvpn", R.drawable.ic_openvpn, R.string.nav_openvpn),
    TabSpec("wireguard", R.drawable.ic_wireguard, R.string.nav_wireguard),
    TabSpec("traffic", R.drawable.ic_traffic, R.string.nav_traffic),
)

@Composable
fun OtaredApp(onConnectToggle: () -> Unit) {
    var currentTab by rememberSaveable { mutableIntStateOf(0) }
    val stateHolder = rememberSaveableStateHolder()

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            NavigationBar(
                containerColor = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.onSurface,
            ) {
                tabs.forEachIndexed { index, tab ->
                    NavigationBarItem(
                        selected = currentTab == index,
                        onClick = { if (currentTab != index) currentTab = index },
                        icon = {
                            Image(
                                painter = painterResource(tab.iconRes),
                                contentDescription = stringResource(tab.labelRes),
                                colorFilter = androidx.compose.ui.graphics.ColorFilter.tint(
                                    if (currentTab == index) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.colorScheme.onSurfaceVariant,
                                ),
                            )
                        },
                        label = { Text(stringResource(tab.labelRes), style = OtaredTypography.label) },
                        colors = NavigationBarItemDefaults.colors(
                            indicatorColor = MaterialTheme.colorScheme.surfaceVariant,
                        ),
                    )
                }
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding)) {
            stateHolder.SaveableStateProvider(key = tabs[currentTab].route) {
                when (currentTab) {
                    1 -> OpenVpnScreen()
                    2 -> WireGuardScreen()
                    3 -> io.otared.vpn.ui.traffic.TrafficScreen()
                    else -> HomeScreen(onConnectToggle = onConnectToggle)
                }
            }
        }
    }
}
