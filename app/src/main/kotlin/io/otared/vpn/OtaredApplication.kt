package io.otared.vpn

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationChannelGroup
import android.app.NotificationManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.NetIntelStore
import io.otared.vpn.data.EncryptedStore
import io.otared.vpn.data.OvpnRepository
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.data.Subscription
import io.otared.vpn.data.SubscriptionManager
import io.otared.vpn.data.TradeModeRepository
import io.otared.vpn.data.WgTunnelRepository
import io.otared.vpn.engine.EngineLog
import io.otared.vpn.engine.OpenVpnEngine
import io.otared.vpn.engine.WireGuardEngine
import io.otared.vpn.engine.trade.TradeModeEngine
import io.otared.vpn.traffic.LiveQualityMonitor
import com.tim.basevpn.state.ConnectionState
import com.tim.openvpn.service.OpenVPNService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

class OtaredApplication : Application() {

    lateinit var powerManager: PowerManager
        private set

    private val setupMutex = Mutex()
    @Volatile private var libboxSetupDone = false

    /** Monotonic process-start timestamp (elapsedRealtime) for honest cold-start diagnostics. */
    @Volatile var processAttachElapsedMs: Long = 0L
        private set

    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    companion object {
        lateinit var instance: OtaredApplication
            private set
    }

    /**
     * v2.9.8: our own state-binder connection replaces the library delegate.
     * The delegate re-bound (and re-registered its callback) on EVERY
     * openVpnRunner access, and when the service instance was recreated its
     * callback could stay dead — the engine went blind while the core was
     * actually CONNECTED (11:47 session). We own the bind, log every
     * transition, and expose the binder for direct state polling.
     */
    @Volatile var ovpnBinder: com.tim.basevpn.IVPNService? = null
        private set

    private val ovpnStateCallback = object : com.tim.basevpn.IConnectionStateListener.Stub() {
        override fun stateChanged(state: ConnectionState) {
            OpenVpnEngine.onConnectionState(state)
        }
        override fun trafficUpdate(a: Long, b: Long, c: Long, d: Long) {
            OpenVpnEngine.onTraffic(b, c)
        }
    }

    private val ovpnServiceConnection = object : android.content.ServiceConnection {
        // v2.9.23 (75) root-fix: the Kotlin @NonNull intrinsics here turned a
        // framework edge case into a hard NPE *at service bind time* — the
        // Robolectric harness caught onServiceConnected arriving with a null
        // ComponentName (ShadowInstrumentation.bindService) and killed the
        // whole launch. Bind-time callbacks must NEVER take the app down:
        // parameters are nullable and every use is guarded.
        override fun onServiceConnected(name: android.content.ComponentName?, binder: android.os.IBinder?) {
            val svc = com.tim.basevpn.IVPNService.Stub.asInterface(binder)
            ovpnBinder = svc
            if (svc == null) {
                EngineLog.step(this@OtaredApplication, "ovpn: state binder connected — NULL binder (service not ready)")
                return
            }
            runCatching { svc.registerCallback(ovpnStateCallback) }
                .onSuccess { EngineLog.step(this@OtaredApplication, "ovpn: state binder connected — callback registered") }
                .onFailure { EngineLog.step(this@OtaredApplication, "ovpn: registerCallback failed: ${it.message}") }
        }
        override fun onServiceDisconnected(name: android.content.ComponentName?) {
            ovpnBinder = null
            EngineLog.step(this@OtaredApplication, "ovpn: state binder disconnected")
        }
        override fun onBindingDied(name: android.content.ComponentName?) {
            ovpnBinder = null
            // v156: only rebind (BIND_AUTO_CREATE) when an OpenVPN session is
            // genuinely live — rebinding after a disconnect/reap respawned the
            // :openvpn process and produced endless stale CONNECTING callbacks.
            if (io.otared.vpn.engine.OpenVpnEngine.isSessionLive()) {
                EngineLog.step(this@OtaredApplication, "ovpn: state binding died during live session — rebinding")
                runCatching { bindOvpnStateListener() }
            } else {
                EngineLog.step(this@OtaredApplication, "ovpn: state binding died while idle — not rebinding (v156)")
            }
        }
    }

    /** Bind the OpenVPN state listener (one registration only — idempotent). */
    fun bindOvpnStateListener() {
        if (ovpnBinder != null) return
        val intent = android.content.Intent(this, OpenVPNService::class.java)
            .setPackage(packageName)
            .putExtra("NOTIFICATION_IMPL_CLASS_KEY", "com.tim.notification.DefaultVpnServiceNotification")
            .putExtra("ALLOWED_APPS_SET_EXTRA", arrayOf<String>())
        runCatching {
            if (bindService(intent, ovpnServiceConnection, android.content.Context.BIND_AUTO_CREATE)) {
                EngineLog.step(this, "ovpn: state bind requested (BIND_AUTO_CREATE)")
            } else {
                EngineLog.step(this, "ovpn: state bind REJECTED by the system")
            }
        }.onFailure { EngineLog.step(this, "ovpn: state bind failed: ${it.message}") }
    }

    /**
     * v117 (brief item 8): unbind ONLY (no rebind). A BIND_AUTO_CREATE
     * binding keeps a marked-stopped service alive, so the zombie
     * pre-teardown releases the binding first and re-arms it after the
     * service is confirmed dead.
     */
    fun unbindOvpnStateListener() {
        runCatching { unbindService(ovpnServiceConnection) }
        ovpnBinder = null
        EngineLog.step(this, "ovpn: state listener UNBOUND (zombie pre-teardown)")
    }

    /**
     * v2.9.9: unbind+rebind — the library rebuilds its IVPNService stub and
     * callback list on EVERY start intent, so a callback registered earlier
     * is orphaned. Called ~2.5s after each start so the fresh registration
     * lands in the live list.
     */
    fun rebindOvpnStateListener() {
        runCatching { unbindService(ovpnServiceConnection) }
        ovpnBinder = null
        EngineLog.step(this, "ovpn: state binder rebind (re-register into live callback list)")
        bindOvpnStateListener()
    }

    /**
     * v2.0.0 PERFORMANCE & LIFECYCLE FIX (proven in v1.1.3 Android 16 log):
     * OpenVPNService runs in a dedicated `:openvpn` process. Previously
     * attachBaseContext() and onCreate() ran full main-app boot, BootGuard,
     * data stores, monitors, and BIND_AUTO_CREATE inside `:openvpn` itself —
     * wasting ~30MB RAM, triggering proc_net_tcp_udp SELinux denials, and
     * respawning `:openvpn` right after user disconnect.
     */
    private fun currentProcessName(ctx: android.content.Context): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { android.app.Application.getProcessName() }.getOrNull()
                ?.takeIf { it.isNotBlank() }?.let { return it }
        }
        return runCatching {
            java.io.File("/proc/self/cmdline").readText().trim('\u0000', ' ', '\n')
        }.getOrDefault(ctx.packageName)
    }

    private fun isSecondaryProcess(ctx: android.content.Context): Boolean =
        currentProcessName(ctx).contains(":")

    override fun attachBaseContext(base: android.content.Context) {
        processAttachElapsedMs = android.os.SystemClock.elapsedRealtime()
        super.attachBaseContext(io.otared.vpn.ui.OtaredLocale.wrap(base))
        if (isSecondaryProcess(base)) return
        io.otared.vpn.engine.BootGuard.markLaunch(base)
        runCatching {
            io.otared.vpn.engine.CrashGuard.install(base) {
                restartSelf(base)
            }
        }
    }

    /**
     * v78: restart the process after a pre-UI crash instead of showing the
     * system "app keeps stopping" dialog. BootGuard counts every attempt;
     * after three dead launches safe mode opens and this path stops running
     * (the handler only restarts while `!BootGuard.safeMode`).
     */
    private fun restartSelf(base: android.content.Context) {
        val launch = base.packageManager.getLaunchIntentForPackage(base.packageName)
        if (launch == null) error("no launch intent")
        launch.addFlags(
            android.content.Intent.FLAG_ACTIVITY_NEW_TASK or
                android.content.Intent.FLAG_ACTIVITY_CLEAR_TASK or
                android.content.Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED
        )
        base.startActivity(launch)
        java.lang.Thread.sleep(150)
        Runtime.getRuntime().exit(0)
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        // v2.0.0: Secondary processes (e.g. :openvpn) must NOT initialize main-app
        // repositories, monitors, license gates, or self-bind OpenVPNService.
        if (isSecondaryProcess(this)) {
            return
        }
        powerManager = getSystemService(PowerManager::class.java)
        runCatching { io.otared.vpn.engine.ThermalGuard.install(this) }
        // v2.9.23 (73) launch telemetry: the FIRST engine-log line of every
        // process — a device-side launch crash then always shows exactly how
        // far the startup got when the log is exported from another process run.
        EngineLog.step(this, "launch: process created (pid=${android.os.Process.myPid()}, sdk=${Build.VERSION.SDK_INT}, ${Build.MANUFACTURER}/${Build.MODEL}, safeMode=${io.otared.vpn.engine.BootGuard.safeMode})")
        runCatching { createNotificationChannels() }
        // v2.1.1 COLD-START OPTIMIZATION: register only zero-I/O in-process adapters
        // on Main Thread; vendored binary stat() probes run off-thread on Dispatchers.IO.
        runCatching { io.otared.vpn.engine.EngineAdapters.registerInProcess() }
        runCatching { io.otared.vpn.engine.EngineHealthWiring.start() }
        runCatching { io.otared.vpn.engine.OtaredWidgetProvider.installStatusSync(this) }
            .onFailure { EngineLog.step(this, "startup: widget status sync FAIL: ${it.message}") }
        runCatching { io.otared.vpn.engine.CrashGuard.install(this) { restartSelf(this) } }
        runCatching {
            io.otared.vpn.license.LicenseGate.init(this)
        }.onFailure { EngineLog.step(this, "startup: license init FAIL: ${it.message}") }

        if (io.otared.vpn.engine.BootGuard.safeMode) {
            EngineLog.step(this, "SAFE MODE boot: engines, monitors and service binds are deferred")
            appScope.launch(Dispatchers.IO) { loadCoreData() }
            return
        }

        // WireGuard core-mode engine metadata init (pure diagnostics, zero native load).
        runCatching { WireGuardEngine.init(this) }
        // v2.1.1 COLD-START & RAM OPTIMIZATION:
        //  - OpenVPNService is NEVER eagerly bound at boot (saves ~30MB :openvpn RAM).
        //  - libbox.so (78.88 MB) is NEVER eagerly loaded at boot (loaded lazily by
        //    OtaredVpnService right before first sing-box/WireGuard connect — saves
        //    ~45-60 MB Go runtime RAM & hundreds of ms off cold launch!).
        //  - Stage A loads UI-critical stores on Dispatchers.IO immediately.
        //  - Stage B defers non-critical history/net-intel/subscriptions until after
        //    the first frame renders (zero disk/network contention on cold start).
        appScope.launch(Dispatchers.IO) {
            val t0 = android.os.SystemClock.elapsedRealtime()
            runCatching { io.otared.vpn.engine.EngineAdapters.registerVendoredCores() }
            loadCoreData()
            loadCriticalStores()
            val dt = android.os.SystemClock.elapsedRealtime() - t0
            EngineLog.step(this@OtaredApplication, "startup: critical data ready in ${dt}ms (libbox lazy)")
            // Wire real Auto-Connect setting: only when explicitly enabled by the user
            // and the license is unlocked, trigger ConnectionCoordinator.startMain().
            if (io.otared.vpn.data.SettingsRepository.connectMode == io.otared.core.net.ConnectMode.AUTOMATIC &&
                io.otared.vpn.license.LicenseGate.isUnlocked() &&
                io.otared.vpn.engine.ConnectionCoordinator.uiEngineStatus() == io.otared.vpn.engine.ConnectionCoordinator.EngineStatus.STOPPED
            ) {
                if (android.net.VpnService.prepare(this@OtaredApplication) == null) {
                    EngineLog.step(this@OtaredApplication, "startup: auto-connect enabled — starting primary VPN")
                    io.otared.vpn.engine.ConnectionCoordinator.startMain(this@OtaredApplication)
                }
            }
            // Stage B: defer non-critical background initialization past first frame
            kotlinx.coroutines.delay(1_500)
            loadDeferredBackgroundWork()
        }
        val onCreateMs = android.os.SystemClock.elapsedRealtime() - processAttachElapsedMs
        EngineLog.step(this, "startup: Application.onCreate finished in ${onCreateMs}ms")
    }

    /**
     * v78: the boot-critical data path — each step guarded SEPARATELY now (the
     * old combined runCatching let one corrupt file skip settings AND locale
     * resolution together).
     */
    private suspend fun loadCoreData() {
        // v2.9.23 (70): resolve the persisted language BEFORE any service
        // or notification is created — the VPN service starts without the
        // activity (Quick Tile, sticky restore) and wraps its context
        // from OtaredLocale in attachBaseContext.
        runCatching { EncryptedStore.init(this@OtaredApplication) }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: encrypted store FAIL: ${it.message}") }
        runCatching { ProfileRepository.load(this@OtaredApplication) }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: profiles load FAIL: ${it.message} — defaults used") }
        runCatching { SettingsRepository.load(this@OtaredApplication) }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: settings load FAIL: ${it.message} — defaults used") }
        // v117 (brief item 2): re-assert the persisted language into the
        // SYSTEM per-app locale store. DataStore is the single source of
        // truth; when the system store lost the value (OS update, vendor
        // cleanup, another app's locale flip) this restores it on every
        // launch, so the language only ever changes when the user changes it.
        runCatching {
            if (android.os.Build.VERSION.SDK_INT >= 33 && SettingsRepository.language != "system") {
                val lm = getSystemService(android.app.LocaleManager::class.java)
                val want = android.os.LocaleList.forLanguageTags(
                    if (SettingsRepository.language == "fa") "fa" else "en",
                )
                if (lm.applicationLocales.toLanguageTags() != want.toLanguageTags()) {
                    lm.setApplicationLocales(want)
                    EngineLog.step(this@OtaredApplication, "startup: per-app locale re-asserted from persisted language=${SettingsRepository.language} (v117)")
                }
            }
        }.onFailure { EngineLog.step(this@OtaredApplication, "startup: locale re-assert FAIL: ${it.message}") }
        runCatching { io.otared.vpn.ui.OtaredLocale.load() }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: locale load FAIL: ${it.message}") }
    }

    /** Stage A: UI-critical profile/tunnel/trade stores loaded immediately on Dispatchers.IO. */
    private suspend fun loadCriticalStores() {
        SettingsRepository.startedByUser = false
        io.otared.vpn.engine.EngineController.startedByUser = false
        EngineLog.step(this@OtaredApplication, "startup: no auto-connect — the VPN starts only via the Connect button")
        runCatching { WgTunnelRepository.load(this@OtaredApplication) }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: WG store load FAIL: ${it.message}") }
        runCatching { OvpnRepository.load(this@OtaredApplication) }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: OVPN store load FAIL: ${it.message}") }
        runCatching { TradeModeRepository.load(this@OtaredApplication) }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: trade store load FAIL: ${it.message}") }
        runCatching { io.otared.vpn.engine.CrashGuard.consume(this@OtaredApplication) }
            .getOrNull()?.let { EngineLog.step(this@OtaredApplication, "previous session ended in CRASH: $it") }
        runCatching {
            if (io.otared.vpn.engine.SessionRestore.recoveryDue(this@OtaredApplication)) {
                io.otared.vpn.engine.SessionRestore.recover(this@OtaredApplication)
            }
        }.onFailure { EngineLog.step(this@OtaredApplication, "startup: session-restore FAIL: ${it.message}") }
    }

    /** Stage B: non-critical background stores, network intel & subscription checks deferred past first frame. */
    private suspend fun loadDeferredBackgroundWork() {
        runCatching { ConnectionHistory.load(this@OtaredApplication) }
            .onFailure { EngineLog.step(this@OtaredApplication, "startup: history load FAIL: ${it.message}") }
        runCatching {
            NetIntelStore.load(this@OtaredApplication)
            NetIntelStore.refresh(this@OtaredApplication)
        }.onFailure { EngineLog.step(this@OtaredApplication, "startup: net-intel load FAIL: ${it.message}") }
        runCatching { io.otared.vpn.engine.trade.MultiConfigEngine.init(this@OtaredApplication) }
        runCatching {
            if (TradeModeRepository.enabled) TradeModeEngine.start(this@OtaredApplication)
        }.onFailure { EngineLog.step(this@OtaredApplication, "startup: Trade Mode start FAIL: ${it.message}") }
        runCatching { autoUpdateSubscriptions() }
    }

    /**
     * v78 SAFE-MODE: the user pressed "launch normally" on SafeModeScreen —
     * start everything the safe boot skipped (libbox remains lazy until connect).
     */
    fun startDeferredEngines() {
        EngineLog.step(this, "safe mode: launching deferred engines on user request")
        runCatching { WireGuardEngine.init(this) }
            .onFailure { EngineLog.step(this, "safe: WG engine init FAIL: ${it.message}") }
        appScope.launch(Dispatchers.IO) {
            runCatching { io.otared.vpn.engine.EngineAdapters.registerVendoredCores() }
            loadCriticalStores()
            loadDeferredBackgroundWork()
            EngineLog.step(this@OtaredApplication, "safe mode: deferred engines ready — normal UI available")
        }
    }

    /** Smart subscription refresh on launch: only when enabled and stale. */
    private suspend fun autoUpdateSubscriptions() {
        if (!SettingsRepository.subAutoUpdate) return
        val now = System.currentTimeMillis()
        val staleAfter = SettingsRepository.subAutoUpdateHours * 3600_000L
        ProfileRepository.store.value.subscriptions.forEach { sub ->
            if (now - sub.lastUpdated < staleAfter) return@forEach
            val url = ProfileRepository.subscriptionUrl(sub)
            if (url.isNotBlank()) runCatching { SubscriptionManager.update(sub, url) }
        }
    }

    /** v78: reload the whole guarded data layer after a factory reset. */
    fun reloadAfterFactoryReset() {
        EngineLog.step(this, "safe mode: factory reset done — reloading default data layer")
        appScope.launch(Dispatchers.IO) {
            loadCoreData()
            loadCriticalStores()
            loadDeferredBackgroundWork()
        }
    }

    suspend fun setupLibbox() = setupMutex.withLock {
        if (libboxSetupDone) return@withLock
        val workDir = installWorkingDir() ?: error("android: external storage unavailable")
        val options = io.nekohasekai.libbox.SetupOptions().apply {
            basePath = filesDir.absolutePath
            workingPath = workDir.absolutePath
            tempPath = cacheDir.absolutePath
            fixAndroidStack = true
            logMaxLines = 300
            debug = false
            crashReportSource = ""
            appVersion = BuildConfig.VERSION_CODE.toString()
            appMarketingVersion = BuildConfig.VERSION_NAME
            oomKillerEnabled = false
            oomKillerDisabled = true
            oomMemoryLimit = 0
            powerReportEnabled = false
            platformMetadata = ""
        }
        io.nekohasekai.libbox.Libbox.setup(options)
        libboxSetupDone = true
    }

    /** Work dir must be on external storage for sing-box working files. */
    private fun installWorkingDir(): File? {
        val dir = getExternalFilesDir(null) ?: return null
        dir.mkdirs()
        return dir
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannelGroup(NotificationChannelGroup("otared", getString(R.string.app_name)))
        nm.createNotificationChannel(
            NotificationChannel("vpn", getString(R.string.channel_vpn), NotificationManager.IMPORTANCE_LOW).apply {
                description = getString(R.string.channel_vpn_desc)
                setShowBadge(false)
                group = "otared"
                lockscreenVisibility = android.app.Notification.VISIBILITY_SECRET
            }
        )
        nm.createNotificationChannel(
            NotificationChannel("alerts", getString(R.string.channel_alerts), NotificationManager.IMPORTANCE_HIGH).apply {
                group = "otared"
            }
        )
    }

    fun openNotificationSettings() {
        val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
        } else {
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
        }
        intent.flags = Intent.FLAG_ACTIVITY_NEW_TASK
        startActivity(intent)
    }
}
