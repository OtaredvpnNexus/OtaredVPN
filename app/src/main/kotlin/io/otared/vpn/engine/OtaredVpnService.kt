package io.otared.vpn.engine

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.MutableLiveData
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StringBox
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.otared.vpn.OtaredApplication
import io.otared.vpn.R
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.buildSingBoxConfig
import io.otared.core.net.ConnectTimelineHub
import io.otared.vpn.data.NetIntelStore
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.trade.TradeModeEngine
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * Real Android VPNService wired to the sing-box engine through libbox CommandServer.
 * Traffic genuinely flows through the TUN interface; status/traffic come from the engine.
 */
class OtaredVpnService : VpnService(), PlatformInterface, CommandServerHandler {

    // v2.9.23 (70): notifications follow the in-app language choice — the
    // service context is wrapped at creation so every getString() resolves
    // the persisted locale (English default, Persian when selected).
    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(io.otared.vpn.ui.OtaredLocale.wrap(base))
    }

    companion object {
        const val TAG = "OtaredVpn"
        const val ACTION_START = "io.otared.vpn.action.START"
        const val ACTION_STOP = "io.otared.vpn.action.STOP"
        const val ACTION_KILLSWITCH = "io.otared.vpn.action.KILLSWITCH"
        const val NOTIFICATION_ID = 7

        /** v84: engine-readable copy of the last WG egress verdict — drives the
         *  endpoint-candidate rotation in WireGuardEngine (NO_HANDSHAKE ⇒ dial
         *  the next live-resolved candidate IP). */
        @Volatile
        var lastWgVerdictPublic: String? = null

        fun start(context: Context) {
            val intent = Intent(context, OtaredVpnService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, intent)
        }

        /** Trade Mode emergency protection: start the engine in blackhole mode. */
        fun startKillSwitch(context: Context) {
            val intent = Intent(context, OtaredVpnService::class.java).setAction(ACTION_KILLSWITCH)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val app = context.applicationContext
            val live = instance
            if (live != null) {
                // v2.5.2 icon fix: the broadcast path silently dropped the stop
                // request on the reported device (no ACTION_STOP ever reached
                // onStartCommand), so the foreground service, the TUN fd and
                // the system VPN key icon stayed alive after disconnect.
                // Stopping the live instance directly cannot be lost; the
                // broadcast remains the fallback for a not-yet-bound service.
                EngineLog.step(app, "stop: direct instance stop")
                live.requestStop()
            } else {
                app.sendBroadcast(Intent(ACTION_STOP).setPackage(app.packageName))
            }
        }

        /**
         * WireGuard core-mode payload: a fully built sing-box JSON plus the
         * tunnel display label. When set, the next START consumes it instead
         * of the selected profile (v2.4.3 — WireGuard runs as a sing-box
         * endpoint; the old libwg-go.so dual-Go-runtime stack is gone).
         */
        @Volatile
        var pendingWgConfig: Pair<String, String>? = null

        /**
         * Static mirror of the live TUN file descriptor (v2.5.0): lets session
         * integrity checks verify the fd without holding a service instance.
         * Set/cleared together with [tunFileDescriptor].
         */
        @Volatile
        var tunFdHandle: java.io.FileDescriptor? = null

        /**
         * v2.5.2: live service instance — lets companion stop() tear the
         * service down directly. Broadcast delivery proved unreliable on the
         * Android 16/Xiaomi build (the WG disconnect path sent ACTION_STOP and
         * it never reached onStartCommand, leaving the VPN key icon, the TUN
         * fd and the session timer alive after disconnect).
         */
        @Volatile
        var instance: OtaredVpnService? = null

        /** v2.5.2: true when the last started session was a WireGuard tunnel. */
        @Volatile
        var lastSessionWasWg: Boolean = false

        /**
         * v2.9.23 (73) audit fix: the RAW tun fd number, set after detachFd().
         * The detached ParcelFileDescriptor's FileDescriptor object is invalid
         * afterwards (descriptor = -1), so the old tunFdHandle fed Os.fstat()
         * a dead descriptor and integrity checks reported FAIL on every
         * healthy connected session. Cleared on every stop path.
         */
        @Volatile
        var tunFdNumber: Int? = null
    }

    var tunFileDescriptor: ParcelFileDescriptor? = null

    private val status = MutableLiveData(ServiceStatus.STOPPED)
    private lateinit var commandServer: CommandServer
    private var commandServerReady = false

    private val crashHandler: CoroutineExceptionHandler = CoroutineExceptionHandler { _, e ->
        serviceScope.launch { runCatching { stopAndAlert(Alert.START_SERVICE, e.message) } }
    }
    private val serviceScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + crashHandler)

    // v2.9.0: real-disconnect watchdog — cancelled on every stop path
    private var watchdogJob: kotlinx.coroutines.Job? = null
    // v156: track active start/verify & reconnect coroutines so stopService()
    // cancels in-flight probes and timers immediately instead of waiting out 5s probes.
    @Volatile private var startJob: kotlinx.coroutines.Job? = null
    @Volatile private var reconnectJob: kotlinx.coroutines.Job? = null
    private val networkResetScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val idleUpdates = Channel<Boolean>(Channel.UNLIMITED)

    private var receiverRegistered = false
    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                ACTION_STOP -> stopService()
                PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> updateIdleMode()
            }
        }
    }

    private var interfaceListener: InterfaceUpdateListener? = null

    // First-call journaling flags — the callbacks below run on Go threads inside
    // the engine start path; their first invocation marks how far the start got.
    @Volatile private var localDnsLogged = false
    @Volatile private var protectFailLogged = false

    /** v2.9.19/v156: atomic counter of protect(fd) calls per session (fixes concurrent Go goroutine race). */
    private val protectCount = java.util.concurrent.atomic.AtomicInteger(0)
    private var protectOkLogged: Boolean = false
    @Volatile private var connOwnerLogged = false
    @Volatile private var wifiLogged = false

    init {
        serviceScope.launch {
            for (idle in idleUpdates) {
                if (!commandServerReady) continue
                runCatching {
                    if (idle) commandServer.pause() else commandServer.wake()
                }
            }
        }
    }

    // ---------- lifecycle ----------

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Mandatory: a service started with startForegroundService must promote to
        // the foreground state right away, otherwise Android 12+ kills the app.
        startForegroundNow(getString(R.string.app_name))
        // pid stamp distinguishes process restarts inside one engine-log file
        EngineLog.step(this, "onStartCommand action=${intent?.action ?: "-"} fgs=ok pid=${Process.myPid()}")
        // v2.9.22-license: the engine NEVER runs without a valid license —
        // defense in depth even if a modified UI tried to bypass the gate.
        if (!io.otared.vpn.license.LicenseGate.isUnlocked()) {
            EngineLog.step(this, "license: LOCKED — engine start refused")
            stopSelf()
            return START_NOT_STICKY
        }
        instance = this // v2.5.2: bound as early as possible for direct stop
        if (intent == null) {
            // v2.9.22-stable (69): with START_STICKY the system recreates the
            // service after an unexpected process death. A live session marker
            // (written only after a verified CONNECT, cleared on every
            // deliberate stop) means the tunnel was KILLED, not stopped —
            // restore it instead of stopping idle.
            if (SessionRestore.recoveryDue(this)) {
                EngineLog.step(this, "onStartCommand: null intent + live session marker — restoring the killed session")
                SessionRestore.recover(this)
                return START_STICKY
            }
            // v2.5.3: a sticky-restart redelivery (or a lost intent) must never
            // resurrect a foreground service without a real user request.
            EngineLog.step(this, "onStartCommand: null intent — stopping idle restart")
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_STOP) {
            stopService()
            return START_NOT_STICKY
        }
        // v2.5.2 ESCAPE HATCH: while the emergency lock blackholes traffic, the
        // Connect button must never be silently ignored — the user's own START
        // disarms the blackhole and starts the normal path (CONNECTED still
        // requires a real egress verification). This un-sticks a device left
        // in the emergency state through the Connect button alone.
        if (intent?.action == ACTION_START && EngineController.killSwitchActive.value) {
            EngineLog.step(this, "start during kill switch — disarming and restoring (user escape)")
            GlobalScope.launch(Dispatchers.IO) {
                io.otared.vpn.engine.trade.KillSwitchManager.restore(this@OtaredVpnService)
            }
            return START_NOT_STICKY
        }
        // v2.9.22-stable (69): START_STICKY while a session is in progress —
        // if the system later kills the process, the service is recreated and
        // the null-intent branch restores the session from the marker.
        if (status.value != ServiceStatus.STOPPED) return START_STICKY
        // v127 (connect-path instrumentation D3): a NEW session start resets the
        // shared timeline and stamps the user's tap — every later phase (engine
        // start, egress verify, stop) measures against this mark.
        ConnectTimelineHub.session.reset()
        ConnectTimelineHub.session.mark("user_start")
        setStatus(ServiceStatus.STARTING)
        startForegroundNow(getString(R.string.app_name))
        registerReceiverCompat()

        val killSwitchMode = intent?.action == ACTION_KILLSWITCH
        if (!killSwitchMode) {
            io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("vpn service start")
        }
        startJob?.cancel()
        reconnectJob?.cancel()
        startJob = serviceScope.launch(Dispatchers.IO) {
            // v2.9.19 audit fix: only EngineController.startedByUser was set —
            // every auto-reconnect/watchdog/recovery gate reads
            // SettingsRepository.startedByUser, so tunnel recovery for the
            // main sing-box engine was DEAD (only WireGuard sessions set the
            // Settings flag). Keep both flags in sync.
            EngineController.startedByUser = !killSwitchMode
            SettingsRepository.startedByUser = !killSwitchMode
            try {
                OtaredApplication.instance.setupLibbox()
            } catch (e: Exception) {
                EngineLog.step(this@OtaredVpnService, "setup-libbox FAIL: ${e.message}")
                stopAndAlert(Alert.START_COMMAND_SERVER, e.message)
                return@launch
            }
            EngineLog.step(this@OtaredVpnService, "setup-libbox ok")
            startCommandServer()
            startServiceInternal(killSwitchMode)
        }
        // v2.9.22-stable (69): sticky from the real start — a killed session
        // must be recreatable by the system (restored via the session marker).
        return START_STICKY
    }

    private fun registerReceiverCompat() {
        if (receiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(ACTION_STOP)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }
        ContextCompat.registerReceiver(
            this, receiver, filter,
            if (Build.VERSION.SDK_INT >= 33) ContextCompat.RECEIVER_NOT_EXPORTED else 0,
        )
        receiverRegistered = true
    }

    private fun startCommandServer() {
        runCatching {
            Libbox.promoteOOMDraft()
            Libbox.discardPowerReportDraft()
        }
        val server = CommandServer(this, this)
        server.start()
        commandServer = server
        commandServerReady = true
        EngineLog.step(this, "command-server ok")
    }

    private suspend fun startServiceInternal(killSwitchMode: Boolean = false) {
        try {
            // v2.9.19 audit fix (M2): the stop/idle broadcast receiver was only
            // registered in onStartCommand — a session started through the
            // auto-reconnect path had NO receiver, so the notification stop
            // action and Doze/idle handling silently died on that session.
            // registerReceiverCompat is idempotent (receiverRegistered guard).
            registerReceiverCompat()
            if (killSwitchMode) {
                pendingWgConfig = null // blackhole protection replaces any pending tunnel
                startServiceKillSwitch()
                return
            }
            // v156: reset per-session protect() counter so every session logs
            // its first 8 VpnService.protect(fd) calls accurately.
            protectCount.set(0)
            // WireGuard core-mode start: a pending WG config overrides the
            // selected profile (set by WireGuardEngine.connect).
            val wgPending = pendingWgConfig
            var configJson: String
            var displayLabel: String
            val wgMode = wgPending != null
            OtaredVpnService.lastSessionWasWg = wgMode // v2.5.2: recovery gate input
            selectedIsWireGuard = wgPending != null // v2.6.5: wider verify window for WG
            if (wgPending != null) {
                configJson = wgPending.first
                displayLabel = wgPending.second
                EngineLog.step(this, "selected: (WireGuard tunnel) $displayLabel")
            } else {
                // v2.5.3: resolution failures were SILENT (two aborted starts on
                // the reported device with nothing logged between command-server
                // and the next event). Every abort must be visible and must not
                // leave a foreground service without a tunnel.
                val selected = try {
                    ProfileRepository.selectedProfile()
                } catch (e: Exception) {
                    EngineLog.step(this, "start aborted: profile resolution FAIL: ${e.message}")
                    stopAndAlert(Alert.EMPTY_CONFIGURATION, e.message)
                    return
                }
                if (selected == null) {
                    EngineLog.step(this, "start aborted: no profile selected")
                    stopAndAlert(Alert.EMPTY_CONFIGURATION, null)
                    return
                }
                selectedIsWireGuard = false
                EngineLog.step(this, "selected: ${selected.displayName}")
                configJson = try {
                    selected.buildSingBoxConfig()
                } catch (e: Exception) {
                    EngineLog.step(this, "config build FAIL: ${e.message}")
                    stopAndAlert(Alert.CREATE_SERVICE, e.message)
                    return
                }
                displayLabel = selected.displayName
            }
            EngineLog.step(this, "config built: ${configJson.length} bytes")

            showStatusNotification(getString(R.string.status_starting, displayLabel))

            DefaultNetworkMonitor.start()
            // CRITICAL (process-death fix): resetNetwork must NEVER run while the
            // daemon's Box.Start is still in flight — libbox's NetworkManager is
            // nil until the service is fully started, and a JNI call into it is a
            // native SIGSEGV that kills the whole process (including the WireGuard
            // GoBackend running inside it). runCatching cannot catch a native panic,
            // so the call itself is gated on the confirmed STARTED state; queued
            // resets are flushed right after verification below.
            DefaultNetworkMonitor.onNetworkChanged = {
                // v115 (brief item 7): stale DNS answers must not survive an
                // interface change — the TTL cache could otherwise pin a dead
                // endpoint IP for up to 120s across Wi-Fi↔mobile transitions.
                io.otared.vpn.data.ServerAddressResolver.invalidateDnsCache()
                if (status.value == ServiceStatus.STARTED && commandServerReady) {
                    networkResetScope.launch {
                        // small debounce so a Wi-Fi->cell transition storm cannot
                        // hammer the daemon mid-restart
                        kotlinx.coroutines.delay(500)
                        if (status.value == ServiceStatus.STARTED && commandServerReady) {
                            runCatching { commandServer.resetNetwork() }
                                .onFailure { EngineLog.step(this@OtaredVpnService, "resetNetwork FAIL: ${it.message}") }
                        }
                    }
                }
            }
            val override = OverrideOptions().apply {
                autoRedirect = false
                if (SettingsRepository.perAppProxyEnabled) {
                    val list = SettingsRepository.perAppProxyList
                    if (SettingsRepository.perAppProxyMode == SettingsRepository.MODE_INCLUDE) {
                        includePackage = StringListIterator((list + packageName).filter { it.isNotBlank() })
                    } else {
                        excludePackage = StringListIterator((list - packageName).filter { it.isNotBlank() })
                    }
                }
            }
            // v2.5.2: libbox reload opens a NEW TUN without closing the old
            // one — the device log showed tun0..tun12 accumulating across
            // starts (fd leak, battery drain, stale routing). Close the live
            // tunnel first so every start begins from a clean interface set.
            if (tunFileDescriptor != null || tunFdHandle != null) {
                EngineLog.step(this, "reload: closing previous tunnel first")
                // v124: the reload guard close is BOUNDED — a profile switch
                // (start over a live tunnel) must never hang here either.
                if (commandServerReady) {
                    boundedEngineClose(4_000, "reload: previous tunnel") { commandServer.closeService() }
                }
                tunFileDescriptor?.let { runCatching { it.close() } }
                tunFileDescriptor = null
                tunFdHandle = null; tunFdNumber = null
                kotlinx.coroutines.delay(350)
            }
            // v124 CANCELLATION-AWARE START: snapshot the generation BEFORE the
            // engine start. A user cancel (stopService bumps the generation when
            // a start is in flight) invalidates this attempt the moment the JNI
            // call returns — the abandoned start must neither run its egress
            // verification nor fire a misleading SERVER_UNREACHABLE alert over a
            // session the user deliberately killed.
            val genAtStart = sessionGeneration
            EngineLog.step(this, "startOrReloadService calling")
            try {
                commandServer.startOrReloadService(configJson, override)
            } catch (e: Exception) {
                if (sessionGeneration != genAtStart || status.value == ServiceStatus.STOPPING ||
                    status.value == ServiceStatus.STOPPED
                ) {
                    EngineLog.step(this, "start FAIL after cancel — teardown owned by stop path: ${e.message}")
                    return
                }
                if (e is kotlinx.coroutines.CancellationException ||
                io.otared.core.engine.EngineErrorCategory.isCancellationMessage(e.message)
            ) {
                EngineLog.step(this, "startOrReloadService cancelled (USER_CANCELLED)")
                return
            }
            EngineLog.step(this, "startOrReloadService FAIL: ${e.message}")
                stopAndAlert(Alert.CREATE_SERVICE, e.message)
                return
            }
            if (sessionGeneration != genAtStart || status.value == ServiceStatus.STOPPING ||
                status.value == ServiceStatus.STOPPED
            ) {
                EngineLog.step(this, "start aborted — cancelled/replaced mid-start (generation moved)")
                return
            }
            EngineLog.step(this, "engine service started")
            ConnectTimelineHub.session.mark("engine_started")
            // v137 CORE CHAIN: the prepared vendored core spawns NOW — the
            // sing-box inbounds (incl. the protected core-egress listener the
            // core dials through --upstream) are live, so the child process's
            // tunnel dial escapes the VPN the protected way instead of looping
            // through the TUN (the code136 device-log failure). Bounded (30s,
            // Otared Multi-Engine warm-up budget); v138: a failed launch REBUILDS the
            // config on the direct path (a working session, never a black
            // hole). WG/OVPN paths are untouched (they never prepare a core).
            if (CoreProcessHost.pendingEngine != null) {
                // v151: snapshot the core-slot generation BEFORE the launch —
                // this flow's launchPending owns liveGeneration+1 unless a
                // newer spawn (a superseding session or the AUTO measurement)
                // takes the slot while we wait.
                val preLaunchGen = CoreProcessHost.liveGeneration
                val launched = withContext(kotlinx.coroutines.Dispatchers.IO) {
                    runCatching { CoreProcessHost.launchPending(this@OtaredVpnService) }
                        .getOrElse { false }
                }
                if (!launched) {
                    // v151 CODE150-LOG FIX (AETHER/PSIPHON exit=143): launchPending
                    // returning false ALSO covers "this launch was superseded" —
                    // the NEXT connect's prepare() stops the old core unconditionally
                    // (SIGTERM → exit 143 → ABORT ~0.4s later) and the user-stop path
                    // bumps the session generation mid-launch. Without an ownership
                    // re-check the OLD flow then forceDirect()s and reloads the
                    // service on DIRECT — wiping the NEW session's prepared deferred
                    // spawn (pendingEngine/pendingSpec/activeEndpoint), so the new
                    // session's core NEVER spawns and it silently degrades to the
                    // direct path (code150 log: "stopping core process (gen=2)" →
                    // ABORT → forceDirect → direct rebuild). Same guard idiom as the
                    // "start aborted — cancelled/replaced mid-start" check above;
                    // the GENUINE-failure fallback below stays untouched.
                    val ownsTransition = CoreProcessHost.pendingEngine == null &&
                        CoreProcessHost.liveGeneration <= preLaunchGen + 1 &&
                        sessionGeneration == genAtStart &&
                        status.value != ServiceStatus.STOPPING &&
                        status.value != ServiceStatus.STOPPED
                    if (!ownsTransition) {
                        EngineLog.step(
                            this,
                            "core launch aborted — superseded/stopped (slot owner moved); direct fallback skipped (v151)",
                        )
                        return
                    }
                    // Part 5 CRITICAL RULE: NEVER silently fall back to direct sing-box
                    // when the user's selected engine (Xray / Aether / Psiphon / Tor)
                    // fails to launch. Cleanly tear down child process + TUN + FDs and
                    // report the exact engine failure honestly.
                    val failedEngine = CoreProcessHost.lastPreparedEngine ?: SettingsRepository.coreEngine
                    val failedId = io.otared.core.engine.EngineManager.engineIdFromCorePref(failedEngine)
                    val reason = CoreProcessHost.lastCoreReport
                    EngineLog.step(
                        this,
                        "core launch FAIL (no silent fallback): $failedEngine — $reason",
                    )
                    CoreProcessHost.stopAll()
                    io.otared.core.engine.EngineManager.markConnectionFailed(failedId, reason)
                    io.otared.core.engine.EngineManager.setCoordinatorState(io.otared.core.engine.CoordinatorState.ERROR)
                    if (SettingsRepository.coreEngine == io.otared.core.engine.CoreProcessSpec.ENGINE_AUTO) {
                        runCatching { SettingsRepository.clearCachedBestCore(this@OtaredVpnService) }
                    }
                    stopAndAlert(Alert.CREATE_SERVICE, "$failedEngine failed: $reason")
                    return
                }
            }
            // v2.6.1: invalidate any verifier left over from a previous session
            sessionGeneration++
            val gen = sessionGeneration
            // Never report CONNECTED on service start alone: verify real egress
            // through the tunnel first. The timer (EngineController.connectedAt)
            // starts only after this verification succeeds.
            NetIntelStore.refresh(this) // v2.9.14: current network class for the optimizer
            setStatus(ServiceStatus.VERIFYING)
            EngineController.onServiceVerifying()
            startForegroundNow(getString(R.string.status_verifying))
            val verified = verifyEgress()
            // v2.6.1: a verifier from an older session must not mark THIS one
            if (sessionGeneration != gen) {
                EngineLog.step(this, "verification discarded — session changed mid-verify")
                return
            }
            // v116 (brief item 6): ANSWERED_NO_DATA = the WG handshake was
            // ANSWERED (genuine two-way WG-layer traffic to the peer) but the
            // external HTTP/DNS probe stayed uncertain (too few app flows for
            // the NO_FORWARD evidence). Killing the tunnel there destroyed a
            // POTENTIALLY HEALTHY VPN on an external-probe failure — exactly
            // what the brief forbids. The tunnel stays UP with an honest
            // warning (browsing is the ground truth), mirroring the OpenVPN
            // v112 policy. NO_HANDSHAKE (no return traffic at all) and
            // NO_FORWARD (proven zero-return server) keep the honest stop.
            val keepUpOnUncertainProbe = wgMode && lastWgVerdictPublic == "ANSWERED_NO_DATA"
            if (verified || keepUpOnUncertainProbe) {
                if (!verified) {
                    EngineLog.step(this, "egress probe unverified after all attempts — tunnel stays UP (WG handshake ANSWERED); browsing is the ground truth; if pages never load, the server is not forwarding (server-side)")
                    runCatching {
                        io.otared.core.diagnostics.ImportDiagnostics.record(
                            io.otared.core.diagnostics.ImportDiagnostics.Severity.WARNING,
                            "ENGINE", "ENGINE", "WireGuard",
                            "handshake answered but egress probe unverified — tunnel kept UP",
                        )
                    }
                }
                setStatus(ServiceStatus.STARTED)
                startForegroundNow(getString(R.string.status_connected, displayLabel))
                EngineController.onServiceStarted()
                // v155: mark the REAL active engine operational ONLY after verified egress
                val runningId = if (wgMode) {
                    io.otared.core.engine.EngineId.WIREGUARD
                } else if (CoreProcessHost.activeEndpoint != null) {
                    io.otared.core.engine.EngineManager.engineIdFromCorePref(
                        CoreProcessHost.lastPreparedEngine ?: SettingsRepository.coreEngine,
                    )
                } else {
                    io.otared.core.engine.EngineId.SINGBOX
                }
                io.otared.core.engine.EngineManager.markOperational(runningId)
                io.otared.core.engine.EngineManager.setCoordinatorState(
                    io.otared.core.engine.CoordinatorState.CONNECTED,
                    runningId,
                )
                TradeModeEngine.onTunnelConnected(this)
                // v150 CODE149 FIX: this line printed even in the unverified
                // ANSWERED_NO_DATA branch — a WG session whose handshake was
                // answered but whose egress probe never passed was logged as
                // "egress verified", contradicting the honest branch line
                // above. The tunnel-stays-UP v116 policy is unchanged; only
                // the report is now accurate.
                EngineLog.step(
                    this,
                    if (verified) "egress verified — CONNECTED (timer started)"
                    else "CONNECTED (tunnel UP — WG handshake answered, egress probe UNVERIFIED; timer started)",
                )
                // v127 (D3): one redaction-safe timeline line per verified session —
                // shows tap→engine→verified on the exported device log.
                ConnectTimelineHub.session.mark("egress_verified")
                EngineLog.step(this, "connect timeline: ${ConnectTimelineHub.session.summaryLine()}")
                // v2.9.22-stable (69): remember the verified session so an
                // unexpected process death (v68 device log: HyperOS kills the
                // process 3-16 s after CONNECT) can restore it automatically.
                SessionRestore.markActive(
                    this,
                    if (wgMode) "wg" else "singbox",
                    if (wgMode) WireGuardEngine.activeTunnelId.value else null,
                )
                startSessionWatchdog(gen)   // v2.9.0: stop the session when the tunnel really dies
                // v2.5.4: the session clock origin is the VERIFIED moment — the
                // master timer rule: never on the user's click or on core start,
                // only once real traffic has flowed through the tunnel.
                SettingsRepository.lastConnectedAt = System.currentTimeMillis()
                // v2.5.2: a verified (re)connection RE-BASELINES the exit IP —
                // a reference left over from an older session/network must
                // never trigger the emergency lock against the CURRENT verified
                // exit (the exact false positive that blackholed healthy
                // tunnels). An explicitly APPROVED IP is never overwritten.
                GlobalScope.launch(Dispatchers.IO) {
                    // v153.5 CONVERGENCE WINDOW (audit item 6, code153 log
                    // 20:44:11.087): a probe fired ~300 ms after CONNECTED can
                    // still ride the PRE-TUN default route (Android applies
                    // auto_route changes asynchronously) and record the
                    // PHYSICAL exit as the baseline — an inconsistent identity
                    // for IP-lock while the tunnel is live. Deferring past the
                    // route-convergence window makes the recorded baseline the
                    // tunnel's real exit; the two-strike IpChangeGate and the
                    // never-overwritten approvedExitIp stay untouched.
                    kotlinx.coroutines.delay(2_500)
                    val ip = io.otared.vpn.traffic.TrafficAnalyzer.fetchPublicIpv4()
                    if (ip != null && io.otared.vpn.data.TradeModeRepository.approvedExitIp.isBlank()) {
                        io.otared.vpn.data.TradeModeRepository.setBaselineExitIp(this@OtaredVpnService, ip)
                        EngineLog.step(this@OtaredVpnService, "exit-IP baseline re-locked: $ip")
                    }
                    io.otared.vpn.engine.trade.intel.TradeIntel.onExitIpRebaselined()
                }
            } else {
                EngineLog.step(this, "egress verify FAIL — endpoint unreachable")
                if (wgMode) {
                    // v80: the WG message is now evidence-based — the log verdict
                    // classified the failure (server not forwarding / no handshake).
                    stopAndAlert(
                        Alert.SERVER_UNREACHABLE,
                        when (lastWgVerdict) {
                            "NO_FORWARD" -> getString(R.string.wg_err_server_no_forward)
                            "NO_HANDSHAKE" -> getString(R.string.wg_err_peer_unreachable)
                            else -> "WireGuard tunnel: $displayLabel — peer endpoint did not respond"
                        },
                    )
                } else {
                    // v131: layered connection diagnostics on the failure path —
                    // bounded (≤6 s) probes run while the TUN is still up, then
                    // the ranked EN+FA layer replaces the old opaque
                    // "server did not respond" message. Must run BEFORE
                    // stopAndAlert tears the tunnel down.
                    val diagnosis = runCatching {
                        val cfg = ProfileRepository.selectedProfile()?.serverConfig
                        val probes = mutableListOf(
                            io.otared.core.diagnostics.ProbeRecord(
                                io.otared.core.diagnostics.FailureLayer.ENGINE_STARTUP, true,
                                "core started; the failure surfaced during egress verification",
                            ),
                            io.otared.core.diagnostics.ProbeRecord(
                                io.otared.core.diagnostics.FailureLayer.TUN_NETWORK, true,
                                "TUN was up — verification probes ran through the tunnel",
                            ),
                        )
                        probes += io.otared.vpn.diagnostics.EgressProbes.probeAll(
                            cfg?.server ?: "",
                            cfg?.port ?: 0,
                            tlsExpected = cfg?.stream?.security != io.otared.core.model.Security.NONE,
                        )
                        io.otared.core.diagnostics.DiagnosisClassifier.classify(probes)
                    }.getOrNull()
                    EngineLog.step(this, "diagnosis: ${diagnosis?.summaryEn ?: "unavailable (probe error)"}")
                    stopAndAlert(
                        Alert.SERVER_UNREACHABLE,
                        "profile: $displayLabel — server did not respond" +
                            (diagnosis?.let { " · ${it.displayMessage()}" } ?: ""),
                    )
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            EngineLog.step(this, "connect cancelled (USER_CANCELLED): ${e.message ?: "coroutine cancelled"}")
            throw e
        } catch (e: Exception) {
            if (io.otared.core.engine.EngineErrorCategory.isCancellationMessage(e.message)) {
                EngineLog.step(this, "connect cancelled (USER_CANCELLED): ${e.message}")
                return
            }
            stopAndAlert(Alert.START_SERVICE, e.message)
        }
    }

    /**
     * Trade Mode kill-switch start: the TUN comes up with auto_route and every
     * tun-in connection is rejected by a route rule — traffic is blackholed
     * instead of leaking on the underlying network. No egress verification is
     * run here on purpose (there is intentionally no egress); the timer stays
     * at zero and the UI reports the blocked state honestly.
     */
    private suspend fun startServiceKillSwitch() {
        EngineLog.step(this, "kill switch start (blackhole config)")
        SessionRestore.clear(this) // v2.9.22-stable (69): blackhole mode owns recovery, not restore
        val configJson = try {
            io.otared.core.builder.SingBoxConfigBuilder.buildKillSwitchConfig(
                io.otared.core.builder.EngineSettings(
                    mtu = SettingsRepository.tunMtu,
                    tunStack = SettingsRepository.tunStack,
                    dnsStrategy = NetIntelStore.adaptedStrategy(SettingsRepository.dnsStrategy),
                ),
            ).toString()
        } catch (e: Exception) {
            EngineLog.step(this, "kill switch config FAIL: ${e.message}")
            stopAndAlert(Alert.CREATE_SERVICE, e.message)
            return
        }
        DefaultNetworkMonitor.start()
        val override = OverrideOptions().apply { autoRedirect = false }
        try {
            commandServer.startOrReloadService(configJson, override)
        } catch (e: kotlinx.coroutines.CancellationException) {
            EngineLog.step(this, "kill switch cancelled (USER_CANCELLED)")
            throw e
        } catch (e: Exception) {
            EngineLog.step(this, "kill switch startOrReload FAIL: ${e.message}")
            stopAndAlert(Alert.CREATE_SERVICE, e.message)
            return
        }
        setStatus(ServiceStatus.STARTED)
        EngineController.onServiceStopped() // ensure timer/traffic state cleared
        EngineController.onKillSwitchEngaged()
        startForegroundNow(getString(R.string.tm_notification_blocked))
        EngineLog.step(this, "kill switch ACTIVE — traffic blocked")
    }

    /**
     * Real egress verification through the active tunnel — END-TO-END only.
     * v2.6.3 (device-proven via the core log): a bare TCP connect() through
     * the tun completes as soon as gvisor ACCEPTS the local connection, before
     * the proxy upstream is established — v2.6.2 reported "egress ok via tcp"
     * while every proxy dial died resolving the server domain, and the UI said
     * CONNECTED over a dead tunnel. Success now requires proof that traffic
     * actually crosses the proxy:
     *  - DNS through the tunnel: the VPN network's own resolver path
     *    (tun -> hijack-dns -> dns-remote DoH over the proxy) answers;
     *  - HTTP 204: full stack (DNS + TLS + HTTP) through the proxy.
     * Our own app's traffic traverses the tunnel (the VPN app is not
     * auto-excluded), so a success proves the outbound works — not just that
     * the TUN came up.
     */
    /** v2.6.5: WireGuard tunnels warm up slower on lossy paths (new handshake
     *  after idle + TCP retransmit backoff inside the tunnel) — they get 6
     *  verify attempts instead of 3. v76: stream profiles get 4 attempts —
     *  each attempt is shorter (5 s), so the total worst case stays ~21 s
     *  while a slow cold proxy gets one more real chance to come up. */
    private var selectedIsWireGuard = false

    /** v2.6.4: blocks until the VPN network is published (or timeout). The VPN
     *  network can appear a few hundred ms after the tun fd is created —
     *  probing before that moment verifies against the underlying net. */
    private suspend fun awaitVpnNetwork(timeoutMs: Long): android.net.Network? {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            vpnNetworkOrNull()?.let { return it }
            kotlinx.coroutines.delay(100)
        }
        return vpnNetworkOrNull()
    }

    /**
     * v2.9.22-fast (68): poll core.log for the wireguard-go handshake response,
     * restricted to the region written AFTER [startOffset] — a stale response
     * line from a PREVIOUS session can never end the wait early. Cheap:
     * one bounded tail read per 150 ms (RandomAccessFile seek, no full-file
     * reads on the connect path). Returns true when the server answered;
     * false after the budget expired (or no evidence source — then the
     * proven fixed wait applies).
     */
    private suspend fun awaitWgHandshakeResponse(startOffset: Long, budgetMs: Long): Boolean {
        val log = java.io.File(filesDir, "core.log")
        if (!log.exists() || log.length() == 0L) {
            kotlinx.coroutines.delay(1_500) // v66 fallback: fixed warm-up
            return false
        }
        val deadline = System.currentTimeMillis() + budgetMs
        val from = (startOffset - 512).coerceAtLeast(0L) // straddle overlap for a half-written line
        while (System.currentTimeMillis() < deadline) {
            val answered = runCatching {
                val len = log.length()
                if (len > from) {
                    java.io.RandomAccessFile(log, "r").use { raf ->
                        raf.seek(from)
                        val bytes = ByteArray((len - from).toInt().coerceAtMost(256_000))
                        raf.readFully(bytes)
                        String(bytes, Charsets.UTF_8)
                            .contains("Received handshake response", ignoreCase = true)
                    }
                } else false
            }.getOrDefault(false)
            if (answered) return true
            kotlinx.coroutines.delay(150)
        }
        return false
    }

    private suspend fun verifyEgress(): Boolean {
        val startAt = System.currentTimeMillis()
        val attempts = if (selectedIsWireGuard) 6 else 4
        // v2.9.20: a stop during verification must end the probe loop
        // immediately — the v2.9.19 log showed probes retrying (and logging)
        // after the engine was already stopped.
        val myGen = sessionGeneration
        var earlyVerdictDone = false
        repeat(attempts) { attempt ->
            if (sessionGeneration != myGen) return false
            // v78 SPEED (fast initial connect): the three pre-probe waits used
            // to run SERIALLY on attempt 0 — 400 ms settle → WG handshake
            // wait (≤1.2 s) → VPN-network wait (≤2 s) — up to 3.6 s of dead
            // time before the very first probe. The VPN network (TUN) and the
            // WG handshake mature IN PARALLEL in reality, so both waits now
            // overlap; the 400 ms settle is folded into the handshake window
            // (the handshake can only be answered once the TUN + routes are
            // up, so "handshake seen" already implies "network settled").
            // Healthy WG connects start probing ~0.4-1.6 s earlier; lossy
            // paths retry exactly as before.
            val vpnNet: android.net.Network?
            if (attempt == 0 && selectedIsWireGuard) {
                val coreLog = java.io.File(filesDir, "core.log")
                val startOffset = if (coreLog.exists()) coreLog.length() else 0L
                val warmStart = System.currentTimeMillis()
                // v156: run warm-up awaits inside coroutineScope so cancelling startJob
                // on user Disconnect interrupts them immediately (never leaks on networkResetScope).
                val (landed, net) = kotlinx.coroutines.coroutineScope {
                    val netDef = async(Dispatchers.IO) { awaitVpnNetwork(2_000) }
                    // v82: UDP-egress discriminator on the physical network
                    launch(Dispatchers.IO) { udpOutboundOk() }
                    val hsDef = async(Dispatchers.IO) {
                        awaitWgHandshakeResponse(startOffset, budgetMs = 1_200)
                    }
                    hsDef.await() to netDef.await()
                }
                wgHandshakeLanded = landed
                vpnNet = net
                val waited = System.currentTimeMillis() - warmStart
                EngineLog.step(
                    this,
                    if (landed) "egress: WG handshake landed in ${waited}ms (protectCount=${protectCount.get()}, network wait overlapped) — probing now"
                    else "egress: WG warm-up ended after ${waited}ms without an observed response (protectCount=${protectCount.get()}) — probing anyway (retry loop unchanged)",
                )
            } else {
                // v2.9.18: let the just-raised VPN network settle (routes + DNS
                // hijack) before the very first probe — attempt 1 otherwise dies
                // in ~60 ms (device log) and burns a retry for nothing.
                // v148 CODE147 SPEED: the settle is only needed while the VPN
                // network is still maturing. When it is ALREADY up at verify
                // start (the OVPN openTun path — network raised before
                // verifyEgress began), that wall-clock time already elapsed and
                // the unconditional 400 ms was pure dead time on every connect.
                // Absent network keeps the settle + wait exactly as before.
                if (attempt == 0 && vpnNetworkOrNull() == null) kotlinx.coroutines.delay(400)
                vpnNet = awaitVpnNetwork(2000)
            }
            if (vpnNet == null) {
                EngineLog.step(this, "egress probe ${attempt + 1}/$attempts: VPN network absent — retrying")
                kotlinx.coroutines.delay(300)
                return@repeat
            }
            EngineLog.step(this, "egress probe ${attempt + 1}/$attempts (dns+http end-to-end via VPN network)")
            // v2.9.6: strictly budget each attempt — the platform resolver can
            // hang far past withTimeout on a not-yet-routed tunnel (device
            // log: probe 1 stuck ~70s → user swiped the app away). The whole
            // attempt is capped; time is only spent when BOTH legs fail.
            // v76 SPEED: DNS and HTTP now RACE. The old code awaited the DNS
            // leg to completion (5 s) before even looking at the HTTP result —
            // an HTTP success at 1.2 s still waited out a slow DNS leg, and a
            // dead tunnel burned the full 8 s per attempt (device log: 3 × 8 s
            // = 24.8 s to verdict). First leg to succeed wins, the loser is
            // cancelled; the attempt budget drops to 5 s (DNS leg 3.5 s, HTTP
            // leg 4.8 s) and failed attempts retry after 500 ms.
            val attemptStart = System.currentTimeMillis()
            var verifiedDnsMs: Float? = null
            val attemptBudgetMs = (SettingsRepository.connectTimeoutSec * 1_000L).coerceIn(3_000L, 15_000L)
            val ok = runCatching {
                kotlinx.coroutines.withTimeout(attemptBudgetMs) {
                    // v156: child scope bound to startJob — user Disconnect cancels
                    // both DNS and HTTP probes immediately instead of letting them run detached.
                    kotlinx.coroutines.coroutineScope {
                        val dns = async(Dispatchers.IO) {
                            runCatching {
                                kotlinx.coroutines.withTimeout(3_500) {
                                    io.otared.vpn.traffic.TrafficAnalyzer.dnsResolveViaNetwork(
                                        this@OtaredVpnService, vpnNet, "www.gstatic.com")
                                }
                            }.getOrNull()
                        }
                        val http = async(Dispatchers.IO) {
                            runCatching { kotlinx.coroutines.withTimeout(4_800) { egressHttpProbe() } }.getOrDefault(false)
                        }
                        var dnsDone = false
                        var httpDone = false
                        var wonBy = ""
                        var success = false
                        while (!success && (!dnsDone || !httpDone)) {
                            val won = kotlinx.coroutines.selects.select<Boolean> {
                                if (!dnsDone) dns.onAwait {
                                    dnsDone = true
                                    verifiedDnsMs = it?.toFloat()
                                    (it != null).also { w -> if (w) wonBy = "dns" }
                                }
                                if (!httpDone) http.onAwait {
                                    httpDone = true
                                    it.also { w -> if (w) wonBy = "http" }
                                }
                            }
                            if (won) success = true
                        }
                        if (success) {
                            dns.cancel()
                            http.cancel()
                            EngineLog.step(
                                this@OtaredVpnService,
                                "egress verified end-to-end via $wonBy (${System.currentTimeMillis() - attemptStart}ms" +
                                    (verifiedDnsMs?.let { ", dns ${it.toInt()}ms" } ?: "") + ")",
                            )
                        }
                        success
                    }
                }
            }.getOrDefault(false)
            if (ok) {
                // v2.9.14 NetIntel: learn from the verification — BACKGROUND,
                // never blocks the connect flow (Fast Connect preserved).
                serviceScope.launch {
                    val v6 = runCatching {
                        vpnNet.socketFactory.createSocket().use {
                            it.connect(java.net.InetSocketAddress(
                                java.net.InetAddress.getByName("2001:4860:4860::8888"), 443), 3000)
                            true
                        }
                    }.getOrNull()
                    NetIntelStore.record(v6, verifiedDnsMs?.toInt())
                }
                return true
            }
            if (sessionGeneration == myGen) {
                EngineLog.step(this, "egress probe ${attempt + 1}/$attempts FAILED (dns+http, ${System.currentTimeMillis() - attemptStart}ms) — retrying")
                if (selectedIsWireGuard && attempt == 0) {
                    logWgCoreSnapshot("probe 1 failed")
                }
                // v81 EARLY VERDICT: after the 2nd failed probe — the user may
                // stop before the loop ends (the 19:01 device log stopped at
                // 3/6) — extract the handshake + forwarding evidence NOW so the
                // exported log always carries the verdict.
                if (selectedIsWireGuard && attempt >= 1 && !earlyVerdictDone) {
                    earlyVerdictDone = true
                    runWgEgressVerdict()
                }
                // v117 (brief item 6) FAST VERDICT: the WG handshake ANSWERED =
                // the tunnel is proven two-way at the WG layer. After three
                // failed HTTP/DNS rounds the remaining rounds only delay the
                // verdict (the "connected slowly" report). Break early — the
                // evidence pipeline still decides: NO_FORWARD stops honestly,
                // ANSWERED_NO_DATA keeps the tunnel UP with the warning.
                if (selectedIsWireGuard && wgHandshakeLanded && attempt >= 2) {
                    EngineLog.step(this, "egress: WG handshake already ANSWERED — 3 failed probe rounds are enough; ending the verify loop (v117 speed)")
                    if (sessionGeneration != myGen) return false
                    EngineLog.step(this, "egress FAIL after ${System.currentTimeMillis() - startAt}ms (fast verdict — handshake answered)")
                    if (!earlyVerdictDone) runWgEgressVerdict()
                    return false
                }
            }
            // v76: 800 ms → 500 ms between attempts — the retry gap was dead
            // time on every failed attempt (4 attempts = ~1 s saved per verify)
            kotlinx.coroutines.delay(500)
        }
        if (sessionGeneration != myGen) return false
        EngineLog.step(this, "egress FAIL after ${System.currentTimeMillis() - startAt}ms")
        if (selectedIsWireGuard && !earlyVerdictDone) runWgEgressVerdict()
        return false
    }

    /** v2.6.0: the system VPN network — probes MUST traverse it to prove the
     *  tunnel; on the underlying network a probe success is meaningless. */
    private fun vpnNetworkOrNull(): android.net.Network? {
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        for (n in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(n) ?: continue
            if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) return n
        }
        return null
    }

    /** v82/v2.0.0: the best active physical (non-VPN) network — Wi-Fi/active default preferred over arbitrary allNetworks order. */
    private fun physicalNetworkOrNull(): android.net.Network? {
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        DefaultNetworkMonitor.currentNetwork?.let { cur ->
            val caps = cm.getNetworkCapabilities(cur)
            if (caps != null && !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) return cur
        }
        return io.otared.vpn.traffic.TrafficAnalyzer.underlyingNetwork(this)
    }

    /** v82: verdict of the live UDP-egress test (read by runWgEgressVerdict). */
    @Volatile var udpOutboundVerdict: String = "not tested"

    /**
     * v82: is plain UDP usable on the PHYSICAL network right now (while the
     * TUN is up)? A real DNS query to 1.1.1.1 through a socket created by the
     * physical network's socketFactory — it never routes into the TUN. Any
     * response (even DNS REFUSED) proves a UDP round-trip on this network,
     * which separates "local UDP egress blocked" from "the server's WG
     * service/peer ignores the handshake".
     */
    private fun udpOutboundOk() {
        val phys = physicalNetworkOrNull()
        val verdict = if (phys == null) {
            "no physical network found"
        } else runCatching {
            val q = byteArrayOf(
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x01, 0x00, 0x01,
            )
            java.net.DatagramSocket(null as java.net.SocketAddress?).use { sock ->
                // v82: Network.bindSocket — SocketFactory has no UDP variant and
                // an unprotected socket would route into the TUN.
                phys.bindSocket(sock)
                sock.soTimeout = 1500
                sock.connect(java.net.InetSocketAddress(java.net.InetAddress.getByName("1.1.1.1"), 53))
                sock.send(java.net.DatagramPacket(q, q.size))
                val t0 = System.currentTimeMillis()
                try {
                    sock.receive(java.net.DatagramPacket(ByteArray(512), 512))
                    "OK (DNS 1.1.1.1 answered in ${System.currentTimeMillis() - t0}ms — UDP egress works on this network)"
                } catch (e: java.net.SocketTimeoutException) {
                    "BLOCKED (no answer from 1.1.1.1:53 in 1.5s — UDP egress filtered on this network)"
                }
            }
        }.getOrElse { "error: ${it.message?.take(50) ?: "io"}" }
        udpOutboundVerdict = verdict
        EngineLog.step(this, "wg precheck (physical network, outside the TUN): UDP outbound $verdict")
    }

    /** v80: evidence classification of the last WG egress failure — read by
     *  the alert path right after verifyEgress() returns false (NO_FORWARD =
     *  tunnel up but the server does not forward internet traffic). */
    private var lastWgVerdict: String? = null

    /**
     * v117 (brief item 6): true once the WG handshake RESPONSE was observed on
     * the physical NIC during this session's warm-up (the v82 discriminator).
     * Genuine WG-layer two-way evidence — drives the fast-verdict path that
     * stops burning probe rounds when the tunnel is already proven.
     */
    @Volatile private var wgHandshakeLanded = false

    /**
     * v81: WG egress-failure evidence extraction + verdict, called once after
     * the 2nd failed probe (early — the user may stop before the loop ends)
     * and once when the loop exhausts (guarded by earlyVerdictDone).
     *
     * v2.9.20: WG sessions run the core at DEBUG — the wireguard-go handshake
     * markers live in core.log. A received response flips the verdict: keys
     * and the UDP path are FINE and the failure is inside the tunnel.
     *
     * v80 FORWARDING SIGNATURE: with the handshake answered, the core closes
     * every app flow pushed through the WG endpoint with upload>0 /
     * download 0 B when the server accepts the tunnel but never forwards
     * internet traffic (ip_forward/NAT missing on the server, or the
     * account's data exhausted). Small packets (DNS ~70 B, TCP SYN ~60 B) die
     * the same way, so MTU cannot explain it.
     */
    private fun runWgEgressVerdict() {
        var handshakeAnswered = false
        var zeroReturnFlows = 0
        var sendFailed = false
        var logMissing = false
        runCatching {
            val log = java.io.File(filesDir, "core.log")
            // v102: the WG path never wired coreLogFile before this build —
            // a missing file here means the evidence reader is BLIND, not
            // that the bind never started (the 101 log shipped that false
            // claim; the real 1.14.4 core fires the handshake at start —
            // proven by running the exact on-device config through the
            // official sing-box 1.14.4 binary). Only judge markers when the
            // file exists.
            val tail = if (log.exists()) log.readText().takeLast(120_000).lines() else {
                logMissing = true
                emptyList()
            }
            fun hit(needle: String) = tail.any { it.contains(needle, ignoreCase = true) }
            val markers = buildList {
                if (hit("Sending handshake initiation")) add("handshake initiation SENT")
                if (hit("Received handshake response")) { add("handshake response RECEIVED"); handshakeAnswered = true }
                // v82: a send failure means the bytes never left the phone —
                // a bind problem, NOT a server problem.
                if (hit("failed to send")) { add("SEND FAILURE SEEN"); sendFailed = true }
            }
            zeroReturnFlows = tail.count {
                it.contains("flow closed", ignoreCase = true) &&
                    it.contains("download 0 B", ignoreCase = true)
            }
            EngineLog.step(
                this,
                when {
                    logMissing ->
                        "wg evidence: core.log was NEVER written (pre-v102 build — the WG path did not wire it) — handshake evidence unavailable; update the app and reproduce"
                    markers.isEmpty() ->
                        "wg evidence: no handshake markers in core.log (debug level is on for WG sessions) — the core never logged an initiation; report this log"
                    else ->
                        "wg evidence: ${markers.joinToString(" + ")}; app flows closed with ZERO return bytes: $zeroReturnFlows"
                },
            )
        }
        val serverNoForward = handshakeAnswered && zeroReturnFlows >= 5
        lastWgVerdict = when {
            serverNoForward -> "NO_FORWARD"
            handshakeAnswered -> "ANSWERED_NO_DATA"
            else -> "NO_HANDSHAKE"
        }
        // v84: mirror for the engine's endpoint-candidate rotation.
        lastWgVerdictPublic = lastWgVerdict
        EngineLog.step(
            this,
            when {
                sendFailed ->
                    // v82: send failures = the bytes never left the phone —
                    // client bind problem, the server never saw anything.
                    "wg verdict: the client FAILED to send the handshake (core logged send failures) — the packets never left the phone (bind/patch problem, app-side); report this log"
                serverNoForward ->
                    "wg verdict: handshake ANSWERED + $zeroReturnFlows app flows pushed out with ZERO bytes back — the tunnel is UP but the server does NOT forward internet traffic (server-side ip_forward/NAT missing or the account's data exhausted); no client change can fix this — fix the server or contact the provider"
                handshakeAnswered ->
                    // v110: the code109 session ANSWERED the handshake and still
                    // returned ZERO bytes. With the TUN MTU now capped at 1420
                    // (official-app parity) fragmentation is excluded; what
                    // remains is the DATA plane — a WG server drops every data
                    // packet whose INNER source IP is not in this peer's
                    // server-side AllowedIPs, and the handshake carries no
                    // inner IP, which is exactly why it succeeds while data
                    // dies.
                    "wg verdict: handshake ANSWERED but the tunnel carried no return traffic — keys, peer identity and the UDP path are all fine, and v110 caps the TUN MTU at 1420 (official-app parity) so fragmentation is excluded. What remains is the DATA plane: the server drops data packets whose INNER source IP is outside this peer's server-side AllowedIPs — the handshake carries no inner IP, which is why it succeeds while data dies. Discriminator: connect the OFFICIAL WireGuard app with the same config and BROWSE — if browsing also fails there, this peer's data plane is broken provider-side (wrong tunnel IP / rotated peer) — re-provision the config from the provider; if browsing works there, send this log"
                else ->
                    // v105 2.9.9-parity: no pre-session probe / physical-net
                    // ICMP exists anymore, so the verdict claims only what is
                    // actually measured: the core sent the initiation toward
                    // the configured endpoint and nothing ever came back.
                    // v107 PEER-KEY DISCRIMINANT: a WG server answers by peer
                    // key only — it cannot tell which app sent the packet.
                    // "Old app connects, this app gets silence" therefore
                    // means different tunnel data (or provider-side peer
                    // state changed). The identity fp settles which.
                    "wg verdict: handshake initiation sent but NEVER answered — the server (or something on the path) ignores this initiator. UDP outbound test: $udpOutboundVerdict. " +
                        "A WireGuard server answers by PEER KEY ONLY — it cannot tell which app sent the packet, so if another app connects it uses DIFFERENT tunnel data. Two tests settle it: (1) install the official WireGuard app, import the SAME config — if it also gets silence, the peer is dead provider-side; (2) import the EXACT config file the other app connects with, connect, and compare 'wg-core: tunnel identity fp' in the log — a DIFFERENT fp proves the two tunnels are different data (re-provision the config from the provider); an IDENTICAL fp that still gets silence proves the peer is ignored provider-side (disabled/quota/deleted) — contact the provider"
            },
        )
    }

    private fun egressTcpProbe(): Boolean = runCatching {
        // v2.6.0 REAL-TUNNEL FIX: the old probe used a raw Socket() — if it ran
        // before Android switched the default network to the VPN (device log:
        // "egress ok via tcp (7ms)", physically impossible through a tunnel),
        // it verified the UNDERLYING network and reported CONNECTED on a dead
        // tunnel (timer running, zero traffic). Pin to the VPN network: success
        // is now only possible through the real tunnel.
        val net = vpnNetworkOrNull() ?: return false
        net.socketFactory.createSocket().use { it.connect(java.net.InetSocketAddress("1.1.1.1", 443), 4000); true }
    }.getOrDefault(false)

    private fun egressHttpProbe(): Boolean = runCatching {
        val net = vpnNetworkOrNull() ?: return false
        // v2.6.5: resolve the probe host on the UNDERLYING network — the
        // end-to-end proof is the TLS+HTTP exchange INSIDE the tunnel, not
        // where the name was resolved. On a lossy WG path in-tunnel DoH
        // stalls 3-7 s and the old code stalled BOTH probe legs on it. The
        // DNS leg alone still proves in-tunnel DNS resolution.
        val addr = DefaultNetworkMonitor.currentNetwork?.let { u ->
            runCatching { u.getByName("www.gstatic.com") }.getOrNull()
        } ?: net.getByName("www.gstatic.com") ?: return false
        net.socketFactory.createSocket().use { s ->
            s.connect(java.net.InetSocketAddress(addr, 443), 5000)
            // v2.9.19 audit fix (M1): bound the READ side too — withTimeout
            // cancels the coroutine but NOT a thread blocked in a socket read;
            // on a half-dead tunnel probe threads could strand indefinitely.
            s.soTimeout = 6000
            val ssl = (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(s, "www.gstatic.com", 443, true) as javax.net.ssl.SSLSocket
            ssl.use { t ->
                t.startHandshake()
                t.outputStream.write("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\nUser-Agent: OTARED-VPN/2.6\r\n\r\n".toByteArray())
                t.outputStream.flush()
                val line = java.io.BufferedReader(
                    java.io.InputStreamReader(t.inputStream, Charsets.ISO_8859_1)).readLine()
                line?.contains(" 204") == true
            }
        }
    }.getOrDefault(false)

    /** v2.5.2: public stop hook used by the companion direct-instance stop. */
    fun requestStop() {
        stopService()
    }

    /**
     * v124 BOUNDED ENGINE TEARDOWN: libbox's Box.Close() can stall for minutes
     * draining live connections (hung dials, server streams). Every engine
     * close site — user stop, profile-switch reload guard, engine-requested
     * stop, failure stop — runs through this bounded wrapper, so NO shutdown
     * path can hang the lifecycle. On timeout the caller proceeds: the Java
     * PFD close + forceCloseStaleTunFds() still kill the tunnel at the kernel
     * level, and the next start closes the previous tunnel first.
     */
    private suspend fun boundedEngineClose(timeoutMs: Long, what: String, body: () -> Unit) {
        val result = kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { runCatching { body() } }
        if (result == null) {
            EngineLog.step(this, "engine close TIMEOUT (${timeoutMs}ms): $what — proceeding with teardown")
        } else {
            result.onFailure { EngineLog.step(this, "engine close FAIL: $what — ${it.message}") }
        }
    }

    /** v156: fast, redacted 1-line WireGuard core.log diagnostic snapshot. */
    private fun logWgCoreSnapshot(stage: String) {
        runCatching {
            val log = java.io.File(filesDir, "core.log")
            val tail = if (log.exists()) log.readText().takeLast(32_000).lines() else emptyList()
            val sent = tail.any { it.contains("Sending handshake initiation", ignoreCase = true) }
            val recv = tail.any { it.contains("Received handshake response", ignoreCase = true) }
            val errLine = tail.lastOrNull {
                it.contains("failed to send", ignoreCase = true) ||
                    it.contains("operation not permitted", ignoreCase = true) ||
                    it.contains("missing default interface", ignoreCase = true) ||
                    it.contains("ERROR", ignoreCase = false)
            }?.take(140)
            EngineLog.step(
                this,
                "wg diag ($stage): protectCount=${protectCount.get()}, handshakeSent=$sent, handshakeRecv=$recv" +
                    (errLine?.let { ", lastCoreErr=$it" } ?: ""),
            )
        }
    }

    private fun stopService() {
        // v2.5.0 icon fix: only an already-stopping/stopped service refuses a stop.
        // v156: check STOPPING/STOPPED BEFORE stamping stop_requested so duplicate
        // stop calls never pollute the disconnect timeline.
        if (status.value == ServiceStatus.STOPPING || status.value == ServiceStatus.STOPPED) {
            io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("service already stopped")
            return
        }
        // v127 (D3): stamp the disconnect request for the cancel/disconnect
        // latency measurement (the "stopped" mark closes the interval).
        ConnectTimelineHub.session.mark("stop_requested")
        // v156: cancel any queued Kill Switch engagement immediately on user stop.
        io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("service stop")
        // v124/v156 CANCEL-DURING-CONNECTING: bump generation AND cancel startJob/
        // reconnectJob/watchdogJob SYNCHRONOUSLY so in-flight DNS/HTTP probes abort
        // immediately rather than burning their 5s timeout.
        val wasAcquiring = status.value == ServiceStatus.STARTING ||
            status.value == ServiceStatus.VERIFYING ||
            status.value == ServiceStatus.RECONNECTING
        if (wasAcquiring) {
            if (selectedIsWireGuard) logWgCoreSnapshot("aborted during ${status.value}")
            sessionGeneration++
            EngineLog.step(this, "stop: start in flight — generation bumped, pending connect aborted")
        }
        // user-initiated stop: suppress auto-reconnect before the engine closes
        SettingsRepository.startedByUser = false
        SessionRestore.clear(this) // v2.9.22-stable (69): deliberate end — never restore
        setStatus(ServiceStatus.STOPPING)
        startJob?.cancel()
        startJob = null
        reconnectJob?.cancel()
        reconnectJob = null
        watchdogJob?.cancel()
        if (receiverRegistered) {
            runCatching { unregisterReceiver(receiver) }
            receiverRegistered = false
        }
        GlobalScope.launch(Dispatchers.IO) {
            runCatching { DefaultNetworkMonitor.stop() }
            DefaultNetworkMonitor.onNetworkChanged = null
            // v2.5.0 icon fix — ORDER matters: the engine (libbox) holds its own
            // reference to the TUN fd. Closing the Java PFD first left the Go
            // side holding a live fd (and the system VPN up) until closeService
            // finished — and if closeService stalled, the VPN key icon stayed in
            // the status bar. Stop the ENGINE first, then close the handle.
            if (commandServerReady) {
                // v2.5.3: the tun fd is OWNED by the Go engine (openTun detaches
                // it) — closeService() is the ONLY path that releases it, and a
                // silent failure left zombie tun interfaces (tun0..tun12 on the
                // reported device). Log the result and retry once on failure.
                // v124 DISCONNECT-DELAY ROOT FIX: closeService() used to be
                // UNBOUNDED — when libbox's Box.Close() stalls draining live
                // connections (server streams, hung dials), this coroutine sat
                // blocked for minutes BEFORE onServiceStopped() ever ran: the UI
                // stayed STOPPING, the hero button stayed disabled and the user
                // had to force-close the app to recover. The close is now
                // BOUNDED — on timeout the teardown continues regardless: the
                // Java PFD + forceCloseStaleTunFds() below still kill the TUN at
                // the kernel level (the tunnel is factually dead), the session is
                // finalized and the service released. A lingering Go-side object
                // costs memory only; the next start closes the previous tunnel
                // first (startServiceInternal reload guard).
                val t0 = android.os.SystemClock.elapsedRealtime()
                var closed = kotlinx.coroutines.withTimeoutOrNull(4_000) {
                    runCatching { commandServer.closeService() }
                } ?: run {
                    EngineLog.step(this@OtaredVpnService, "engine close TIMEOUT (4s) — proceeding with TUN teardown")
                    null
                }
                if (closed == null || closed.isFailure) {
                    closed = kotlinx.coroutines.withTimeoutOrNull(2_000) {
                        runCatching { commandServer.closeService() }
                    } ?: runCatching { error("closeService timed out again") }
                }
                closed
                    .onSuccess { EngineLog.step(this@OtaredVpnService, "engine stopped in ${android.os.SystemClock.elapsedRealtime() - t0}ms") }
                    .onFailure {
                        commandServer.setError("android: close service: ${it.message}")
                        EngineLog.step(this@OtaredVpnService, "engine stop FAIL: ${it.message} — tun may leak")
                    }
                runCatching { boundedEngineClose(2_000, "command server close") { commandServer.close() } }
                commandServerReady = false
            }
            tunFileDescriptor?.let { runCatching { it.close() } }
            tunFileDescriptor = null
            tunFdHandle = null; tunFdNumber = null
            // v2.6.1: the PFD above was disarmed by detachFd() — its close()
            // never released the session (device-proven). The real release:
            forceCloseStaleTunFds()
            runCatching { Libbox.discardPowerReportDraft() }
            // v2.6.2: core.log lives in filesDir — cap its growth on stop
            runCatching {
                java.io.File(filesDir, "core.log").takeIf { it.length() > 512_000 }?.delete()
            }
            // v2.5.4: reclaim IMMEDIATELY — notification/foreground/stopSelf fire
            // before the tun verification, so Android starts tearing the VPN
            // session down right away (the 1.5s polling previously delayed the
            // reclaim and widened the reconnect race). lastConnectedAt is NOT
            // touched here — it marks the verified session START; the end time is
            // recorded separately for session reports.
            sessionGeneration++ // v2.6.1: invalidate in-flight verifications
            EngineController.onServiceStopped()
            EngineController.onKillSwitchReleased()
            withContext(Dispatchers.Main) {
                setStatus(ServiceStatus.STOPPED)
                // v127 (D3): disconnect latency = stop_requested → stopped.
                ConnectTimelineHub.session.mark("stopped")
                EngineLog.step(this@OtaredVpnService, "disconnect timeline: ${ConnectTimelineHub.session.summaryLine()}")
                NotificationManagerCompatSafe.cancel(this@OtaredVpnService, NOTIFICATION_ID)
                // the foreground state must be dropped explicitly — stopSelf alone
                // can leave the service in a lingering foreground state on some
                // OEM builds, keeping system VPN UI elements alive
                runCatching { androidx.core.app.ServiceCompat.stopForeground(this@OtaredVpnService, androidx.core.app.ServiceCompat.STOP_FOREGROUND_REMOVE) }
                stopSelf()
            }
            SettingsRepository.lastSessionEndAt = System.currentTimeMillis()
            // v2.5.4: observe the tun release AFTER full teardown — this now
            // watches the framework's actual reclaim instead of a service that
            // was still foreground, so WARN here is the definitive truth.
            run {
                var lingering = listOf<String>()
                var released = false
                for (attempt in 1..8) {
                    kotlinx.coroutines.delay(250)
                    val nis = java.net.NetworkInterface.getNetworkInterfaces() ?: java.util.Collections.emptyEnumeration<java.net.NetworkInterface>()
                    lingering = nis.asSequence().map { it.name }.filter { it.startsWith("tun") }.toList()
                    if (lingering.isEmpty()) { released = true; break }
                    // v2.9.0: escalate — a lingering tun from THIS process can be
                    // force-closed; from a dead previous process only the kernel
                    // reclaim helps, so keep watching a little longer.
                    if (attempt >= 3) runCatching { forceCloseStaleTunFds() }
                }
                if (released) {
                    VpnConflictDetector.recordOwnTunnelClosed()
                    EngineLog.step(this@OtaredVpnService, "tunnel closed — tun released")
                }
                else {
                    // v2.9.20: only OUR fds keep a tun alive. If this process
                    // holds no /dev/tun fd, the lingering interface belongs to
                    // someone else — on the reported Xiaomi (v2.9.19 log) a
                    // "tun1" appeared mid-session and reclaimed itself minutes
                    // later: the modem's IWLAN/WiFi-calling tunnel, not ours.
                    // Warning about a "leak" there is a false alarm.
                    if (heldTunFdCount() == 0) {
                        EngineLog.step(
                            this@OtaredVpnService,
                            "tun $lingering still present but held by ANOTHER owner (no tun fd in this process) — external interface (e.g. WiFi-calling/IWLAN modem tunnel), not a leak",
                        )
                    } else {
                        EngineLog.step(this@OtaredVpnService, "WARN: tun still present after stop: $lingering — the VPN key icon may linger until reboot")
                        io.otared.vpn.data.SecurityEventLog.shared(this@OtaredVpnService).record(
                            "LEAK_WARNING",
                            "tun interface still present after stop: $lingering — VPN key icon may linger; a reboot clears it",
                        )
                    }
                }
            }
        }
    }

    private fun reasonLabel(reason: io.otared.core.net.ConnectionDiagnostics.Reason): String =
        OtaredApplication.instance.getString(
            when (reason) {
                io.otared.core.net.ConnectionDiagnostics.Reason.DNS_FAILURE -> R.string.reason_dns
                io.otared.core.net.ConnectionDiagnostics.Reason.TLS_FAILURE -> R.string.reason_tls
                io.otared.core.net.ConnectionDiagnostics.Reason.REALITY_FAILURE -> R.string.reason_reality
                io.otared.core.net.ConnectionDiagnostics.Reason.AUTH_FAILURE -> R.string.reason_auth
                io.otared.core.net.ConnectionDiagnostics.Reason.INVALID_UUID -> R.string.reason_uuid
                io.otared.core.net.ConnectionDiagnostics.Reason.TRANSPORT_MISMATCH -> R.string.reason_transport
                io.otared.core.net.ConnectionDiagnostics.Reason.TIMEOUT -> R.string.reason_timeout
                io.otared.core.net.ConnectionDiagnostics.Reason.SERVER_UNREACHABLE -> R.string.reason_unreachable
                io.otared.core.net.ConnectionDiagnostics.Reason.UNSUPPORTED_PROTOCOL -> R.string.reason_unsupported
                io.otared.core.net.ConnectionDiagnostics.Reason.CORE_INIT_FAILURE -> R.string.reason_core_init
                io.otared.core.net.ConnectionDiagnostics.Reason.PERMISSION_MISSING -> R.string.reason_permission
                io.otared.core.net.ConnectionDiagnostics.Reason.TUNNEL_BUSY -> R.string.reason_busy
                io.otared.core.net.ConnectionDiagnostics.Reason.UNKNOWN -> R.string.reason_unknown
            },
        )

    private suspend fun stopAndAlert(
        alert: Alert,
        rawMessage: String?,
        preserveUserStarted: Boolean = false,
    ) {
        // v2.9.22-stable (69): an engine-failure stop is deliberate — a failing
        // profile must never re-trigger the process-death restore loop.
        SessionRestore.clear(this)
        // specific reason over generic failure: classify the raw engine error
        val reason = io.otared.core.net.ConnectionDiagnostics.classify(rawMessage)
        val message = rawMessage?.let {
            if (reason == io.otared.core.net.ConnectionDiagnostics.Reason.UNKNOWN) it
            else "$it — ${reasonLabel(reason)}"
        }
        // Phase 1 watchdog fix: when the watchdog hands off to scheduleAutoReconnect,
        // preserve startedByUser so the reconnect coroutine is not aborted after 2s.
        if (!preserveUserStarted) {
            SettingsRepository.startedByUser = false
        }
        watchdogJob?.cancel()
        tunFileDescriptor?.let { runCatching { it.close() } }
        tunFileDescriptor = null
        // v2.9.19 audit fix (H5): mirror stopService's release machinery —
        // a failed start used to close only the detached (no-op) PFD and
        // leaked the real tun fd when closeService failed, left a stale
        // tunFdHandle feeding TradeIntel integrity checks, and kept the
        // network-change callback pointing at a dead session.
        tunFdHandle = null; tunFdNumber = null
        forceCloseStaleTunFds()
        sessionGeneration++
        DefaultNetworkMonitor.onNetworkChanged = null
        runCatching { DefaultNetworkMonitor.stop() }
        if (commandServerReady) {
            // v124: bounded — the failure-stop path must be as responsive as
            // the user-stop path (same libbox stall risk).
            boundedEngineClose(4_000, "stopAndAlert: engine") { commandServer.closeService() }
        }
        runCatching { boundedEngineClose(2_000, "stopAndAlert: command server") { commandServer.close() } }
        commandServerReady = false
        if (receiverRegistered) {
            runCatching { unregisterReceiver(receiver) }
            receiverRegistered = false
        }
        EngineController.onServiceFailed(alert, message)
        withContext(Dispatchers.Main) {
            setStatus(ServiceStatus.STOPPED)
            // v127 (D3): the failure path closes the same timeline interval.
            ConnectTimelineHub.session.mark("stopped")
            // the status notification must never outlive the service
            NotificationManagerCompatSafe.cancel(this@OtaredVpnService, NOTIFICATION_ID)
            NotificationManagerCompatSafe.alert(this@OtaredVpnService, alert, message)
            // v2.9.0: same rule as stopService — stopSelf alone can leave a
            // lingering foreground state (and the system VPN key icon) on some
            // OEM builds; drop it explicitly.
            runCatching { androidx.core.app.ServiceCompat.stopForeground(this@OtaredVpnService, androidx.core.app.ServiceCompat.STOP_FOREGROUND_REMOVE) }
            stopSelf()
        }
    }

    override fun onRevoke() {
        stopService()
    }

    override fun onDestroy() {
        instance = null // v2.5.2: never keep a zombie reference
        if (receiverRegistered) {
            runCatching { unregisterReceiver(receiver) }
            receiverRegistered = false
        }
        // v2.9.19 audit fix (M3): cancel scopes and close the channel —
        // watchdog/auto-reconnect coroutines used to outlive the destroyed
        // service and could restart a tunnel that no foreground service
        // could then stop (a tunnel with no owner).
        watchdogJob?.cancel()
        runCatching { serviceScope.cancel() }
        runCatching { networkResetScope.cancel() }
        runCatching { idleUpdates.close() }
        super.onDestroy()
    }

    // ---------- CommandServerHandler ----------

    override fun serviceStop() {
        NotificationManagerCompatSafe.cancel(this, NOTIFICATION_ID)
        setStatus(ServiceStatus.STOPPING)
        // v2.5.0: engine requested the stop — close the engine FIRST, then the
        // Java-side PFD handle (see stopService for the ordering rationale).
        serviceScope.launch(Dispatchers.IO) {
            // v124: bounded teardown — an engine-requested stop must not hang
            // either (same libbox stall risk as the user-initiated path).
            if (commandServerReady) {
                boundedEngineClose(4_000, "serviceStop: engine") { commandServer.closeService() }
            }
            boundedEngineClose(2_000, "serviceStop: command server") { commandServer.close() }
            commandServerReady = false
            tunFileDescriptor?.let { runCatching { it.close() } }
            tunFileDescriptor = null
            tunFdHandle = null; tunFdNumber = null
            // v2.6.1: the PFD above was disarmed by detachFd() — its close()
            // never released the session (device-proven). The real release:
            forceCloseStaleTunFds()
            withContext(Dispatchers.Main) {
                setStatus(ServiceStatus.STOPPED)
                runCatching { androidx.core.app.ServiceCompat.stopForeground(this@OtaredVpnService, androidx.core.app.ServiceCompat.STOP_FOREGROUND_REMOVE) }
                stopSelf()
            }
        }
        // Keep the UI toggle in sync when the engine dies externally, and record history.
        EngineController.onServiceStopped()
        ConnectionHistory.record(
            "SINGBOX", ProfileRepository.selectedProfile()?.displayName ?: "",
            "DISCONNECT", detail = "engine requested stop",
        )
        if (SettingsRepository.startedByUser && SettingsRepository.autoReconnect) {
            scheduleAutoReconnect()
        } else {
            SettingsRepository.startedByUser = false
        }
    }

    /** Auto-reconnect: bounded retries with backoff when the engine drops unexpectedly. */
    private fun scheduleAutoReconnect(retry: Int = 0) {
        if (retry >= 3) {
            SettingsRepository.startedByUser = false
            sessionGeneration++ // v2.6.1: invalidate in-flight verifications
            EngineController.onServiceStopped()
            WireGuardEngine.onReconnectGiveUp()
            return
        }
        EngineController.onReconnecting()
        reconnectJob?.cancel()
        reconnectJob = serviceScope.launch(Dispatchers.IO) {
            // Otared Core audit Phase 3C: bounded backoff WITH JITTER — the base
            // curve (2/5/10s) is preserved; the ±20% spread desynchronizes
            // retries so a shared network flap cannot start a reconnect
            // storm that hammers DNS/endpoint at the same instant.
            kotlinx.coroutines.delay(
                io.otared.core.net.RecoveryBackoff.delayMs(retry, listOf(2_000L, 5_000L, 10_000L)),
            )
            if (!SettingsRepository.startedByUser) {
                EngineController.onServiceStopped()
                return@launch
            }
            // the stop may have been part of a WireGuard/OpenVPN handoff —
            // restarting here races the other engine for the TUN. EXCEPTION:
            // in WG core mode the WireGuard TUN IS this service (pendingWgConfig
            // set) — the reconnect below must restart it, not skip.
            if (OtaredVpnService.pendingWgConfig == null && ConnectionCoordinator.wireGuardOwnsTun()) {
                EngineLog.step(this@OtaredVpnService, "auto-reconnect skipped: WireGuard owns the TUN")
                SettingsRepository.startedByUser = false
                EngineController.onServiceStopped()
                return@launch
            }
            if (OpenVpnEngine.state.value == OvpnState.CONNECTING || OpenVpnEngine.state.value == OvpnState.CONNECTED) {
                EngineLog.step(this@OtaredVpnService, "auto-reconnect skipped: OpenVPN owns the TUN")
                SettingsRepository.startedByUser = false
                EngineController.onServiceStopped()
                return@launch
            }
            EngineLog.step(this@OtaredVpnService, "auto-reconnect attempt ${retry + 1}")
            // v153.4 WG STRONGER RECONNECT: a WireGuard reconnect re-drives
            // the engine's full connect path — fresh DNS resolution, fresh
            // endpoint injection, rebuilt config — instead of restarting the
            // service with the stale pre-built JSON (a carrier re-assignment
            // or changed DNS record between drops left every retry hitting
            // the dead endpoint). Falls back to the generic restart when the
            // active tunnel can no longer be resolved.
            if (OtaredVpnService.pendingWgConfig != null) {
                val tunnel = WireGuardEngine.activeTunnelId.value?.let { id ->
                    io.otared.vpn.data.WgTunnelRepository.get(id)
                }
                if (tunnel != null) {
                    EngineLog.step(
                        this@OtaredVpnService,
                        "auto-reconnect: WireGuard — re-resolving endpoint and rebuilding config (v153.4)",
                    )
                    WireGuardEngine.connect(this@OtaredVpnService, tunnel, allowWhileReconnecting = true)
                    return@launch
                }
                EngineLog.step(this@OtaredVpnService, "auto-reconnect: WG tunnel no longer resolvable — generic restart")
            }
            // v2.9.19 audit fix (M3): never restart from a destroyed instance —
            // a restart owned by a dead service could not be stopped again.
            if (OtaredVpnService.instance !== this@OtaredVpnService) {
                EngineController.onServiceStopped()
                return@launch
            }
            runCatching { OtaredApplication.instance.setupLibbox() }
            startCommandServer()
            registerReceiverCompat() // v2.9.19 (M2): re-register for the new session
            runCatching { startServiceInternal() }
                .onFailure {
                    if (SettingsRepository.startedByUser) scheduleAutoReconnect(retry + 1)
                    else EngineController.onServiceStopped()
                }
        }
    }

    override fun serviceReload() {
        runBlockingCompat { reloadService() }
    }

    private suspend fun reloadService() {
        val selected = ProfileRepository.selectedProfile() ?: return
        val configJson = runCatching { selected.buildSingBoxConfig() }.getOrNull() ?: return
        val override = OverrideOptions().apply { autoRedirect = false }
        runCatching { commandServer.startOrReloadService(configJson, override) }
    }

    private fun runBlockingCompat(block: suspend () -> Unit) {
        kotlinx.coroutines.runBlocking { block() }
    }

    override fun getSystemProxyStatus(): SystemProxyStatus? = null

    override fun setSystemProxyEnabled(enabled: Boolean) {
        serviceReload()
    }

    override fun triggerNativeCrash() {
        Thread {
            Thread.sleep(200)
            throw RuntimeException("otared: debug native crash")
        }.start()
    }

    override fun writeDebugMessage(message: String?) {
        android.util.Log.d(TAG, message ?: "")
    }

    override fun connectSSHAgent(): Int = -1

    // ---------- PlatformInterface ----------

    override fun localDNSTransport(): io.nekohasekai.libbox.LocalDNSTransport? {
        if (!localDnsLogged) {
            localDnsLogged = true
            EngineLog.step(this, "localDNSTransport (first call)")
        }
        return null
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        // v2.9.19: protect exactly ONCE per fd and count it — proves whether
        // the WireGuard bind sockets actually go through VpnService.protect.
        // v86: log EVERY call up to 8 — the once-only log hid the later calls
        // ("1 socket(s) so far" was the count AT THE FIRST CALL; the WG bind's
        // own call, if any, was invisible in the 85 report).
        val count = protectCount.incrementAndGet()
        if (!protect(fd)) {
            val fdTarget = runCatching {
                android.system.Os.readlink("/proc/self/fd/$fd")
            }.getOrNull() ?: "unknown"
            if (count <= 8) {
                EngineLog.step(this, "protect fd=$fd FAIL at dial time (call #$count, target=$fdTarget) — retry + physical-bind fallback (v114)")
            }
            Thread.sleep(50) // libbox JNI callback thread — no coroutine scope here
            val retried = runCatching { protect(fd) }.getOrDefault(false)
            if (retried) {
                if (count <= 8) EngineLog.step(this, "protect fd=$fd OK on retry (call #$count)")
            } else if (bindFdToPhysicalNetwork(fd)) {
                if (count <= 8) {
                    EngineLog.step(this, "protect fd=$fd retried FAIL — fd bound to the physical network instead (routing-loop safe, v114)")
                }
            } else {
                error("android: protect(fd) failed — retry and physical-network bind both rejected fd=$fd ($fdTarget)")
            }
        }
        if (count <= 8) {
            EngineLog.step(
                this,
                "protect: fd=$fd ok — socket #$count protected via VpnService.protect (v86 logs every call ≤8)",
            )
        }
    }

    /**
     * v114: bind an outbound fd to the physical network (an INTERNET-capable
     * network that is NOT the VPN) — the socket then cannot route through our
     * own tunnel, which is the whole point of protect(). Returns false when
     * no physical network can be found (airplane mode gaps, etc.).
     * adoptFd() WRAPS the raw fd (no dup, no ownership change) and detachFd()
     * releases ownership WITHOUT closing — the engine keeps using the socket.
     */
    private fun bindFdToPhysicalNetwork(fd: Int): Boolean = runCatching {
        val cm = getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
        val physical = cm.allNetworks.firstOrNull { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
            caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
        } ?: return false
        // v137: this adopt→detach window takes ownership of the fd for its
        // duration — under the SAME lock as forceCloseStaleTunFds, so the
        // stale-fd closer can never adoptFd an fd that is owned HERE (the
        // fdsan exchange abort is fatal and uncatchable — the 11-27 crash).
        synchronized(tunFdCloseLock) {
            val pfd = android.os.ParcelFileDescriptor.adoptFd(fd)
            try {
                physical.bindSocket(pfd.fileDescriptor)
            } finally {
                pfd.detachFd() // leave the fd open — the engine still owns it
            }
        }
        true
    }.getOrDefault(false).also { ok ->
        if (!ok && protectCount.get() <= 8) EngineLog.step(this, "physical-bind fallback: no usable physical network — fd=$fd left unprotected")
    }

    private fun currentTunInterfaceNames(): List<String> {
        val nis = java.net.NetworkInterface.getNetworkInterfaces() ?: return emptyList()
        return nis.asSequence().map { it.name }.filter { it.startsWith("tun") }.toList()
    }

    /** v2.6.1: every tun fd handed to libbox via detachFd() — openTun records
     *  it here so the stop path can release what libbox never does. */
    private val tunFdNumbers = java.util.concurrent.ConcurrentLinkedQueue<Int>()

    /** v2.6.1: bumped on every start/stop — verification results from an OLD
     *  generation must never mark the NEW session CONNECTED (device log: the
     *  verifier of a stopped session survived the stop, probed the next
     *  session's tunnel and started the timer a second time). */
    @Volatile private var sessionGeneration = 0L

    /** v2.6.1: force-close tun fds libbox never released. openTun() detaches
     *  the fd and the stored PFD close() is a no-op afterwards; libbox does
     *  not close platform tun fds either, so interfaces lingered for hours
     *  (tun0..tun4 in the device log) and every reconnect paid a 1.6s
     *  stale-teardown wait. Each fd is closed ONLY if the kernel still
     *  identifies it as a tun device — a recycled fd number is never touched. */
    // ---------- v2.9.0 / v156: real-disconnect session watchdog ----------
    // v156 Android 16 SELinux fix: reading /sys/class/net/*/statistics/* is
    // denied by SELinux (sysfs_net) on Android 11–16, which made tunByteCounter()
    // always return null and silently disabled the watchdog. Use Android's
    // official per-UID TrafficStats counters instead (zero SELinux denials).
    private fun tunByteCounter(): Long? = runCatching {
        val uid = Process.myUid()
        val rx = android.net.TrafficStats.getUidRxBytes(uid)
        val tx = android.net.TrafficStats.getUidTxBytes(uid)
        if (rx == android.net.TrafficStats.UNSUPPORTED.toLong() ||
            tx == android.net.TrafficStats.UNSUPPORTED.toLong()
        ) null else rx + tx
    }.getOrNull()

    /**
     * v76: the watchdog verdict probe is DNS-through-the-tunnel (end-to-end:
     * tun -> hijack-dns -> DoH over the proxy). The old bare TCP connect()
     * answered "alive" the moment gvisor ACCEPTED the local connection —
     * before the upstream dial (the v2.6.3 finding) — so on the default
     * mixed stack a dead tunnel never tripped the watchdog: the session
     * lingered with the CONNECTED badge while nothing flowed. DNS only
     * succeeds when the proxy actually carries traffic.
     */
    private suspend fun egressOnce(): Boolean = kotlinx.coroutines.withContext(Dispatchers.IO) {
        runCatching {
            val net = vpnNetworkOrNull() ?: return@withContext false
            kotlinx.coroutines.withTimeout(3_500) {
                io.otared.vpn.traffic.TrafficAnalyzer.dnsResolveViaNetwork(
                    this@OtaredVpnService, net, "www.gstatic.com", timeoutMs = 3_000,
                ) != null
            }
        }.getOrDefault(false)
    }

    private fun startSessionWatchdog(gen: Long) {
        watchdogJob?.cancel()
        watchdogJob = serviceScope.launch(Dispatchers.IO) {
            var lastBytes = -1L
            var flat = 0
            while (true) {   // delay() throws on cancel — the job exits
                val pm = runCatching { OtaredApplication.instance.powerManager }.getOrNull()
                val interactive = runCatching { pm?.isInteractive ?: true }.getOrDefault(true)
                val doze = runCatching { pm?.isDeviceIdleMode ?: false }.getOrDefault(false)
                val intervalMs = when {
                    doze -> 60_000L
                    !interactive -> 45_000L
                    else -> 15_000L
                }
                kotlinx.coroutines.delay(intervalMs)
                if (status.value != ServiceStatus.STARTED) return@launch
                if (sessionGeneration != gen) return@launch
                val bytes = tunByteCounter() ?: continue
                if (lastBytes >= 0 && bytes == lastBytes) flat++ else { flat = 0; lastBytes = bytes }
                if (flat >= 2 && !egressOnce()) {
                    // v76 AUTO-HEAL: one dead window used to kill the session
                    // immediately — a 20 s Wi-Fi hiccup or a Doze network pause
                    // on aggressive OEM builds (Xiaomi/HyperOS) then cost a full
                    // reconnect. First nudge the engine: resetNetwork rebinds the
                    // sockets to the (possibly changed) underlying network without
                    // dropping the tunnel. Only when the re-probe still fails is
                    // the session declared dead and handed to auto-reconnect.
                    EngineLog.step(this@OtaredVpnService, "watchdog: traffic flat ~24s + egress probe failed — auto-heal attempt (resetNetwork)")
                    if (commandServerReady) runCatching { commandServer.resetNetwork() }
                    kotlinx.coroutines.delay(3_000)
                    if (sessionGeneration != gen || status.value != ServiceStatus.STARTED) return@launch
                    if (egressOnce()) {
                        EngineLog.step(this@OtaredVpnService, "watchdog: auto-heal OK after resetNetwork — session kept")
                        flat = 0
                        continue
                    }
                    if (commandServerReady) runCatching { commandServer.resetNetwork() }
                    kotlinx.coroutines.delay(5_000)
                    if (sessionGeneration != gen || status.value != ServiceStatus.STARTED) return@launch
                    if (egressOnce()) {
                        EngineLog.step(this@OtaredVpnService, "watchdog: auto-heal OK on second attempt — session kept")
                        flat = 0
                        continue
                    }
                    EngineLog.step(this@OtaredVpnService, "watchdog: tunnel dead after two heal attempts — real disconnect")
                    // v76 FIX: stopAndAlert cancels watchdogJob — which is THIS
                    // coroutine. The old inline call died at its withContext
                    // (Main) suspension, so scheduleAutoReconnect() below never
                    // ran and a watchdog-detected death never auto-reconnected
                    // (sessions ended and stayed dead until a manual tap).
                    // Run the teardown + reconnect handoff in a fresh job.
                    val wasUserStarted = SettingsRepository.startedByUser
                    val shouldReconnect = wasUserStarted && SettingsRepository.autoReconnect
                    serviceScope.launch(Dispatchers.IO) {
                        stopAndAlert(
                            Alert.SERVER_UNREACHABLE,
                            "session watchdog: tunnel stopped relaying traffic (no bytes ~24s, egress failed after auto-heal)",
                            preserveUserStarted = shouldReconnect,
                        )
                        if (shouldReconnect) scheduleAutoReconnect()
                    }
                    return@launch
                }
                if (flat >= 2) flat = 0   // healthy idle — probe passed, keep watching
            }
        }
    }

    /**
     * v2.9.20: number of /dev/tun file descriptors THIS process still holds.
     * A tun interface only survives while some fd references it — when the
     * count is zero, any tun* interface in the enumeration belongs to another
     * owner (modem IWLAN tunnel etc.) and must not be reported as our leak.
     */
    private fun heldTunFdCount(): Int {
        val fds = java.io.File("/proc/self/fd").listFiles() ?: return 0
        var count = 0
        for (f in fds) {
            val target = runCatching { android.system.Os.readlink(f.absolutePath) }.getOrNull() ?: continue
            if (target.startsWith("/dev/tun")) count++
        }
        return count
    }

    private fun forceCloseStaleTunFds() {
        // v137 fdsan fix (crash-buffer SIGABRT, 11-27 20:16: "failed to
        // exchange ownership of file descriptor ... expected to be unowned"):
        // adoptFd() is a fatal, UNcatchable fdsan ownership exchange — two
        // concurrent callers (stop path + start-reload teardown, or the bind
        // helper's adopt→detach window) adopting the same fd aborted the
        // process. Serialized now: one closer at a time, and the bind helper's
        // owned window waits behind this lock instead of racing it.
        synchronized(tunFdCloseLock) {
            for (fd in tunFdNumbers.toList()) {
                val target = runCatching { android.system.Os.readlink("/proc/self/fd/$fd") }.getOrNull() ?: ""
                if (!target.contains("tun")) { tunFdNumbers.remove(fd); continue }
                val closed = runCatching { android.os.ParcelFileDescriptor.adoptFd(fd).close() }
                if (closed.isSuccess) {
            VpnConflictDetector.recordOwnTunnelClosed()
            EngineLog.step(this, "stale tun fd=$fd force-closed ($target)")
        }
                tunFdNumbers.remove(fd)
            }
        }
    }

    /** v137: single-flight guard for adoptFd()-based tun fd closes (fdsan race). */
    private val tunFdCloseLock = Any()

    override fun openTun(options: TunOptions): Int {
        EngineLog.step(this, "openTun mtu=${options.mtu}")
        if (VpnService.prepare(this) != null) error("android: missing VPN permission")
        val builder = Builder()
            .setSession("OtaredVPN")
            .setMtu(options.mtu)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
            // v2.0.0 Wi-Fi compatibility: let Android dynamically follow the active
            // system underlying network (Wi-Fi <-> Mobile Data) instead of pinning.
            runCatching { builder.setUnderlyingNetworks(null) }
        }
        if (SettingsRepository.allowBypass) {
            builder.allowBypass()
        }
        val inet4 = options.inet4Address
        while (inet4.hasNext()) {
            val p = inet4.next()
            builder.addAddress(p.address(), p.prefix())
        }
        val inet6 = options.inet6Address
        var hasInet6 = false
        while (inet6.hasNext()) {
            val p = inet6.next()
            builder.addAddress(p.address(), p.prefix())
            hasInet6 = true
        }
        if (options.autoRoute) {
            val dnsAddresses = options.dnsServerAddress
            while (dnsAddresses.hasNext()) {
                val dns = dnsAddresses.next()
                // v2.9.14: a v6 DNS server on a v4-only TUN is an entry the OS
                // can never reach — every resolver that picks it times out
                // before the v4 fallback answers (slow first lookup for MANY
                // apps = the Telegram-works/YouTube-hangs cross-app pattern).
                if (!hasInet6 && dns.contains(":")) continue
                builder.addDnsServer(dns)
            }
            builder.addRoute("0.0.0.0", 0)
            // v2.9.14: claim ::/0 ONLY when the TUN actually carries an IPv6
            // address. Capturing ::/0 without a v6 source address on the TUN
            // left v6-preferred apps hanging on a dead path instead of
            // falling back to working IPv4 immediately.
            if (hasInet6) builder.addRoute("::", 0)
        }
        // Split tunneling is handled through engine config via OverrideOptions; if the
        // platform passes include/exclude lists through TunOptions apply them too.
        val include = options.includePackage
        if (include != null && include.hasNext()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                while (include.hasNext()) builder.addAllowedApplication(include.next())
            }
        }
        val exclude = options.excludePackage
        if (exclude != null && exclude.hasNext()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                while (exclude.hasNext()) builder.addDisallowedApplication(exclude.next())
            }
        }
        builder.setBlocking(false)
        // v2.5.4: Android tears the PREVIOUS session's tun interface down
        // asynchronously after the service stops — reconnecting too fast stacks
        // interfaces (device log: tun0..tun3 alive 50s+ on Xiaomi/Android 16).
        // Give the framework a bounded moment to reclaim before establishing.
        // establish() revokes any prior session anyway; this only prevents
        // interface stacking and stale routing during rapid reconnects.
        // v2.6.1: release zombie fds BEFORE waiting — stale interfaces vanish
        // immediately and fast reconnects skip the teardown wait entirely
        // v156 FAST OPENTUN (Dec 17 device log fix):
        // Previously openTun slept 1,600ms (8 × 200ms) whenever ANY tun* existed
        // (e.g. modem IWLAN tun0), EVEN WHEN heldTunFdCount() == 0 (this process
        // owns zero /dev/tun FDs). Skip the sleep immediately (0ms) when we hold
        // no tun FD; only poll briefly (50ms steps, max 600ms) if our own FD was
        // just closed and is still reclaiming.
        val ownedBeforeClose = heldTunFdCount()
        forceCloseStaleTunFds()
        run {
            val stale = currentTunInterfaceNames()
            if (stale.isNotEmpty()) {
                if (ownedBeforeClose == 0 && heldTunFdCount() == 0) {
                    EngineLog.step(this, "openTun: external tun present ($stale, heldTunFds=0) — skipping teardown wait (0ms, v156)")
                } else {
                    EngineLog.step(this, "openTun: waiting for our stale tun teardown: $stale (owned=$ownedBeforeClose)")
                    var waited = 0
                    var remaining = stale
                    while (waited < 600) {
                        Thread.sleep(50); waited += 50
                        remaining = currentTunInterfaceNames()
                        if (remaining.isEmpty() || heldTunFdCount() == 0) {
                            EngineLog.step(this, "openTun: stale tun cleared in ~${waited}ms")
                            break
                        }
                    }
                    if (remaining.isNotEmpty()) EngineLog.step(this, "openTun: proceeding with tun present after ${waited}ms: $remaining")
                }
            }
        }
        val pfd = builder.establish()
            ?: run {
                EngineLog.step(this, "openTun establish FAIL (another VPN active or permission revoked)")
                error("android: establish() failed (another VPN active or permission revoked)")
            }
        tunFileDescriptor = pfd
            tunFdHandle = pfd?.fileDescriptor
        val fd = pfd.detachFd()
        tunFdNumbers.add(fd)
        tunFdNumber = fd // v2.9.23 (73): raw number for integrity checks (see companion)
        EngineLog.step(this, "tun established fd=$fd")
        return fd
    }

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String?,
        sourcePort: Int,
        destinationAddress: String?,
        destinationPort: Int,
    ): io.nekohasekai.libbox.ConnectionOwner {
        if (!connOwnerLogged) {
            connOwnerLogged = true
            EngineLog.step(this, "findConnectionOwner (first call)")
        }
        // sing-box 1.14 dereferences the returned owner (platformInterfaceWrapper
        // FindConnectionOwner) without a nil check: returning null aborts the whole
        // process on the first proxied connection. NEVER return null here.
        // Lookup chain (v2.4.2): the official Android Q+ getConnectionOwnerUid API
        // FIRST — the libbox /proc parser that used to run first is denied by
        // SELinux on MIUI/Android 16 (avc denial on every proxied connection).
        // libbox /proc parser remains as fallback, else unknown owner.
        val uid: Int =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                runCatching {
                    val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                    val proto = if (ipProtocol == 17) OsConstants.IPPROTO_UDP else OsConstants.IPPROTO_TCP
                    val src = InetSocketAddress(InetAddress.getByName(sourceAddress), sourcePort)
                    val dst = InetSocketAddress(InetAddress.getByName(destinationAddress), destinationPort)
                    cm.getConnectionOwnerUid(proto, src, dst)
                }.getOrElse {
                    runCatching {
                        io.nekohasekai.libbox.Libbox.findConnectionOwner(
                            ipProtocol,
                            sourceAddress ?: "",
                            sourcePort,
                            destinationAddress ?: "",
                            destinationPort,
                        ).userId
                    }.getOrDefault(-1)
                }
            } else {
                runCatching {
                    io.nekohasekai.libbox.Libbox.findConnectionOwner(
                        ipProtocol,
                        sourceAddress ?: "",
                        sourcePort,
                        destinationAddress ?: "",
                        destinationPort,
                    ).userId
                }.getOrDefault(-1)
            }
        return io.nekohasekai.libbox.ConnectionOwner().apply {
            userId = uid
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        if (listener == null) return
        EngineLog.step(this, "startDefaultInterfaceMonitor")
        interfaceListener = listener
        DefaultNetworkMonitor.setDefaultInterfaceListener(listener)
        // v2.6.4: the platform must receive the UNDERLYING interface with its
        // REAL index — (name, -1) made sing-box log "missing default interface"
        // and the WireGuard endpoint could not bind its UDP socket at all.
        val ifName = DefaultNetworkMonitor.currentInterfaceName() ?: ""
        val ifIndex = DefaultNetworkMonitor.currentInterfaceIndex() ?: -1
        listener.updateDefaultInterface(ifName, ifIndex, DefaultNetworkMonitor.currentNetworkIsExpensive(), false)
        EngineLog.step(this, "defaultInterface update sent: $ifName (ifindex $ifIndex)")
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        if (interfaceListener === listener) {
            DefaultNetworkMonitor.setDefaultInterfaceListener(null)
            interfaceListener = null
        }
    }

    override fun getInterfaces(): io.nekohasekai.libbox.NetworkInterfaceIterator {
        // v2.4.4: enter/exit journaling removed — this callback fires every few
        // seconds and flooded the engine log; failures still surface via the
        // iterator's own "build FAIL" lines.
        return SystemInterfacesIterator(this)
    }

    override fun underNetworkExtension(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun readWIFIState(): io.nekohasekai.libbox.WIFIState? {
        if (!wifiLogged) {
            wifiLogged = true
            EngineLog.step(this, "readWIFIState (first call)")
        }
        return null
    }

    override fun clearDNSCache() {
        // Engine-side DNS cache is flushed through the command server when needed.
    }

    override fun sendNotification(notification: Notification?) {
        runCatching {
            val n = notification ?: return
            NotificationManagerCompatSafe.engineNotification(this, n)
        }.onFailure { EngineLog.step(this, "sendNotification FAIL: ${it.message}") }
    }

    override fun cancelNotification(identifier: String?, typeID: Int) {
        runCatching { NotificationManagerCompatSafe.cancelEngine(this, typeID) }
            .onFailure { EngineLog.step(this, "cancelNotification FAIL: ${it.message}") }
    }

    override fun startNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener?) {}
    override fun closeNeighborMonitor(listener: io.nekohasekai.libbox.NeighborUpdateListener?) {}
    override fun registerMyInterface(name: String?) {}

    override fun usePlatformShell(): Boolean = false
    override fun checkPlatformShell() { error("shell not supported") }
    override fun openShellSession(
        user: io.nekohasekai.libbox.PlatformUser?,
        command: String?,
        environ: io.nekohasekai.libbox.StringIterator?,
        term: String?,
        rows: Int,
        cols: Int,
    ): io.nekohasekai.libbox.ShellSession = error("shell not supported")
    override fun lookupUser(username: String?): io.nekohasekai.libbox.PlatformUser = error("lookup not supported")
    override fun lookupSFTPServer(): String = error("sftp not supported")
    override fun readSystemSSHHostKey(): String = error("ssh not supported")
    override fun tailscaleHostname(): String = ""
    override fun usePlatformBridge(): Boolean = false
    override fun createBridge(options: io.nekohasekai.libbox.BridgeOptions?): io.nekohasekai.libbox.BridgeSession =
        error("bridge not supported")

    // ---------- idle ----------

    private fun updateIdleMode() {
        if (!commandServerReady) return
        idleUpdates.trySend(OtaredApplication.instance.powerManager.isDeviceIdleMode)
    }

    // ---------- notification ----------

    private fun showStatusNotification(text: String) {
        NotificationManagerCompatSafe.status(this, text, status.value == ServiceStatus.STARTED)
    }

    /** Promotes the service to foreground state; safe to call repeatedly. */
    private fun startForegroundNow(text: String) {
        runCatching {
            startForeground(
                NOTIFICATION_ID,
                NotificationManagerCompatSafe.buildStatusNotification(this, text, status.value == ServiceStatus.STARTED),
            )
        }
    }

    /** LiveData may only be set from the main thread; mirror to postValue elsewhere. */
    private fun setStatus(s: ServiceStatus) {
        if (Looper.myLooper() == Looper.getMainLooper()) status.value = s else status.postValue(s)
    }
}
