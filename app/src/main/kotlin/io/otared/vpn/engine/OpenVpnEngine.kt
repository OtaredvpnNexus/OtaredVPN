package io.otared.vpn.engine

import android.content.Context
import android.net.TrafficStats
import android.net.VpnService
import com.tim.basevpn.state.ConnectionState
import com.tim.openvpn.service.OpenVPNService
import io.otared.core.util.SessionClock
import io.otared.core.net.ConnectTimelineHub
import io.otared.core.parser.OpenVpn3Compat
import io.otared.core.parser.OpenVpnConfParser
import io.otared.vpn.OtaredApplication
import io.otared.vpn.data.ConnectionHistory
import io.otared.vpn.data.OvpnProfile
import io.otared.vpn.data.SecurityEventLog
import io.otared.vpn.data.SettingsRepository
import io.otared.vpn.engine.trade.TradeModeEngine
import io.otared.core.diagnostics.ImportDiagnostics
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.net.NetworkInterface

/**
 * OpenVPN connection lifecycle. AUTHENTICATING exists in the shared model but
 * the library exposes no distinct auth event — the engine never fakes it:
 * CONNECTING covers remote+auth, CONNECTED comes only from the OpenVPN3 core,
 * and CONNECTED is promoted after the TUN interface is verified.
 */
enum class OvpnState {
    DISCONNECTED, PREPARING, CONNECTING, AUTHENTICATING, ESTABLISHING_TUNNEL,
    VERIFYING_CONNECTION, CONNECTED, DISCONNECTING, ERROR, PERMISSION_NOT_GRANTED,
}

/**
 * Real OpenVPN engine: the OpenVPN3 core (net.openvpn.ovpn3) runs in its own
 * `:openvpn` process via com.tim.openvpn.service.OpenVPNService.
 *
 * Start/stop go through the service's own Companion intents — the config is
 * delivered as a Parcelable extra (CONFIGURATION_KEY), which avoids the
 * delegate runner's async-bind race where start() silently did nothing.
 * State events arrive through the binder delegate hosted in
 * [io.otared.vpn.OtaredApplication].
 *
 * Session volume comes from kernel per-UID counters (TrafficStats) measured
 * as a delta from the moment the tunnel became CONNECTED — real bytes, not
 * simulated ones.
 */
object OpenVpnEngine {

    data class OvpnStats(
        val rxBytes: Long = 0, val txBytes: Long = 0, val connectedAt: Long = 0,
        val rxSpeed: Long = 0, val txSpeed: Long = 0,
    )

    /** Max time to wait for the TUN interface after the core reports CONNECTED. */
    private const val TUN_VERIFY_TIMEOUT_MS = 6_000L

    private val _state = MutableStateFlow(OvpnState.DISCONNECTED)
    val state: StateFlow<OvpnState> = _state

    private val _stats = MutableStateFlow(OvpnStats())
    val stats: StateFlow<OvpnStats> = _stats

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError

    private val _lastDisconnectCause = MutableStateFlow(io.otared.core.engine.DisconnectCause.NONE)
    val lastDisconnectCause: StateFlow<io.otared.core.engine.DisconnectCause> = _lastDisconnectCause

    @Volatile
    var activeProfile: OvpnProfile? = null
        private set

    private var statsJob: Job? = null
    private var reconnectJob: Job? = null
    // v156: track background egress witness so disconnect()/finishSession() cancels
    // it immediately instead of firing "egress witness PASSED" during a later WG session.
    private var egressWitnessJob: Job? = null
    @Volatile private var lastZombieReapAt = 0L
    // v2.9.3: fires when the core never reports any state (silent death)
    private var watchdogJob: Job? = null
    // v2.9.4: when the :openvpn service start was requested (fast-fail base)
    @Volatile private var startRequestedAt = 0L
    // v2.9.7: validated start snapshot — the watchdog re-issues this exact
    // start when the library's core thread dies silently (no state event)
    @Volatile private var prepared: PreparedStart? = null
    // v2.9.7: one silent-start kick per connect (never loop kicks)
    @Volatile private var kickedOnce = false
    // v81: the UDP→TCP fallback may run ONCE per connect (never loop it)
    @Volatile private var tcpTried = false
    // v82: precheck verdicts, echoed in the honest-failure message
    @Volatile private var udpProbeVerdict: String = "not measured"
    @Volatile private var tcpDialVerdict: String = "not measured"
    // v87: multi-IP precheck results — providers round-robin a service over
    // several nodes and the profile's own node may be the DEAD one (86 log:
    // UDP 8080 ICMP-closed on .71 while the official app hits another record)
    @Volatile private var precheckUdpOpenIps: List<String> = emptyList()
    // v90: (ip, port) — the family probe can land on a sibling on a DIFFERENT port
    @Volatile private var precheckTcpOkIps: List<Pair<String, Int>> = emptyList()
    // v92: nodes that answered a REAL OpenVPN TCP hard-reset with server
    // bytes. Bare dial REACHABLE is middlebox-fooled on this network (91
    // log: s4dl:8080 dial OK, zero data ever flowed); only a protocol
    // answer is trustworthy TCP evidence. Silence here is NOT "not
    // OpenVPN" (a tls-auth/crypt server drops unauthenticated probes) —
    // it just stays dial-only evidence.
    @Volatile private var precheckTcpProtocolOk: List<Pair<String, Int>> = emptyList()
    // v110: nodes whose TLS chain verified against THIS profile's <ca> (+
    // verify-x509-name) in the precheck. The code109 device log pinned a
    // sibling (s2dl:443) that answered the OpenVPN probe and the core died
    // CERT_VERIFY_FAIL — every node serves its OWN cert chain and only the
    // profile-CA-signed ones are connectable. Empty = no PKI-verified node
    // (the pin then falls back to protocol-proven with a loud warning).
    @Volatile private var precheckTcpPkiOk: List<Pair<String, Int>> = emptyList()
    // v94: nodes whose UDP port was ICMP-proven CLOSED (hard evidence —
    // silence alone never counts). Drives the direct-TCP fast path.
    @Volatile private var precheckUdpClosedIps: List<String> = emptyList()
    // v94 RESTART GUARD: the TCP fallback and the silent-service re-issue
    // stop the :openvpn service ON PURPOSE. The library answers with
    // DISCONNECTED and the old handler finished the session right there —
    // cancelling the watchdog mid-delay and killing the pending restart
    // (v93 14:37 session: "old tun released" → "session ended" → the TCP
    // restart was NEVER issued → dead session). While a planned restart is
    // in flight the stop echo is swallowed and the session stays alive.
    @Volatile private var plannedRestart = false
    // the system resolver's first answer — the node the profile "naturally" hits
    @Volatile private var precheckPrimaryIp: String = ""
    // v2.9.7: handshake-loop honesty (server not answering UDP)
    @Volatile private var firstCoreEventAt = 0L

    // v103: true once the CURRENT session witnessed real core activity
    // (CONNECTING / READYFORCONNECT / CONNECTED). The DISCONNECTED end-path
    // is gated on it — see the CORE-ACTIVITY GATE in onConnectionState().
    @Volatile private var coreActivityWitnessed = false
    @Volatile private var handshakeWarned = false
    // v113 STAGE TIMING: wall-clock of the last connect() request — the
    // per-stage logs report T+ms against it (brief item 6: measure first).
    @Volatile private var connectRequestedAt = 0L

    // v100: decisive core evidence scraped from logcat (the AIDL event path is
    // unreliable across the :openvpn process boundary — these fields let the
    // honest-failure verdict name WHAT the server actually did).
    @Volatile private var coreVerifyOkSeen = false
    private val coreErrorTexts = LinkedHashSet<String>()
    @Volatile private var blindRebindDone = false
    // v88: one-time :openvpn process liveness witness (is the core process
    // even alive when the engine sees zero events?)
    @Volatile private var corePidLogged = 0
    // v89: OVPN3-MINIMAL variant — the bytecode-proven eval_config rejection
    // (setConfig()==false → run() returns with zero events) is answered by
    // rebuilding a whitelisted text from the parsed fields and restarting.
    @Volatile private var coreTextMinimal = false
    @Volatile private var minimalTried = false
    @Volatile private var minimalTextCache: String? = null
    @Volatile private var minimalBuiltFor: String? = null

    private data class PreparedStart(val profile: OvpnProfile, val text: String)
    // v2.9.1: OpenVPN core log capture (phase-8 diagnostics)
    private var logJob: Job? = null
    private val seenLogLines = java.util.LinkedHashSet<String>()
    private var baseRx = TrafficStats.UNSUPPORTED.toLong()
    private var baseTx = TrafficStats.UNSUPPORTED.toLong()
    // v2.9.10: per-session witness/stat baselines (13:46 flicker + dead stats)
    private var statsBaseSet = false
    private var tunVerifiedRecorded = false
    private var lastRxSample = TrafficStats.UNSUPPORTED.toLong()
    private var lastTxSample = TrafficStats.UNSUPPORTED.toLong()
    private var lastSampleAt = 0L
    private val seenWitnessLines = HashSet<String>()
    // v2.9.11: wall-clock gate — logcat lines older than the current connect
    // attempt are never witnessed (a stale DISCONNECTED from the previous
    // session killed the witness on every reconnect — the 14:45 log).
    @Volatile private var sessionStartMs = 0L
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** True once a session reached CONNECTED; enables unexpected-drop detection. */
    @Volatile private var wasConnected = false

    /** True while a user-initiated disconnect is in progress (suppresses reconnect). */
    @Volatile private var userStopRequested = false

    // v2.9.9: state witnessed from the core service's own logcat lines
    // (updateState(): …) — the primary, race-free state source.
    @Volatile private var lastServiceStateAt = 0L
    @Volatile private var lastParsedServiceState: ConnectionState? = null

    /**
     * Credentials of the CURRENT session, kept in memory only for smart
     * reconnection after a drop. Never persisted, never logged.
     */
    @Volatile private var lastUsername: String? = null
    @Volatile private var lastPassword: String? = null
    // v111: credentials typed by the user stay attached to the PROFILE for the
    // app lifetime (memory only, never persisted, never logged). Every connect
    // path — the switch toggle, the dialog, the watchdog restart, session
    // restore — reuses them, so "enter creds once" is enough even when the
    // provider's exported config declares no auth-user-pass (their own app
    // authenticates with user/pass: device log 16:33 `Creds:
    // Username/Password` → `CONNECTED ... :5212`; our code110 log ran the
    // same server with `UsernameEmpty/PasswordEmpty`).
    private val profileCreds = java.util.concurrent.ConcurrentHashMap<Long, Pair<String, String>>()

    // ===== v114 AUTH STATE (brief items 7 + 8 + 9) =====
    // The OpenVPN3 core exposes no distinct auth-success callback — a green
    // "authenticated" checkmark may ONLY be shown on REAL evidence:
    //  - PENDING: the session started with credentials provided;
    //  - OK: the core CONNECTED (auth necessarily passed) after TUN verify;
    //  - FAILED: the core's own words say AUTH_FAILED (log-witnessed).
    // Anything else keeps the honest "authenticating" label — never a fake
    // checkmark (brief: "Do not show a green checkmark merely because the
    // user entered text or a connection request was submitted").
    enum class AuthState { IDLE, PENDING, OK, FAILED }

    private val _authState = MutableStateFlow(AuthState.IDLE)
    val authState: StateFlow<AuthState> = _authState

    /** v115: dismiss the concurrent-session / auth notice dialog. */
    fun clearAuthMessage() {
        _authMessage.value = null
        _lastError.value = null
    }

    /**
     * Real credential update ("Reset Password") for an existing OpenVPN profile:
     * updates the encrypted persistent store AND the in-memory credential cache
     * immediately, and clears any stale AUTH_FAILED / CONCURRENT_SESSION errors
     * so the next Connect uses the new credentials without re-importing the profile.
     * Never logs username or password values.
     */
    fun updateCredentials(context: Context, profile: OvpnProfile, username: String, password: String) {
        val cleanUser = username.trim()
        io.otared.vpn.data.OvpnCredentialsStore.put(profile.id, cleanUser, password)
        if (cleanUser.isNotBlank() || password.isNotBlank()) {
            profileCreds[profile.id] = cleanUser to password
        } else {
            profileCreds.remove(profile.id)
        }
        if (activeProfile?.id == profile.id) {
            lastUsername = cleanUser.ifBlank { null }
            lastPassword = password.ifBlank { null }
        }
        concurrentRejectHandled = false
        _authState.value = AuthState.IDLE
        _authMessage.value = null
        _lastError.value = null
        _lastDisconnectCause.value = io.otared.core.engine.DisconnectCause.NONE
        EngineLog.step(context, "ovpn: credentials updated for profile id=${profile.id} (encrypted store + memory synced)")
    }

    /** Auth/concurrency user-facing message (English, per brief item 10). */
    private val _authMessage = MutableStateFlow<String?>(null)
    val authMessage: StateFlow<String?> = _authMessage

    /** Shown ONLY on reliable server-side concurrent-session evidence in the
     * core's own log text (never on a timeout or generic auth failure). */
    const val CONCURRENT_SESSION_MESSAGE =
        "This VPN configuration is already active on another device. You cannot use this configuration while another session is active."

    // ===== v114 SESSION IDENTITY (brief item 7) =====
    // Every connect bumps [sessionSeq]; session-end paths are guarded so a
    // late/echoed core event cannot run the teardown twice ("Repeated Binder
    // connections and session termination events"), and every witness line
    // carries the session id ("session-end witness | profile=-" could not be
    // correlated to a session before).
    @Volatile var sessionSeq: Long = 0
        private set

    @Volatile private var sessionEnded = true

    /** v115: one concurrent-session rejection per session — the immediate
     * stop must never fire twice from repeated core-log scans. */
    @Volatile private var concurrentRejectHandled = false

    // v102: the :openvpn core crashed once with Swig::DirectorException
    // "beginBroadcast() called while already in a broadcast" — the library's
    // callback broadcaster races when several STOP intents land back-to-back
    // (the 101 device log shows the user stop and the zombie-guard STOP
    // ~10 ms apart). Every engine stop path now funnels through this
    // debounced wrapper: at most one core STOP per second.
    @Volatile private var lastCoreStopAt = 0L
    private fun stopOvpnCore(force: Boolean = false) {
        val now = android.os.SystemClock.elapsedRealtime()
        if (!force && now - lastCoreStopAt < 1_000) return
        lastCoreStopAt = now
        runCatching { OpenVPNService.Companion.stopService(OtaredApplication.instance) }
    }

    private val teardownMutex = kotlinx.coroutines.sync.Mutex()
    @Volatile private var disconnectJob: Job? = null

    /** True while OpenVPN has a live session that should keep its binder attached. */
    fun isSessionLive(): Boolean =
        _state.value != OvpnState.DISCONNECTED && _state.value != OvpnState.ERROR && activeProfile != null

    /**
     * v2.1.0 SINGLE-TUN ARBITRATION GATE:
     * Waits for any in-flight [disconnectJob] to finish, then verifies under
     * [teardownMutex] that :openvpn has exited cleanly before another engine
     * (WireGuard / sing-box) acquires the TUN. Prevents the Code 157 double-stop
     * race where WireGuard fired a second SIGKILL while disconnect() was mid-teardown.
     */
    suspend fun awaitStopped(reason: String, graceTimeoutMs: Long = 900L): Boolean {
        disconnectJob?.let { job ->
            if (job.isActive) {
                runCatching { job.join() }
            }
        }
        return stopAndReapIfAlive(reason, graceTimeoutMs)
    }

    /**
     * Releases the BIND_AUTO_CREATE state binding, requests graceful OpenVPNService
     * shutdown, waits up to [graceTimeoutMs] polling every 50ms, and escalates to
     * SIGKILL strictly as a last-resort fallback if :openvpn refuses to exit.
     */
    suspend fun stopAndReapIfAlive(reason: String, graceTimeoutMs: Long = 900L): Boolean =
        teardownMutex.withLock {
            val app = OtaredApplication.instance
            val initialPid = coreProcessPid()
            if (initialPid == null && app.ovpnBinder == null) return@withLock true
            val t0 = System.currentTimeMillis()
            if (app.ovpnBinder != null) {
                runCatching { app.unbindOvpnStateListener() }
            }
            stopOvpnCore(force = true)
            val deadline = System.currentTimeMillis() + graceTimeoutMs
            while (System.currentTimeMillis() < deadline) {
                if (coreProcessPid() == null) break
                kotlinx.coroutines.delay(50)
            }
            val survivor = coreProcessPid()
            if (survivor != null) {
                EngineLog.step(app, "ovpn: :openvpn (pid=$survivor) survived ${graceTimeoutMs}ms graceful stop ($reason) — emergency SIGKILL")
                runCatching { android.os.Process.killProcess(survivor) }
                val reapDeadline = System.currentTimeMillis() + 400
                while (System.currentTimeMillis() < reapDeadline) {
                    if (coreProcessPid() == null) break
                    kotlinx.coroutines.delay(50)
                }
            }
            val gone = coreProcessPid() == null
            EngineLog.step(
                app,
                "ovpn: core teardown complete ($reason, elapsed=${System.currentTimeMillis() - t0}ms, pidNow=${if (gone) "gone" else coreProcessPid()})",
            )
            gone
        }

    private fun stopAndReapOvpnCoreAsync(reason: String) {
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - lastZombieReapAt < 3_000) return
        lastZombieReapAt = now
        scope.launch {
            runCatching { stopAndReapIfAlive(reason) }
        }
    }

    /** Called by the delegate in OtaredApplication whenever the engine reports state. */
    fun onConnectionState(cs: ConnectionState) {
        val next = when (cs) {
            ConnectionState.CONNECTED -> OvpnState.VERIFYING_CONNECTION
            ConnectionState.CONNECTING -> OvpnState.CONNECTING
            ConnectionState.READYFORCONNECT -> OvpnState.ESTABLISHING_TUNNEL
            ConnectionState.DISCONNECTING -> OvpnState.DISCONNECTING
            ConnectionState.PERMISSION_NOT_GRANTED -> OvpnState.PERMISSION_NOT_GRANTED
            // v95: the core's retry loop emits IDLE between attempts (the
            // official core: "Server poll timeout, trying next remote
            // entry..." → CONNECTING again, every ~5s). IDLE during a live
            // connect is a RETRY, not a session end — mapping it to
            // DISCONNECTED ended the session every cycle and the next
            // CONNECTING resurrected it: the 22:52 zombie (9+ "session
            // ended" in 60s, service never stopped, UI stuck at connecting).
            ConnectionState.IDLE ->
                if (_state.value in setOf(
                        OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL, OvpnState.VERIFYING_CONNECTION,
                    )
                ) OvpnState.CONNECTING else OvpnState.DISCONNECTED
            else -> OvpnState.DISCONNECTED
        }
        // v2.9.10: a user-initiated stop must not be undone by a late/echoed
        // core event (13:46: "disconnect requested" was followed by a stale
        // CONNECTED that re-opened the session UI). DISCONNECTED still passes
        // so the session closes cleanly.
        if (userStopRequested && next != OvpnState.DISCONNECTED) return
        // v2.9.10: OpenVPN renegotiates the data channel periodically and the
        // core then logs CONNECTING again. That is NOT a disconnect — keep the
        // session CONNECTED instead of demoting (flicker fix).
        if (cs == ConnectionState.CONNECTING &&
            (_state.value == OvpnState.CONNECTED || _state.value == OvpnState.VERIFYING_CONNECTION)
        ) {
            EngineLog.step(OtaredApplication.instance, "ovpn: core renegotiation (CONNECTING) — keeping CONNECTED")
            return
        }
        // v94 RESTART GUARD: a planned restart (TCP fallback / silent-service
        // re-issue) stops the service ON PURPOSE; the library's DISCONNECTED
        // echo must NOT finish the session — finishSession() cancels the
        // watchdog coroutine while it is inside its pre-restart delay, so the
        // restart intent is never issued (the v93 14:37 session died exactly
        // this way). Swallow the echo and keep the session alive.
        if (next == OvpnState.DISCONNECTED && plannedRestart) {
            EngineLog.step(OtaredApplication.instance, "ovpn: planned restart in flight — stop echo swallowed (v94), session stays alive")
            return
        }
        // v2.9.7: first core event witnessed — arms the handshake-loop timer
        if (firstCoreEventAt == 0L) firstCoreEventAt = System.currentTimeMillis()
        // v103: core-activity witness — CONNECTING/READYFORCONNECT/CONNECTED
        // prove the core is really alive this session; only then may a
        // DISCONNECTED end it (see the CORE-ACTIVITY GATE above).
        if (next == OvpnState.CONNECTING || next == OvpnState.ESTABLISHING_TUNNEL ||
            next == OvpnState.VERIFYING_CONNECTION
        ) {
            coreActivityWitnessed = true
        }
        when {
            next == OvpnState.VERIFYING_CONNECTION && _state.value != OvpnState.VERIFYING_CONNECTION -> {
                // core CONNECTED: auth+establish done; verify the interface, then promote
                verifyTunAndPromote()
            }
            next == OvpnState.DISCONNECTED && _state.value != OvpnState.DISCONNECTED && !sessionEnded -> {
                // v103 CORE-ACTIVITY GATE (state-aware lifecycle): the library
                // writes updateState(): DISCONNECTED as its INITIAL state on
                // every start — and the logcat poller witnesses it ~1s later,
                // possibly AFTER the engine already moved to PREPARING/
                // CONNECTING. Without a core-activity gate that first echo
                // fires "session ended" + the zombie guard and kills a session
                // that never got a chance to start. A DISCONNECTED may now end
                // the session ONLY if this session actually showed core
                // activity (CONNECTING/READYFORCONNECT/CONNECTED witnessed) —
                // every legitimate cleanup path is preserved: a session that
                // started and then dropped still ends and still zombie-kills;
                // a TRANSPORT_ERROR mid-session still ends it (core activity
                // was witnessed); a user stop is unaffected.
                if (!coreActivityWitnessed) {
                    EngineLog.step(
                        OtaredApplication.instance,
                        "ovpn: initial DISCONNECTED echo swallowed — no core activity witnessed this session yet (v103 startup-race guard)",
                    )
                    return
                }
                val currentCause = _lastDisconnectCause.value
                val nonRetryableFailure = concurrentRejectHandled ||
                    _authState.value == AuthState.FAILED ||
                    (currentCause != io.otared.core.engine.DisconnectCause.NONE &&
                        io.otared.core.engine.DisconnectWarningPolicy.isNonRetryable(currentCause))
                val resolvedCause = when {
                    userStopRequested -> io.otared.core.engine.DisconnectCause.USER_STOP
                    concurrentRejectHandled -> io.otared.core.engine.DisconnectCause.CONCURRENT_SESSION
                    _authState.value == AuthState.FAILED -> io.otared.core.engine.DisconnectCause.AUTH_FAILURE
                    currentCause != io.otared.core.engine.DisconnectCause.NONE -> currentCause
                    wasConnected -> io.otared.core.engine.DisconnectCause.SERVER_CLOSED
                    else -> io.otared.core.engine.DisconnectCause.SERVER_UNREACHABLE
                }
                _lastDisconnectCause.value = resolvedCause
                val droppedUnexpectedly = wasConnected && !userStopRequested && !nonRetryableFailure
                // v2.9.19 audit fix: capture the profile BEFORE finishSession()
                // nulls it — maybeReconnectAfterDrop() used to hit the null
                // guard and the whole smart-reconnect path was unreachable.
                val profileAtDrop = activeProfile
                val preserveAuthFailure = _authState.value == AuthState.FAILED
                val savedAuthMsg = _authMessage.value
                finishSession()
                if (preserveAuthFailure) {
                    _authState.value = AuthState.FAILED
                    _authMessage.value = savedAuthMsg
                }
                EngineLog.step(
                    OtaredApplication.instance,
                    if (droppedUnexpectedly) "ovpn: session ended — UNEXPECTED drop (cause=${resolvedCause.name})"
                    else "ovpn: session ended (cause=${resolvedCause.name})",
                )
                _state.value = OvpnState.DISCONNECTED
                // v95 ZOMBIE KILL: a non-user end (honest failure, dead core)
                // used to leave the :openvpn service RUNNING — the core kept
                // its retry cycle forever (22:52 log: CONNECTING/IDLE every 5s
                // for minutes, surviving even an app relaunch). A session that
                // ends on its own must tear its service down; a user stop
                // already stops it in disconnect(), and a planned restart
                // returns earlier above.
                if (!userStopRequested) {
                    EngineLog.step(OtaredApplication.instance, "ovpn: stopping & reaping :openvpn after a non-user session end (cause=${resolvedCause.name}, v160)")
                    stopAndReapOvpnCoreAsync("non-user session end (${resolvedCause.name})")
                }
                if (droppedUnexpectedly) {
                    wasConnected = false
                    runCatching {
                        NotificationManagerCompatSafe.unexpectedDisconnectNotice(
                            OtaredApplication.instance,
                            resolvedCause.name,
                        )
                    }
                    maybeReconnectAfterDrop(capturedProfile = profileAtDrop)
                } else {
                    wasConnected = false
                }
            }
            else -> {
                // v153.3 STALE-ECHO GATE (code153 device log 20:44:27): a core
                // event that arrives while the engine has NO live session —
                // DISCONNECTED with no active profile — belongs to a session
                // that already ended (engine-conflict teardown, zombie-guard
                // stop). Adopting it RESURRECTED the state machine to
                // CONNECTING and forced a second zombie-guard pass 37 s after
                // the first cleanup. With no session in flight the event is
                // swallowed: no state change, no re-teardown. A legitimate
                // startup is unaffected — connect() sets PREPARING + the
                // profile SYNCHRONOUSLY, so its first core echo never sees
                // this gate.
                if (_state.value == OvpnState.DISCONNECTED && activeProfile == null &&
                    next != OvpnState.DISCONNECTED
                ) {
                    EngineLog.step(
                        OtaredApplication.instance,
                        "ovpn: stale core event ${cs.name}->${next.name} swallowed — reaping runaway :openvpn (v156)",
                    )
                    stopAndReapOvpnCoreAsync("stale core event ${cs.name}")
                } else if (_state.value != OvpnState.VERIFYING_CONNECTION || next != OvpnState.CONNECTING) {
                    // v2.9.7: the delegate fires every event twice — log real
                    // transitions only
                    if (next != _state.value) {
                        EngineLog.step(
                            OtaredApplication.instance,
                            "ovpn: core event ${cs.name} -> ${next.name} (engine ${_state.value.name})",
                        )
                        _state.value = next
                    }
                }
            }
        }
    }

    /** Confirms the TUN interface exists, then reports CONNECTED (timer starts here). */
    private fun verifyTunAndPromote() {
        if (_state.value == OvpnState.VERIFYING_CONNECTION || _state.value == OvpnState.CONNECTED) return
        _state.value = OvpnState.VERIFYING_CONNECTION
        scope.launch {
            EngineLog.step(OtaredApplication.instance, "ovpn: core CONNECTED — verifying TUN + egress")
            val deadline = SessionClock.now() + TUN_VERIFY_TIMEOUT_MS
            var verified = false
            while (SessionClock.now() < deadline && _state.value == OvpnState.VERIFYING_CONNECTION) {
                if (tunInterfacePresent()) {
                    verified = true
                    break
                }
                // v2.9.22-fast (68): 500→200 ms — pure detection-frequency
                // change; the TUN usually appears within ~0.5 s, so this saves
                // up to ~300 ms of pure waiting on every connect. Same logic,
                // same verified verdict.
                delay(200)
            }
            if (_state.value != OvpnState.VERIFYING_CONNECTION) return@launch // disconnected meanwhile
            if (!verified) {
                // The OpenVPN3 core already reported CONNECTED (authoritative);
                // log a warning instead of lying about a failure.
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.WARNING, "ENGINE", "ENGINE", "OpenVPN",
                    "core CONNECTED but TUN interface not observed within ${TUN_VERIFY_TIMEOUT_MS}ms",
                )
            }
            // v115 (brief item 1 + 2): the device log proved the egress gate
            // DELAYED the CONNECTED recognition by ~34s (3 blocking probes ×
            // slow carrier paths on top of the TUN wait). The core CONNECTED
            // is the AUTHORITATIVE evidence — the app now promotes IMMEDIATELY
            // after the TUN observation and runs the egress verification as a
            // SEPARATE background witness that can never hold the state back.
            if (verified) {
                EngineLog.step(OtaredApplication.instance, "ovpn: TUN interface verified — promoting CONNECTED now (egress witness runs in background, v115)")
            } else {
                EngineLog.step(OtaredApplication.instance, "ovpn: core CONNECTED — promoting immediately (TUN not observed in time; witness jobs continue)")
            }
            watchdogJob?.cancel()
            _stats.value = _stats.value.copy(connectedAt = SessionClock.now())
            // v2.9.10: capture the baseline ONCE per session — re-capturing
            // it on every verify reset the counters to ~0 (stats looked dead).
            if (!statsBaseSet) {
                baseRx = TrafficStats.getUidRxBytes(android.os.Process.myUid())
                baseTx = TrafficStats.getUidTxBytes(android.os.Process.myUid())
                lastRxSample = baseRx
                lastTxSample = baseTx
                lastSampleAt = SessionClock.now()
                statsBaseSet = true
            }
            wasConnected = true
            _state.value = OvpnState.CONNECTED
            ConnectTimelineHub.session.mark("ovpn_connected")
            // v114 (brief item 9): the core CONNECTED — with credentials in
            // play, authentication has genuinely passed. This is the ONLY
            // green-checkmark trigger; nothing earlier may fake it.
            if (_authState.value == AuthState.PENDING) _authState.value = AuthState.OK
            // v113 STAGE TIMING — total connect cost, visible in every log.
            if (connectRequestedAt > 0) {
                EngineLog.step(
                    OtaredApplication.instance,
                    "ovpn: stage timing — CONNECTED at T+${System.currentTimeMillis() - connectRequestedAt}ms since connect request (v113)",
                )
            }
            // v2.9.22-stable (69): record the verified session for process-death restore
            SessionRestore.markActive(OtaredApplication.instance, "ovpn", activeProfile?.id)
            TradeModeEngine.onTunnelConnected(OtaredApplication.instance)
            if (!tunVerifiedRecorded) {
                tunVerifiedRecorded = true
                ImportDiagnostics.success(
                    "ENGINE", "OpenVPN",
                    if (verified) "TUN interface verified — core CONNECTED (egress witness in background)"
                    else "core CONNECTED (TUN/egress witness in background)",
                    configId = activeProfile?.id?.toString() ?: "",
                    durationMs = 0,
                )
                ConnectionHistory.record("OPENVPN", activeProfile?.name ?: "OpenVPN", "CONNECT")
            }
            startStatsPolling()
            // v115/v156: SEPARATE egress witness — tracked in egressWitnessJob and
            // stamped with sessionSeq so disconnect()/finishSession() cancels it
            // immediately and a dead session can never log witness PASSED during WG.
            val witnessSession = sessionSeq
            egressWitnessJob?.cancel()
            egressWitnessJob = scope.launch {
                var verifiedEgress = false
                repeat(5) { round ->
                    if (sessionSeq != witnessSession || _state.value != OvpnState.CONNECTED) return@launch
                    if (egressProbeOnce()) {
                        if (sessionSeq != witnessSession || _state.value != OvpnState.CONNECTED) return@launch
                        verifiedEgress = true
                        EngineLog.step(OtaredApplication.instance, "ovpn: egress witness PASSED (session=$witnessSession, round ${round + 1}/5) — internet verified through the tunnel")
                        return@launch
                    }
                    kotlinx.coroutines.delay(10_000)
                }
                if (!verifiedEgress && sessionSeq == witnessSession && _state.value == OvpnState.CONNECTED) {
                    EngineLog.step(OtaredApplication.instance, "ovpn: egress witness unverified after 5 rounds (session=$witnessSession) — tunnel remains up; browsing is the ground truth")
                }
            }
            // v2.9.10: DO NOT restart the log capture here — the loop already
            // runs from startCoreService(); restarting it made the fresh loop
            // re-read the whole buffer instantly and re-verify in a ~280ms
            // cycle (the 13:46 flicker).
            EngineLog.step(OtaredApplication.instance, "ovpn: CONNECTED — timer started")
        }
    }

    /** Specific, honest error text: raw engine message + classified reason. */
    private fun otaredLastError(e: Exception): String {
        val raw = e.message ?: e.javaClass.simpleName
        val reason = io.otared.core.net.ConnectionDiagnostics.classify(raw)
        if (reason == io.otared.core.net.ConnectionDiagnostics.Reason.UNKNOWN) return raw
        val res = when (reason) {
            io.otared.core.net.ConnectionDiagnostics.Reason.DNS_FAILURE -> io.otared.vpn.R.string.reason_dns
            io.otared.core.net.ConnectionDiagnostics.Reason.TLS_FAILURE -> io.otared.vpn.R.string.reason_tls
            io.otared.core.net.ConnectionDiagnostics.Reason.REALITY_FAILURE -> io.otared.vpn.R.string.reason_reality
            io.otared.core.net.ConnectionDiagnostics.Reason.AUTH_FAILURE -> io.otared.vpn.R.string.reason_auth
            io.otared.core.net.ConnectionDiagnostics.Reason.INVALID_UUID -> io.otared.vpn.R.string.reason_uuid
            io.otared.core.net.ConnectionDiagnostics.Reason.TRANSPORT_MISMATCH -> io.otared.vpn.R.string.reason_transport
            io.otared.core.net.ConnectionDiagnostics.Reason.TIMEOUT -> io.otared.vpn.R.string.reason_timeout
            io.otared.core.net.ConnectionDiagnostics.Reason.SERVER_UNREACHABLE -> io.otared.vpn.R.string.reason_unreachable
            io.otared.core.net.ConnectionDiagnostics.Reason.UNSUPPORTED_PROTOCOL -> io.otared.vpn.R.string.reason_unsupported
            io.otared.core.net.ConnectionDiagnostics.Reason.CORE_INIT_FAILURE -> io.otared.vpn.R.string.reason_core_init
            io.otared.core.net.ConnectionDiagnostics.Reason.PERMISSION_MISSING -> io.otared.vpn.R.string.reason_permission
            io.otared.core.net.ConnectionDiagnostics.Reason.TUNNEL_BUSY -> io.otared.vpn.R.string.reason_busy
            io.otared.core.net.ConnectionDiagnostics.Reason.UNKNOWN -> io.otared.vpn.R.string.reason_unknown
        }
        return "$raw — ${OtaredApplication.instance.getString(res)}"
    }

    /**
     * Smart reconnection after an unexpected drop: bounded attempts with
     * backoff, reusing the SAME profile (and in-memory credentials); a manual
     * user stop cancels it. During recovery Trade Mode records the event.
     */
    private fun maybeReconnectAfterDrop(retry: Int = 0, capturedProfile: OvpnProfile? = null) {
        val app = OtaredApplication.instance
        if (userStopRequested) return
        if (!SettingsRepository.autoReconnect && !io.otared.vpn.data.TradeModeRepository.enabled) return
        if (retry >= 3) {
            SecurityEventLog.shared(app).record("RECONNECT", "OpenVPN recovery gave up after 3 attempts")
            ImportDiagnostics.record(
                ImportDiagnostics.Severity.WARNING, "ENGINE", "ENGINE", "OpenVPN",
                "smart reconnect gave up after 3 attempts",
            )
            return
        }
        // v2.9.19: prefer the profile captured at drop time — finishSession()
        // clears activeProfile before this hook can read it.
        val profile = capturedProfile ?: activeProfile ?: return
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            // Otared Core audit Phase 3C: bounded backoff WITH JITTER — the base
            // curve (3/7/15s) is preserved; the ±20% spread avoids
            // synchronized retry storms across sessions/network flaps.
            val backoff = io.otared.core.net.RecoveryBackoff.delayMs(retry, listOf(3_000L, 7_000L, 15_000L))
            kotlinx.coroutines.delay(backoff)
            if (userStopRequested || _state.value != OvpnState.DISCONNECTED) return@launch
            SecurityEventLog.shared(app).record("RECONNECT", "OpenVPN reconnection attempt ${retry + 1}/3 after drop")
            ImportDiagnostics.record(
                ImportDiagnostics.Severity.INFO, "ENGINE", "ENGINE", "OpenVPN",
                "smart reconnect attempt ${retry + 1}/3",
            )
            // Phase 1 reconnect fix: do NOT set OvpnState.PREPARING before
            // connect() — connect() treats PREPARING as busy and immediately
            // returns, leaving OpenVPN permanently stuck in PREPARING.
            connect(app, profile, lastUsername, lastPassword)
            // if this attempt also ends in DISCONNECTED the hook fires again
            // with retry+1 through onConnectionState
            if (_state.value == OvpnState.CONNECTING || _state.value == OvpnState.ESTABLISHING_TUNNEL) return@launch
            if (_state.value == OvpnState.DISCONNECTED || _state.value == OvpnState.ERROR) {
                _state.value = OvpnState.DISCONNECTED
                maybeReconnectAfterDrop(retry + 1, capturedProfile ?: profile)
            }
        }
    }

    /** v2.9.1: real egress probe through the VPN network (TCP 1.1.1.1:443). */
    private suspend fun egressProbeOnce(): Boolean = kotlinx.coroutines.withContext(Dispatchers.IO) {
        runCatching {
            val cm = OtaredApplication.instance.getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
            val vpn = cm.allNetworks.firstOrNull { n ->
                cm.getNetworkCapabilities(n)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
            } ?: return@runCatching false
            vpn.socketFactory.createSocket().use { s ->
                s.connect(java.net.InetSocketAddress("1.1.1.1", 443), 3000)
                true
            }
        }.getOrDefault(false)
    }

    /** v2.9.1: OpenVPN core diagnostic log — the core (own process, same uid)
     * logs to logcat under tag "OpenVPNThreadv3". Capture, sanitize, ring-file
     * (filesDir/ovpn/engine.log, 256KB cap); fatal lines surface in
     * ImportDiagnostics. Secrets never leave the filter. */
    /** v2.9.4: pid of the :openvpn service process (null = not running). */
    private fun ovpnProcessPid(): Int? = runCatching {
        val p = ProcessBuilder("pidof", OtaredApplication.instance.packageName + ":openvpn")
            .redirectErrorStream(true).start()
        val txt = p.inputStream.bufferedReader().readText().trim()
        runCatching { p.destroy() }
        txt.split(Regex("\\s+")).firstOrNull()?.toIntOrNull()
    }.getOrNull()

    /**
     * v2.9.4: the library logs NOTHING to logcat under a dedicated tag
     * (bytecode-verified: zero Log calls in OpenVPNThreadv3; core logs are
     * consumed inside VpnStatus). The only visible traces are our own-UID
     * main-buffer lines — including the :openvpn process. Read them wide and
     * keep what belongs to the OpenVPN side.
     */
    private fun readWideLog(pid: Int?): String = runCatching {
        // v2.9.19 audit fix (H6): `-t 400` caps the dump AT THE SOURCE — the
        // old full-buffer readText() allocated the whole main log every 1-3 s
        // for the whole session only to keep the last 400 lines.
        val p = ProcessBuilder("logcat", "-d", "-t", "800", "-v", "time").redirectErrorStream(true).start()
        val txt = p.inputStream.bufferedReader().readText()
        runCatching { p.destroy() }
        // v85: logcat -v time renders the pid as "( 1234):" — the old
        // " 1234 " marker never matched that shape, so crash lines
        // (AndroidRuntime( 1234): FATAL …) and any pid-tagged line were
        // invisible to the capture. "$pid)" matches both paddings.
        val marker = if (pid != null) "$pid)" else "\u0000"
        txt.lineSequence()
            .filter { l -> l.contains(marker) || l.contains("openvpn", true) || l.contains("ovpn3", true) }
            .toList()
            .takeLast(400)
            .joinToString("\n")
    }.getOrDefault("")

    /** v2.9.12: true when a logcat line's `-v time` timestamp belongs to the
     *  current connect attempt (sessionStartMs). The `-v time` prefix carries
     *  NO year — the 2.9.11 year-less parse resolved EVERY line to 1970 and
     *  rejected everything (witness total blindness — the 17:14 log). Parse
     *  against the CURRENT year, with a next-year fallback for the Dec 31 →
     *  Jan 1 wrap, and reject far-future artifacts. Unparsable lines PASS —
     *  the gate never blinds the witness. */
    private fun lineFromCurrentSession(line: String): Boolean {
        val start = sessionStartMs
        if (start == 0L) return true
        val m = Regex("^(\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d)\\.(\\d{3})").find(line) ?: return true
        val tail = m.groupValues[1] + "." + m.groupValues[2]
        val year = java.util.Calendar.getInstance().get(java.util.Calendar.YEAR)
        fun parsed(y: Int): Long? = runCatching {
            java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", java.util.Locale.US)
                .parse("$y-$tail")?.time
        }.getOrNull()
        val a = parsed(year)
        val b = parsed(year + 1)
        if (a == null && b == null) return true
        val now = System.currentTimeMillis()
        return listOfNotNull(a, b).any { it >= start && it <= now + 60_000L }
    }

    /**
     * v80 REMOTE PRECHECK: resolve the profile's server BEFORE the core
     * starts, and for tcp profiles dial the port. The 18:04 device session
     * sat in CONNECTING for 16 s with ZERO core events — the core never said
     * why. These lines put the network verdict (DNS / TCP reachability) into
     * the engine log within ~1 s, so an unreachable server is NAMED instead
     * of surfacing as a generic timeout later. Runs on Dispatchers.IO (the
     * engine scope) — never on the caller thread.
     */
    private suspend fun remotePrecheck() {
        val p = activeProfile ?: return
        val host = p.host.ifBlank {
            Regex("(?im)^\\s*remote\\s+([^\\s]+)").find(p.configText)?.groupValues?.get(1) ?: ""
        }
        val port = if (p.port > 0) p.port else
            Regex("(?im)^\\s*remote\\s+\\S+\\s+(\\d+)").find(p.configText)?.groupValues?.get(1)?.toIntOrNull() ?: 1194
        val proto = p.proto.ifBlank {
            Regex("(?im)^\\s*proto\\s+(\\S+)").find(p.configText)?.groupValues?.get(1)?.lowercase() ?: "udp"
        }
        if (host.isBlank()) {
            EngineLog.step(OtaredApplication.instance, "ovpn: precheck — no remote host in the profile; skipping (the core will name the failure)")
            return
        }
        val t0 = System.currentTimeMillis()
        // v113 FAST CONNECT (brief item 6): the original precheck ran every
        // probe SERIALLY — DNS, then up to 4 node probes, then 6 family dials,
        // then alt ports, then PKI handshakes; each dial 3s + protocol probe
        // 2.5s. Wall time reached 20-50s BEFORE the core even started, while
        // the core itself reaches CONNECTED in ~1.3s (device log 20:59). The
        // probes now race per node; every verdict, log line and pinning rule
        // is preserved byte-for-byte — only the wall time shrinks.
        // v87: resolve EVERY unique node of the remote (system resolver + a
        // live public-DNS A-query) and probe EACH — a round-robin set often
        // keeps the service alive on only some nodes, and the profile's own
        // record can be the dead one while a sibling still speaks the protocol.
        val ips = LinkedHashSet<String>()
        val systemAnswers = mutableListOf<String>()
        withTimeoutOrNull(3_500) {
            coroutineScope {
                val systemDef = async(Dispatchers.IO) {
                    // v114: TTL-cached — resolveWgCandidates resolves the same
                    // host again; the duplicate lookup is gone (brief item 6).
                    runCatching { io.otared.vpn.data.ServerAddressResolver.cachedGetAllByName(host) }.getOrNull()
                }
                val publicDef = async(Dispatchers.IO) {
                    runCatching {
                        io.otared.vpn.data.ServerAddressResolver.resolveWgCandidates(
                            OtaredApplication.instance, host, 3000,
                        )
                    }.getOrNull()
                }
                systemDef.await()?.forEach { systemAnswers.add(it); ips.add(it) }
                publicDef.await()?.let { ips.addAll(it) }
            }
        }
        precheckPrimaryIp = systemAnswers.firstOrNull() ?: ""
        if (ips.isEmpty()) {
            EngineLog.step(OtaredApplication.instance, "ovpn: precheck FAIL — remote $host does not resolve on this network (DNS blocked or the name is wrong); the core cannot connect either")
            return
        }
        EngineLog.step(
            OtaredApplication.instance,
            "ovpn: precheck — remote $host:$port proto=$proto resolved to ${ips.joinToString(", ")} (${ips.size} node(s)) in ${System.currentTimeMillis() - t0}ms",
        )
        // v113: CopyOnWriteArrayList — verdict collectors are written from
        // concurrent probe coroutines and read by the pinning rules below.
        val udpOpen = java.util.concurrent.CopyOnWriteArrayList<String>()
        val udpClosed = java.util.concurrent.CopyOnWriteArrayList<String>() // v94: ICMP-proven PORT_CLOSED nodes
        val tcpOk = java.util.concurrent.CopyOnWriteArrayList<Pair<String, Int>>() // v90: (ip, port)
        val tcpProtoOk = java.util.concurrent.CopyOnWriteArrayList<Pair<String, Int>>() // v92: protocol-proven nodes
        fun MutableList<Pair<String, Int>>.addUnique(entry: Pair<String, Int>) {
            if (none { it == entry }) add(entry)
        }
        // v90: provider SIBLING nodes — the 89 device log proved the profile's
        // own node (81.28.254.71) TCP-hangs from the phone while s2dl/s7dl
        // answer on the SAME ports from outside (sandbox scan). When one
        // node's path is filtered by the ISP, a sibling of the same provider
        // may still work — probe the whole family and dial the first proven.
        // v113: resolved concurrently (the serial 8-lookup loop could hang the
        // precheck for seconds on a blocked resolver).
        // v149 CODE148-LOG SPEED: the family RESOLUTION used to run on EVERY
        // connect BEFORE the node probes — the code148 device log paid ~240ms
        // ("v90 — 7 provider sibling node(s) resolved … appended to the probe
        // list") and then the profile endpoint proved reachable and the whole
        // sibling machinery was skipped. The resolution now happens in the
        // failover branch ONLY: a healthy endpoint never pays for siblings it
        // will never probe (the sweep and the alt-ports block below both sit
        // behind tcpOk emptiness, so the lazy value stays unused there).
        var family: List<Pair<String, String>> = emptyList()
        val probeT0 = System.currentTimeMillis()
        // v115 (brief item 5): PHASE ORDER FIX — the v114 skip-decision ran at
        // coroutine LAUNCH time, before any node probe had filled tcpOk, so
        // the sibling family dials fired on every connect (the device logs
        // show repeated TCP REFUSED sibling probes). Now the profile's OWN
        // nodes are probed first and the sibling sweep starts ONLY when every
        // profile node failed — a normal connection never discovers siblings.
        // Node phase: 4s budget; family dials keep the 1.5s connect timeout.
        withTimeoutOrNull(4_000) {
            coroutineScope {
                // v113: ALL node probes race (was: serial for-loop).
                val nodeJobs = ips.take(4).map { ip ->
                    async(Dispatchers.IO) {
                        val addr = runCatching { java.net.InetAddress.getByName(ip) }.getOrNull() ?: return@async
                        if (!proto.startsWith("tcp")) {
                            val udpVerdict = runCatching { probeUdpPort(addr, port) }.getOrElse { "PROBE_ERROR: ${it.message?.take(50) ?: "io"}" }
                            EngineLog.step(OtaredApplication.instance, "ovpn: precheck — UDP probe $ip:$port → $udpVerdict")
                            if (ip == addr.hostAddress) udpProbeVerdict = udpVerdict
                            if (udpVerdict.startsWith("SILENT") || udpVerdict.startsWith("UNEXPECTED_RESPONSE")) udpOpen.addIfAbsent(ip)
                            if (udpVerdict.startsWith("PORT_CLOSED")) udpClosed.addIfAbsent(ip)
                        }
                        val tcpVerdict = dialTcp(addr, port)
                        EngineLog.step(OtaredApplication.instance, "ovpn: precheck — TCP dial $ip:$port → $tcpVerdict")
                        if (ip == addr.hostAddress) tcpDialVerdict = tcpVerdict
                        if (tcpVerdict.startsWith("REACHABLE+OPENVPN")) { tcpOk.addUnique(ip to port); tcpProtoOk.addUnique(ip to port) }
                        else if (tcpVerdict.startsWith("REACHABLE")) tcpOk.addUnique(ip to port)
                    }
                }
                nodeJobs.awaitAll()
            }
        }
        if (ips.take(4).toSet().any { alive -> tcpOk.any { it.first == alive } }) {
            EngineLog.step(OtaredApplication.instance, "ovpn: profile endpoint reachable — sibling sweep skipped entirely (v115)")
        } else {
            // controlled failover evidence only: bounded 2s family sweep
            // (v149: the family is resolved HERE, in the failover branch —
            // never on the healthy path)
            family = withTimeoutOrNull(3_000) {
                runCatching { io.otared.vpn.data.ServerAddressResolver.resolveProviderFamilyConcurrent(host) }
                    .getOrDefault(emptyList())
            } ?: emptyList()
            if (family.isNotEmpty()) {
                EngineLog.step(
                    OtaredApplication.instance,
                    "ovpn: v90 — ${family.size} provider sibling node(s) resolved (" +
                        family.joinToString(", ") { "${it.first}=${it.second}" } + ") — appended to the probe list",
                )
            }
            withTimeoutOrNull(2_000) {
                coroutineScope {
                    family.take(6).map { (fh, fip) ->
                        async(Dispatchers.IO) {
                            if (tcpOk.any { it.first == fip }) return@async
                            val addr = runCatching { java.net.InetAddress.getByName(fip) }.getOrNull() ?: return@async
                            val v = dialTcp(addr, port, connectTimeoutMs = 1_500)
                            EngineLog.step(OtaredApplication.instance, "ovpn: precheck — TCP dial $fh($fip):$port → $v")
                            if (v.startsWith("REACHABLE+OPENVPN")) { tcpOk.addUnique(fip to port); tcpProtoOk.addUnique(fip to port) }
                            else if (v.startsWith("REACHABLE")) tcpOk.addUnique(fip to port)
                        }
                    }.awaitAll()
                }
            }
        }
        // v90: nothing on the profile port anywhere — try the alt ports on the
        // siblings (s2dl answers 443+1194 from outside per the sandbox scan).
        // v113: also concurrent + budgeted; v114: 1.5s connect timeout.
        if (tcpOk.isEmpty() && family.isNotEmpty()) {
            withTimeoutOrNull(4_000) {
                coroutineScope {
                    val altJobs = listOf(443, 1194).flatMap { alt ->
                        family.take(4).map { (fh, fip) ->
                            async(Dispatchers.IO) {
                                val addr = runCatching { java.net.InetAddress.getByName(fip) }.getOrNull() ?: return@async
                                val v = dialTcp(addr, alt, connectTimeoutMs = 1_500)
                                EngineLog.step(OtaredApplication.instance, "ovpn: precheck — TCP dial $fh($fip):$alt → $v")
                                if (v.startsWith("REACHABLE")) {
                                    tcpOk.addUnique(fip to alt)
                                    if (v.startsWith("REACHABLE+OPENVPN")) tcpProtoOk.addUnique(fip to alt)
                                }
                            }
                        }
                    }
                    altJobs.awaitAll()
                }
            }
        }
        precheckUdpOpenIps = udpOpen
        precheckTcpOkIps = tcpOk
        precheckTcpProtocolOk = tcpProtoOk
        precheckUdpClosedIps = udpClosed
        // v110 PKI PASS: validate every TCP candidate's TLS chain against the
        // profile's own <ca> (+ verify-x509-name) BEFORE pinning. Skipped for
        // tls-auth/tls-crypt profiles (their control channel is sealed — a
        // bare TLS probe would falsely demote a healthy node). PKI-UNKNOWN
        // (no <ca> in the profile) counts as usable — the core decides.
        val sealedControlChannel =
            Regex("(?im)^\\s*tls-(auth|crypt)\\s+\\S").containsMatchIn(p.configText)
        val pkiOk = java.util.concurrent.CopyOnWriteArrayList<Pair<String, Int>>()
        if (sealedControlChannel) {
            EngineLog.step(
                OtaredApplication.instance,
                "ovpn: precheck — PKI probe skipped (tls-auth/tls-crypt profile; a bare TLS probe cannot see the cert)",
            )
        } else {
            // v113: PKI handshakes race per candidate (was serial 3s+3s each).
            // v114: 4s budget — a live node completes the handshake <1s.
            withTimeoutOrNull(4_000) {
                coroutineScope {
                    val pkiJobs = (tcpProtoOk + tcpOk).distinct().map { (ip, port) ->
                        async(Dispatchers.IO) {
                            val verdict = probePki(p.configText, ip, port)
                            EngineLog.step(OtaredApplication.instance, "ovpn: precheck — PKI probe $ip:$port → $verdict")
                            if (verdict.startsWith("PKI-OK") || verdict.startsWith("PKI-UNKNOWN")) pkiOk.addIfAbsent(ip to port)
                        }
                    }
                    pkiJobs.awaitAll()
                }
            }
        }
        precheckTcpPkiOk = pkiOk
        EngineLog.step(
            OtaredApplication.instance,
            "ovpn: precheck summary — TCP-ok=[" + tcpOk.joinToString(", ") { "${it.first}:${it.second}" } +
                "] PROTOCOL-proven=[" + tcpProtoOk.joinToString(", ") { "${it.first}:${it.second}" } +
                "] PKI-proven=[" + pkiOk.joinToString(", ") { "${it.first}:${it.second}" } +
                "] UDP-open=[" + udpOpen.joinToString(", ") + "] UDP-closed=[" + udpClosed.joinToString(", ") +
                "] (v110: pinning prefers PKI-verified nodes — a protocol-proven node whose cert mismatches the profile dies CERT_VERIFY_FAIL)" +
                " — precheck wall ${System.currentTimeMillis() - t0}ms (probes ${System.currentTimeMillis() - probeT0}ms, v113 parallel)",
        )
    }

    /** v110: one TLS handshake against a candidate using THIS profile's
     *  trust material. Builds an X509TrustManager from the profile's <ca>
     *  block (PKIX chain validation) and honors verify-x509-name (name /
     *  name-prefix / name-suffix forms) against the leaf CN+SAN DNS names.
     *  Verdict shapes: "PKI-OK (...)", "PKI-UNKNOWN (no <ca>…)",
     *  "PKI-FAIL (<reason>)". */
    private fun probePki(text: String, ip: String, port: Int): String {
        val caPem = Regex("(?is)<ca>\\s*(.*?)\\s*</ca>").find(text)?.groupValues?.get(1)?.trim()
        if (caPem.isNullOrBlank()) return "PKI-UNKNOWN (profile has no <ca> block)"
        // verify-x509-name NAME  |  verify-x509-name type:NAME
        var expected: String? = null
        var vType = "name"
        Regex("(?im)^\\s*verify-x509-name\\s+(.+)$").find(text)?.groupValues?.get(1)?.trim()?.let { raw ->
            val typed = Regex("^(name|name-prefix|name-suffix|subject)\\s*:\\s*(.+)$", RegexOption.IGNORE_CASE).find(raw)
            if (typed != null) {
                vType = typed.groupValues[1].lowercase()
                expected = typed.groupValues[2].trim()
            } else {
                expected = raw.split(Regex("\\s+")).first()
            }
        }
        return runCatching {
            val cf = java.security.cert.CertificateFactory.getInstance("X.509")
            val cas = Regex("(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----").findAll(caPem)
                .map {
                    cf.generateCertificate(java.io.ByteArrayInputStream(it.value.toByteArray())) as java.security.cert.X509Certificate
                }.toList()
            if (cas.isEmpty()) return "PKI-UNKNOWN (no parseable CA certificate)"
            val params = java.security.cert.PKIXParameters(cas.map { java.security.cert.TrustAnchor(it, null) }.toSet())
            params.isRevocationEnabled = false
            val validator = java.security.cert.CertPathValidator.getInstance("PKIX")
            val tm = object : javax.net.ssl.X509TrustManager {
                override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
                override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
                    if (chain.isEmpty()) throw java.security.cert.CertificateException("empty server chain")
                    validator.validate(cf.generateCertPath(chain.toList()), params)
                    val name = expected ?: return
                    val leaf = chain[0]
                    val cn = Regex("(?i)(?:^|,)\\s*CN\\s*=\\s*([^,]+)")
                        .find(leaf.subjectX500Principal.getName(javax.security.auth.x500.X500Principal.RFC2253))
                        ?.groupValues?.get(1)?.trim()
                    val dnsSans = leaf.subjectAlternativeNames
                        ?.mapNotNull { if ((it[0] as? Int) == 2) it[1] as? String else null }
                        .orEmpty()
                    val names = (listOfNotNull(cn) + dnsSans).distinct()
                    val ok = when (vType) {
                        "name-prefix" -> names.any { it.startsWith(name) }
                        "name-suffix" -> names.any { it.endsWith(name) }
                        "subject" -> leaf.subjectX500Principal.getName(javax.security.auth.x500.X500Principal.RFC2253).contains(name, ignoreCase = true)
                        else -> names.any { it.equals(name, ignoreCase = true) }
                    }
                    if (!ok) {
                        throw java.security.cert.CertificateException(
                            "verify-x509-name mismatch: server=[${names.joinToString(",")}] expected=$name ($vType)",
                        )
                    }
                }
            }
            val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf<javax.net.ssl.TrustManager>(tm), null)
            ctx.socketFactory.createSocket().use { s ->
                s as javax.net.ssl.SSLSocket
                s.connect(java.net.InetSocketAddress(java.net.InetAddress.getByName(ip), port), 3000)
                s.soTimeout = 3000
                s.startHandshake()
            }
            "PKI-OK (chain verifies" + (if (expected != null) ", name=$expected/$vType" else "") + ")"
        }.getOrElse { e ->
            "PKI-FAIL (${e.javaClass.simpleName}: ${e.message?.take(90) ?: "?"})"
        }
    }

    /** v90: extracted from the precheck loop — one TCP dial with verdict text.
     *  v92: a REACHABLE dial is IMMEDIATELY followed by a real OpenVPN TCP
     *  hard-reset probe on the same socket — bare SYN/ACK is middlebox-fooled
     *  on this network (the 91 device log dial-OKed s4dl:8080 while zero data
     *  ever flowed). Verdict shapes:
     *    "REACHABLE+OPENVPN (...)"  — the server answered the protocol probe
     *    "REACHABLE (dial only …)"  — connect succeeded, no protocol answer
     *    (a tls-auth/crypt server DROPS unauthenticated probes, so dial-only
     *    is weak evidence, not disproof)
     *    "REFUSED / FILTERED / ERROR" as before. */
    private fun dialTcp(addr: java.net.InetAddress, port: Int, connectTimeoutMs: Int = 3000): String =
        runCatching {
            java.net.Socket().use { s ->
                // v114: the connect timeout is parameterized — profile-node
                // probes keep the proven 3s, family/alt-port sweeps use 1.5s
                // (a live node answers well inside it; FILTERED/TIMEOUT nodes
                // must not hold the probe phase hostage — the device logs show
                // repeated "TCP FILTERED/TIMEOUT" burning the old budget).
                s.connect(java.net.InetSocketAddress(addr, port), connectTimeoutMs)
                val probe = probeTcpOpenVpn(s)
                if (probe.startsWith("OPENVPN")) "REACHABLE+OPENVPN ($probe)"
                else "REACHABLE (dial only — $probe)"
            }
        }.getOrElse { e ->
            when (e) {
                is java.net.ConnectException -> "REFUSED (TCP $port closed)"
                is java.net.SocketTimeoutException -> "FILTERED/TIMEOUT (TCP $port)"
                else -> "ERROR: ${e.message?.take(60) ?: e.javaClass.simpleName}"
            }
        }

    /** v92: real OpenVPN TCP handshake probe — P_CONTROL_HARD_RESET_CLIENT_V2
     *  (opcode 7, key_id 0) in the 2-byte TCP length framing, packet-id array
     *  len 1, packet_id 0, random 8-byte local session id — the exact 16-byte
     *  frame an OpenVPN client sends first. ANY response bytes prove an
     *  OpenVPN server speaks on this port (nothing else answers this payload). */
    private fun probeTcpOpenVpn(s: java.net.Socket): String = runCatching {
        s.soTimeout = 2500
        val payload = ByteArray(14)
        payload[0] = ((7 shl 3) or 0).toByte() // opcode 7 = hard-reset client v2, key_id 0
        payload[1] = 0x01                       // packet-id array length = 1
        // payload[2..5] stay zero = packet_id 0; payload[6..13] = random session id
        val sb = ByteArray(8)
        java.security.SecureRandom().nextBytes(sb)
        System.arraycopy(sb, 0, payload, 6, 8)
        val out = java.io.ByteArrayOutputStream(16)
        out.write(((payload.size shr 8) and 0xFF))
        out.write(payload.size and 0xFF)
        out.write(payload)
        s.getOutputStream().apply { write(out.toByteArray()); flush() }
        val ins = s.getInputStream()
        val lenHi = ins.read() // blocks ≤ 2.5 s
        if (lenHi < 0) return "silent (EOF)"
        val lenLo = ins.read()
        val body = ByteArray(maxOf(0, (lenHi shl 8) or (lenLo and 0xFF)).coerceAtMost(64))
        val n = runCatching { ins.read(body) }.getOrDefault(0)
        val opcode = if (n > 0) (body[0].toInt() shr 3) and 0x0F else -1
        "OPENVPN server answered (${n + 2}B, opcode $opcode)"
    }.getOrElse { e ->
        when (e) {
            is java.net.SocketTimeoutException -> "silent (2500ms)"
            else -> "silent (${e.javaClass.simpleName})"
        }
    }

    /** v87: connected-UDP port classification for one node (the v81 probe,
     *  now per-IP): SILENT = a live service may be there (normal for OpenVPN),
     *  PORT_CLOSED = ICMP port-unreachable, hard evidence of no service. */
    private fun probeUdpPort(addr: java.net.InetAddress, port: Int): String =
        java.net.DatagramSocket(null as java.net.SocketAddress?).use { sock ->
            sock.reuseAddress = true
            sock.bind(java.net.InetSocketAddress(0))
            sock.connect(java.net.InetSocketAddress(addr, port))
            sock.soTimeout = 600
            val payload = ByteArray(64)
            repeat(2) { sock.send(java.net.DatagramPacket(payload, payload.size)) }
            try {
                sock.receive(java.net.DatagramPacket(ByteArray(160), 160))
                "UNEXPECTED_RESPONSE — something answers on UDP $port (is it really OpenVPN?)"
            } catch (e: java.net.PortUnreachableException) {
                "PORT_CLOSED — the OpenVPN service is DOWN on this node (ICMP port unreachable)"
            } catch (e: java.net.SocketTimeoutException) {
                "SILENT (normal for OpenVPN — the handshake verdict comes from the core)"
            }
        }

    /** v87: pin the core's remote to a proven node. v96 MULTI-REMOTE PIN:
     *  only the FIRST remote entry is rewritten to the pinned coordinates;
     *  every following entry keeps its own port and transport (host
     *  normalized to the pinned IP). The pre-96 version overwrote ALL remote
     *  lines, collapsing the provider's failover tail (5212/tcp → 2500/udp →
     *  8080/udp) into one entry — the OpenVPN3 core then retried a single
     *  endpoint forever, while the official app recovered from the exact
     *  same TCP-5212 failure by moving to 2500/udp (official log 19:02:53:
     *  "Server poll timeout, trying next remote entry..." → CONNECTED on
     *  2500/udp). forceTcp is also GONE from the pin path: it flipped the
     *  config's udp failover entries to tcp (2500/tcp is closed — the tail
     *  must keep its udp). Adds verb 4 so core retries stay visible either
     *  way. v90: [port] overrides the profile's port (a sibling may listen
     *  on a different one). */
    private fun pinRemoteText(text: String, ip: String, proto: String, port: Int? = null): String {
        val globalProto = Regex("(?im)^\\s*proto\\s+(tcp|udp)\\b.*$")
            .find(text)?.groupValues?.get(1)?.lowercase() ?: proto
        var first = true
        var out = Regex("(?im)^\\s*remote\\s+(\\S+)\\s+(\\d{1,5})(\\s+(tcp[^\\s]*|udp[^\\s]*))?\\s*$")
            .replace(text) { m ->
                val linePort = m.groupValues[2]
                val lineProto = when {
                    m.groupValues[4]?.startsWith("tcp", true) == true -> "tcp"
                    m.groupValues[4]?.startsWith("udp", true) == true -> "udp"
                    else -> globalProto
                }
                if (first) {
                    first = false
                    "remote $ip ${port ?: linePort} $proto"
                } else {
                    "remote $ip $linePort $lineProto"
                }
            }
        // transport default for any 3-token remainder + visible retries
        if (proto.startsWith("tcp") && !Regex("(?im)^\\s*proto\\s+tcp\\b").containsMatchIn(out)) {
            out = "proto tcp\n" + out
        }
        if (!Regex("(?im)^\\s*verb\\s+\\d+\\s*$").containsMatchIn(out)) out = out.trimEnd() + "\nverb 4\n"
        return out
    }

    /**
     * v80: pull the core's own error lines (logcat) into the engine ring at
     * the honest-failure moments, so the exported report carries the REASON
     * (TLS / auth / dial) without reading a separate core-log tail.
     * v88: also dump the RAW tail of the :openvpn process itself (not only
     * keyword-filtered lines) and name its liveness — this separates
     * "the service never spawned" from "the core connected and failed".
     */
    private fun surfaceCoreErrors(reason: String) {
        runCatching {
            // v114: read the buffer ONCE — the keyword filter and the auth/
            // concurrency verdict below must look at the same text.
            val full = readWideLog(null)
            val lines = full.lineSequence()
                .filter {
                    it.contains("ERROR", true) || it.contains("fail", true) ||
                        it.contains("refused", true) || it.contains("timeout", true) ||
                        it.contains("TLS", true) || it.contains("auth", true) ||
                        it.contains("handshake", true) ||
                        // v95: the OpenVPN3 core's own progress markers — the
                        // official app's log lives on these lines ("Contacting
                        // 81.28.254.71:5212 via TCP", "Session is ACTIVE",
                        // "trying next remote entry"). Without them a silent
                        // core report shows nothing about WHAT it tried.
                        it.contains("Contacting", true) ||
                        it.contains("Session is ACTIVE", true) ||
                        it.contains("EVENT:", true) ||
                        it.contains("next remote", true) ||
                        it.contains("OpenVPN core", true) ||
                        // v98: the creds hook's own verdict + the core's creds
                        // state line — the auth chain must always be visible
                        // in the report (the tail otherwise rotates them out).
                        it.contains("OtaredCredsHook") ||
                        it.contains("Creds:")
                }
                .toList()
                .takeLast(12)
            // v114: the core's own words decide the auth verdict and the
            // concurrent-session notice (brief items 8 + 10).
            detectAuthVerdict(full)
            if (lines.isEmpty()) {
                EngineLog.step(OtaredApplication.instance, "ovpn core ($reason): no error lines in the core buffer — the core died silently (share the report: OPENVPN CORE LOG)")
            } else {
                lines.forEach { EngineLog.step(OtaredApplication.instance, "ovpn core ($reason): ${it.take(220)}") }
            }
            // v88: RAW :openvpn process tail — the unfiltered truth.
            val corePid = coreProcessPid()
            if (corePid == null) {
                EngineLog.step(OtaredApplication.instance, "ovpn core ($reason): :openvpn process NOT running — the service never spawned or died (FGS/provider block?)")
            } else {
                val raw = readWideLog(corePid).lineSequence().toList()
                if (raw.isEmpty()) {
                    EngineLog.step(OtaredApplication.instance, "ovpn core ($reason): :openvpn pid=$corePid alive but logcat shows NO lines from it — the core never logged anything")
                } else {
                    EngineLog.step(OtaredApplication.instance, "ovpn core ($reason): :openvpn pid=$corePid — RAW tail (${raw.size} lines):")
                    raw.takeLast(25).forEach { EngineLog.step(OtaredApplication.instance, "ovpn raw: ${it.take(200)}") }
                }
            }
        }
    }

    /** v88: pid of the :openvpn service process (same uid, separate process). */
    private fun coreProcessPid(): Int? = runCatching {
        val am = OtaredApplication.instance.getSystemService(
            android.content.Context.ACTIVITY_SERVICE,
        ) as android.app.ActivityManager
        am.runningAppProcesses
            ?.firstOrNull { it.processName.endsWith(":openvpn") }
            ?.pid
    }.getOrNull()

    /**
     * v114 (brief items 8 + 10): decide the auth verdict and the
     * concurrent-session notice from the CORE'S OWN TEXT ONLY.
     *  - FAILED is set on explicit auth-failure evidence (AUTH_FAILED /
     *    auth failure / wrong username|password) — never on a timeout.
     *  - the "already active on another device" message is set ONLY when the
     *    core text contains an explicit concurrent-session marker; a generic
     *    failure stays generic (no false accusations of a second device).
     * OK is never set here — it comes exclusively from the core CONNECTED
     * promotion (see verifyTunAndPromote).
     */
    /**
     * v152 CODE151-LOG FIX: the per-tick scan reads the last 40 lines of the
     * SHARED core engine.log — the PREVIOUS session's AUTH_FAILED tail was
     * re-witnessed ~235ms into a healthy new session (code151 log 22:57:47.571,
     * +235ms after the START intent — a real auth round-trip is impossible that
     * early, and the SAME session went CONNECTED at T+6164ms; the failure
     * belonged to the previous run). A stale explicit "already active"
     * rejection would have been worse: it stops the attempt immediately. The
     * verdict now runs ONLY on this session's lines — the same timestamp
     * freshness rule the v149 CONNECTED adoption already uses. Unstamped lines
     * are KEPT (defence against a core that omits the stamp); only lines
     * carrying a provably OLDER timestamp are dropped.
     */
    private fun detectAuthVerdict(coreText: String) {
        if (coreText.isBlank()) return
        val freshText = coreText.lineSequence()
            .filter { isFreshCoreLine(it, startRequestedAt, keepUnstamped = true) }
            .joinToString("\n")
        if (freshText.isBlank()) return
        val t = freshText.lowercase()
        if (t.contains("auth_failed") || t.contains("auth failure") ||
            t.contains("wrong username") || t.contains("wrong password") ||
            t.contains("authentication failed")
        ) {
            // v115 (brief item 4): the device log produced the EXPLICIT server
            // rejection "AUTH_FAILED: user is already active" — reliable
            // concurrent-session evidence. On that evidence the attempt ends
            // IMMEDIATELY: no retries, no endpoint probes, no Kick, no
            // failover, no CONNECTING limbo — a clean disconnected state plus
            // the exact user-facing message. Generic AUTH_FAILED (bad
            // password), TLS failures, timeouts and DNS errors are NOT
            // classified as concurrent sessions.
            val concurrent = t.contains("already active") || t.contains("user is already active") ||
                t.contains("already connected") || t.contains("session limit") ||
                t.contains("too many sessions") || t.contains("simultaneous") ||
                t.contains("already logged in") || t.contains("session is in use")
            if (concurrent) {
                if (concurrentRejectHandled) return
                concurrentRejectHandled = true
                // v2.2.0 ROOT-CAUSE FIX: clear wasConnected, record CONCURRENT_SESSION,
                // finishSession() cleanly, and REAP :openvpn (unbind BIND_AUTO_CREATE +
                // stop + kill survivor) so no zombie PID lingers and maybeReconnectAfterDrop
                // NEVER fires a colliding reconnect storm.
                wasConnected = false
                _lastDisconnectCause.value = io.otared.core.engine.DisconnectCause.CONCURRENT_SESSION
                EngineLog.step(
                    OtaredApplication.instance,
                    "ovpn: server rejected the session as ALREADY ACTIVE — stopping & reaping :openvpn immediately, no reconnect loop (v160)",
                )
                reconnectJob?.cancel()
                watchdogJob?.cancel()
                plannedRestart = false
                val profileName = activeProfile?.name ?: "OpenVPN"
                finishSession()
                _authMessage.value = CONCURRENT_SESSION_MESSAGE
                _lastError.value = CONCURRENT_SESSION_MESSAGE
                _authState.value = AuthState.FAILED
                _state.value = OvpnState.DISCONNECTED
                stopAndReapOvpnCoreAsync("concurrent session rejected")
                SecurityEventLog.shared(OtaredApplication.instance).record(
                    "OPENVPN_FAIL", "concurrent-session rejection (server: user already active)",
                )
                ConnectionHistory.record("OPENVPN", profileName, "ERROR", CONCURRENT_SESSION_MESSAGE)
                return
            }
            // Generic AUTH_FAILED (wrong username/password): stop auto-reconnect loops cleanly.
            wasConnected = false
            _lastDisconnectCause.value = io.otared.core.engine.DisconnectCause.AUTH_FAILURE
            reconnectJob?.cancel()
            if (_authState.value == AuthState.PENDING) {
                _authState.value = AuthState.FAILED
                EngineLog.step(OtaredApplication.instance, "ovpn: auth FAILED witnessed in the core's own log (v114)")
            }
            _authMessage.value = null
        }
    }

    private fun startCoreLogCapture() {
        logJob?.cancel()
        seenLogLines.clear()
        logJob = scope.launch {
            val dir = File(OtaredApplication.instance.filesDir, "ovpn").apply { mkdirs() }
            val file = File(dir, "engine.log")
            val states = setOf(
                OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL,
                OvpnState.VERIFYING_CONNECTION, OvpnState.CONNECTED,
            )
            while (true) {
                if (_state.value !in states) break
                // v115 (brief item 4): per-tick concurrent-session scan — the
                // explicit server rejection ("AUTH_FAILED: user is already
                // active", device log) must end the attempt IMMEDIATELY, not
                // at the 45s/75s checkpoints. Cheap: only while connecting,
                // tail of the core buffer, guarded by concurrentRejectHandled.
                if (_state.value != OvpnState.CONNECTED) {
                    runCatching {
                        val tail = readWideLog(null).lineSequence().toList().takeLast(40).joinToString("\n")
                        detectAuthVerdict(tail)
                    }
                }
                // v2.9.6: the core runs in the MAIN process — there is no
                // :openvpn pid to watch and HyperOS cannot block the spawn.
                // Liveness is the core-event watchdog (15s info / 75s fail).
                if (_state.value != OvpnState.CONNECTED) {
                    EngineLog.step(
                        OtaredApplication.instance,
                        "ovpn: waiting for first core event t=+${(System.currentTimeMillis() - startRequestedAt) / 1000}s",
                    )
                }
                // v2.9.8: poll the library's own state through the state
                // binder — the 11:47 session proved the core can reach
                // CONNECTED internally while the event path delivers nothing
                // to the app. Adopt the library state (verify + promote)
                // instead of failing a working tunnel.
                if (_state.value != OvpnState.CONNECTED) {
                    OtaredApplication.instance.ovpnBinder?.let { svc ->
                        val lib = runCatching { svc.state }.getOrNull()
                        if (lib == com.tim.basevpn.state.ConnectionState.CONNECTED &&
                            _state.value in setOf(OvpnState.PREPARING, OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL)
                        ) {
                            EngineLog.step(OtaredApplication.instance, "ovpn: library state CONNECTED while engine saw no event — adopting")
                            verifyTunAndPromote()
                        }
                    }
                }
                // v149 CODE148-LOG SPEED: the code148 device log rode 15s of
                // blind ticks — the binder `svc.state` kept answering for the
                // pre-teardown service instance while the core itself reached
                // CONNECTED ~t+3s (its own log lines proved it). The v115
                // watchdog already trusts the core's own log at +15s; the SAME
                // verdict now runs on EVERY tick, scoped to THIS session's
                // lines only (a stale previous-session marker can never adopt
                // — see coreReportsConnectedFresh). Same adopt path, earlier:
                // tap→CONNECTED drops from up to 15-18s to the tick after the
                // core actually connects (~2s granularity).
                if (_state.value != OvpnState.CONNECTED && coreReportsConnectedFresh()) {
                    EngineLog.step(OtaredApplication.instance, "ovpn: core's own log shows CONNECTED (this session) while no event arrived — adopting (v149)")
                    verifyTunAndPromote()
                }
                // v100: the library rebuilds its callback list on every start
                // intent; if the +2.5s rebind still missed the fresh instance the
                // engine goes blind (no AIDL events). One bounded re-registration
                // at t+12s while still event-less.
                if (!blindRebindDone && firstCoreEventAt == 0L && lastServiceStateAt == 0L &&
                    System.currentTimeMillis() - startRequestedAt > 12_000
                ) {
                    blindRebindDone = true
                    EngineLog.step(OtaredApplication.instance, "ovpn: no core event at t+12s — forced state-listener re-registration")
                    runCatching { OtaredApplication.instance.rebindOvpnStateListener() }
                }
                // v88: one-time :openvpn liveness witness — a zero-event
                // session is either a service that never spawned or a core
                // that connected and failed; this line names which.
                if (corePidLogged == 0 && System.currentTimeMillis() - startRequestedAt > 10_000) {
                    val pid = coreProcessPid()
                    corePidLogged = pid ?: -1
                    EngineLog.step(
                        OtaredApplication.instance,
                        if (pid != null) "ovpn: :openvpn process alive pid=$pid (v88)"
                        else "ovpn: :openvpn process NOT spawned 10s after the start request — the service start failed (v88)",
                    )
                }
                // v2.9.7: handshake-loop honesty — core events flow but the
                // session never reaches CONNECTED: the server is not answering
                // the UDP handshake. Warn at 45s, stop honestly at 90s.
                if (_state.value == OvpnState.CONNECTING && firstCoreEventAt > 0L) {
                    val el = System.currentTimeMillis() - firstCoreEventAt
                    if (el > 45_000 && !handshakeWarned) {
                        handshakeWarned = true
                        EngineLog.step(OtaredApplication.instance, "ovpn: handshake looping >45s — server not answering UDP (core keeps retrying)")
                        surfaceCoreErrors("handshake looping >45s")
                        ImportDiagnostics.record(
                            ImportDiagnostics.Severity.WARNING, "ENGINE", "ENGINE", "OpenVPN",
                            "server did not answer the UDP handshake within 45s (core keeps retrying)",
                            activeProfile?.id?.toString() ?: "", 0,
                        )
                    }
                    if (el > 90_000) {
                        EngineLog.step(OtaredApplication.instance, "ovpn: handshake still unanswered after 90s — stopping honestly")
                        surfaceCoreErrors("handshake unanswered 90s")
                        ImportDiagnostics.record(
                            ImportDiagnostics.Severity.ERROR, "ENGINE", "ENGINE", "OpenVPN",
                            "OpenVPN server did not answer the UDP handshake for 90s — server may be down or the network blocks UDP",
                            activeProfile?.id?.toString() ?: "", 90_000,
                        )
                        SecurityEventLog.shared(OtaredApplication.instance).record("OPENVPN_FAIL", "handshake no answer (90s)")
                        ConnectionHistory.record("OPENVPN", activeProfile?.name ?: "OpenVPN", "ERROR", "server did not answer (UDP)")
                        // v100: name the scraped evidence instead of a generic stall
                        // v102: the 101 device log signature — VERIFY OK on EVERY
                        // remote (TLS reaches the server fine) then TCP
                        // NETWORK_EOF_ERROR / UDP silence, with the core's own
                        // "Creds: UsernameEmpty/PasswordEmpty" — means the server
                        // closes the session right after the TLS handshake: a
                        // user/pass profile whose credentials were never provided.
                        val emptyCreds = lastUsername.isNullOrBlank() && lastPassword.isNullOrBlank()
                        _lastError.value = "OpenVPN server did not answer the handshake (90s) — " +
                            (if (coreErrorTexts.isNotEmpty()) "core errors: ${coreErrorTexts.take(2).joinToString("; ")} — " else "") +
                            (if (coreVerifyOkSeen && emptyCreds)
                                "the server ACCEPTED the TLS handshake then dropped the connection and no credentials were provided — this profile almost certainly requires a Username/Password: get them from the provider and enter them in the OpenVPN profile before connecting"
                            else
                                "server may be down, the credentials are wrong, or the path is filtered; try another network or a tls-crypt profile")
                        runCatching { stopOvpnCore() }
                        finishSession()
                        _state.value = OvpnState.ERROR
                        break
                    }
                }
                val dump = readWideLog(null)
                // v2.9.9 PRIMARY state source: the service logs EVERY state
                // transition as `updateState(): …` (bytecode-proven the
                // library rebuilds its callback list per start intent, so
                // binder callbacks are unreliable — but these lines always
                // appear). Pid-scoped to OUR process; dedupe by state.
                // v100: the service logs from the :openvpn process too — the
                // main-pid-only gate blinded the engine to every service state
                // (13:38 session: CONNECTING/IDLE from pid 21853 never matched
                // "(18829):", so the 75s watchdog fired while the core was
                // loudly reporting TRANSPORT_ERROR).
                val ownPidTag = "(${android.os.Process.myPid()}):"
                val corePidTag = coreProcessPid()?.let { "($it):" }
                dump.lineSequence()
                    .filter {
                        it.contains("updateState(): ") &&
                            (it.contains(ownPidTag) || (corePidTag != null && it.contains(corePidTag)))
                    }
                    // v2.9.11: only lines written AFTER this connect attempt —
                    // a reconnect re-dumps the previous session's CONNECTED/
                    // DISCONNECTED lines and the stale DISCONNECTED ended the
                    // new session before it began (14:45:41.626 / 53.705).
                    .filter { lineFromCurrentSession(it) }
                    // v2.9.10: logcat -d re-dumps the whole buffer every tick —
                    // process each line ONCE (timestamps make lines unique) or
                    // stale CONNECTING/CONNECTED pairs re-fire the full verify
                    // path every tick (the 13:46 flicker). Kept across
                    // reconnects now (the ts-gate above handles sessions).
                    .filter {
                        // v2.9.19 audit fix (L4): bounded memory across long uptimes
                        if (seenWitnessLines.size > 4000) seenWitnessLines.clear()
                        seenWitnessLines.add(it)
                    }
                    .forEach { line ->
                        val name = Regex("updateState\\(\\): (\\w+)").find(line)?.groupValues?.get(1)
                        val cs = runCatching { ConnectionState.valueOf(name ?: "") }.getOrNull()
                        if (cs != null) {
                            lastServiceStateAt = System.currentTimeMillis()
                            if (cs != lastParsedServiceState) {
                                lastParsedServiceState = cs
                                EngineLog.step(OtaredApplication.instance, "ovpn: core service state witnessed via logcat: $cs")
                                // v117 (brief item 8): stale-replay / ownership
                                // guard. `logcat -d` replays the whole buffer —
                                // with no local session (fresh process, no user
                                // connect yet) those lines belong to a PREVIOUS
                                // run's core: the 03:50 device log shows a stale
                                // CONNECTED promoting a phantom session that
                                // died 217 ms later as UNEXPECTED drop, churned
                                // the UI, and masked the real zombie situation.
                                // The binder path stays untouched — it delivers
                                // LIVE service state for the relaunch adopt.
                                if (activeProfile == null && _state.value == OvpnState.DISCONNECTED) {
                                    EngineLog.step(
                                        OtaredApplication.instance,
                                        "ovpn: logcat witness of $cs with no local session — stale buffer replay, not applied (v117)",
                                    )
                                } else {
                                    onConnectionState(cs)
                                }
                            }
                        }
                    }
                // v100: decisive core evidence — EVENT(Error) lines and the TLS
                // VERIFY OK marker tell the watchdog WHETHER the server answered
                // the handshake before closing (13:38 session: VERIFY OK on every
                // remote, then TCP EOF — provider/path-side, never a client fault).
                dump.lineSequence().forEach { line ->
                    if (!lineFromCurrentSession(line)) return@forEach
                    if (line.contains("EVENT(Error)")) {
                        val txt = line.substringAfter("EVENT(Error):").trim().take(160)
                        if (txt.isNotEmpty() && coreErrorTexts.size < 8 && coreErrorTexts.add(txt)) {
                            EngineLog.step(OtaredApplication.instance, "ovpn: core error witnessed via logcat: $txt")
                            // v110: translate the two decisive core errors into
                            // plain words the next report (and the user) can act on.
                            if (txt.contains("CERT_VERIFY_FAIL")) {
                                _lastDisconnectCause.value = io.otared.core.engine.DisconnectCause.CERT_ERROR
                                wasConnected = false
                                reconnectJob?.cancel()
                                val pinnedNow = activeProfile
                                EngineLog.step(
                                    OtaredApplication.instance,
                                    "ovpn: CERT_VERIFY_FAIL means the server's TLS chain does NOT validate against this profile's <ca>" +
                                        (if (pinnedNow != null && (pinnedNow.host != Regex("(?im)^\\s*remote\\s+([^\\s]+)").find(pinnedNow.configText)?.groupValues?.get(1)?.trim().orEmpty()))
                                            " — and this session runs on a FAILOVER node (${pinnedNow.host}); siblings serve their own certs. The precheck's PKI probe ranks CA-valid nodes first; if none matched, get a fresh profile from the provider (their certs may have rotated)"
                                        else " — on the profile's own coordinates: the provider's current cert no longer matches this profile; get a fresh profile"),
                                )
                            }
                            // v153 release (§2.A): socket_protect failure — the
                            // final-release directive requires protect failure to be
                            // CONTROLLED, REPORTABLE and RECOVERABLE. The chain is
                            // bytecode-proven (core MySocketProtect →
                            // OpenVPNThreadv3.socket_protect → IOpenVPNService.protectFd
                            // → android.net.VpnService.protect(fd), called before dial);
                            // a false return means the OS refused to exclude the socket
                            // from the VPN — typically the VPN grant was revoked /
                            // another VPN became active / the service instance was being
                            // torn down (MIUI aggressive battery management). The core
                            // then enters its own "restarting in 2000 ms" schedule,
                            // which THIS engine supervises via the v94 restart guard and
                            // the capped smart-reconnect (3 tries, 3s/7s/15s backoff).
                            // Diagnostic only — zero behavior change, zero UI change.
                            if (txt.contains("socket_protect", ignoreCase = true)) {
                                EngineLog.step(
                                    OtaredApplication.instance,
                                    "ovpn: socket_protect failure means the OS refused VpnService.protect() for the TCP socket — usually the VPN grant was revoked or another VPN became active (MIUI battery saver can do this). The core retries on its 2s schedule and this engine caps the storm (max 3 smart reconnects); if it persists: reopen the app, re-grant the VPN permission, and exclude OtaredVPN from MIUI battery optimization",
                                )
                            }
                        }
                    }
                    if (line.contains("VERIFY OK")) coreVerifyOkSeen = true
                }
                if (dump.isNotBlank()) appendCoreLog(file, dump)
                // v2.1.0 THERMAL & BATTERY FIX:
                // Previously this loop forked `/system/bin/logcat -d -t 800` every 3s
                // FOREVER while CONNECTED (1,200 subprocess forks/hour), heating up
                // the device and draining battery. Once CONNECTED, live state events
                // arrive via the AIDL binder callback — stop spawning logcat while
                // the session is healthy & connected!
                if (_state.value == OvpnState.CONNECTED) {
                    break
                }
                kotlinx.coroutines.delay(1_500)
            }
        }
    }

    private fun appendCoreLog(file: File, dump: String) {
        val fresh = dump.lineSequence()
            .filter { line ->
                if (line.isBlank() || !seenLogLines.add(line)) return@filter false
                if (seenLogLines.size > 512) {
                    val it = seenLogLines.iterator()
                    if (it.hasNext()) { it.next(); it.remove() }
                }
                true
            }
            .toList()
        if (fresh.isEmpty()) return
        val sanitized = fresh.filter { line ->
            val l = line.lowercase()
            !l.contains("private key") && !l.contains("auth username") &&
                !l.contains("auth-user-pass") && !l.contains("password")
        }
        if (sanitized.isEmpty()) return
        runCatching {
            file.appendText(sanitized.joinToString("\n", postfix = "\n"))
            if (file.length() > 256_000) file.writeText(file.readText().takeLast(128_000))
        }
        val fatal = sanitized.lastOrNull { line ->
            line.contains("FATAL", true) || line.contains("AUTH_FAILED") ||
                line.contains("option_error") || line.contains("TLS Error") ||
                line.contains("ForegroundService", true) || line.contains("did not call Service.startForeground", true)
        }
        if (fatal != null) {
            ImportDiagnostics.record(
                ImportDiagnostics.Severity.WARNING, "ENGINE", "CORE", "OpenVPN",
                "core: " + fatal.trim().take(220),
            )
        }
    }

    /**
     * v115 (brief item 3): the AUTHORITATIVE core-state witness. The device
     * log (code114) proved the watchdog issued a second Start/Kick AFTER the
     * core had already connected — the logcat state witness (lastServiceStateAt)
     * can stay blind on MIUI/HyperOS while the core session is healthy, and
     * the egress gate kept the engine state in VERIFYING (inside the watchdog's
     * "stuck" set). Before ANY kick/restart/fallback decision the engine now
     * asks the authoritative sources directly:
     *  1. the library's own state binder (in-process, no logcat involved);
     *  2. the core's own log text ("Session is ACTIVE" / CONNECTED markers).
     * A healthy connection must never be interrupted by our own recovery.
     */
    private fun coreReportsConnected(): Boolean {
        // 1) the binder state — the same source the capture loop already trusts
        runCatching {
            if (OtaredApplication.instance.ovpnBinder?.state ==
                com.tim.basevpn.state.ConnectionState.CONNECTED
            ) return true
        }
        // 2) the core's own words in the wide log buffer
        return runCatching {
            readWideLog(null).lineSequence().any {
                it.contains("Session is ACTIVE", true) ||
                    it.contains("updateState(): CONNECTED", true) ||
                    it.contains("Connected via tun", true) ||
                    it.contains("CONNECTED", true) && it.contains("tun", true)
            }
        }.getOrDefault(false)
    }

    /**
     * v149 CODE148-LOG FIX: [coreReportsConnected] scoped to THIS session.
     * logcat persists the PREVIOUS session's "Session is ACTIVE" /
     * "updateState(): CONNECTED" lines for minutes, so the unscoped witness
     * adopts on stale markers (the code148 device log: the previous session
     * had connected ~13s before the new start). Every candidate line carries
     * a `-v time` prefix "MM-DD HH:MM:SS.mmm"; require it to be at-or-after
     * startRequestedAt (1s slack for render skew). A line without a parsable
     * timestamp is never trusted.
     */
    private fun coreReportsConnectedFresh(): Boolean = runCatching {
        readWideLog(null).lineSequence().any { line ->
            (line.contains("Session is ACTIVE", true) ||
                line.contains("updateState(): CONNECTED", true) ||
                line.contains("Connected via tun", true) ||
                line.contains("CONNECTED", true) && line.contains("tun", true)) &&
                isFreshCoreLine(line, startRequestedAt, keepUnstamped = false)
        }
    }.getOrDefault(false)

    /**
     * v152: the SHARED core-log line-freshness rule (one timestamp idiom for
     * every per-session verdict — the CONNECTED adoption above and the
     * AUTH verdict in [detectAuthVerdict] must never drift). A line stamped
     * BEFORE this session's start (1s slack for render skew) belongs to an
     * older session. [keepUnstamped]: the adoption path keeps the v149 rule
     * (an unstamped line is NEVER trusted); the AUTH path keeps unstamped
     * lines (defence against a core that omits the stamp — the code151 log
     * proves every line IS stamped, so this only widens safety). Pure and
     * JVM-testable — pinned by OpenVpnCoreLogFreshnessTest.
     */
    internal fun isFreshCoreLine(line: String, startAt: Long, keepUnstamped: Boolean): Boolean {
        val m = Regex("""(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d{3})""").find(line) ?: return keepUnstamped
        val cal = java.util.Calendar.getInstance()
        val year = cal.get(java.util.Calendar.YEAR)
        cal.clear()
        cal.set(
            year, m.groupValues[1].toInt() - 1, m.groupValues[2].toInt(),
            m.groupValues[3].toInt(), m.groupValues[4].toInt(), m.groupValues[5].toInt(),
        )
        cal.set(java.util.Calendar.MILLISECOND, m.groupValues[6].toInt())
        return cal.timeInMillis >= startAt - 1_000
    }

    private fun tunInterfacePresent(): Boolean = runCatching {
        NetworkInterface.getNetworkInterfaces().toList().any {
            it.name?.startsWith("tun") == true || it.name?.startsWith("ppp") == true
        }
    }.getOrDefault(false)

    private fun finishSession() {
        // v114: one teardown per session — late/echoed core events (the
        // delegate fires every state twice, and the logcat watcher adds its
        // own DISCONNECTED echo) must not run the history record, witness
        // and core-log dump a second time.
        if (sessionEnded) return
        sessionEnded = true
        val st = _stats.value
        val duration = if (st.connectedAt > 0) SessionClock.since(st.connectedAt) else 0
        ConnectionHistory.record(
            "OPENVPN", activeProfile?.name ?: "OpenVPN", "DISCONNECT",
            durationMs = duration, rx = st.rxBytes, tx = st.txBytes,
        )
        statsJob?.cancel()
        egressWitnessJob?.cancel()
        egressWitnessJob = null
        // v2.9.11: do NOT cancel logJob here — finishSession can run INSIDE
        // the capture loop's own dump processing (stale/late DISCONNECTED);
        // cancelling killed the witness before the next attempt's real
        // CONNECTED could be seen (the 14:45 reconnect failure). The loop
        // exits by itself via its state check; disconnect() still cancels it.
        watchdogJob?.cancel()
        OvpnExitWitness.report(
            OtaredApplication.instance,
            "session-end witness session=$sessionSeq",
            activeProfile?.id?.toString(),
        )
        // v2.9.2: final core-log dump — shutdown/FATAL lines land in the file
        scope.launch {
            runCatching {
                val txt = readWideLog(null)
                if (!txt.isBlank()) appendCoreLog(File(OtaredApplication.instance.filesDir, "ovpn/engine.log"), txt)
            }
        }
        _stats.value = OvpnStats()
        activeProfile = null
        // v114: the auth verdict belongs to the ended session — reset so the
        // next connect's PENDING/OK/FAILED states are never contaminated.
        _authState.value = AuthState.IDLE
        _authMessage.value = null
        // v2.9.19 audit fix (H4) + v114: wipe any legacy credentials file —
        // v114 no longer creates it (the directive points at /dev/null), but
        // files written by previous builds must not survive the install.
        runCatching { File(OtaredApplication.instance.filesDir, "ovpn/ovpn-creds").delete() }
    }

    fun isPermissionGranted(context: Context): Boolean = VpnService.prepare(context) == null

    /** Traffic callback from the binder delegate (secondary source; rarely fired). */
    fun onTraffic(rx: Long, tx: Long) {
        // kernel per-UID polling is the primary source; use this only when
        // TrafficStats is unsupported on the device
        if (_state.value == OvpnState.CONNECTED && baseRx == TrafficStats.UNSUPPORTED.toLong()) {
            _stats.value = _stats.value.copy(rxBytes = rx, txBytes = tx)
        }
    }

    fun connect(context: Context, profile: OvpnProfile, username: String?, password: String?) {
        // code154-license RESTORATION: unified gating — the OpenVPN engine is
        // now licensed like every other engine (the code154 device log proved
        // this path CONNECTED while the gate was LOCKED: a plain startService
        // into the :openvpn process bypassed the service-level check). No
        // validation is weakened — the gate is a single in-memory read and
        // cannot regress the 1.8 s connect path.
        if (!io.otared.vpn.license.LicenseGate.isUnlocked()) {
            EngineLog.step(context, "license: LOCKED — ovpn engine start refused")
            _lastError.value = "license locked — activate the app first"
            return
        }
        // v127 (D3): connect-path instrumentation — request stamp; the CONNECTED
        // state transition stamps the completion (core ConnectTimeline).
        ConnectTimelineHub.session.mark("ovpn_connect_requested")
        // v93 MINIMAL-FIRST: the proven-working text is the OVPN3-MINIMAL
        // whitelist, NOT the delivered file. Two device sessions proved the
        // split beyond doubt: the FULL text muted the core with ZERO events
        // (v91: 16s; v92: 52s — the second on a protocol-PROVEN server that
        // answered the hard-reset probe with opcode 8 FROM THE PHONE), while
        // the minimal text produced core events (v91: CONNECTING at +12s).
        // startCoreService already builds the minimal text for the CURRENT
        // pinned coords whenever coreTextMinimal is armed — arm it from the
        // FIRST start so the core never sees the raw provider text again.
        coreTextMinimal = true
        minimalTried = false
        minimalTextCache = null
        minimalBuiltFor = null
        val busy = _state.value == OvpnState.PREPARING || _state.value == OvpnState.CONNECTING ||
            _state.value == OvpnState.ESTABLISHING_TUNNEL || _state.value == OvpnState.VERIFYING_CONNECTION ||
            _state.value == OvpnState.CONNECTED
        if (busy) {
            // v111: the 20:30 device log — the switch started a cred-less
            // session (the profile carries cert+key so the toggle connects
            // directly), the user typed creds in the dialog and pressed
            // Connect; the busy guard swallowed them SILENTLY and the core
            // ran UsernameEmpty/PasswordEmpty until the 75s honest failure.
            // New credentials while busy now RESTART the session with them.
            if (!username.isNullOrBlank()) {
                val stored = profileCreds[profile.id]
                val changed = stored == null || stored.first != username ||
                    stored.second != (password ?: "")
                profileCreds[profile.id] = username to (password ?: "")
                if (changed) {
                    EngineLog.step(
                        context,
                        "ovpn: credentials arrived while busy — stopping the running session and restarting with them",
                    )
                    scope.launch {
                        runCatching { disconnect() }
                        kotlinx.coroutines.delay(1500)
                        connect(context, profile, username, password)
                    }
                } else {
                    EngineLog.step(context, "ovpn: connect requested while busy with the same credentials — ignored")
                }
            }
            return
        }
        // v120 SINGLE-TUN ARBITRATION (user report: WireGuard connected →
        // tapping the OpenVPN connect CRASHED): Android permits ONE VpnService
        // tunnel. This path never stopped an active sing-box/WireGuard session,
        // so OpenVPNService's establish() collided with the live TUN and the
        // :openvpn process died. Symmetric with WireGuardEngine (v113): stop
        // the other engine, wait bounded for the TUN release, then re-enter —
        // and if it never frees, fail honestly instead of crashing.
        run {
            val wgOwns = io.otared.vpn.engine.ConnectionCoordinator.wireGuardOwnsTun()
            val svcHolds = EngineController.serviceStatus.value != ServiceStatus.STOPPED
            if (wgOwns || svcHolds) {
                scope.launch {
                    EngineLog.step(context, "ovpn: another engine holds the TUN — single-TUN arbitration before connect (v120)")
                    if (wgOwns) runCatching { io.otared.vpn.engine.ConnectionCoordinator.stopWireGuardIfActive() }
                    if (svcHolds) runCatching { OtaredVpnService.stop(context) }
                    val deadline = System.currentTimeMillis() + 4_000
                    var freed = false
                    while (System.currentTimeMillis() < deadline) {
                        if (!io.otared.vpn.engine.ConnectionCoordinator.wireGuardOwnsTun() &&
                            EngineController.serviceStatus.value == ServiceStatus.STOPPED
                        ) { freed = true; break }
                        kotlinx.coroutines.delay(100)
                    }
                    if (freed) {
                        EngineLog.step(context, "ovpn: TUN released — re-entering connect (v120)")
                        connect(context, profile, username, password)
                    } else {
                        EngineLog.step(context, "ovpn: TUN never released within the arbitration window — honest failure (v120)")
                        _state.value = OvpnState.ERROR
                        _lastError.value = "TUN busy — the previous VPN session did not release in time"
                    }
                }
                return
            }
        }
        if (!isPermissionGranted(context)) {
            EngineLog.step(context, "ovpn: VPN permission missing — cannot start")
            _state.value = OvpnState.PERMISSION_NOT_GRANTED
            return
        }
        _lastError.value = null
        _lastDisconnectCause.value = io.otared.core.engine.DisconnectCause.NONE
        userStopRequested = false
        reconnectJob?.cancel()
        _state.value = OvpnState.PREPARING
        activeProfile = profile
        // v114: new session identity (brief item 7). Auth tracking starts
        // below, once the effective credentials are resolved.
        sessionSeq++
        sessionEnded = false
        concurrentRejectHandled = false
        _authMessage.value = null
        _authState.value = AuthState.IDLE
        connectRequestedAt = System.currentTimeMillis()
        EngineLog.step(context, "ovpn: connect requested (${profile.name}, ${profile.host}:${profile.port}, ${profile.proto})")
        // session credentials stay in memory only (never persisted/logged).
        // v111: null/blank creds fall back to the profile's stored ones — the
        // switch toggle passes null even after the user typed creds once in
        // the dialog, and those must still reach the core.
        // v113 (brief item 7): the fallback chain now ends in the ENCRYPTED
        // per-profile store, so credentials typed once survive a process
        // restart and are never asked again. Whatever finally resolves is
        // persisted back (one write per connect at most; values never logged).
        val storedCreds = profileCreds[profile.id]
        val persistedCreds = runCatching {
            io.otared.vpn.data.OvpnCredentialsStore.get(profile.id)
        }.getOrNull()
        val effectiveUser = username?.takeIf { it.isNotBlank() }
            ?: storedCreds?.first ?: persistedCreds?.first
        val effectivePass = password?.takeIf { it.isNotBlank() }
            ?: storedCreds?.second ?: persistedCreds?.second
        if (!effectiveUser.isNullOrBlank()) {
            profileCreds[profile.id] = effectiveUser to (effectivePass ?: "")
            runCatching {
                io.otared.vpn.data.OvpnCredentialsStore.put(
                    profile.id, effectiveUser, effectivePass ?: "",
                )
            }
            // v114 (brief item 9): credentials are in play this session —
            // authentication is now genuinely PENDING (the checkmark may turn
            // green ONLY when the core CONNECTs, red on its own AUTH_FAILED).
            _authState.value = AuthState.PENDING
        }
        lastUsername = effectiveUser
        lastPassword = effectivePass
        val startedAt = SessionClock.now()
        try {
            var text = profile.configText
            // v97: gate on the TEXT too — profile.needsUserPass can miss a
            // freshly re-imported file; a bare auth-user-pass directive in the
            // config means the server REQUIRES credentials and the session
            // would run with empty creds (96 log: "Creds:
            // UsernameEmpty/PasswordEmpty" → TLS OK, then TCP EOF / UDP
            // keepalive timeout — a doomed 75s cycle).
            // v98: the gate decision and the entered creds state go to the log
            // so the report shows exactly what the engine knew at connect time.
            val textHasAuthUserPass = OpenVpnConfParser.hasAuthUserPass(profile.configText)
            EngineLog.step(
                context,
                "ovpn: creds gate — needsUserPass=${profile.needsUserPass} textHasAuthUserPass=$textHasAuthUserPass " +
                    "usernameChars=${effectiveUser?.length ?: 0} passwordChars=${effectivePass?.length ?: 0}" +
                    " (v111: entered-once creds ride the profile — stored=${storedCreds != null})" +
                    " tlsCryptInText=${profile.configText.contains("tls-crypt")} (control-channel visibility)",
            )
            // v109: the gate also runs when the user ENTERED creds for a
            // directive-less profile. The provider's own app authenticates
            // with user/pass against this exact server (device log 16:54:
            // `Creds: Username/Password` → `CONNECTED otaredsatar@...:5212`),
            // while the exported config carries no auth-user-pass line — so
            // entered credentials must reach the core even when the file is
            // silent (withCredentials now appends the directive).
            val declaresAuth = profile.needsUserPass || textHasAuthUserPass
            if (declaresAuth || !effectiveUser.isNullOrBlank()) {
                if (effectiveUser.isNullOrBlank()) {
                    EngineLog.step(context, "ovpn: credentials required — profile is auth-user-pass")
                    _state.value = OvpnState.ERROR
                    _lastError.value = "profile requires username/password"
                    return
                }
                val credsDir = File(context.filesDir, "ovpn").apply { mkdirs() }
                text = OpenVpnConfParser.withCredentials(text, effectiveUser.orEmpty(), effectivePass.orEmpty(), credsDir)
                EngineLog.step(
                    context,
                    "ovpn: creds markers embedded in config text (base64) — " +
                        "userChars=${effectiveUser?.length ?: 0} passChars=${effectivePass?.length ?: 0}",
                )
            }
            // Pre-flight validation: the profile must parse cleanly before the engine starts
            val parsed = OpenVpnConfParser.parse(text)
            if (parsed.externalRefs.isNotEmpty()) {
                _state.value = OvpnState.ERROR
                _lastError.value = "profile references external files: ${parsed.externalRefs.joinToString()}"
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.ERROR, "VALIDATE", "ENGINE", "OpenVPN",
                    "external certificate references", detail = parsed.externalRefs.joinToString("\n"),
                )
                return
            }
            // v2.9.1 ROOT-CAUSE FIX: the library feeds the raw profile text
            // straight to the OpenVPN 3 core (bytecode-verified: configuration
            // != null bypasses buildConfig), and the OpenVPN 3 core ABORTS
            // config evaluation on OpenVPN 2.x-only directives — so real-world
            // profiles never started ("no internet test pass"). Preprocess
            // here, record every dropped directive (never silent), and fail
            // honestly on things Android cannot do (TAP, PKCS#12).
            ImportDiagnostics.success(
                "ENGINE", "OpenVPN", "profile validated (${parsed.proto}, ${parsed.host}:${parsed.port})",
                profile.id.toString(), SessionClock.since(startedAt),
            )
            // v108: PKI/creds completeness audit — the ONE remaining app-side
            // variable that can explain "the old app connects, this app gets
            // EOF": the old app's profile may carry what this profile lacks.
            // A server that requires a client certificate (verify-client-cert
            // require) or user/pass closes the session EXACTLY like the
            // device log shows: the client receives the server cert chain
            // (VERIFY OK depth=0/1) and then the transport dies — on TCP as
            // a closed socket, on UDP as silence the core reports as
            // NETWORK_EOF_ERROR. Audit the source text and say what is
            // missing instead of leaving the user to guess.
            fun blockPresent(tag: String) =
                Regex("(?is)<\\s*$tag\\s*>").containsMatchIn(profile.configText)
            val hasCa = blockPresent("ca")
            val hasCert = blockPresent("cert")
            val hasKey = blockPresent("key")
            val hasTlsAuth = Regex("(?im)^\\s*tls-auth\\s+\\S").containsMatchIn(profile.configText)
            val hasTlsCrypt = Regex("(?im)^\\s*tls-crypt\\s+\\S").containsMatchIn(profile.configText)
            val hasCreds = OpenVpnConfParser.hasAuthUserPass(profile.configText) || profile.needsUserPass
            EngineLog.step(
                context,
                "ovpn import audit: ca=${if (hasCa) "present" else "MISSING"} cert=${if (hasCert) "present" else "MISSING"} " +
                    "key=${if (hasKey) "present" else "MISSING"} tls-auth=${if (hasTlsAuth) "present" else "none"} " +
                    "tls-crypt=${if (hasTlsCrypt) "present" else "none"} creds=${if (hasCreds) "present" else "empty"}",
            )
            if (!hasCert || !hasKey) {
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.WARNING, "ENGINE", "ENGINE", "OpenVPN",
                    "profile has no embedded client certificate/key" +
                        (if (!hasCreds)
                            " and no user/pass — if the server requires either, it drops the session right after the server cert (VERIFY OK → EOF, exactly this device's signature); the old app's working profile may carry them — request the COMPLETE profile from the provider"
                        else ""),
                    configId = profile.id.toString(), durationMs = SessionClock.since(startedAt),
                )
            }
            // v2.9.5 probe: OpenVPNThreadv3's static init loads libovpn3.so;
            // an UnsatisfiedLinkError there is an Error the library's
            // catch(Exception) cannot catch — it kills the :openvpn process
            // silently. Load it HERE first: the dlopen error text is our
            // witness (ABI mismatch / 16KB pages), and success proves the
            // device can run the core at all.
            runCatching {
                System.loadLibrary("ovpn3")
                EngineLog.step(context, "ovpn: native libovpn3.so loads OK (${android.os.Build.SUPPORTED_ABIS.firstOrNull()})")
            }.onFailure { e ->
                EngineLog.step(context, "ovpn: native libovpn3.so FAILED — ${e.message?.take(200)}")
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.ERROR, "ENGINE", "ENGINE", "OpenVPN",
                    "native core library cannot load on this device — ${e.message?.take(160)}",
                    profile.id.toString(),
                )
                SecurityEventLog.shared(context).record("OPENVPN_FAIL", "native lib load failed")
                ConnectionHistory.record("OPENVPN", profile.name, "ERROR", "libovpn3.so cannot load")
                _lastError.value = "OpenVPN core library cannot load on this device — ${e.message?.take(120)}"
                _state.value = OvpnState.ERROR
                return
            }
            // v2.9.5: exits from PREVIOUS attempts, reported before we try again
            OvpnExitWitness.report(context, "previous exit", profile.id.toString())
            // v2.9.7: validated start snapshot — the watchdog can re-issue
            // this byte-identical start if the core thread dies silently
            prepared = PreparedStart(profile, text)
            kickedOnce = false
            tcpTried = false
            udpProbeVerdict = "not measured"
            coreVerifyOkSeen = false
            // v103: a new session starts with zero core-activity witness —
            // the initial DISCONNECTED echo may not end it (startup race).
            coreActivityWitnessed = false
            coreErrorTexts.clear()
            blindRebindDone = false
            tcpDialVerdict = "not measured"
            // v2.9.10: fresh per-session witness/stat baselines
            // v2.9.11: seenWitnessLines is NOT cleared — a reconnect would
            // re-admit the previous session's stale lines; the ts-gate below
            // plus the persistent set keep the witness session-clean.
            sessionStartMs = System.currentTimeMillis() - 1_000L
            lastParsedServiceState = null
            lastServiceStateAt = 0L
            statsBaseSet = false
            tunVerifiedRecorded = false
            lastRxSample = TrafficStats.UNSUPPORTED.toLong()
            lastTxSample = TrafficStats.UNSUPPORTED.toLong()
            lastSampleAt = 0L
            // v80 REMOTE PRECHECK: resolve (and for tcp, dial) the server BEFORE
            // the core starts — an unreachable server is named in the log within
            // ~1 s instead of surfacing as a generic "no core event" after 75 s.
            // v85 PROTOCOL-AUTO: the start now runs INSIDE the precheck
            // coroutine so hard evidence can pick the transport. The 84 device
            // log: the profile says udp but the server's UDP port is CLOSED
            // (ICMP port unreachable) while TCP answers — starting UDP there is
            // a guaranteed 25s stall + doomed fallback; starting TCP directly
            // is what the server actually speaks.
            val mySeq = sessionSeq
            scope.launch {
                // v2.1.0 CENTRALIZED SINGLE-TUN ARBITRATION: acquire the shared
                // arbitration gate so WireGuard / sing-box / previous OpenVPN
                // teardown ALWAYS completes before this session touches the TUN.
                ConnectionCoordinator.arbitrationMutex.withLock {
                    awaitStopped("ovpn pre-connect cleanup")
                    val wgActive = WireGuardEngine.state.value in ConnectionCoordinator.WG_TUN_OWNER_STATES ||
                        WireGuardEngine.state.value == WgState.DISCONNECTING
                    val svcActive = EngineController.serviceStatus.value != ServiceStatus.STOPPED
                    if (wgActive || svcActive) {
                        EngineLog.step(context, "ovpn: a WireGuard/sing-box session holds the TUN — stopping it first (central arbitration)")
                        runCatching { ConnectionCoordinator.stopWireGuardIfActive() }
                        runCatching { OtaredVpnService.stop(context) }
                        val deadline = System.currentTimeMillis() + 5_000
                        while (System.currentTimeMillis() < deadline &&
                            EngineController.serviceStatus.value != ServiceStatus.STOPPED
                        ) kotlinx.coroutines.delay(50)
                        EngineLog.step(
                            context,
                            "ovpn: previous tunnel released (service=${EngineController.serviceStatus.value}, wg=${WireGuardEngine.state.value}) — continuing OpenVPN connect",
                        )
                    }
                }
                if (userStopRequested || sessionSeq != mySeq) {
                    EngineLog.step(context, "ovpn: connect cancelled during arbitration — aborting")
                    return@launch
                }
                runCatching { remotePrecheck() }
                if (userStopRequested || sessionSeq != mySeq) {
                    EngineLog.step(context, "ovpn: connect cancelled during precheck — aborting")
                    return@launch
                }
                runCatching {
                    var p = prepared ?: return@runCatching
                    // v90 TCP-FIRST: TCP REACHABLE is a PROVEN path while UDP
                    // silence proves nothing (the 88/89 device logs: UDP
                    // handshakes never answered, the core sat mute; TCP dials
                    // hang on the profile's node while SIBLINGS answer). Start
                    // on the first proven TCP node — profile node first, then
                    // the provider family (s2dl/s7dl…), alt ports included.
                    val udpOpen = precheckUdpOpenIps
                    val tcpOk = precheckTcpOkIps
                    val isTcpProfile = p.profile.proto.startsWith("tcp")
                    // v92 PIN FIX: the plain TCP dial no longer hijacks UDP
                    // profiles. The 91 device log: a VALIDATED udp profile
                    // (s4dl…:8080) was re-pinned to tcp/81.28.254.71:8080
                    // because a bare connect() succeeded there — but a SYN/ACK
                    // proves nothing about OpenVPN-over-TCP (a middlebox or an
                    // unrelated service answers just the same); the core sat
                    // in CONNECTING and the profile's real UDP path was never
                    // tried. v92: the profile's validated coordinates go to
                    // the core FIRST; the v81 TCP fallback (same host:port,
                    // ~25 s) stays armed for a genuinely TCP-only server.
                    // Re-pinning happens ONLY for tcp profiles (a sibling that
                    // actually dials) or on REAL UDP evidence (ICMP
                    // port-unreachable), never on bare-TCP evidence.
                    if (isTcpProfile && tcpOk.isNotEmpty()) {
                        // v110: a PKI-verified node (TLS chain validates against
                        // THIS profile's CA) outranks everything — the code109
                        // log pinned a protocol-proven sibling whose cert did
                        // not match and the core died CERT_VERIFY_FAIL 1s later.
                        // Without any PKI-verified node, fall back to the old
                        // ranking but say loudly what the core will hit.
                        val (ip, port) = precheckTcpPkiOk.firstOrNull()
                            ?: precheckTcpProtocolOk.firstOrNull()
                            ?: tcpOk.first()
                        val sameNode = p.profile.host == ip && p.profile.port == port
                        if (!sameNode) {
                            val tcpText = pinRemoteText(p.text, ip, "tcp", port)
                            p = PreparedStart(p.profile.copy(proto = "tcp", host = ip, port = port), tcpText)
                            prepared = p
                            EngineLog.step(
                                OtaredApplication.instance,
                                "ovpn: v110 — tcp profile: node $ip:$port" +
                                    (if (precheckTcpPkiOk.contains(ip to port)) " is PKI-verified for this profile (chain+name)" else
                                        if (precheckTcpProtocolOk.contains(ip to port)) " answered the OpenVPN handshake but its cert is NOT verified against this profile's CA — CERT_VERIFY_FAIL is the likely outcome"
                                        else " dials through (dial-only evidence)") +
                                    " — pin: host=$ip port=$port proto=tcp",
                            )
                        } else {
                            EngineLog.step(
                                OtaredApplication.instance,
                                "ovpn: v92 — tcp profile: profile node $ip:$port dials through — starting on it",
                            )
                        }
                    } else if (!isTcpProfile && udpOpen.isNotEmpty()) {
                        if (precheckPrimaryIp.isNotBlank() && udpOpen.contains(precheckPrimaryIp)) {
                            EngineLog.step(
                                OtaredApplication.instance,
                                "ovpn: v87 — profile node $precheckPrimaryIp answers UDP; starting on it directly",
                            )
                        } else {
                            val ip = udpOpen.first()
                            val udpText = pinRemoteText(p.text, ip, "udp")
                            p = PreparedStart(p.profile.copy(proto = "udp", host = ip), udpText)
                            prepared = p
                            EngineLog.step(
                                OtaredApplication.instance,
                                "ovpn: v87 — no node answers TCP; pinned remote to UDP candidate $ip (UDP-open: ${udpOpen.joinToString(", ")})",
                            )
                        }
                    } else if (!isTcpProfile && udpOpen.isEmpty() && precheckTcpProtocolOk.isNotEmpty() &&
                        precheckPrimaryIp.isNotBlank() && precheckUdpClosedIps.contains(precheckPrimaryIp)
                    ) {
                        // v94 FAST-PATH: both sides PROVEN at protocol level — the
                        // profile node's UDP port is ICMP-closed (hard evidence,
                        // not silence) with NO udp candidate anywhere, and a node
                        // ANSWERED a real OpenVPN hard-reset from this phone.
                        // Starting the validated udp coords here is a guaranteed
                        // 25s stall before the fallback does the same thing (the
                        // v93 14:36 session); go straight to the proven node.
                        val (ip, port) = precheckTcpProtocolOk.first()
                        val tcpText = pinRemoteText(p.text, ip, "tcp", port)
                        p = PreparedStart(p.profile.copy(proto = "tcp", host = ip, port = port), tcpText)
                        prepared = p
                        EngineLog.step(
                            OtaredApplication.instance,
                            "ovpn: v94 — UDP is ICMP-proven CLOSED on the profile node ($precheckPrimaryIp) with NO udp candidate anywhere, and $ip:$port ANSWERED a real OpenVPN handshake — starting TCP directly on the proven node",
                        )
                    } else if (!isTcpProfile && tcpOk.isNotEmpty()) {
                        // v92: bare TCP evidence does NOT rewrite a udp profile —
                        // reached only when UDP produced NO live candidate at all.
                        EngineLog.step(
                            OtaredApplication.instance,
                            "ovpn: v92 — no live UDP candidate anywhere; bare TCP dial on ${tcpOk.first().first}:${tcpOk.first().second} is NOT protocol proof — " +
                                "starting the validated coordinates as-is (the armed TCP fallback covers a tcp-only server)",
                        )
                    } else {
                        EngineLog.step(
                            OtaredApplication.instance,
                            "ovpn: v90 — no candidate proven anywhere (profile node + provider family probed); starting as-is — the core's own retries decide",
                        )
                    }
                    startCoreService(p, isKick = false)
                }.onFailure { e ->
                    EngineLog.step(OtaredApplication.instance, "ovpn: start after precheck failed: ${e.message ?: e.javaClass.simpleName}")
                    _state.value = OvpnState.ERROR
                }
            }
        } catch (e: Exception) {
            EngineLog.step(OtaredApplication.instance, "ovpn: connect failed: ${e.message ?: e.javaClass.simpleName}")
            _state.value = OvpnState.ERROR
            _lastError.value = otaredLastError(e)
            ImportDiagnostics.error("ENGINE", "ENGINE", "OpenVPN", e, SessionClock.since(startedAt), profile.id.toString())
            ConnectionHistory.record("OPENVPN", profile.name, "ERROR", _lastError.value ?: "")
        }
    }

    /** v2.9.7: the shared start tail (validate → compat → config → service).
     *  connect() and the watchdog kick both run through here, so a re-start
     *  uses the byte-identical configuration that was already validated. */
    /**
     * v117 (brief item 8): hard pre-teardown of a lingering :openvpn service.
     * The 2026-11-27 03:50 device log proved the chain: an app relaunch while
     * the core was still connected left the OLD session registered on the
     * server; the relaunched process adopted the still-running service
     * (BIND_AUTO_CREATE), the old run's delayed stop killed it 217 ms after
     * promotion (UNEXPECTED drop), and every new START then met the server's
     * genuine "AUTH_FAILED: user is already active" — the app fighting its
     * own zombie — until the server expired the stale session (~40 s). Before
     * every FRESH start (never on a watchdog kick): unbind the state listener
     * (a BIND_AUTO_CREATE binding keeps a marked-stopped service alive),
     * stop the service, wait until the :openvpn process actually disappears
     * (bounded), then re-arm the listener. Coroutine context only.
     */
    private suspend fun hardResetZombieService() {
        runCatching {
            val app = OtaredApplication.instance
            if (app.ovpnBinder != null) {
                EngineLog.step(app, "ovpn: zombie pre-teardown — releasing the state binding so the stop can land")
                app.unbindOvpnStateListener() // unbind ONLY — BIND_AUTO_CREATE would keep the dying service alive
            }
            stopOvpnCore()
            // v152 (master brief PART 3 "zombie process cleanup"): the code151
            // log consumed the FULL 2s budget with the zombie still alive
            // (22:57:45.261 → 47.321, "survived the 2s wait") — a graceful stop
            // does not land on a still-connected old core. The grace is now 1s
            // (fast deaths exit early — a normal stop lands in ~100ms per the
            // code151 disconnect timing) and a survivor is SIGKILLed: a
            // same-uid kill of OUR OWN replaced core, strictly stronger than
            // the v117 second stop, releases the server session sooner
            // (shrinking the "already active" window v117 fought) and saves
            // ~1s on every re-connect that starts over a zombie.
            val deadline = System.currentTimeMillis() + 1_000
            while (System.currentTimeMillis() < deadline) {
                if (coreProcessPid() == null) break
                kotlinx.coroutines.delay(100)
            }
            val zombie = coreProcessPid()
            if (zombie != null) {
                EngineLog.step(app, "ovpn: zombie survived the 1s grace — SIGKILL (pid=$zombie, v152)")
                runCatching { android.os.Process.killProcess(zombie) }
                val reap = System.currentTimeMillis() + 500
                while (System.currentTimeMillis() < reap) {
                    if (coreProcessPid() == null) break
                    kotlinx.coroutines.delay(100)
                }
            }
            val dead = coreProcessPid() == null
            // re-arm the state listener for the NEW session (after death)
            runCatching { app.bindOvpnStateListener() }
            EngineLog.step(
                app,
                if (dead) "ovpn: zombie pre-teardown complete — no :openvpn process survives into this start (v117)"
                else "ovpn: zombie pre-teardown — the old :openvpn process survived grace+SIGKILL; the server may still hold its session briefly (v117)",
            )
            if (!dead) stopOvpnCore() // second stop while unbound
        }
    }

    private suspend fun startCoreService(p: PreparedStart, isKick: Boolean) {
        val context = OtaredApplication.instance
        val profile = p.profile
        var text = p.text
        OpenVpn3Compat.validate(text)
        // v2.9.16: full-tunnel guarantee — inject redirect-gateway/DNS when the
        // profile lacks them (recorded, never silent; identical on every kick)
        val compat = OpenVpn3Compat.preprocess(
            text,
            injectFullTunnel = true,
            fallbackDns = SettingsRepository.remoteDns,
        )
        text = compat.text
        if (compat.added.isNotEmpty() && !isKick) {
            val addedNames = compat.added.joinToString(", ")
            EngineLog.step(context, "ovpn: compat added full-tunnel defaults: $addedNames")
            ImportDiagnostics.record(
                ImportDiagnostics.Severity.DEBUG, "ENGINE", "ENGINE", "OpenVPN",
                "compatibility: added $addedNames (full-tunnel guarantee)",
                profile.id.toString(), 0,
            )
        }
        if (compat.dropped.isNotEmpty()) {
            val names = compat.dropped.distinct().joinToString(", ")
            if (!isKick) {
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.WARNING, "ENGINE", "ENGINE", "OpenVPN",
                    "compatibility: stripped ${compat.dropped.size} directive(s): $names",
                    profile.id.toString(), 0,
                )
                SecurityEventLog.shared(context).record("OPENVPN_COMPAT", "stripped: $names")
            }
            EngineLog.step(context, "ovpn: compat stripped ${compat.dropped.size} directive(s) for OpenVPN3 core: $names")
        }
        if (compat.notes.isNotEmpty() && !isKick) {
            EngineLog.step(context, "ovpn: compat notes — ${compat.notes.joinToString("; ")}")
        }
        val parsed = OpenVpnConfParser.parse(text)
        // v89: minimal-variant start — when the delivered text died silently
        // (eval_config rejection, bytecode-proven), restart with a whitelisted
        // ovpn3 text built from the parsed fields for the CURRENT pinned coords.
        if (coreTextMinimal) {
            val coords = "${profile.host}:${profile.port}:${profile.proto}"
            if (minimalTextCache == null || minimalBuiltFor != coords) {
                val built = io.otared.core.parser.Ovpn3Minimal.build(text, profile.host, profile.port, profile.proto)
                minimalTextCache = built
                minimalBuiltFor = coords
                EngineLog.step(
                    context,
                    if (built != null) "ovpn: ovpn3-minimal text built (${built.length} chars) for $coords — whitelist only: client/dev/proto/remote + TLS material + negotiated params (v89)"
                    else "ovpn: ovpn3-minimal build FAILED (no <ca> block) — falling back to the delivered text",
                )
            }
            minimalTextCache?.let { text = it }
        }
        // v117 (brief item 8): the last gate before the START intent — a
        // zombie :openvpn service from a previous run/attempt must be dead
        // or the server (which keeps the old session) answers AUTH_FAILED
        // "already active" to the new attempt.
        val seqBeforeZombie = sessionSeq
        if (!isKick) hardResetZombieService()
        if (userStopRequested || sessionSeq != seqBeforeZombie) {
            EngineLog.step(context, "ovpn: connect cancelled during zombie pre-teardown — aborting")
            return
        }
        _state.value = OvpnState.CONNECTING
        EngineLog.step(context, if (isKick) "ovpn: :openvpn service start requested (kick)" else "ovpn: :openvpn service start requested")
        // v82: the core takes host/port/proto from the PROFILE — log the exact
        // coordinates so a stale profile (different remote than the config
        // that works in the official app) shows up directly in the log.
        EngineLog.step(context, "ovpn: profile coords host=${profile.host} port=${profile.port} proto=${profile.proto} (precheck probes the same coordinates)")
        startRequestedAt = System.currentTimeMillis()
        firstCoreEventAt = 0L
        handshakeWarned = false
        startCoreLogCapture()
        startNoResponseWatchdog()
        val ca = Regex("(?i)<ca>\\s*\\n(.*?)\\n?\\s*</ca>", RegexOption.DOT_MATCHES_ALL)
            .find(text)?.groupValues?.get(1)?.trim()
        // v88: log the EXACT directives the OpenVPN3 core will parse from the
        // delivered text — the core parses proto/remote from THIS text (the
        // OpenVPNConfig.type field is only a hint), so these lines end every
        // "did the pin reach the core?" doubt.
        val finalProto = Regex("(?im)^\\s*proto\\s+(\\S+)").find(text)?.groupValues?.get(1) ?: "(none)"
        val finalRemotes = Regex("(?im)^\\s*remote\\s+(\\S+)\\s+(\\d{1,5})(\\s+(\\S+))?\\s*$")
            .findAll(text).joinToString(", ") { m ->
                "${m.groupValues[1]}:${m.groupValues[2]}${m.groupValues[4]?.let { "/$it" } ?: ""}"
            }
        EngineLog.step(
            context,
            "ovpn: core will parse — proto=$finalProto remote=[$finalRemotes] " +
                "verb=${Regex("(?im)^\\s*verb\\s+(\\d+)").find(text)?.groupValues?.get(1) ?: "?"} (v88)",
        )
        // v98: prove the creds markers survive EVERY transform to the delivery
        // point — the 97 log showed the core STILL authing empty while all the
        // engine-side transforms (compat/pin/minimal) were verified comment-safe.
        val mUser = Regex("#otared-user: (\\S+)").find(text)?.groupValues?.get(1)
        val mPass = Regex("#otared-pass: (\\S+)").find(text)?.groupValues?.get(1)
        fun decLen(b64: String?): Int =
            if (b64 == null) -1 else runCatching {
                String(java.util.Base64.getDecoder().decode(b64)).length
            }.getOrDefault(-1)
        EngineLog.step(
            context,
            "ovpn: delivered text creds markers — userPresent=${mUser != null} userChars=${decLen(mUser)} " +
                "passPresent=${mPass != null} passChars=${decLen(mPass)}",
        )
        val config = com.tim.openvpn.configuration.OpenVPNConfig(
            profile.name, profile.host, profile.port, profile.proto,
            parsed.cipher, parsed.auth, ca,
            null, // key (inline in configuration text)
            null, // cert
            parsed.tlsCrypt,
            text,
        )
        // v2.9.8: deliver the START intent with plain startService. The
        // library Companion uses startForegroundService, and HyperOS held/
        // dropped that for 15+s (12:28 session: only the kick's plain-start
        // STOP intent ever reached the service). The user taps connect in the
        // foreground, so plain startService is legal and instant here;
        // the Companion (FGS) start stays as the background fallback.
        val appCtx = context.applicationContext
        val startIntent = android.content.Intent(appCtx, OpenVPNService::class.java)
            .setPackage(appCtx.packageName)
            .putExtra(com.tim.basevpn.singleProcess.ProtocolsVpnService.ACTION_KEY,
                com.tim.basevpn.singleProcess.ProtocolsVpnService.ACTION_START_KEY)
            .putExtra(OpenVPNService.CONFIGURATION_KEY, config as android.os.Parcelable)
            .putExtra(com.tim.basevpn.singleProcess.ProtocolsVpnService.NOTIFICATION_CLASS_KEY,
                "com.tim.notification.DefaultVpnServiceNotification")
            .putExtra(com.tim.basevpn.singleProcess.ProtocolsVpnService.ALLOWED_APPS_KEY, arrayOf<String>())
        var delivered = false
        try {
            appCtx.startService(startIntent)
            delivered = true
            EngineLog.step(context, "ovpn: START intent delivered via plain startService")
        } catch (e: IllegalStateException) {
            EngineLog.step(context, "ovpn: plain startService rejected (${e.javaClass.simpleName}: ${e.message}) — FGS fallback")
        }
        if (!delivered) {
            OpenVPNService.Companion.startService(
                appCtx, config,
                "com.tim.notification.DefaultVpnServiceNotification",
                arrayOf<String>(),
            )
        }
        // v2.2.0 STABILITY FIX: Only rebind the state listener at t+2.5s if NO core
        // event has arrived yet (blind binder). If the core already reported events or
        // reached CONNECTED, unbinding a BIND_AUTO_CREATE connection on Android 16 /
        // HyperOS can disturb a live session.
        val rebindSession = sessionSeq
        scope.launch {
            kotlinx.coroutines.delay(2_500)
            if (sessionSeq == rebindSession && !userStopRequested &&
                firstCoreEventAt == 0L &&
                _state.value in setOf(OvpnState.CONNECTING, OvpnState.ESTABLISHING_TUNNEL)
            ) {
                OtaredApplication.instance.rebindOvpnStateListener()
            }
        }
    }

    /**
     * v2.9.3: if the engine stays in an active state for 75s with NO core
     * event at all, fail honestly instead of connecting forever.
     * v2.9.7: bytecode-proven silent-death paths exist inside the library —
     * OpenVPNThreadv3.run(): `if (!setConfig(configuration)) return;` and the
     * connect()-error path emit NO state event (library diagnostics go to
     * logcat only, invisible on HyperOS). At +15s KICK the service once with
     * the validated start; if still nothing, fail honestly.
     */
    private fun startNoResponseWatchdog() {
        watchdogJob?.cancel()
        watchdogJob = scope.launch {
            val stuck = setOf(
                OvpnState.PREPARING, OvpnState.CONNECTING,
                OvpnState.ESTABLISHING_TUNNEL, OvpnState.VERIFYING_CONNECTION,
            )
            kotlinx.coroutines.delay(15_000)
            // v115 (brief item 3): AUTHORITATIVE ADOPT GATE — before any kick,
            // restart or fallback decision, ask the core itself. The device
            // log proved a second Start/Kick landing AFTER the core connected
            // (binder/logcat witness blind + the old egress gate holding the
            // engine in VERIFYING). A healthy connection is adopted, never
            // interrupted.
            if (!userStopRequested && coreReportsConnectedFresh()) {
                if (_state.value in stuck) {
                    EngineLog.step(OtaredApplication.instance, "ovpn: watchdog found the core CONNECTED (authoritative) — adopting, no kick (v115)")
                    verifyTunAndPromote()
                }
                return@launch
            }
            if (_state.value in stuck && !kickedOnce && !userStopRequested) {
                if (lastServiceStateAt > 0L) {
                    // v2.9.9: the core service is ALIVE per its own log
                    // (13:08 lesson: the kick once killed a CONNECTED tunnel).
                    // No kick — the handshake honesty path takes over if the
                    // server never answers.
                    EngineLog.step(OtaredApplication.instance, "ovpn: core service alive per its own log — no silent-start kick")
                } else if (!minimalTried && prepared?.profile?.proto?.startsWith("tcp") != false) {
                    // v93: with minimal-first this branch now means the service
                    // produced NO logcat state lines at all in 15s (a dead spawn
                    // or a blocked logcat witness — not an eval rejection; the
                    // minimal text is already what the core received). Re-issue
                    // the start ONCE with the same minimal text armed.
                    minimalTried = true
                    kickedOnce = true
                    EngineLog.step(OtaredApplication.instance, "ovpn: service produced NOTHING in 15s (no logcat state lines) — v93: re-issuing the start once (minimal text stays armed)")
                    surfaceCoreErrors("silent service — re-issuing start")
                    plannedRestart = true // v94: planned stop — swallow the DISCONNECTED echo
                    runCatching { stopOvpnCore() }
                    kotlinx.coroutines.delay(1_200)
                    prepared?.let {
                        runCatching { startCoreService(it, isKick = true) }.onFailure { e ->
                            EngineLog.step(OtaredApplication.instance, "ovpn: minimal restart failed: ${e.message}")
                            _lastError.value = e.message
                            _state.value = OvpnState.DISCONNECTED
                        }
                    }
                    plannedRestart = false // v94: echo window closes
                    return@launch // the re-start runs a fresh watchdog
                } else {
                    // v93: the first start WAS the minimal text — on TCP with a
                    // live service this is "even the whitelist was rejected"
                    // (never observed; the honest failure will name it). On UDP
                    // silence is the known signature — the TCP fallback below.
                    kickedOnce = true
                    EngineLog.step(
                        OtaredApplication.instance,
                        if (prepared?.profile?.proto?.startsWith("tcp") == false)
                            "ovpn: UDP core silent 15s (UDP handshakes produce no state events until answered) — proceeding to the TCP fallback path now"
                        else
                            "ovpn: the ovpn3-minimal text (primary start) produced nothing either — proceeding to the TCP fallback path",
                    )
                }
            }
            // v81 TCP FALLBACK: the handshake has made NO progress beyond
            // CONNECTING after ~25s total (the 19:01 device log: proto=udp,
            // server 8080, zero core events for 18s). The most common cause is
            // the service actually running on tcp while the profile says udp.
            // Try TCP once on the same host:port before the honest failure.
            kotlinx.coroutines.delay(10_000) // +15s above → ~25s total
            val noProgress = lastParsedServiceState == null ||
                lastParsedServiceState == com.tim.basevpn.state.ConnectionState.CONNECTING
            // v115: the authoritative gate applies here too — a core that
            // connected meanwhile (any witness) must never receive the TCP
            // restart; adopt instead.
            if (!userStopRequested && _state.value in stuck && coreReportsConnectedFresh()) {
                EngineLog.step(OtaredApplication.instance, "ovpn: watchdog ~25s found the core CONNECTED (authoritative) — adopting, no TCP fallback (v115)")
                verifyTunAndPromote()
                return@launch
            }
            if (_state.value in stuck && !tcpTried && !userStopRequested && noProgress) {
                val text = prepared?.text
                val isTcpProfile = prepared?.profile?.proto?.startsWith("tcp") == true ||
                    Regex("(?im)^\\s*proto\\s+tcp\\b").containsMatchIn(text ?: "")
                if (text != null && !isTcpProfile) {
                    tcpTried = true
                    kickedOnce = true // the fresh watchdog after the re-start must not kick
                    surfaceCoreErrors("udp silent 25s — switching to tcp")
                    EngineLog.step(OtaredApplication.instance, "ovpn: UDP silent ~25s with no progress beyond CONNECTING — trying TCP on the same host:port (one attempt)")
                    // v94: this stop is PLANNED — arm the guard BEFORE it so the
                    // library's DISCONNECTED echo cannot finish the session and
                    // cancel this coroutine before the restart is issued (the
                    // v93 14:37 session died exactly here).
                    plannedRestart = true
                    runCatching { stopOvpnCore() }
                    // v82: wait for the OLD tunnel interface to actually disappear —
                    // the fixed 1.2s sleep let a still-tearing-down service swallow
                    // the restart intent (81 log: the TCP restart produced ZERO
                    // core events, not even CONNECTING).
                    val tunWait0 = System.currentTimeMillis()
                    var tunGone = false
                    // v82: a real loop — repeat{} is a lambda, break/continue are
                    // illegal there (81 lesson in a different form).
                    var tunWaited = 0
                    while (tunWaited < 3_000) {
                        if (!tunInterfacePresent()) { tunGone = true; break }
                        kotlinx.coroutines.delay(250)
                        tunWaited += 250
                    }
                    EngineLog.step(
                        OtaredApplication.instance,
                        if (tunGone) "ovpn: tcp fallback — old tun released in ${System.currentTimeMillis() - tunWait0}ms"
                        else "ovpn: tcp fallback — old tun still present after 3s; restarting anyway",
                    )
                    kotlinx.coroutines.delay(800)
                    // v96: the fallback uses pinRemoteText — the FIRST remote
                    // entry goes tcp (4-token, explicit) while the config's
                    // remaining entries KEEP their own transport. The pre-96
                    // forceTcp flipped EVERY udp entry to tcp, destroying the
                    // provider's udp failover tail (2500/tcp is closed).
                    var tcpText = pinRemoteText(text, prepared!!.profile.host, "tcp")
                    // v82 CRITICAL FIX: startCoreService builds OpenVPNConfig from
                    // profile.proto, NOT from the config text — 81 only rewrote the
                    // text so the "TCP" attempt silently started UDP again. The
                    // fallback now starts from a tcp copy of the profile.
                    var tcpProfile = prepared!!.profile.copy(proto = "tcp")
                    // v92: when the precheck PROVED a sibling actually speaks
                    // OpenVPN-TCP (real hard-reset answer), the fallback goes
                    // THERE instead of the profile's own (possibly ISP-filtered)
                    // node — the 91 log dialed s4dl:8080 fine yet no data ever
                    // flowed; a protocol answer is the only trustworthy target.
                    val provenTcp = precheckTcpProtocolOk.firstOrNull()
                    if (provenTcp != null && !(provenTcp.first == tcpProfile.host && provenTcp.second == tcpProfile.port)) {
                        val (ip, port) = provenTcp
                        EngineLog.step(
                            OtaredApplication.instance,
                            "ovpn: v92 — TCP fallback targets the PROTOCOL-PROVEN sibling $ip:$port (real OpenVPN answer), not the filtered profile node",
                        )
                        tcpProfile = tcpProfile.copy(host = ip, port = port)
                        tcpText = pinRemoteText(tcpText, ip, "tcp", port)
                    }
                    prepared = PreparedStart(tcpProfile, tcpText)
                    // v93: the fallback text also goes through the MINIMAL
                    // whitelist — the full text is the proven-mute variant
                    // (v91+92), and the fallback was the one path that still
                    // fed it to the core. startCoreService rebuilds minimal
                    // for the pinned coords (coreTextMinimal was armed in
                    // connect() and stays armed).
                    runCatching { startCoreService(prepared!!, isKick = true) }
                        .onFailure { e ->
                            EngineLog.step(OtaredApplication.instance, "ovpn: tcp fallback start failed: ${e.message}")
                            _lastError.value = e.message
                            _state.value = OvpnState.DISCONNECTED
                            return@launch
                        }
                    // v94: the restart intent is OUT — from here the session is
                    // expected to produce its own state; the echo-swallow window
                    // closes (late DISCONNECTED echoes pass again).
                    plannedRestart = false
                    // v82: verify the restarted core actually emits SOMETHING within
                    // 8s; if not, re-issue the start once (bounded) — the 81 restart
                    // died silently at the service layer.
                    kotlinx.coroutines.delay(8_000)
                    if (!userStopRequested && firstCoreEventAt == 0L && lastServiceStateAt == 0L) {
                        EngineLog.step(OtaredApplication.instance, "ovpn: tcp restart produced no core activity in 8s — re-issuing the start once")
                        plannedRestart = true // v94: planned stop — swallow the DISCONNECTED echo
                        runCatching { stopOvpnCore() }
                        kotlinx.coroutines.delay(2_000)
                        runCatching { startCoreService(prepared!!, isKick = true) }
                            .onFailure { e ->
                                EngineLog.step(OtaredApplication.instance, "ovpn: tcp re-start failed: ${e.message}")
                                _lastError.value = e.message
                                _state.value = OvpnState.DISCONNECTED
                            }
                        plannedRestart = false // v94: echo window closes
                    }
                    return@launch // the re-start runs a fresh watchdog; tcpTried blocks another fallback
                }
            }
            if (_state.value in stuck) {
                EngineLog.step(OtaredApplication.instance, "ovpn: still no core event — waiting before honest failure")
            }
            kotlinx.coroutines.delay(60_000)
            if (_state.value in stuck) {
                EngineLog.step(
                    OtaredApplication.instance,
                    // v84: the tail a user shares usually starts mid-watchdog, so
                    // the decisive facts (profile coords + network precheck) ride
                    // on this line instead of scrolling out of the excerpt.
                    "ovpn: core did not respond — failing honestly (coords host=${activeProfile?.host} port=${activeProfile?.port} proto=${activeProfile?.proto}; precheck: UDP $udpProbeVerdict; TCP $tcpDialVerdict)",
                )
                surfaceCoreErrors("no core event 75s")
                ImportDiagnostics.record(
                    ImportDiagnostics.Severity.ERROR, "ENGINE", "ENGINE", "OpenVPN",
                    // v93 minimal-first: the core ONLY ever received the
                    // ovpn3-minimal whitelist (the raw provider text is never
                    // delivered anymore — it muted the core in v91+v92).
                    "core reported NO state on the ovpn3-minimal text (v93 primary variant; eval_config rejection or service start failure) — see OPENVPN CORE LOG in the shared report",
                    activeProfile?.id?.toString() ?: "", 75_000,
                )
                ConnectionHistory.record(
                    "OPENVPN", activeProfile?.name ?: "OpenVPN", "ERROR",
                    // v81: after a TCP fallback the verdict is definitive — the
                    // server answers on NEITHER protocol.
                    if (tcpTried) "no answer on UDP or TCP — server down" else "core did not respond (75s)",
                )
                finishSession()
                // v100: precise verdict from the scraped evidence — "core did not
                // respond" was factually wrong when the core had been reporting
                // TLS VERIFY OK + TRANSPORT_ERROR all along.
                _lastError.value = when {
                    coreVerifyOkSeen && coreErrorTexts.isNotEmpty() ->
                        "Server reachable (TLS cert verified) but the session is closed during the handshake on every remote — " +
                            coreErrorTexts.take(2).joinToString("; ") +
                            ". This is provider-side or path filtering (OpenVPN's unencrypted control channel is a DPI signature), not a client fault. " +
                            "Works: a tls-crypt profile from your provider, or WireGuard to the same host."
                    coreVerifyOkSeen ->
                        "Server reachable (TLS cert verified) but it never finished the handshake — provider-side; ask your provider for a tls-crypt profile"
                    tcpTried ->
                        "OpenVPN server did not answer on UDP or TCP (precheck: UDP $udpProbeVerdict; TCP $tcpDialVerdict) — the OpenVPN service is down on the server; contact your provider"
                    else ->
                        "OpenVPN core did not respond — share the report and check OPENVPN CORE LOG"
                }
                _state.value = OvpnState.ERROR
            }
        }
    }

    fun disconnect() {
        if (_state.value == OvpnState.DISCONNECTED || _state.value == OvpnState.DISCONNECTING) return
        val disconnectReqAt = System.currentTimeMillis()
        // v2.1.0: bump sessionSeq immediately so any late callback/coroutine
        // from the dying session is rejected as stale.
        val endingSeq = sessionSeq
        sessionSeq += 1
        EngineLog.step(OtaredApplication.instance, "ovpn: disconnect requested (session=$endingSeq, state=${_state.value})")
        io.otared.vpn.engine.trade.KillSwitchManager.cancelPending("ovpn user disconnect")
        plannedRestart = false
        if (_state.value in setOf(
                OvpnState.PREPARING, OvpnState.CONNECTING,
                OvpnState.ESTABLISHING_TUNNEL, OvpnState.VERIFYING_CONNECTION,
            )
        ) {
            surfaceCoreErrors("user stop during connecting")
        }
        userStopRequested = true
        _lastDisconnectCause.value = io.otared.core.engine.DisconnectCause.USER_STOP
        SessionRestore.clear(OtaredApplication.instance)
        reconnectJob?.cancel()
        egressWitnessJob?.cancel()
        egressWitnessJob = null
        watchdogJob?.cancel()
        wasConnected = false
        _state.value = OvpnState.DISCONNECTING
        logJob?.cancel()
        // v2.1.0 SERIALIZED GRACEFUL TEARDOWN: store in [disconnectJob] and run
        // under [teardownMutex] so an immediate WireGuard/sing-box connect
        // cleanly joins this exact teardown instead of racing a second kill.
        disconnectJob = scope.launch {
            val app = OtaredApplication.instance
            val coreDead = runCatching {
                stopAndReapIfAlive("user disconnect", graceTimeoutMs = 900L)
            }.getOrDefault(false)
            if (_state.value == OvpnState.DISCONNECTING) {
                finishSession()
                VpnConflictDetector.recordOwnTunnelClosed()
                _state.value = OvpnState.DISCONNECTED
                EngineLog.step(
                    app,
                    "ovpn: disconnect finalized in ${System.currentTimeMillis() - disconnectReqAt}ms (coreDead=$coreDead, v2.1.0)",
                )
            }
            if (coreDead) SecurityEventLog.shared(app).record("OPENVPN_STOP", "OpenVPN core stopped and released")
            else SecurityEventLog.shared(app).record(
                "LEAK_WARNING",
                "OpenVPN core process still alive after stop+reap",
            )
        }
    }

    /**
     * Per-UID kernel counters as the volume source. The delta from the
     * CONNECTED baseline is the tunnel's traffic: the coordinator guarantees
     * no other engine holds the TUN while OpenVPN is connected.
     */
    private fun startStatsPolling() {
        if (statsJob?.isActive == true) return // v2.9.10: one poller per session
        statsJob = scope.launch {
            while (isActive && _state.value == OvpnState.CONNECTED) {
                val rx = TrafficStats.getUidRxBytes(android.os.Process.myUid())
                val tx = TrafficStats.getUidTxBytes(android.os.Process.myUid())
                if (rx != TrafficStats.UNSUPPORTED.toLong() && baseRx != TrafficStats.UNSUPPORTED.toLong()) {
                    val now = SessionClock.now()
                    val dt = (now - lastSampleAt).coerceAtLeast(1)
                    val rxSpeed = ((rx - lastRxSample) * 1000 / dt).coerceAtLeast(0)
                    val txSpeed = ((tx - lastTxSample) * 1000 / dt).coerceAtLeast(0)
                    lastRxSample = rx
                    lastTxSample = tx
                    lastSampleAt = now
                    _stats.value = _stats.value.copy(
                        rxBytes = (rx - baseRx).coerceAtLeast(0),
                        txBytes = (tx - baseTx).coerceAtLeast(0),
                        rxSpeed = rxSpeed,
                        txSpeed = txSpeed,
                    )
                }
                delay(1000)
            }
        }
    }
}
