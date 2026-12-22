package io.otared.vpn.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.SystemClock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Intelligent VPN conflict detection (Zero-Assumption & Honest):
 *  - Detects when another VPN service holds an active Android TRANSPORT_VPN
 *    capability while OtaredVPN itself is idle. NEVER guesses the other app's
 *    package/name (Android does not expose it to ordinary apps).
 *  - Does NOT treat an externally owned raw interface (e.g. Wi-Fi calling / IWLAN
 *    tun0 without TRANSPORT_VPN) as a VPN conflict.
 *  - Ignores our OWN departing TRANSPORT_VPN network during the 10-second
 *    teardown grace window after OtaredVpnService / OpenVPN closes its tunnel
 *    (fixes the Xiaomi Android 16 false-positive loop where rapid reconnects
 *    were blocked 19× in a row after `stale tun fd=222 force-closed`).
 *  - Detects internal conflicts when one OtaredVPN engine (e.g. OpenVPN) is
 *    active and the user asks to start a different engine (e.g. WireGuard).
 */
object VpnConflictDetector {

    const val OWN_TEARDOWN_GRACE_MS = 10_000L
    private const val CONFLICT_LOG_DEBOUNCE_MS = 3_000L

    enum class ConflictKind {
        NONE,
        EXTERNAL_VPN_ACTIVE,
        INTERNAL_ENGINE_ACTIVE,
    }

    data class ConflictState(
        val kind: ConflictKind,
        val activeInternalEngine: String? = null,
    )

    private val _activeConflict = MutableStateFlow<ConflictState?>(null)
    val activeConflict: StateFlow<ConflictState?> = _activeConflict.asStateFlow()

    @Volatile
    private var lastOwnTunnelClosedAtMs: Long = 0L

    @Volatile
    private var lastConflictLogAtMs: Long = 0L

    /** Called by OtaredVpnService / OpenVpnEngine whenever our own tunnel shuts down. */
    fun recordOwnTunnelClosed(nowElapsedMs: Long = SystemClock.elapsedRealtime()) {
        lastOwnTunnelClosedAtMs = nowElapsedMs
        _activeConflict.value = null
    }

    /** True while inside the post-stop teardown grace window for our own tunnel. */
    fun isWithinOwnTeardownGrace(
        nowElapsedMs: Long = SystemClock.elapsedRealtime(),
        closedAtElapsedMs: Long = lastOwnTunnelClosedAtMs,
    ): Boolean {
        if (closedAtElapsedMs <= 0L) return false
        val delta = nowElapsedMs - closedAtElapsedMs
        return delta in 0L..OWN_TEARDOWN_GRACE_MS
    }

    /**
     * Pure, JVM-testable conflict decision.
     *
     * @param hasExternalVpnTransport true if ConnectivityManager reports an active
     *        TRANSPORT_VPN network while none of our engines is starting/connected.
     * @param activeOwnEngine name of the currently active OtaredVPN engine, or null if idle.
     * @param requestedEngine name of the engine the user wants to start, or null for primary toggle.
     * @param inOwnTeardownGrace true right after OtaredVPN closed its own tunnel (stale OS entry).
     */
    fun evaluate(
        hasExternalVpnTransport: Boolean,
        activeOwnEngine: String?,
        requestedEngine: String? = null,
        inOwnTeardownGrace: Boolean = false,
    ): ConflictState {
        if (activeOwnEngine != null && requestedEngine != null &&
            !activeOwnEngine.equals(requestedEngine, ignoreCase = true)
        ) {
            return ConflictState(ConflictKind.INTERNAL_ENGINE_ACTIVE, activeOwnEngine)
        }
        if (activeOwnEngine == null && hasExternalVpnTransport && !inOwnTeardownGrace) {
            return ConflictState(ConflictKind.EXTERNAL_VPN_ACTIVE, null)
        }
        return ConflictState(ConflictKind.NONE, null)
    }

    /** Returns the name of the currently active OtaredVPN engine, or null if all engines are idle. */
    fun currentActiveOwnEngine(): String? = when {
        ConnectionCoordinator.openVpnOwnsSession() -> "OpenVPN"
        ConnectionCoordinator.wireGuardOwnsTun() -> "WireGuard"
        EngineController.serviceStatus.value != ServiceStatus.STOPPED -> "sing-box"
        else -> null
    }

    /**
     * Checks Android ConnectivityManager for an active TRANSPORT_VPN network
     * when OtaredVPN is idle (outside our own teardown grace window). Safe across API 24–36.
     */
    fun isExternalVpnActive(context: Context): Boolean {
        if (currentActiveOwnEngine() != null) return false
        if (isWithinOwnTeardownGrace()) return false
        return runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return@runCatching false
            @Suppress("DEPRECATION")
            val networks = cm.allNetworks
            networks.any { network ->
                val caps = cm.getNetworkCapabilities(network)
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
        }.getOrDefault(false)
    }

    /** Evaluates conflicts right before a user-initiated connect request. */
    fun checkBeforeStart(context: Context, requestedEngine: String? = null): ConflictState {
        val own = currentActiveOwnEngine()
        val inGrace = isWithinOwnTeardownGrace()
        val ext = if (own == null && !inGrace) isExternalVpnActive(context) else false
        val state = evaluate(
            hasExternalVpnTransport = ext,
            activeOwnEngine = own,
            requestedEngine = requestedEngine,
            inOwnTeardownGrace = inGrace,
        )
        if (state.kind != ConflictKind.NONE) {
            _activeConflict.value = state
            val now = SystemClock.elapsedRealtime()
            if (now - lastConflictLogAtMs >= CONFLICT_LOG_DEBOUNCE_MS) {
                lastConflictLogAtMs = now
                EngineLog.step(
                    context,
                    "conflict: detected ${state.kind.name} (own=${state.activeInternalEngine ?: "none"}, requested=${requestedEngine ?: "primary"})",
                )
                runCatching { NotificationManagerCompatSafe.vpnConflictNotice(context, state.kind) }
            }
        } else {
            _activeConflict.value = null
        }
        return state
    }

    fun clearConflict() {
        _activeConflict.value = null
    }

    /** Test helper to reset internal timestamps between JVM unit tests. */
    internal fun resetForTest() {
        lastOwnTunnelClosedAtMs = 0L
        lastConflictLogAtMs = 0L
        _activeConflict.value = null
    }
}
