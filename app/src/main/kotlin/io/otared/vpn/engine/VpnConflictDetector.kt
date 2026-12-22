package io.otared.vpn.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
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
 *  - Detects internal conflicts when one OtaredVPN engine (e.g. OpenVPN) is
 *    active and the user asks to start a different engine (e.g. WireGuard).
 */
object VpnConflictDetector {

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

    /**
     * Pure, JVM-testable conflict decision.
     *
     * @param hasExternalVpnTransport true if ConnectivityManager reports an active
     *        TRANSPORT_VPN network while none of our engines is starting/connected.
     * @param activeOwnEngine name of the currently active OtaredVPN engine, or null if idle.
     * @param requestedEngine name of the engine the user wants to start, or null for primary toggle.
     */
    fun evaluate(
        hasExternalVpnTransport: Boolean,
        activeOwnEngine: String?,
        requestedEngine: String? = null,
    ): ConflictState {
        if (activeOwnEngine != null && requestedEngine != null &&
            !activeOwnEngine.equals(requestedEngine, ignoreCase = true)
        ) {
            return ConflictState(ConflictKind.INTERNAL_ENGINE_ACTIVE, activeOwnEngine)
        }
        if (activeOwnEngine == null && hasExternalVpnTransport) {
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
     * when OtaredVPN is idle. Safe across API 24–36.
     */
    fun isExternalVpnActive(context: Context): Boolean {
        if (currentActiveOwnEngine() != null) return false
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
        val ext = if (own == null) isExternalVpnActive(context) else false
        val state = evaluate(hasExternalVpnTransport = ext, activeOwnEngine = own, requestedEngine = requestedEngine)
        if (state.kind != ConflictKind.NONE) {
            _activeConflict.value = state
            EngineLog.step(context, "conflict: detected ${state.kind.name} (own=${state.activeInternalEngine ?: "none"}, requested=${requestedEngine ?: "primary"})")
            runCatching { NotificationManagerCompatSafe.vpnConflictNotice(context, state.kind) }
        } else {
            _activeConflict.value = null
        }
        return state
    }

    fun clearConflict() {
        _activeConflict.value = null
    }
}
