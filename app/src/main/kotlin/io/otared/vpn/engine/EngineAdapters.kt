package io.otared.vpn.engine

import io.otared.core.engine.EngineCapabilities
import io.otared.core.engine.EngineContract
import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineRegistry
import io.otared.core.engine.TunModel
import io.otared.core.model.ConfigType
import io.otared.core.model.ConnectionPhase

/**
 * Connectivity-parity audit (Phase 3): THIN ADAPTERS exposing the three real
 * engines through the unified [EngineContract].
 *
 * Delegation only — every adapter maps the engine's EXISTING state flow /
 * parser path onto the contract; no engine behavior is changed, no duplicate
 * state is introduced, nothing here can race the coordinator:
 *  - validate() → the interface default → core [io.otared.core.engine.EngineValidator]
 *    → the SAME parsers SmartImport routes through;
 *  - currentPhase() → a pure mapping of the engine's own StateFlow value
 *    onto the shared ConnectionPhase model (no polling, no caching);
 *  - capabilities → verified properties only (v124 cancel contract, v124
 *    bounded close, v125 bounded jittered reconnect, CompatibilityMatrix).
 *
 * The mapping functions are top-level and pure so they are unit-testable
 * without touching engine singletons.
 */

fun mapServiceStatusToPhase(status: ServiceStatus): ConnectionPhase = when (status) {
    ServiceStatus.STOPPED -> ConnectionPhase.DISCONNECTED
    ServiceStatus.STARTING -> ConnectionPhase.CONNECTING
    ServiceStatus.VERIFYING -> ConnectionPhase.VERIFYING_CONNECTION
    ServiceStatus.STARTED -> ConnectionPhase.CONNECTED
    ServiceStatus.STOPPING -> ConnectionPhase.DISCONNECTING
    ServiceStatus.RECONNECTING -> ConnectionPhase.RECONNECTING
}

fun mapOvpnStateToPhase(state: OvpnState): ConnectionPhase = when (state) {
    OvpnState.DISCONNECTED -> ConnectionPhase.DISCONNECTED
    OvpnState.PREPARING -> ConnectionPhase.PREPARING
    OvpnState.CONNECTING -> ConnectionPhase.CONNECTING
    OvpnState.AUTHENTICATING -> ConnectionPhase.AUTHENTICATING
    OvpnState.ESTABLISHING_TUNNEL -> ConnectionPhase.ESTABLISHING_TUNNEL
    OvpnState.VERIFYING_CONNECTION -> ConnectionPhase.VERIFYING_CONNECTION
    OvpnState.CONNECTED -> ConnectionPhase.CONNECTED
    OvpnState.DISCONNECTING -> ConnectionPhase.DISCONNECTING
    OvpnState.ERROR, OvpnState.PERMISSION_NOT_GRANTED -> ConnectionPhase.ERROR
}

fun mapWgStateToPhase(state: WgState): ConnectionPhase = when (state) {
    WgState.DISCONNECTED -> ConnectionPhase.DISCONNECTED
    WgState.PREPARING -> ConnectionPhase.PREPARING
    WgState.CONNECTING -> ConnectionPhase.CONNECTING
    WgState.ESTABLISHING_TUNNEL -> ConnectionPhase.ESTABLISHING_TUNNEL
    WgState.VERIFYING_CONNECTION -> ConnectionPhase.VERIFYING_CONNECTION
    WgState.CONNECTED -> ConnectionPhase.CONNECTED
    WgState.RECONNECTING -> ConnectionPhase.RECONNECTING
    WgState.DISCONNECTING -> ConnectionPhase.DISCONNECTING
    WgState.ERROR -> ConnectionPhase.ERROR
}

object SingboxEngineAdapter : EngineContract {
    override val capabilities = EngineCapabilities(
        id = EngineId.SINGBOX,
        available = io.otared.core.engine.CompatibilityMatrix.ENGINE_AVAILABILITY
            .first { it.id == "singbox" }.available,
        tunModel = TunModel.LIBBOX_SHARED_TUN,
        protocols = ConfigType.values().toSet(),
        importFormats = listOf("share link", "link list", "sing-box JSON", "Xray JSON"),
        cancelDuringStart = true, // v124: sessionGeneration bump cancels in-flight starts
        boundedDisconnect = true, // v124: bounded engine close (4s + 2s)
        reconnectAttempts = 3, // v125: bounded auto-reconnect, jittered backoff
        notes = "default engine; CONNECTED only after verified egress",
    )

    override fun currentPhase(): ConnectionPhase =
        mapServiceStatusToPhase(EngineController.serviceStatus.value)
}

object WireGuardEngineAdapter : EngineContract {
    override val capabilities = EngineCapabilities(
        id = EngineId.WIREGUARD,
        available = io.otared.core.engine.CompatibilityMatrix.ENGINE_AVAILABILITY
            .first { it.id == "wireguard" }.available,
        tunModel = TunModel.DEDICATED_SERVICE_TUN,
        protocols = setOf(ConfigType.WIREGUARD),
        importFormats = listOf("wg-quick conf"),
        cancelDuringStart = true,
        boundedDisconnect = true,
        reconnectAttempts = 3, // via the service auto-reconnect (v125 jittered)
        notes = "wg-quick tunnels; kept as the most reliable WG path",
    )

    override fun currentPhase(): ConnectionPhase =
        mapWgStateToPhase(WireGuardEngine.state.value)
}

object OpenVpnEngineAdapter : EngineContract {
    override val capabilities = EngineCapabilities(
        id = EngineId.OPENVPN,
        available = io.otared.core.engine.CompatibilityMatrix.ENGINE_AVAILABILITY
            .first { it.id == "openvpn" }.available,
        tunModel = TunModel.REMOTE_PROCESS_TUN,
        // ConfigType models the sing-box protocol family; OpenVPN is a
        // separate engine/format, so no ConfigType value applies here.
        protocols = emptySet(),
        importFormats = listOf("self-contained .ovpn"),
        cancelDuringStart = true,
        boundedDisconnect = true,
        reconnectAttempts = 3, // maybeReconnectAfterDrop (v125 jittered)
        notes = "isolated :openvpn process; patched tim06 OpenVPN3 AAR",
    )

    override fun currentPhase(): ConnectionPhase =
        mapOvpnStateToPhase(OpenVpnEngine.state.value)
}

/** Registration point — called once from OtaredApplication.onCreate. */
object EngineAdapters {
    /** Fast, allocation-only in-process adapter registration (safe on Main Thread). */
    fun registerInProcess() {
        EngineRegistry.register(SingboxEngineAdapter)
        EngineRegistry.register(WireGuardEngineAdapter)
        EngineRegistry.register(OpenVpnEngineAdapter)
    }

    /** Filesystem probe + registration for vendored cores (run on Dispatchers.IO). */
    fun registerVendoredCores() {
        io.otared.vpn.engine.CoreEngineAdapters.registerAll()
    }

    fun registerAll() {
        registerInProcess()
        registerVendoredCores()
    }
}
