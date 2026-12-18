package io.otared.vpn.engine

import io.otared.core.engine.EngineCapabilities
import io.otared.core.engine.EngineContract
import io.otared.core.engine.EngineId
import io.otared.core.engine.EngineHealthMonitor
import io.otared.core.engine.EngineRegistry
import io.otared.core.engine.TunModel
import io.otared.core.model.ConnectionPhase
import io.otared.vpn.OtaredApplication

/**
 * v134 — VENDORED CORE ADAPTERS: expose the Aether and Psiphon tunnel cores
 * through the same EngineContract the three original engines use, so the
 * capability registry, the catalog runtime probes and the diagnostics all
 * see them uniformly.
 *
 * Availability is REAL: the core binaries must exist and be executable in
 * nativeLibraryDir (CoreProcessHost.binariesPresent), probed at registration
 * time from OtaredApplication.onCreate.
 *
 * The cores run as local processes owned by CoreProcessHost; the shared
 * sing-box service remains the ONLY TUN owner (the cores serve a local SOCKS
 * listener), so the contract's phase here is always the service's phase —
 * there is no separate lifecycle state to report and no way for these
 * adapters to race the coordinator.
 */
class AetherEngineAdapter(private val available: Boolean) : EngineContract {
    override val capabilities = EngineCapabilities(
        id = EngineId.AETHER,
        available = available,
        tunModel = TunModel.LIBBOX_SHARED_TUN, // the shared sing-box TUN routes into the core
        protocols = emptySet(), // not a ConfigType protocol engine — a local tunnel provider
        importFormats = listOf("Aether keys profile (Otared Core-compatible links)"),
        cancelDuringStart = true, // bounded warm-up + coordinator fallback
        boundedDisconnect = true, // CoreProcessHost.stopAll: destroy → 1.5s → kill
        reconnectAttempts = 0, // the core process is not auto-reconnected; the session is
        notes = "vendored libaether.so (Otared Multi-Engine 2.4.1-P76, AGPL-3.0); SOCKS 127.0.0.1:1819",
    )

    override fun currentPhase(): ConnectionPhase = mapServiceStatusToPhase(EngineController.serviceStatus.value)
}

class PsiphonEngineAdapter(private val available: Boolean) : EngineContract {
    override val capabilities = EngineCapabilities(
        id = EngineId.PSIPHON,
        available = available,
        tunModel = TunModel.LIBBOX_SHARED_TUN,
        protocols = emptySet(),
        importFormats = listOf("Psiphon via Aether (--psiphon-only; shipped server list)"),
        cancelDuringStart = true,
        boundedDisconnect = true,
        reconnectAttempts = 0,
        notes = "vendored libpsiphon-tunnel-core.so (GPL-3.0), started BY the aether core via AETHER_PSIPHON_BIN",
    )

    override fun currentPhase(): ConnectionPhase = mapServiceStatusToPhase(EngineController.serviceStatus.value)
}

class TorEngineAdapter(private val available: Boolean) : EngineContract {
    override val capabilities = EngineCapabilities(
        id = EngineId.TOR,
        available = available,
        tunModel = TunModel.LIBBOX_SHARED_TUN,
        protocols = emptySet(),
        importFormats = listOf("Tor / Arti transport via Aether (--tor-only)"),
        cancelDuringStart = true,
        boundedDisconnect = true,
        reconnectAttempts = 0,
        notes = "Arti Tor client embedded in libaether.so (--tor-only --tor-bind 127.0.0.1:1820)",
    )

    override fun currentPhase(): ConnectionPhase = mapServiceStatusToPhase(EngineController.serviceStatus.value)
}

/** Registration — called from OtaredApplication.onCreate via EngineAdapters.registerAll. */
object CoreEngineAdapters {
    fun registerAll() {
        // JVM unit tests run without an Application instance — the core
        // adapters (and their real binary probe) register only when a real
        // app context exists. Honest absence, not a fake registration.
        val app = runCatching { OtaredApplication.instance }.getOrNull() ?: return
        val (aetherOk, psiphonOk) = CoreProcessHost.binariesPresent(app)
        EngineRegistry.register(AetherEngineAdapter(aetherOk))
        EngineRegistry.register(PsiphonEngineAdapter(psiphonOk))
        EngineRegistry.register(TorEngineAdapter(aetherOk))
        // Lazy availability metadata only — zero native processes started at boot
        io.otared.core.engine.EngineManager.updateAvailability(EngineId.AETHER, aetherOk)
        io.otared.core.engine.EngineManager.updateAvailability(EngineId.PSIPHON, aetherOk && psiphonOk)
        io.otared.core.engine.EngineManager.updateAvailability(EngineId.TOR, aetherOk)
        EngineHealthMonitor.record(
            "CORES", EngineHealthMonitor.Kind.INFO,
            "adapters registered: aether=$aetherOk psiphon=$psiphonOk tor=$aetherOk (binaries in nativeLibraryDir)",
        )
    }
}
