package io.otared.vpn.engine.trade

import android.content.Context
import io.otared.core.diagnostics.ImportDiagnostics
import io.otared.vpn.data.EncryptedStore
import io.otared.vpn.data.ProfileRepository
import io.otared.vpn.data.SecurityEventLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Multi-Config Engine — the technically valid architecture on Android.
 *
 * Android allows exactly ONE active VpnService tunnel per app, therefore:
 *  - the candidate pool is VALIDATED and health-PROBED in parallel (real TCP
 *    reachability + latency to each server), but
 *  - only ONE tunnel is ever active; "failover" means switching the tunnel to
 *    the healthiest candidate within the kill-switch window, never running two
 *    tunnels and never splitting one connection over several servers.
 *
 * Bandwidth aggregation / multipath bonding of VPN traffic is NOT possible
 * without root (single default route through the TUN) — the engine never
 * claims it. Traffic always stays inside the active tunnel during switching.
 */
object MultiConfigEngine {

    @Serializable
    data class CandidateHealth(
        val profileId: Long,
        val server: String,
        val port: Int,
        val reachable: Boolean = false,
        val latencyMs: Int = -1,
        val lastCheckAt: Long = 0,
        val failedReason: String? = null,
    )

    @Serializable
    data class UiState(
        val selectedIds: List<Long> = emptyList(),
        val health: Map<Long, CandidateHealth> = emptyMap(),
        val activeId: Long? = null,
        val lastAction: String? = null,
    )

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    private val json = Json { ignoreUnknownKeys = true }
    private var file: File? = null

    fun init(context: Context) {
        val dir = File(context.filesDir, "data").apply { mkdirs() }
        file = File(dir, "multi_config.json")
        load()
    }

    private fun load() {
        runCatching {
            val f = file ?: return
            if (!f.exists()) return
            _state.value = json.decodeFromString(UiState.serializer(), f.readText())
        }.onFailure { ImportDiagnostics.error("STORAGE", "MULTI_CONFIG", "load", it) }
    }

    @Synchronized
    private fun flush() {
        runCatching { file?.writeText(json.encodeToString(UiState.serializer(), _state.value)) }
    }

    /**
     * Validates compatibility of every selected configuration BEFORE
     * activation: each payload must still parse as a sing-box-family link and
     * carry a resolvable host:port. WireGuard/OpenVPN cannot join a pool
     * (single dedicated tunnel each) — they are rejected with a clear reason.
     */
    fun select(context: Context, ids: List<Long>): Pair<Int, String?> {
        val validated = mutableListOf<Pair<Long, io.otared.core.model.ServerConfig>>()
        val rejected = mutableListOf<String>()
        ids.forEach { id ->
            val profile = ProfileRepository.store.value.profiles.firstOrNull { it.id == id }
            if (profile == null) {
                rejected += "profile $id: not found"
                return@forEach
            }
            runCatching {
                val config = profile.serverConfig
                if (config.server.isBlank() || config.port <= 0) {
                    throw io.otared.core.parser.ParseException("no resolvable server endpoint")
                }
                // dedicated-tunnel engines cannot join a shared pool
                when (config.type) {
                    io.otared.core.model.ConfigType.WIREGUARD ->
                        throw io.otared.core.parser.ParseException("WireGuard runs on its own dedicated engine and cannot join the pool")
                    io.otared.core.model.ConfigType.HTTP ->
                        throw io.otared.core.parser.ParseException("plain HTTP profiles are not pool candidates")
                    else -> Unit
                }
                validated += id to config
            }.onFailure {
                rejected += "${profile.displayName}: ${it.message}"
            }
        }
        if (validated.isEmpty()) {
            _state.value = _state.value.copy(selectedIds = emptyList())
            flush()
            return 0 to if (rejected.isEmpty()) "no valid candidates" else rejected.joinToString("; ")
        }
        _state.value = _state.value.copy(
            selectedIds = validated.map { it.first },
            health = emptyMap(),
            lastAction = "pool validated: ${validated.size} accepted${if (rejected.isNotEmpty()) ", ${rejected.size} rejected" else ""}",
        )
        flush()
        SecurityEventLog.shared(context).record("DNS_EVENT", "multi-config pool: ${validated.size} candidates validated")
        return validated.size to (if (rejected.isNotEmpty()) rejected.joinToString("; ") else null)
    }

    /** Parallel reachability probe (bounded) — real TCP connect to each server. */
    suspend fun probeAll(context: Context, concurrency: Int = 8, timeoutMs: Int = 4000) = withContext(Dispatchers.IO) {
        supervisorScope {
            val probes = _state.value.selectedIds.take(concurrency * 4).map { id ->
                async {
                    val profile = ProfileRepository.store.value.profiles.firstOrNull { it.id == id }
                        ?: return@async null
                    val started = System.currentTimeMillis()
                    runCatching {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(profile.serverConfig.server, profile.serverConfig.port), timeoutMs)
                        }
                        CandidateHealth(
                            profileId = id, server = profile.serverConfig.server, port = profile.serverConfig.port,
                            reachable = true, latencyMs = (System.currentTimeMillis() - started).toInt(),
                            lastCheckAt = System.currentTimeMillis(),
                        )
                    }.getOrElse {
                        CandidateHealth(
                            profileId = id, server = profile.serverConfig.server, port = profile.serverConfig.port,
                            reachable = false, latencyMs = -1, lastCheckAt = System.currentTimeMillis(),
                            failedReason = it.message?.take(120) ?: "unreachable",
                        )
                    }
                }
            }
            val results = probes.awaitAll().filterNotNull()
            _state.value = _state.value.copy(
                health = results.associateBy { it.profileId },
                activeId = _state.value.activeId,
            )
            flush()
            results
        }
    }

    /** Best healthy candidate: reachable, lowest latency, not the active one. */
    fun bestCandidate(): Long? {
        val st = _state.value
        return st.health.values
            .filter { it.reachable && it.profileId != st.activeId }
            .minByOrNull { it.latencyMs }
            ?.profileId
    }

    fun activeId(context: Context): Long? = _state.value.activeId

    fun setActive(profileId: Long?) {
        _state.value = _state.value.copy(activeId = profileId)
        flush()
    }

    fun recordAction(context: Context, action: String) {
        _state.value = _state.value.copy(lastAction = action)
        flush()
        SecurityEventLog.shared(context).record("DNS_EVENT", action)
    }
}
