package io.otared.vpn.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import io.otared.core.parser.WireguardConfParser
import java.io.File

// WgTunnel lives in its own file (data/WgTunnel.kt — the recovered model).

@Serializable
data class WgTunnelStore(
    // mutable by design: the repository mutates the list in place
    // (add/removeAll) and bumps revision via copy() — see add/remove/update.
    val tunnels: MutableList<WgTunnel> = mutableListOf(),
    var nextId: Long = 1L,
    val revision: Long = 0L,
)

/**
 * WireGuard tunnel registry (wg-quick text stores), same atomic JSON + .bak
 * pattern as [OvpnRepository]. The config text is validated through the core
 * parser on add, so a malformed tunnel can never enter the store.
 * Recovered from the release DEX (v1.1.1-153).
 */
object WgTunnelRepository {
    private const val FILE_NAME = "wg-tunnels.json"

    private val json = Json { isLenient = true; ignoreUnknownKeys = true }
    private val _store = MutableStateFlow(WgTunnelStore())
    private val _tunnels = MutableStateFlow<List<WgTunnel>>(emptyList())
    private var storeFile: File? = null
    private var backupFile: File? = null

    val tunnels: StateFlow<List<WgTunnel>> = _tunnels

    fun load(context: Context) {
        val dir = File(context.filesDir, "data").apply { mkdirs() }
        storeFile = File(dir, FILE_NAME)
        backupFile = File(dir, "wg-tunnels.json.bak")
        val parsed = readJson(storeFile!!) ?: readJson(backupFile!!)
        _store.value = parsed ?: WgTunnelStore()
        _tunnels.value = _store.value.tunnels.toList()
    }

    fun add(nameRaw: String, configText: String): WgTunnel {
        synchronized(this) {
            WireguardConfParser.parse(configText)
            val store = _store.value
            store.tunnels.firstOrNull { it.configText == configText }?.let { return it }
            val id = store.nextId
            val name = sanitizeName(nameRaw).ifBlank { "tunnel-$id" }
            val tunnel = WgTunnel(id = id, name = name, configText = configText)
            store.nextId += 1L
            store.tunnels.add(tunnel)
            _store.value = store.copy(revision = store.revision + 1L)
            _tunnels.value = store.tunnels.toList()
            flush()
            return tunnel
        }
    }

    fun get(id: Long): WgTunnel? = _tunnels.value.firstOrNull { it.id == id }

    fun remove(id: Long) {
        synchronized(this) {
            val store = _store.value
            store.tunnels.removeAll { it.id == id }
            _store.value = store.copy(revision = store.revision + 1L)
            _tunnels.value = store.tunnels.toList()
            flush()
        }
    }

    fun update(id: Long, edit: (WgTunnel) -> Unit) {
        synchronized(this) {
            val store = _store.value
            val tunnel = store.tunnels.firstOrNull { it.id == id } ?: return
            edit(tunnel)
            _store.value = store.copy(revision = store.revision + 1L)
            _tunnels.value = store.tunnels.toList()
            flush()
        }
    }

    fun flush() {
        synchronized(this) {
            val file = storeFile ?: return
            val payload = json.encodeToString(WgTunnelStore.serializer(), _store.value)
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(payload)
            if (!tmp.renameTo(file)) {
                tmp.copyTo(file, overwrite = true)
                tmp.delete()
            }
            backupFile?.let { backup ->
                if (backup.exists()) backup.delete()
                file.copyTo(backup, overwrite = true)
            }
        }
    }

    private fun readJson(file: File): WgTunnelStore? {
        if (!file.exists()) return null
        return runCatching {
            json.decodeFromString(WgTunnelStore.serializer(), file.readText())
        }.getOrNull()
    }

    private fun sanitizeName(input: String): String =
        Regex("[\\p{Cntrl}\\n\\r\\t]").replace(input, " ").trim().take(64)
}
