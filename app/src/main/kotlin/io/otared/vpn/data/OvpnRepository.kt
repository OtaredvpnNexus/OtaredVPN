package io.otared.vpn.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.util.Locale

// OvpnProfile and OvpnCredentialsStore live in their own files
// (data/OvpnProfile.kt, data/OvpnCredentialsStore.kt — the recovered v113+ models).

@Serializable
data class OvpnStore(
    // mutable by design: the repository mutates the list in place
    // (add/removeAll) and bumps revision via copy() — see add/remove/update.
    val profiles: MutableList<OvpnProfile> = mutableListOf(),
    var nextId: Long = 1L,
    val revision: Long = 0L,
)

/**
 * OpenVPN profile registry: atomic JSON store (tmp+rename) plus a .bak copy
 * refreshed after every successful flush, exposed to the UI as a StateFlow.
 * Recovered from the release DEX (v1.1.1-153).
 */
object OvpnRepository {
    private const val FILE_NAME = "ovpn-profiles.json"

    private val json = Json { isLenient = true; ignoreUnknownKeys = true }
    private val _store = MutableStateFlow(OvpnStore())
    private val _profiles = MutableStateFlow<List<OvpnProfile>>(emptyList())
    private var storeFile: File? = null
    private var backupFile: File? = null

    val profiles: StateFlow<List<OvpnProfile>> = _profiles

    fun load(context: Context) {
        val dir = File(context.filesDir, "data").apply { mkdirs() }
        storeFile = File(dir, FILE_NAME)
        backupFile = File(dir, "ovpn-profiles.json.bak")
        val parsed = readJson(storeFile!!) ?: readJson(backupFile!!)
        _store.value = parsed ?: OvpnStore()
        _profiles.value = _store.value.profiles.toList()
    }

    fun add(
        nameRaw: String,
        configText: String,
        host: String,
        port: Int,
        protoRaw: String,
        needsUserPass: Boolean,
    ): OvpnProfile {
        synchronized(this) {
            val store = _store.value
            store.profiles.firstOrNull { it.configText == configText }?.let { return it }
            val id = store.nextId
            val name = sanitizeName(nameRaw).ifBlank {
                if (host.isBlank()) "OpenVPN" else host
            }
            val proto = protoRaw.trim().lowercase(Locale.ROOT).ifBlank { "udp" }
            val profile = OvpnProfile(
                id = id,
                name = name,
                configText = configText,
                host = host,
                port = port,
                proto = proto,
                needsUserPass = needsUserPass,
            )
            store.nextId += 1L
            store.profiles.add(profile)
            _store.value = store.copy(revision = store.revision + 1L)
            _profiles.value = store.profiles.toList()
            flush()
            return profile
        }
    }

    fun remove(id: Long) {
        synchronized(this) {
            val store = _store.value
            store.profiles.removeAll { it.id == id }
            _store.value = store.copy(revision = store.revision + 1L)
            _profiles.value = store.profiles.toList()
            flush()
            OvpnCredentialsStore.remove(id)
        }
    }

    fun update(id: Long, edit: (OvpnProfile) -> Unit) {
        synchronized(this) {
            val store = _store.value
            val profile = store.profiles.firstOrNull { it.id == id } ?: return
            edit(profile)
            _store.value = store.copy(revision = store.revision + 1L)
            _profiles.value = store.profiles.toList()
            flush()
        }
    }

    fun flush() {
        synchronized(this) {
            val file = storeFile ?: return
            val payload = json.encodeToString(OvpnStore.serializer(), _store.value)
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

    private fun readJson(file: File): OvpnStore? {
        if (!file.exists()) return null
        return runCatching {
            json.decodeFromString(OvpnStore.serializer(), file.readText())
        }.getOrNull()
    }

    private fun sanitizeName(input: String): String =
        Regex("[\\p{Cntrl}\\n\\r\\t]").replace(input, " ").trim().take(64)
}
