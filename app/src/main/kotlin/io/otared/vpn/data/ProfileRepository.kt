package io.otared.vpn.data

import android.content.Context
import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ServerConfig
import io.otared.core.model.fingerprint
import io.otared.core.parser.LinkParser
import io.otared.core.parser.WireguardConfParser
import io.otared.core.subscription.SubscriptionUsage
import io.otared.vpn.OtaredApplication
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/** A profile stored in the app. */
@Serializable
data class Profile(
    val id: Long,
    var name: String,
    var serverConfig: ServerConfig,
    var subscriptionId: Long? = null,
    var fingerprint: String = "",
    var usage: SubscriptionUsage? = null, // copied from subscription for display
    var country: String? = null,
    var favorite: Boolean = false,
    var lastLatencyMs: Int? = null,
    var addedAt: Long = System.currentTimeMillis(),
) {
    val displayName: String get() = name.ifBlank { serverConfig.tag.ifBlank { serverConfig.server } }
    val groupName: String get() = subscriptionId?.let { "sub-$it" } ?: "manual"
}

/** A subscription (panel) entry. URL is stored encrypted. */
@Serializable
data class Subscription(
    val id: Long,
    var name: String,
    val urlKey: String, // key into EncryptedStore
    var usage: SubscriptionUsage? = null,
    var lastUpdated: Long = 0,
    var lastError: String? = null,
)

@Serializable
data class ProfileStore(
    val profiles: MutableList<Profile> = mutableListOf(),
    val subscriptions: MutableList<Subscription> = mutableListOf(),
    var selectedProfileId: Long? = null,
    var nextId: Long = 1,
    val revision: Long = 0,
)

/**
 * File-backed JSON repository with atomic writes and crash-safe temp rename.
 * Holds all profiles and subscriptions in memory; flushed to disk on change.
 */
object ProfileRepository {

    private const val FILE_NAME = "profiles.json"
    private val json = Json { prettyPrint = false; ignoreUnknownKeys = true; encodeDefaults = true }

    private lateinit var storeFile: File
    private lateinit var backupFile: File

    private val _store = MutableStateFlow(ProfileStore())
    val store: StateFlow<ProfileStore> = _store

    fun load(context: Context) {
        val dir = File(context.filesDir, "data").apply { mkdirs() }
        storeFile = File(dir, FILE_NAME)
        backupFile = File(dir, "$FILE_NAME.bak")
        val loaded: ProfileStore? = readJson(storeFile) ?: readJson(backupFile)
        _store.value = loaded ?: ProfileStore()
    }

    private fun readJson(file: File): ProfileStore? {
        if (!file.exists()) return null
        return runCatching { json.decodeFromString<ProfileStore>(file.readText()) }.getOrNull()
    }

    @Synchronized
    fun flush() {
        if (!::storeFile.isInitialized) return
        val snapshot = _store.value
        val body = json.encodeToString(snapshot)
        runCatching {
            storeFile.parentFile?.mkdirs()
            val tmp = File(storeFile.parentFile, storeFile.name + ".tmp")
            tmp.writeText(body)
            if (!tmp.renameTo(storeFile)) {
                tmp.copyTo(storeFile, overwrite = true)
                runCatching { tmp.delete() }
            }
            // rotate a crash-safe backup only after the primary file is safely in place
            runCatching {
                val bakTmp = File(backupFile.parentFile, backupFile.name + ".tmp")
                storeFile.copyTo(bakTmp, overwrite = true)
                if (!bakTmp.renameTo(backupFile)) {
                    storeFile.copyTo(backupFile, overwrite = true)
                    runCatching { bakTmp.delete() }
                }
            }
        }
    }

    /**
     * Phase 1 MutableStateFlow fix: never mutate the emitted store lists in
     * place before copy() — doing so made oldValue == newValue in StateFlow
     * and silently dropped UI updates (live server latency, favorites, edits).
     * Always emit fresh list copies with a bumped monotonic [ProfileStore.revision].
     */
    private fun publish(
        profiles: List<Profile>,
        subscriptions: List<Subscription>,
        selectedProfileId: Long?,
        nextId: Long,
    ) {
        val prev = _store.value
        _store.value = ProfileStore(
            profiles = profiles.toMutableList(),
            subscriptions = subscriptions.toMutableList(),
            selectedProfileId = selectedProfileId,
            nextId = nextId,
            revision = prev.revision + 1L,
        )
    }

    // ---------- profiles ----------

    fun selectedProfile(): Profile? =
        _store.value.selectedProfileId?.let { id -> _store.value.profiles.firstOrNull { it.id == id } }

    @Synchronized
    fun setSelected(id: Long?) {
        val current = _store.value
        publish(current.profiles, current.subscriptions, id, current.nextId)
        flush()
    }

    fun addLink(link: String, name: String? = null): Profile {
        val config = LinkParser.parse(link)
        val cfg = if (name != null) config.also { it.tag = name } else config
        return addConfig(cfg)
    }

    fun addConfFile(text: String, name: String): Profile {
        if (!WireguardConfParser.looksLikeConf(text)) {
            // maybe a plain list of links
            val configs = LinkParser.parseMany(text)
            if (configs.size == 1) return addConfig(configs[0], name)
            throw IllegalArgumentException("conf file contains ${configs.size} configs; expected one")
        }
        return addConfig(WireguardConfParser.parse(text).also { it.tag = name }, name)
    }

    @Synchronized
    fun addConfig(config: ServerConfig, name: String? = null): Profile {
        val current = _store.value
        val fp = config.fingerprint()
        // avoid exact duplicates
        current.profiles.firstOrNull { it.fingerprint == fp }?.let { return it }
        val profile = Profile(
            id = current.nextId,
            name = name ?: config.tag.ifBlank { config.server },
            serverConfig = config,
            fingerprint = fp,
        )
        val updatedProfiles = current.profiles + profile
        val selectedId = current.selectedProfileId ?: profile.id
        publish(updatedProfiles, current.subscriptions, selectedId, current.nextId + 1)
        flush()
        return profile
    }

    @Synchronized
    fun updateProfile(id: Long, edit: (Profile) -> Unit) {
        val current = _store.value
        val idx = current.profiles.indexOfFirst { it.id == id }
        if (idx < 0) return
        val copy = current.profiles[idx].copy()
        edit(copy)
        copy.fingerprint = copy.serverConfig.fingerprint()
        val updatedProfiles = current.profiles.toMutableList().apply { set(idx, copy) }
        publish(updatedProfiles, current.subscriptions, current.selectedProfileId, current.nextId)
        flush()
    }

    @Synchronized
    fun removeProfile(id: Long) {
        val current = _store.value
        val updatedProfiles = current.profiles.filterNot { it.id == id }
        val selectedId = if (current.selectedProfileId == id) null else current.selectedProfileId
        publish(updatedProfiles, current.subscriptions, selectedId, current.nextId)
        flush()
    }

    @Synchronized
    fun removeAllForSubscription(subId: Long) {
        val current = _store.value
        val updatedProfiles = current.profiles.filterNot { it.subscriptionId == subId }
        val selectedId = current.selectedProfileId?.takeIf { sel -> updatedProfiles.any { it.id == sel } }
        publish(updatedProfiles, current.subscriptions, selectedId, current.nextId)
        flush()
    }

    fun setProfileCountry(id: Long, country: String?) {
        updateProfile(id) { it.country = country }
    }

    // ---------- subscriptions ----------

    @Synchronized
    fun addSubscription(name: String, url: String): Subscription {
        val current = _store.value
        val key = "sub_${current.nextId}"
        EncryptedStore.put(key, url)
        val sub = Subscription(id = current.nextId, name = name, urlKey = key)
        publish(current.profiles, current.subscriptions + sub, current.selectedProfileId, current.nextId + 1)
        flush()
        return sub
    }

    fun subscriptionUrl(sub: Subscription): String = EncryptedStore.get(sub.urlKey) ?: ""

    @Synchronized
    fun updateSubscription(id: Long, edit: (Subscription) -> Unit) {
        val current = _store.value
        val idx = current.subscriptions.indexOfFirst { it.id == id }
        if (idx < 0) return
        val copy = current.subscriptions[idx].copy()
        edit(copy)
        val updatedSubs = current.subscriptions.toMutableList().apply { set(idx, copy) }
        publish(current.profiles, updatedSubs, current.selectedProfileId, current.nextId)
        flush()
    }

    @Synchronized
    fun removeSubscription(id: Long) {
        val current = _store.value
        val sub = current.subscriptions.firstOrNull { it.id == id }
        if (sub != null) EncryptedStore.remove(sub.urlKey)
        val updatedSubs = current.subscriptions.filterNot { it.id == id }
        val updatedProfiles = current.profiles.filterNot { it.subscriptionId == id }
        val selectedId = current.selectedProfileId?.takeIf { sel -> updatedProfiles.any { it.id == sel } }
        publish(updatedProfiles, updatedSubs, selectedId, current.nextId)
        flush()
    }

    /** Builds the sing-box JSON for a profile using current settings. */
    fun buildSingBoxConfigFor(profile: Profile): String {
        val isWg = profile.serverConfig.type == ConfigType.WIREGUARD
        val coreLogPath = runCatching {
            File(OtaredApplication.instance.filesDir, "core.log").absolutePath
        }.getOrDefault("")
        val settings = EngineSettings(
            // Phase 1 effectiveMtu fix: clamp stream profiles to 1400 (MSS clamp
            // against PMTU black-holes) and WireGuard profiles to 1420 — instead
            // of passing the raw SettingsRepository.tunMtu default (9000).
            mtu = EngineSettings.effectiveMtu(isWireguard = isWg, tunMtuSetting = SettingsRepository.tunMtu),
            tunStack = SettingsRepository.tunStack,
            dnsStrategy = SettingsRepository.dnsStrategy,
            remoteDns = SettingsRepository.remoteDns,
            directDns = SettingsRepository.directDns,
            blockAds = SettingsRepository.blockAds,
            blockQuic = SettingsRepository.blockQuic,
            bypassLan = SettingsRepository.bypassLan,
            ipv6Protect = TradeModeRepository.ipv6Protect,
            dnsGuardTunnel = TradeModeRepository.dnsGuard,
            coreLogFile = coreLogPath,
            clashApiEnabled = true,
            // v155 Otared Multi-Engine integration: wire the prepared child-process engine
            // (Xray / Aether / Psiphon / Tor) local SOCKS5 listener into sing-box.
            // When direct sing-box (OT) is selected, activeEndpoint is null so
            // the sing-box config remains byte-for-byte identical to v1.1.1.
            coreSocksEndpoint = io.otared.vpn.engine.CoreProcessHost.activeEndpoint,
        )
        return SingBoxConfigBuilder.build(profile.serverConfig, settings).toString()
    }

    // ---------- backup / restore ----------

    /** Full store export (profiles + subscriptions metadata; URLs stay encrypted). */
    fun exportStore(): String = json.encodeToString(_store.value)

    /**
     * Merges an exported store into the current one. Returns the number of
     * imported profiles; duplicates (same fingerprint) are skipped.
     */
    @Synchronized
    fun importStore(text: String): Int {
        val incoming = runCatching { json.decodeFromString<ProfileStore>(text) }
            .getOrElse { throw IllegalArgumentException("invalid backup file: ${it.message}") }
        val current = _store.value
        val updatedProfiles = current.profiles.toMutableList()
        val updatedSubs = current.subscriptions.toMutableList()
        var nextId = current.nextId
        var imported = 0
        incoming.profiles.forEach { p ->
            if (updatedProfiles.none { it.fingerprint == p.fingerprint && p.fingerprint.isNotBlank() }) {
                val profile = p.copy(id = nextId)
                nextId += 1
                updatedProfiles.add(profile)
                imported += 1
            }
        }
        incoming.subscriptions.forEach { s ->
            if (updatedSubs.none { it.id == s.id && it.name == s.name }) {
                // URL stays encrypted in the source device; restore without URL
                updatedSubs.add(s.copy(id = s.id, urlKey = "sub_restored_" + s.id + "_" + System.currentTimeMillis()))
            }
        }
        val selectedId = current.selectedProfileId ?: incoming.selectedProfileId
        publish(updatedProfiles, updatedSubs, selectedId, nextId)
        flush()
        return imported
    }
}

/** Extension used by the VPN service. */
fun Profile.buildSingBoxConfig(): String = ProfileRepository.buildSingBoxConfigFor(this)
