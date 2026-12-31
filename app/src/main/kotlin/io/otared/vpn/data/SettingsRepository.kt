package io.otared.vpn.data

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import io.otared.core.net.ConnectMode
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking

private val Context.dataStore by preferencesDataStore(name = "settings")

/** App settings; read synchronously by the engine paths that need them. */
object SettingsRepository {

    // network
    var tunMtu: Int = 9000; private set
    var tunStack: String = "mixed"; private set
    var dnsStrategy: String = "prefer_ipv4"; private set
    var remoteDns: String = "1.1.1.1"; private set
    var directDns: String = "223.5.5.5"; private set
    var blockAds: Boolean = false; private set
    // Active default proxy/tunnel engine — SINGBOX (OT, default), AETHER, PSIPHON, TOR.
    var coreEngine: String = "SINGBOX"; private set
    // v141 AUTO: the measured-best core from the last bounded measurement
    // (null = none cached → the next AUTO connect re-measures).
    var cachedBestCore: String? = null; private set
    // Advanced engine options (persisted across restarts)
    // Enabled by default on fresh installs so plaintext VLESS/Trojan profiles work
    // immediately out of the box; clear security warning is shown and users can
    // disable it manually at any time.
    var allowPlaintextVlessTrojan: Boolean by androidx.compose.runtime.mutableStateOf(true)
        private set
    var aetherMasqueSni: String = io.otared.core.engine.CoreProcessSpec.AETHER_DEFAULT_MASQUE_SNI; private set
    var psiphonRegion: String = ""; private set
    // Per-engine persisted enable/disable map (lazy init: disabled engines never load native cores)
    private var engineEnabledMap: Map<io.otared.core.engine.EngineId, Boolean> = emptyMap()
    // v2.9.15: explicit QUIC/UDP-443 block (REJECT → TCP fallback).
    var blockQuic: Boolean = false; private set
    // v123 / v2.0.0 ANIMATION PREFERENCE: reactive Compose state so toggling
    // "Disable All Animations" immediately updates every screen without restart.
    var animations: Boolean by androidx.compose.runtime.mutableStateOf(true)
    var bypassLan: Boolean = true; private set
    var allowBypass: Boolean = false; private set
    /** Persisted per-attempt egress verification timeout in seconds (3..15, wired to OtaredVpnService). */
    var connectTimeoutSec: Int = 5; private set
    /** Persisted favorite server profile IDs for ServersScreen. */
    var favoriteProfileIds: Set<String> by androidx.compose.runtime.mutableStateOf(emptySet())
        private set
    /** Persisted App Auto-Run (اپ‌ران) package names — empty by default (ALL apps OFF on first install). */
    var appAutoRunPackages: Set<String> by androidx.compose.runtime.mutableStateOf(emptySet())
        private set

    /** True when Android OS "Remove animations" / Animator Duration Scale = 0 is active. */
    fun isSystemReduceMotionEnabled(context: Context): Boolean = runCatching {
        val scale = android.provider.Settings.Global.getFloat(
            context.contentResolver,
            android.provider.Settings.Global.ANIMATOR_DURATION_SCALE,
            1f,
        )
        scale == 0f
    }.getOrDefault(false)

    /** Authoritative animation gate: honors both user's Disable All Animations switch and OS Reduce Motion. */
    fun effectiveAnimationsEnabled(context: Context): Boolean =
        animations && !isSystemReduceMotionEnabled(context)

    // connection
    var connectMode: ConnectMode = ConnectMode.MANUAL; private set
    var autoReconnect: Boolean = true; private set

    // per-app proxy (split tunneling)
    var perAppProxyEnabled: Boolean = false; private set
    var perAppProxyMode: Int = MODE_EXCLUDE; private set
    var perAppProxyList: List<String> = emptyList(); private set

    // misc
    // language/theme are public-var mirrors too: the Settings screen assigns
    // them directly so the change recomposes immediately (v2.9.19 audit H3).
    var language: String = "system" // system | fa | en

    // code154 THEME FIX (user directive item 3): theme must apply INSTANTLY
    // and INDEPENDENTLY of language — no activity recreation, no restart, no
    // language change required. A Compose mutableStateOf backing makes the
    // MainActivity theme read reactive: assigning it here recomposes the
    // tree in place with the new palette; the DataStore write below (same
    // Editor path as before) keeps it persisted across restarts. The old
    // plain var only refreshed on the next Activity recreate — which until
    // now only happened when the user changed the LANGUAGE, which is exactly
    // the reported bug.
    var theme: String by androidx.compose.runtime.mutableStateOf("system") // system | dark | light

    var startedByUser: Boolean = false
    var lastConnectedAt: Long = 0
    // v2.5.4: wall-clock timestamp of the last real teardown — Trade Mode
    // reports use it so a report taken after disconnect shows the real
    // session length instead of now-start ≈ 0.
    var lastSessionEndAt: Long = 0

    // subscriptions
    var subAutoUpdate: Boolean = true; private set
    var subAutoUpdateHours: Int = 12; private set

    private lateinit var appContext: Context

    const val MODE_INCLUDE = 0
    const val MODE_EXCLUDE = 1

    private val keys = listOf(
        "mtu", "stack", "dnsStrategy", "remoteDns", "directDns", "blockAds", "blockQuic", "animations",
        "bypassLan", "allowBypass", "coreEngine",
        "connectMode", "autoReconnect", "perAppEnabled", "perAppMode", "perAppList", "language", "theme",
    )

    suspend fun load(context: Context) {
        appContext = context
        val prefs = context.dataStore.data.first()
        tunMtu = prefs[intPreferencesKey("mtu")] ?: 9000
        tunStack = prefs[stringPreferencesKey("stack")] ?: "mixed"
        dnsStrategy = prefs[stringPreferencesKey("dnsStrategy")] ?: "prefer_ipv4"
        remoteDns = prefs[stringPreferencesKey("remoteDns")] ?: "1.1.1.1"
        directDns = prefs[stringPreferencesKey("directDns")] ?: "223.5.5.5"
        blockAds = prefs[booleanPreferencesKey("blockAds")] ?: false
        blockQuic = prefs[booleanPreferencesKey("blockQuic")] ?: false
        animations = prefs[booleanPreferencesKey("animations")] ?: true
        val rawCoreEngine = prefs[stringPreferencesKey("coreEngine")] ?: "SINGBOX"
        // v2.2.0 Production Release Policy: ONLY sing-box, OpenVPN, and WireGuard are active.
        // Safely migrate any persisted legacy/coming-soon proxy core preference (XRAY, AETHER,
        // PSIPHON, TOR, AUTO, V2FLY) to SINGBOX and clean up obsolete keys.
        val needsCoreMigration = !rawCoreEngine.equals("SINGBOX", ignoreCase = true) ||
            prefs.contains(stringPreferencesKey("xrayDialMode")) ||
            prefs.contains(booleanPreferencesKey("engineEnabled_XRAY")) ||
            prefs.contains(stringPreferencesKey("cachedBestCore"))
        coreEngine = "SINGBOX"
        if (needsCoreMigration) {
            runCatching {
                context.dataStore.edit { p ->
                    p[stringPreferencesKey("coreEngine")] = "SINGBOX"
                    p.remove(stringPreferencesKey("cachedBestCore"))
                    p.remove(stringPreferencesKey("xrayDialMode"))
                    p.remove(booleanPreferencesKey("engineEnabled_XRAY"))
                }
            }
        }
        cachedBestCore = null
        allowPlaintextVlessTrojan = prefs[booleanPreferencesKey("allowPlaintextVlessTrojan")] ?: true
        aetherMasqueSni = prefs[stringPreferencesKey("aetherMasqueSni")]
            ?: io.otared.core.engine.CoreProcessSpec.AETHER_DEFAULT_MASQUE_SNI
        psiphonRegion = prefs[stringPreferencesKey("psiphonRegion")] ?: ""
        val loadedEnabled = LinkedHashMap<io.otared.core.engine.EngineId, Boolean>()
        io.otared.core.engine.EngineId.entries.forEach { id ->
            val persisted = prefs[booleanPreferencesKey("engineEnabled_${id.name}")]
            if (persisted != null) loadedEnabled[id] = persisted
        }
        engineEnabledMap = loadedEnabled
        io.otared.core.engine.EngineManager.applyPersistedEnabled(loadedEnabled)
        bypassLan = prefs[booleanPreferencesKey("bypassLan")] ?: true
        allowBypass = prefs[booleanPreferencesKey("allowBypass")] ?: false
        connectTimeoutSec = (prefs[intPreferencesKey("connectTimeoutSec")] ?: 5).coerceIn(3, 15)
        favoriteProfileIds = (prefs[stringPreferencesKey("favoriteProfileIds")] ?: "")
            .split("\n").map { it.trim() }.filter { it.isNotBlank() }.toSet()
        appAutoRunPackages = (prefs[stringPreferencesKey("appAutoRunPackages")] ?: "")
            .split("\n").map { it.trim() }.filter { it.isNotBlank() }.toSet()
        connectMode = runCatching {
            ConnectMode.valueOf(prefs[stringPreferencesKey("connectMode")] ?: "MANUAL")
        }.getOrDefault(ConnectMode.MANUAL)
        autoReconnect = prefs[booleanPreferencesKey("autoReconnect")] ?: true
        perAppProxyEnabled = prefs[booleanPreferencesKey("perAppEnabled")] ?: false
        perAppProxyMode = prefs[intPreferencesKey("perAppMode")] ?: MODE_EXCLUDE
        perAppProxyList = (prefs[stringPreferencesKey("perAppList")] ?: "")
            .split("\n").map { it.trim() }.filter { it.isNotBlank() }
        language = prefs[stringPreferencesKey("language")] ?: "system"
        theme = prefs[stringPreferencesKey("theme")] ?: "system"
        subAutoUpdate = prefs[booleanPreferencesKey("subAutoUpdate")] ?: true
        subAutoUpdateHours = prefs[intPreferencesKey("subAutoUpdateHours")] ?: 12
    }

    /** Secure-DNS selection (Trade Mode feature H): DoH host used via the proxy. */
    suspend fun setRemoteDns(context: Context, value: String) {
        context.dataStore.edit { it[stringPreferencesKey("remoteDns")] = value }
        remoteDns = value
    }

    /**
     * v141 AUTO: persist the measured-best core so only the FIRST AUTO
     * connect pays the measurement cost. Cleared on any failure or on a
     * direct-path verdict — a FAILED core must not stay the winner.
     */
    fun setCachedBestCore(context: Context, value: String) {
        runCatching {
            kotlinx.coroutines.runBlocking {
                context.dataStore.edit { it[stringPreferencesKey("cachedBestCore")] = value }
            }
        }
        cachedBestCore = value
    }

    fun clearCachedBestCore(context: Context) {
        runCatching {
            kotlinx.coroutines.runBlocking {
                context.dataStore.edit { it.remove(stringPreferencesKey("cachedBestCore")) }
            }
        }
        cachedBestCore = null
    }

    /** Updates the plaintext VLESS/Trojan toggle immediately in memory and persists it to DataStore. */
    suspend fun setAllowPlaintextVlessTrojan(context: Context, enabled: Boolean) {
        allowPlaintextVlessTrojan = enabled
        context.dataStore.edit { it[booleanPreferencesKey("allowPlaintextVlessTrojan")] = enabled }
    }

    suspend fun setBlockQuic(context: Context, enabled: Boolean) {
        blockQuic = enabled
        context.dataStore.edit { it[booleanPreferencesKey("blockQuic")] = enabled }
    }

    suspend fun setEngineEnabled(context: Context, id: io.otared.core.engine.EngineId, enabled: Boolean) {
        if (!io.otared.core.engine.EngineManager.setEnabled(id, enabled)) return
        context.dataStore.edit { it[booleanPreferencesKey("engineEnabled_${id.name}")] = enabled }
        engineEnabledMap = engineEnabledMap + (id to enabled)
    }

    suspend fun toggleFavoriteProfile(context: Context, profileId: String) {
        val next = if (profileId in favoriteProfileIds) favoriteProfileIds - profileId else favoriteProfileIds + profileId
        favoriteProfileIds = next
        context.dataStore.edit { it[stringPreferencesKey("favoriteProfileIds")] = next.joinToString("\n") }
    }

    suspend fun toggleAppAutoRunPackage(context: Context, packageName: String, enabled: Boolean) {
        val next = if (enabled) appAutoRunPackages + packageName else appAutoRunPackages - packageName
        appAutoRunPackages = next
        context.dataStore.edit { it[stringPreferencesKey("appAutoRunPackages")] = next.joinToString("\n") }
        io.otared.vpn.engine.AppAutoRunManager.sync(context)
    }

    suspend fun clearAppAutoRunPackages(context: Context) {
        appAutoRunPackages = emptySet()
        context.dataStore.edit { it.remove(stringPreferencesKey("appAutoRunPackages")) }
        io.otared.vpn.engine.AppAutoRunManager.sync(context)
    }

    suspend fun setCoreEngine(context: Context, engineId: String) {
        val safe = if (engineId.equals("SINGBOX", ignoreCase = true)) "SINGBOX" else return
        context.dataStore.edit { it[stringPreferencesKey("coreEngine")] = safe }
        coreEngine = safe
    }

    suspend fun resetEngineSettings(context: Context, id: io.otared.core.engine.EngineId) {
        io.otared.core.engine.EngineManager.resetEngine(id)
        context.dataStore.edit { prefs ->
            prefs.remove(booleanPreferencesKey("engineEnabled_${id.name}"))
            when (id) {
                io.otared.core.engine.EngineId.SINGBOX -> {
                    prefs.remove(booleanPreferencesKey("allowPlaintextVlessTrojan"))
                }
                io.otared.core.engine.EngineId.AETHER -> {
                    prefs.remove(stringPreferencesKey("aetherMasqueSni"))
                }
                io.otared.core.engine.EngineId.PSIPHON -> {
                    prefs.remove(stringPreferencesKey("psiphonRegion"))
                }
                else -> Unit
            }
        }
        load(context)
    }

    /**
     * Direct language read for OtaredLocale.wrap — runs in attachBaseContext,
     * BEFORE load() has ever run. Must never throw and never depend on any
     * other store being ready; "system" is the safe fallback.
     */
    fun readLanguageDirect(context: Context): String = runCatching {
        runBlocking {
            context.dataStore.data.first()[stringPreferencesKey("language")]
        }
    }.getOrNull() ?: "system"

    fun refreshNow(context: Context) = runBlocking { load(context) }

    suspend fun update(context: Context, edit: Editor.() -> Unit) {
        val e = Editor()
        edit(e)
        context.dataStore.edit { prefs ->
            e.changes.forEach { (k, v) ->
                when (v) {
                    is Int -> prefs[intPreferencesKey(k)] = v
                    is Boolean -> prefs[booleanPreferencesKey(k)] = v
                    is String -> prefs[stringPreferencesKey(k)] = v
                }
            }
        }
        load(context)
    }
    class Editor internal constructor() {
        internal val changes = mutableMapOf<String, Any>()
        fun setInt(key: String, value: Int) { changes[key] = value }
        fun setBool(key: String, value: Boolean) { changes[key] = value }
        fun setStr(key: String, value: String) { changes[key] = value }
    }
}
