package io.otared.core.engine

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.ArrayDeque

/**
 * Modular multi-engine registry & lifecycle state model (Part 4 & Part 5).
 *
 * Separates:
 *  - [EngineCategory.CORE_ENGINE]: OpenVPN, WireGuard, sing-box (OT), Aether
 *  - [EngineCategory.TRANSPORT_PROVIDER]: Psiphon (via Aether), Tor/Arti (via Aether)
 *
 * Enforces:
 *  - Per-engine isolated enable/disable state, status, version, lastError, and independent log ring
 *  - Lazy availability checks (disabled engines never initialize native cores)
 *  - Explicit coordinator lifecycle states (IDLE .. ERROR)
 *  - Strict NO-SILENT-FALLBACK engine resolution
 */
enum class EngineCategory {
    CORE_ENGINE,
    TRANSPORT_PROVIDER,
}

/**
 * Distinct, honest per-engine operational states (Part 8).
 * Presence of a binary alone yields [INSTALLED] or [AVAILABLE], never [OPERATIONAL].
 */
enum class EngineRuntimeStatus {
    INSTALLED,
    AVAILABLE,
    ENABLED,
    DISABLED,
    COMING_SOON,
    UNSUPPORTED,
    INITIALIZATION_FAILED,
    OPERATIONAL,
    CONNECTION_FAILED,
}

/**
 * Centralized connection coordinator lifecycle states (Part 5).
 */
enum class CoordinatorState {
    IDLE,
    INITIALIZING,
    CONNECTING,
    AUTHENTICATING,
    CONNECTED,
    RECONNECTING,
    DISCONNECTING,
    DISCONNECTED,
    ERROR,
}

/** Ordered steps enforced whenever switching from one active engine to another. */
enum class EngineSwitchStep {
    STOP_ACTIVE_ENGINE,
    VERIFY_TUNNEL_SHUTDOWN,
    RELEASE_FILE_DESCRIPTORS,
    RELEASE_TUN_RESOURCES,
    CLEAR_ENGINE_RUNTIME_STATE,
    INITIALIZE_SELECTED_ENGINE,
    START_NEW_CONNECTION,
    VERIFY_ACTUAL_TRAFFIC,
}

data class ManagedEngineInfo(
    val id: EngineId,
    val category: EngineCategory,
    val displayNameEn: String,
    val displayNameFa: String,
    val coreVersion: String,
    val binaryInstalled: Boolean,
    val enabled: Boolean,
    val canToggle: Boolean,
    val selectableAsProxyCore: Boolean,
    val status: EngineRuntimeStatus,
    val configStatusEn: String,
    val configStatusFa: String,
    val lastError: String? = null,
    val logs: List<String> = emptyList(),
    val comingSoon: Boolean = false,
)

/** Result of resolving the user-selected engine — NEVER silently substitutes another engine. */
sealed interface EngineSelectionResult {
    data class Ready(val engine: EngineId) : EngineSelectionResult
    data class Rejected(
        val engine: EngineId,
        val reasonEn: String,
        val reasonFa: String,
    ) : EngineSelectionResult
}

/**
 * Pure, isolated per-engine state store and lifecycle manager.
 * Each engine maintains its own enabled state, status, error, and bounded log buffer so a failure
 * in one engine (e.g., Aether) cannot corrupt OpenVPN, WireGuard, or sing-box state.
 */
object EngineManager {

    private const val MAX_LOGS_PER_ENGINE = 60

    /** Canonical ordered engine switch sequence (Part 5). */
    val ENGINE_SWITCH_SEQUENCE: List<EngineSwitchStep> = EngineSwitchStep.entries

    private data class EngineSlot(
        val id: EngineId,
        val category: EngineCategory,
        val displayNameEn: String,
        val displayNameFa: String,
        val coreVersion: String,
        val canToggle: Boolean,
        val selectableAsProxyCore: Boolean,
        val defaultEnabled: Boolean,
        val comingSoon: Boolean = false,
        var binaryInstalled: Boolean,
        var enabled: Boolean,
        var runtimeOverride: EngineRuntimeStatus? = null,
        var configStatusEn: String = "Default",
        var configStatusFa: String = "پیش‌فرض",
        var lastError: String? = null,
        val logRing: ArrayDeque<String> = ArrayDeque(),
    ) {
        fun effectiveStatus(): EngineRuntimeStatus = when {
            comingSoon -> EngineRuntimeStatus.COMING_SOON
            !canToggle -> EngineRuntimeStatus.UNSUPPORTED
            !enabled -> EngineRuntimeStatus.DISABLED
            !binaryInstalled -> EngineRuntimeStatus.INITIALIZATION_FAILED
            runtimeOverride != null -> runtimeOverride!!
            else -> EngineRuntimeStatus.ENABLED
        }

        fun toInfo(): ManagedEngineInfo = ManagedEngineInfo(
            id = id,
            category = category,
            displayNameEn = displayNameEn,
            displayNameFa = displayNameFa,
            coreVersion = coreVersion,
            binaryInstalled = binaryInstalled,
            enabled = enabled,
            canToggle = canToggle,
            selectableAsProxyCore = selectableAsProxyCore,
            status = effectiveStatus(),
            configStatusEn = configStatusEn,
            configStatusFa = configStatusFa,
            lastError = if (comingSoon) null else lastError,
            logs = logRing.toList(),
            comingSoon = comingSoon,
        )
    }

    private val lock = Any()
    private val slots = LinkedHashMap<EngineId, EngineSlot>()
    private val _engines = MutableStateFlow<List<ManagedEngineInfo>>(emptyList())
    val engines: StateFlow<List<ManagedEngineInfo>> = _engines.asStateFlow()

    private val _coordinatorState = MutableStateFlow(CoordinatorState.IDLE)
    val coordinatorState: StateFlow<CoordinatorState> = _coordinatorState.asStateFlow()

    private val _activeEngineId = MutableStateFlow<EngineId?>(null)
    val activeEngineId: StateFlow<EngineId?> = _activeEngineId.asStateFlow()

    init {
        resetDefaultsLocked()
    }

    private fun resetDefaultsLocked() {
        slots.clear()
        val defs = listOf(
            // ===== Production Release Active Cores (v2.2.0): ONLY sing-box, OpenVPN, WireGuard =====
            EngineSlot(
                id = EngineId.SINGBOX,
                category = EngineCategory.CORE_ENGINE,
                displayNameEn = "sing-box",
                displayNameFa = "sing-box",
                coreVersion = "sing-box 1.14.x (libbox)",
                canToggle = true,
                selectableAsProxyCore = true,
                defaultEnabled = true,
                comingSoon = false,
                binaryInstalled = true,
                enabled = true,
                configStatusEn = "Primary proxy engine (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC)",
                configStatusFa = "هسته اصلی پروکسی (VLESS، VMess، Trojan، Shadowsocks، Hysteria2، TUIC)",
            ),
            EngineSlot(
                id = EngineId.OPENVPN,
                category = EngineCategory.CORE_ENGINE,
                displayNameEn = "OpenVPN",
                displayNameFa = "OpenVPN",
                coreVersion = "OpenVPN3 1.1.3-otared3 (:openvpn)",
                canToggle = true,
                selectableAsProxyCore = false,
                defaultEnabled = true,
                comingSoon = false,
                binaryInstalled = true,
                enabled = true,
                configStatusEn = ".ovpn profiles (dedicated tab)",
                configStatusFa = "پروفایل‌های .ovpn (تب اختصاصی)",
            ),
            EngineSlot(
                id = EngineId.WIREGUARD,
                category = EngineCategory.CORE_ENGINE,
                displayNameEn = "WireGuard",
                displayNameFa = "WireGuard",
                coreVersion = "wireguard-go (sing-box endpoint)",
                canToggle = true,
                selectableAsProxyCore = false,
                defaultEnabled = true,
                comingSoon = false,
                binaryInstalled = true,
                enabled = true,
                configStatusEn = "wg-quick & wg:// profiles (dedicated tab)",
                configStatusFa = "پروفایل‌های wg-quick و wg:// (تب اختصاصی)",
            ),
            // ===== Future / Upcoming Engines (Disabled in v2.2.0 Release — No binaries bundled) =====
            EngineSlot(
                id = EngineId.AETHER,
                category = EngineCategory.CORE_ENGINE,
                displayNameEn = "Aether",
                displayNameFa = "Aether",
                coreVersion = "Coming Soon",
                canToggle = false,
                selectableAsProxyCore = false,
                defaultEnabled = false,
                comingSoon = true,
                binaryInstalled = false,
                enabled = false,
                configStatusEn = "Under development — coming in a future update",
                configStatusFa = "در حال توسعه — در به‌روزرسانی‌های آینده",
                lastError = null,
            ),
            EngineSlot(
                id = EngineId.PSIPHON,
                category = EngineCategory.TRANSPORT_PROVIDER,
                displayNameEn = "Psiphon",
                displayNameFa = "Psiphon",
                coreVersion = "Coming Soon",
                canToggle = false,
                selectableAsProxyCore = false,
                defaultEnabled = false,
                comingSoon = true,
                binaryInstalled = false,
                enabled = false,
                configStatusEn = "Under development — coming in a future update",
                configStatusFa = "در حال توسعه — در به‌روزرسانی‌های آینده",
                lastError = null,
            ),
            EngineSlot(
                id = EngineId.TOR,
                category = EngineCategory.TRANSPORT_PROVIDER,
                displayNameEn = "Tor / Arti",
                displayNameFa = "Tor / Arti",
                coreVersion = "Coming Soon",
                canToggle = false,
                selectableAsProxyCore = false,
                defaultEnabled = false,
                comingSoon = true,
                binaryInstalled = false,
                enabled = false,
                configStatusEn = "Under development — coming in a future update",
                configStatusFa = "در حال توسعه — در به‌روزرسانی‌های آینده",
                lastError = null,
            ),
            EngineSlot(
                id = EngineId.V2FLY,
                category = EngineCategory.CORE_ENGINE,
                displayNameEn = "v2fly",
                displayNameFa = "v2fly",
                coreVersion = "Coming Soon",
                canToggle = false,
                selectableAsProxyCore = false,
                defaultEnabled = false,
                comingSoon = true,
                binaryInstalled = false,
                enabled = false,
                configStatusEn = "Under development — coming in a future update",
                configStatusFa = "در حال توسعه — در به‌روزرسانی‌های آینده",
                lastError = null,
            ),
        )
        defs.forEach { slots[it.id] = it }
        publishLocked()
    }

    private fun publishLocked() {
        _engines.value = slots.values.map { it.toInfo() }
    }

    /** Loads persisted enabled/disabled preferences without initializing any native library. */
    fun applyPersistedEnabled(enabledMap: Map<EngineId, Boolean>) = synchronized(lock) {
        enabledMap.forEach { (id, enabled) ->
            val slot = slots[id] ?: return@forEach
            if (slot.canToggle) {
                slot.enabled = enabled
                if (!enabled) {
                    slot.runtimeOverride = null
                }
            }
        }
        publishLocked()
    }

    /** Updates binary availability from a lightweight file-existence/executable probe (no exec). */
    fun updateAvailability(id: EngineId, installed: Boolean, detailEn: String? = null, detailFa: String? = null) =
        synchronized(lock) {
            val slot = slots[id] ?: return@synchronized
            slot.binaryInstalled = installed
            if (detailEn != null) slot.configStatusEn = detailEn
            if (detailFa != null) slot.configStatusFa = detailFa
            if (installed && slot.runtimeOverride == EngineRuntimeStatus.INITIALIZATION_FAILED) {
                slot.runtimeOverride = null
                slot.lastError = null
            }
            publishLocked()
        }

    /** Enables or disables an engine independently. Disabling clears transient runtime state. */
    fun setEnabled(id: EngineId, enabled: Boolean): Boolean = synchronized(lock) {
        val slot = slots[id] ?: return@synchronized false
        if (!slot.canToggle) return@synchronized false
        slot.enabled = enabled
        if (!enabled) {
            slot.runtimeOverride = null
        }
        appendLogLocked(id, if (enabled) "engine enabled" else "engine disabled (lazy init suppressed)")
        publishLocked()
        true
    }

    fun isEnabled(id: EngineId): Boolean = synchronized(lock) {
        slots[id]?.let { it.canToggle && it.enabled } ?: false
    }

    fun info(id: EngineId): ManagedEngineInfo? = synchronized(lock) {
        slots[id]?.toInfo()
    }

    fun snapshot(): List<ManagedEngineInfo> = _engines.value

    /** Marks an engine operational ONLY after verified tunnel + egress traffic (never on init alone). */
    fun markOperational(id: EngineId) = synchronized(lock) {
        val slot = slots[id] ?: return@synchronized
        if (!slot.canToggle || !slot.enabled) return@synchronized
        slot.runtimeOverride = EngineRuntimeStatus.OPERATIONAL
        slot.lastError = null
        _activeEngineId.value = id
        appendLogLocked(id, "engine operational (verified egress)")
        publishLocked()
    }

    /** Marks an engine installed/available after a clean stop or availability test. */
    fun markIdle(id: EngineId) = synchronized(lock) {
        val slot = slots[id] ?: return@synchronized
        if (slot.runtimeOverride == EngineRuntimeStatus.OPERATIONAL) {
            slot.runtimeOverride = null
        }
        if (_activeEngineId.value == id) _activeEngineId.value = null
        publishLocked()
    }

    /** Records an initialization failure strictly isolated to [id]. */
    fun markInitFailed(id: EngineId, reason: String) = synchronized(lock) {
        val slot = slots[id] ?: return@synchronized
        slot.runtimeOverride = EngineRuntimeStatus.INITIALIZATION_FAILED
        slot.lastError = reason
        appendLogLocked(id, "INIT FAILED: $reason")
        publishLocked()
    }

    /** Records a connection failure strictly isolated to [id]. */
    fun markConnectionFailed(id: EngineId, reason: String) = synchronized(lock) {
        val slot = slots[id] ?: return@synchronized
        slot.runtimeOverride = EngineRuntimeStatus.CONNECTION_FAILED
        slot.lastError = reason
        if (_activeEngineId.value == id) _activeEngineId.value = null
        appendLogLocked(id, "CONNECTION FAILED: $reason")
        publishLocked()
    }

    /** Clears transient error/logs and resets enabled state to default for [id] only. */
    fun resetEngine(id: EngineId) = synchronized(lock) {
        val slot = slots[id] ?: return@synchronized
        slot.enabled = slot.defaultEnabled
        slot.runtimeOverride = null
        if (slot.canToggle) slot.lastError = null
        slot.logRing.clear()
        appendLogLocked(id, "engine settings reset to defaults")
        publishLocked()
    }

    fun appendLog(id: EngineId, line: String) = synchronized(lock) {
        appendLogLocked(id, line)
        publishLocked()
    }

    private fun appendLogLocked(id: EngineId, line: String) {
        val slot = slots[id] ?: return
        val clean = line.trim().take(280)
        if (clean.isEmpty()) return
        if (slot.logRing.size >= MAX_LOGS_PER_ENGINE) slot.logRing.removeFirst()
        slot.logRing.addLast(clean)
    }

    fun setCoordinatorState(state: CoordinatorState, activeEngine: EngineId? = _activeEngineId.value) {
        _coordinatorState.value = state
        if (state == CoordinatorState.IDLE || state == CoordinatorState.DISCONNECTED || state == CoordinatorState.ERROR) {
            _activeEngineId.value = null
        } else if (activeEngine != null) {
            _activeEngineId.value = activeEngine
        }
    }

    /**
     * Strictly resolves whether [requested] may be started.
     * NEVER silently falls back to sing-box or any other engine.
     */
    fun resolveForStart(requested: EngineId): EngineSelectionResult = synchronized(lock) {
        val slot = slots[requested]
            ?: return@synchronized EngineSelectionResult.Rejected(
                requested,
                "Unknown engine: ${requested.name}",
                "موتور ناشناخته: ${requested.name}",
            )
        if (slot.comingSoon) {
            return@synchronized EngineSelectionResult.Rejected(
                requested,
                "This engine is under development and will be added to OtaredVPN in future updates.",
                "این هسته در حال توسعه است و در به‌روزرسانی‌های آینده به OtaredVPN اضافه خواهد شد.",
            )
        }
        if (!slot.canToggle) {
            return@synchronized EngineSelectionResult.Rejected(
                requested,
                "${slot.displayNameEn} is not supported in this build (${slot.lastError ?: "absent"})",
                "${slot.displayNameFa} در این نسخه پشتیبانی نمی‌شود",
            )
        }
        if (!slot.enabled) {
            return@synchronized EngineSelectionResult.Rejected(
                requested,
                "${slot.displayNameEn} is disabled in Engine Management — enable it first (no silent fallback)",
                "${slot.displayNameFa} در مدیریت موتورها غیرفعال است — ابتدا آن را فعال کنید (بدون تغییر مخفی موتور)",
            )
        }
        if (!slot.binaryInstalled) {
            return@synchronized EngineSelectionResult.Rejected(
                requested,
                "${slot.displayNameEn} native binary is not installed or not executable",
                "باینری بومی ${slot.displayNameFa} نصب یا قابل اجرا نیست",
            )
        }
        EngineSelectionResult.Ready(requested)
    }

    /** Active production engines in v2.2.0: ONLY sing-box, OpenVPN, and WireGuard. */
    fun activeProductionEngines(): List<ManagedEngineInfo> =
        _engines.value.filter { !it.comingSoon && it.canToggle }

    /** Future/upcoming engines listed in dimmed Coming Soon state (never runnable). */
    fun upcomingEngines(): List<ManagedEngineInfo> =
        _engines.value.filter { it.comingSoon }

    /** Maps a persisted SettingsRepository coreEngine string to its active [EngineId]. Legacy/future prefs migrate safely to SINGBOX. */
    fun engineIdFromCorePref(pref: String?): EngineId = EngineId.SINGBOX

    /** Test hook to restore clean initial state between unit tests. */
    fun resetForTest() = synchronized(lock) {
        _coordinatorState.value = CoordinatorState.IDLE
        _activeEngineId.value = null
        resetDefaultsLocked()
    }
}
