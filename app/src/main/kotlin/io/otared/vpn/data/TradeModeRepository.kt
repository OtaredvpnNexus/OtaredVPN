package io.otared.vpn.data

import android.content.Context

/**
 * Trade Mode persistence + live settings source (reconstructed v2.9.20).
 *
 * The original file was lost from the working tree between sessions — every
 * member here was rebuilt from its real usage sites (TradeModeEngine,
 * TradingMonitors, TradeIntel, OtaredApplication, TrafficScreen,
 * OpenVpnEngine, OtaredVpnService) so signatures and semantics match exactly.
 *
 * Storage: EncryptedStore (AndroidKeyStore-backed AES) with a "tm_" key
 * prefix. [load] is synchronous (called from Application.onCreate right
 * before `if (TradeModeRepository.enabled) TradeModeEngine.start(...)`, so
 * reads must be valid immediately after load) — all fields are @Volatile
 * because the monitor loop reads them from a background scope while the UI
 * may persist updates.
 *
 * Defaults follow the documented v2.7.0 Trade Mode Pro behavior: the mode
 * itself starts OFF; monitoring features default ON (they only act while the
 * mode is enabled); every default that can black-hole traffic or change
 * routing (killSwitchArmed, ipLock, auditGate) starts OFF.
 */
object TradeModeRepository {

    // ---------- live settings (all persisted) ----------

    @Volatile var enabled: Boolean = false; private set
    @Volatile var healthIntervalSec: Int = 30; private set
    @Volatile var timelineEnabled: Boolean = true; private set
    @Volatile var recorderEnabled: Boolean = true; private set

    /** Primary profile for smart failback — null until the first handover. */
    @Volatile var primaryProfileId: Long? = null; private set

    @Volatile var handoverGuard: Boolean = true; private set
    @Volatile var sessionQuotaMb: Int = 0; private set
    @Volatile var smartFailback: Boolean = true; private set
    @Volatile var brokerMonitor: Boolean = true; private set
    @Volatile var mtuOptimizer: Boolean = true; private set
    @Volatile var stabilityMonitor: Boolean = true; private set

    /** user-configured host:port — isBlank() means the broker probe is SKIPPED */
    @Volatile var brokerEndpoint: String = ""; private set
    @Volatile var stallThresholdSec: Int = 20; private set
    @Volatile var interruptionAlerts: Boolean = true; private set
    @Volatile var ipLock: Boolean = false; private set
    @Volatile var failover: Boolean = true; private set
    @Volatile var failoverThreshold: Int = 2; private set
    @Volatile var killSwitchArmed: Boolean = false; private set
    @Volatile var dnsGuard: Boolean = true; private set
    @Volatile var integrityMonitor: Boolean = true; private set
    @Volatile var guardian: Boolean = true; private set
    @Volatile var clockGuard: Boolean = true; private set
    @Volatile var ipMonitor: Boolean = true; private set

    /** approved exit IP (user-locked) — isBlank() means fall back to baseline */
    @Volatile var approvedExitIp: String = ""; private set

    /** last verified exit IP — the reference when nothing is approved */
    @Volatile var baselineExitIp: String = ""; private set
    @Volatile var ipChangeAlerts: Boolean = true; private set

    /** "alert" | "recover" | "blackhole" — parsed by IpLockPolicy.from */
    @Volatile var ipLockPolicy: String = "alert"; private set
    @Volatile var smartSelection: Boolean = true; private set

    /** "standard" | "strict_ip" | "maximum" — parsed by ProtectionMode.from */
    @Volatile var protectionMode: String = "standard"; private set
    @Volatile var smartRecovery: Boolean = true; private set
    // v153.2: default = verified-era parity (OFF). The old default ON forced
    // the ::/0 in-tunnel reject into EVERY server config (the "VLESS
    // connected but Chrome dead" regression) because the value never reached
    // the builder. The toggle stays fully functional and is now wired into
    // ProfileRepository.buildSingBoxConfigFor.
    @Volatile var ipv6Protect: Boolean = false; private set
    @Volatile var wsOptimization: Boolean = false; private set
    @Volatile var auditGate: Boolean = false; private set

    // ---------- persistence ----------

    private const val PREFIX = "tm_"

    /** Synchronous load — must complete before any monitor loop starts. */
    fun load(context: Context) {
        runCatching {
            fun raw(key: String) = EncryptedStore.get(PREFIX + key)
            fun bool(key: String, default: Boolean) =
                raw(key)?.let { it == "1" || it.equals("true", ignoreCase = true) } ?: default
            fun int(key: String, default: Int) = raw(key)?.toIntOrNull() ?: default
            fun str(key: String, default: String) = raw(key) ?: default

            enabled = bool("enabled", false)
            healthIntervalSec = int("healthIntervalSec", 30).coerceIn(15, 120)
            timelineEnabled = bool("timelineEnabled", true)
            recorderEnabled = bool("recorderEnabled", true)
            primaryProfileId = raw("primaryProfileId")?.toLongOrNull()
            handoverGuard = bool("handoverGuard", true)
            sessionQuotaMb = int("sessionQuotaMb", 0).coerceAtLeast(0)
            smartFailback = bool("smartFailback", true)
            brokerMonitor = bool("brokerMonitor", true)
            mtuOptimizer = bool("mtuOptimizer", true)
            stabilityMonitor = bool("stabilityMonitor", true)
            brokerEndpoint = str("brokerEndpoint", "")
            stallThresholdSec = int("stallThresholdSec", 20).coerceAtLeast(5)
            interruptionAlerts = bool("interruptionAlerts", true)
            ipLock = bool("ipLock", false)
            failover = bool("failover", true)
            failoverThreshold = int("failoverThreshold", 2).coerceAtLeast(1)
            killSwitchArmed = bool("killSwitchArmed", false)
            dnsGuard = bool("dnsGuard", true)
            integrityMonitor = bool("integrityMonitor", true)
            guardian = bool("guardian", true)
            clockGuard = bool("clockGuard", true)
            ipMonitor = bool("ipMonitor", true)
            approvedExitIp = str("approvedExitIp", "")
            baselineExitIp = str("baselineExitIp", "")
            ipChangeAlerts = bool("ipChangeAlerts", true)
            ipLockPolicy = str("ipLockPolicy", "alert")
            smartSelection = bool("smartSelection", true)
            protectionMode = str("protectionMode", "standard")
            smartRecovery = bool("smartRecovery", true)
            ipv6Protect = bool("ipv6Protect", false)
            wsOptimization = bool("wsOptimization", false)
            auditGate = bool("auditGate", false)
        }
    }

    private fun put(key: String, value: String) {
        runCatching { EncryptedStore.put(PREFIX + key, value) }
    }

    private fun putBool(key: String, value: Boolean) = put(key, if (value) "1" else "0")

    // ---------- mutators (signatures restored from usage sites) ----------

    /** Anchor for smart failback; null clears the anchor. */
    fun setPrimaryProfileId(context: Context, value: Long?) {
        primaryProfileId = value
        if (value == null) EncryptedStore.remove(PREFIX + "primaryProfileId")
        else put("primaryProfileId", value.toString())
    }

    /** The reference exit IP used when no approved IP is set. */
    fun setBaselineExitIp(context: Context, value: String) {
        baselineExitIp = value
        put("baselineExitIp", value)
    }

    /**
     * Generic feature switch used by the guardian and UI toggles. `name` is a
     * member key of this object (e.g. "ipLock", "auditGate"); unknown keys are
     * ignored (never crash a monitor cycle over a renamed flag).
     */
    fun setFeature(context: Context, name: String, value: Boolean) {
        when (name) {
            "enabled" -> { enabled = value; putBool("enabled", value) }
            "timelineEnabled" -> { timelineEnabled = value; putBool("timelineEnabled", value) }
            "recorderEnabled" -> { recorderEnabled = value; putBool("recorderEnabled", value) }
            "handoverGuard" -> { handoverGuard = value; putBool("handoverGuard", value) }
            "smartFailback" -> { smartFailback = value; putBool("smartFailback", value) }
            "brokerMonitor" -> { brokerMonitor = value; putBool("brokerMonitor", value) }
            "mtuOptimizer" -> { mtuOptimizer = value; putBool("mtuOptimizer", value) }
            "stabilityMonitor" -> { stabilityMonitor = value; putBool("stabilityMonitor", value) }
            "interruptionAlerts" -> { interruptionAlerts = value; putBool("interruptionAlerts", value) }
            "ipLock" -> { ipLock = value; putBool("ipLock", value) }
            "failover" -> { failover = value; putBool("failover", value) }
            "killSwitchArmed" -> { killSwitchArmed = value; putBool("killSwitchArmed", value) }
            "dnsGuard" -> { dnsGuard = value; putBool("dnsGuard", value) }
            "integrityMonitor" -> { integrityMonitor = value; putBool("integrityMonitor", value) }
            "guardian" -> { guardian = value; putBool("guardian", value) }
            "clockGuard" -> { clockGuard = value; putBool("clockGuard", value) }
            "ipMonitor" -> { ipMonitor = value; putBool("ipMonitor", value) }
            "ipChangeAlerts" -> { ipChangeAlerts = value; putBool("ipChangeAlerts", value) }
            "smartSelection" -> { smartSelection = value; putBool("smartSelection", value) }
            "smartRecovery" -> { smartRecovery = value; putBool("smartRecovery", value) }
            "ipv6Protect" -> { ipv6Protect = value; putBool("ipv6Protect", value) }
            "auditGate" -> { auditGate = value; putBool("auditGate", value) }
        }
    }

    /** "alert" | "recover" | "blackhole" (also accepts the enum names). */
    fun setIpLockPolicy(context: Context, value: String) {
        val v = value.trim()
        ipLockPolicy = when (v.lowercase()) {
            "recover", "recover_tunnel", "recovertunnel" -> "recover"
            "blackhole" -> "blackhole"
            else -> "alert"
        }
        put("ipLockPolicy", ipLockPolicy)
    }

    /** Arming the kill switch is explicit — persisted immediately. */
    fun setKillSwitchArmed(context: Context, value: Boolean) {
        killSwitchArmed = value
        putBool("killSwitchArmed", value)
    }

    /** "standard" | "strict_ip" | "maximum" — a mode may only tighten. */
    fun setProtectionMode(context: Context, value: String) {
        protectionMode = value.trim().lowercase()
        put("protectionMode", protectionMode)
    }

    // ---------- field setters used by the Trade Mode screen ----------

    /** Broker host:port probed by the broker monitor (blank = SKIPPED). */
    fun setBrokerEndpoint(context: Context, value: String) {
        brokerEndpoint = value.trim()
        put("brokerEndpoint", brokerEndpoint)
    }

    fun setSessionQuotaMb(context: Context, value: Int) {
        sessionQuotaMb = value.coerceAtLeast(0)
        put("sessionQuotaMb", sessionQuotaMb.toString())
    }

    /** Health-check cadence — the v2.7.0 UI allowed 15-120 s. */
    fun setHealthIntervalSec(context: Context, value: Int) {
        healthIntervalSec = value.coerceIn(15, 120)
        put("healthIntervalSec", healthIntervalSec.toString())
    }

    /** User-locked exit IP — blank clears the approval. */
    fun setApprovedExitIp(context: Context, value: String) {
        approvedExitIp = value.trim()
        put("approvedExitIp", approvedExitIp)
    }

    fun setFailoverThreshold(context: Context, value: Int) {
        failoverThreshold = value.coerceAtLeast(1)
        put("failoverThreshold", failoverThreshold.toString())
    }
}
