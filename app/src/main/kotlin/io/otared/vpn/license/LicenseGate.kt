package io.otared.vpn.license

import android.content.Context
import io.otared.vpn.BuildConfig
import io.otared.vpn.data.EncryptedStore
import io.otared.vpn.engine.EngineLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.security.MessageDigest

/**
 * License activation gate: ONE fixed owner-issued license unlocks the app and
 * NOTHING else does.
 *
 * Validation contract (exact match):
 *  - The accepted license is compared EXACTLY (case-sensitive, character-for-
 *    character; leading/trailing whitespace from typing/pasting is trimmed,
 *    nothing else is normalized — a missing, extra, lowercased or altered
 *    character is rejected).
 *  - Security (Phase 1 hardening): the plaintext license string MUST NEVER
 *    appear in source code, comments, tests, or the compiled APK. Only the
 *    domain-separated digest SHA-256("otared-license-v3:" + license) is
 *    supplied at build time via [BuildConfig.LICENSE_SHA256] (env/Gradle
 *    property `OTARED_LICENSE_SHA256`, see docs/LICENSE-ROTATION-PLAN.md), and
 *    every comparison is constant-time ([MessageDigest.isEqual]).
 *  - The validated license is persisted in [EncryptedStore] (AES-256-GCM,
 *    AndroidKeyStore) and is re-validated against the configured digest on
 *    EVERY process init — activities AND service processes — so rotating the
 *    digest automatically invalidates previously stored keys on upgrade.
 *
 * Gating is unified (defense in depth): OtaredApplication.init loads the
 * state for every process; [isUnlocked] is re-checked by MainActivity
 * (LicenseScreen routing), the connect toggle, ConnectionCoordinator,
 * OpenVpnEngine.connect, WireGuardEngine.connect, SessionRestore, and
 * OtaredVpnService.onStartCommand.
 */
object LicenseGate {

    sealed interface ActivateResult {
        /** Key validated — activation state set the MOMENT this is returned. */
        data object Success : ActivateResult

        /** Key rejected (empty, wrong, incomplete or altered). */
        data class Rejected(val errorCode: String) : ActivateResult

        /** Validation could not run (gate not initialized). */
        data class Error(val message: String) : ActivateResult
    }

    private const val KEY_LICENSE = "license.key"

    /** Domain separation for the digest — never a raw hash of the key alone. */
    internal const val HASH_DOMAIN = "otared-license-v3:"

    private val SHA256_HEX_REGEX = Regex("^[0-9A-F]{64}$")

    /**
     * Build-time injected SHA-256("otared-license-v3:" + license), uppercase hex.
     * Supports key rotation without source edits via OTARED_LICENSE_SHA256.
     */
    private fun configuredDigestHex(): String = BuildConfig.LICENSE_SHA256.trim().uppercase()

    /** True when the build carries a syntactically valid 64-char SHA-256 hex digest. */
    internal fun isConfiguredDigestValid(): Boolean =
        SHA256_HEX_REGEX.matches(configuredDigestHex())

    private val _activation = MutableStateFlow(false)

    /** Compose-observable activation state — set the MOMENT a key validates. */
    val activation: StateFlow<Boolean> = _activation

    @Volatile private var appContext: Context? = null

    /** True when the device may run engines (UI gate + service start gate). */
    fun isUnlocked(): Boolean = _activation.value

    /**
     * Called once per process from OtaredApplication.onCreate (every entry
     * point: activities AND the VPN service). Loads the persisted license and
     * re-validates it against the configured digest — an unlock always survives
     * a restart honestly or the gate stays LOCKED.
     */
    fun init(context: Context) {
        val app = context.applicationContext
        appContext = app
        // EncryptedStore is normally initialized in loadCoreData — the gate
        // can run earlier, so init it here too (idempotent).
        runCatching { EncryptedStore.init(app) }
        val unlocked = runCatching { storedKeyValid() }.getOrDefault(false)
        _activation.value = unlocked
        EngineLog.step(
            app,
            "license: init — unlocked=$unlocked mode=exact-license (offline)",
        )
    }

    /**
     * Validate a license key and unlock on success. Runs on Dispatchers.IO;
     * never throws. The UI success animation (green check) fires ONLY from
     * this call returning [ActivateResult.Success] — validation first,
     * visuals second, never the other way around.
     */
    suspend fun activate(key: String): ActivateResult = withContext(Dispatchers.IO) {
        if (appContext == null) return@withContext ActivateResult.Error("license gate is not initialized")
        val candidate = key.trim()
        if (candidate.isEmpty()) return@withContext ActivateResult.Rejected(fingerprintCode(""))
        if (matches(candidate)) {
            unlock(candidate)
            ActivateResult.Success
        } else {
            ActivateResult.Rejected(fingerprintCode(candidate))
        }
    }

    /**
     * Pure exact-match checker — JVM-testable (no Android stores involved).
     * Constant-time over the digest; the candidate is trimmed only.
     */
    fun matches(key: String): Boolean = matchesAgainstDigest(key, configuredDigestHex())

    /**
     * Pure domain-separated, constant-time matcher against an explicit SHA-256
     * digest. Allows unit tests to verify every contract rule without ever
     * embedding the production license string in test source code.
     */
    internal fun matchesAgainstDigest(key: String, expectedDigestHex: String): Boolean {
        val normalizedExpected = expectedDigestHex.trim().uppercase()
        if (!SHA256_HEX_REGEX.matches(normalizedExpected)) return false
        val candidate = key.trim()
        if (candidate.isEmpty()) return false
        val digest = sha256(HASH_DOMAIN + candidate)
        return MessageDigest.isEqual(
            digest.toByteArray(Charsets.UTF_8),
            normalizedExpected.toByteArray(Charsets.UTF_8),
        )
    }

    // ---------- state ----------

    private fun unlock(validatedKey: String) {
        runCatching { EncryptedStore.put(KEY_LICENSE, validatedKey) }
        _activation.value = true
    }

    /**
     * Offline persistence: the stored key must re-validate against the
     * configured digest on every init. A leftover entry from an older build or
     * a rotated-out key fails this check → the gate stays LOCKED until the
     * active license is entered once.
     */
    private fun storedKeyValid(): Boolean {
        val stored = EncryptedStore.get(KEY_LICENSE)?.takeIf { it.isNotBlank() } ?: return false
        return matches(stored)
    }

    // ---------- helpers ----------

    /** "8 hex chars fingerprinting the REJECTED entry" — support-only diagnostic. */
    private fun fingerprintCode(entry: String): String = sha256(entry.ifBlank { "empty" }).take(8)

    internal fun sha256(text: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02X".format(it) }
}
