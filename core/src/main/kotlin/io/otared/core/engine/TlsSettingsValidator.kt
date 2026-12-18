package io.otared.core.engine

import io.otared.core.model.ConfigType
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import java.util.Locale

/**
 * Verified TLS, uTLS fingerprint, WebSocket ALPN, and plaintext-transport rules.
 */
object TlsSettingsValidator {

    /** Nonstandard fingerprint identifier that disables uTLS mimicry. */
    const val UNSAFE_FINGERPRINT = "unsafe"

    private const val HTTP1_ALPN = "http/1.1"

    /** Standard uTLS fingerprints. */
    val FINGERPRINT_OPTIONS: List<String> = listOf(
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "qq",
        "360",
        "random",
        "randomized",
    )

    enum class TlsValidationError {
        /** cipherSuites on Xray TLS only applies when fingerprint == "unsafe" (Go crypto/tls). */
        CIPHER_SUITES_REQUIRE_UNSAFE_FINGERPRINT,
        /** curvePreferences on Xray TLS only applies when fingerprint == "unsafe" (Go crypto/tls). */
        CURVE_PREFERENCES_REQUIRE_UNSAFE_FINGERPRINT,
        /** WebSocket / HTTPUpgrade transports require http/1.1 ALPN (or omitted). */
        WEBSOCKET_ALPN_MUST_BE_HTTP1,
        /** Plaintext VLESS/Trojan requires explicit user opt-in and warning acknowledgement. */
        PLAINTEXT_TRANSPORT_NOT_ALLOWED,
    }

    /** True when [fingerprint] is the nonstandard Otared Multi-Engine "unsafe" Go crypto/tls mode. */
    fun isUnsafeFingerprint(fingerprint: String?): Boolean =
        fingerprint?.trim()?.lowercase(Locale.ROOT) == UNSAFE_FINGERPRINT

    /**
     * True when [config] is a VLESS or Trojan configuration without transport encryption
     * (security == NONE). Never silently downgraded from TLS or REALITY.
     */
    fun isPlaintextVlessOrTrojan(config: ServerConfig): Boolean =
        (config.type == ConfigType.VLESS || config.type == ConfigType.TROJAN) &&
            config.stream.security == Security.NONE

    /**
     * Otared Multi-Engine WebSocket/HTTPUpgrade ALPN safeguard:
     * WebSocket and HTTPUpgrade speak HTTP/1.1 after TLS; offering h2 causes Cloudflare
     * to negotiate h2 and break the upgrade. Normalizes any non-http/1.1 ALPN list to ["http/1.1"].
     */
    fun normalizeUpgradeAlpn(stream: StreamSettings): List<String>? {
        val current = stream.alpn?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        if (current.isEmpty()) return null
        val isUpgrade = stream.transport == Transport.WS || stream.transport == Transport.HTTPUPGRADE
        if (!isUpgrade) return current
        return if (current == listOf(HTTP1_ALPN)) current else listOf(HTTP1_ALPN)
    }

    /** Validates TLS / fingerprint / plaintext rules for a profile before Xray/sing-box start. */
    fun validate(
        config: ServerConfig,
        allowPlaintextVlessTrojan: Boolean = false,
        enforceXrayTlsRules: Boolean = false,
    ): TlsValidationError? {
        if (isPlaintextVlessOrTrojan(config) && !allowPlaintextVlessTrojan) {
            return TlsValidationError.PLAINTEXT_TRANSPORT_NOT_ALLOWED
        }
        val s = config.stream
        if (enforceXrayTlsRules && s.security == Security.TLS) {
            val goTls = isUnsafeFingerprint(s.fingerprint)
            if (!s.cipherSuites.isNullOrBlank() && !goTls) {
                return TlsValidationError.CIPHER_SUITES_REQUIRE_UNSAFE_FINGERPRINT
            }
            if (!s.curvePreferences.isNullOrBlank() && !goTls) {
                return TlsValidationError.CURVE_PREFERENCES_REQUIRE_UNSAFE_FINGERPRINT
            }
            val isUpgrade = s.transport == Transport.WS || s.transport == Transport.HTTPUPGRADE
            val alpn = s.alpn?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
            if (isUpgrade && alpn.isNotEmpty() && alpn != listOf(HTTP1_ALPN)) {
                return TlsValidationError.WEBSOCKET_ALPN_MUST_BE_HTTP1
            }
        }
        return null
    }
}
