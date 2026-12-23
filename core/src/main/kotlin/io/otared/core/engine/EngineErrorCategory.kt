package io.otared.core.engine

/**
 * Structured, non-secret VPN engine error categories (Master Engineering Spec §6).
 */
enum class EngineErrorCategory(val isFailure: Boolean = true) {
    UNSUPPORTED_TRANSPORT,
    INVALID_PROFILE,
    CORE_INITIALIZATION_FAILED,
    EXTERNAL_VPN_CONFLICT,
    AUTHENTICATION_FAILED,
    SERVER_UNREACHABLE,
    TUN_CREATION_FAILED,
    ENGINE_START_FAILED,
    CONNECTION_TIMEOUT,
    UNEXPECTED_ENGINE_EXIT,
    USER_CANCELLED(isFailure = false);

    companion object {
        /**
         * Classifies an engine error string into a structured [EngineErrorCategory].
         * Never throws and never exposes secrets.
         */
        fun classify(raw: String?): EngineErrorCategory {
            val t = raw?.trim()?.lowercase().orEmpty()
            return when {
                t.contains("standalonecoroutine was cancelled") ||
                    t.contains("job was cancelled") ||
                    t.contains("user_cancelled") ||
                    t.contains("connect cancelled") -> USER_CANCELLED
                t.contains("is not supported by the sing-box") ||
                    t.contains("unsupported transport") ||
                    (t.contains("xhttp") && t.contains("not supported")) -> UNSUPPORTED_TRANSPORT
                t.contains("another vpn service") ||
                    t.contains("external_vpn_active") ||
                    t.contains("external_vpn_conflict") -> EXTERNAL_VPN_CONFLICT
                t.contains("auth_failed") ||
                    t.contains("authentication failed") ||
                    t.contains("wrong username") ||
                    t.contains("wrong password") ||
                    t.contains("already active") -> AUTHENTICATION_FAILED
                t.contains("missing") ||
                    t.contains("invalid") ||
                    t.contains("malformed") -> INVALID_PROFILE
                t.contains("tun") && (t.contains("fail") || t.contains("establish") || t.contains("null")) ->
                    TUN_CREATION_FAILED
                t.contains("timeout") || t.contains("timed out") -> CONNECTION_TIMEOUT
                t.contains("setup-libbox") || t.contains("command-server") || t.contains("init failed") ->
                    CORE_INITIALIZATION_FAILED
                t.contains("did not respond") || t.contains("unreachable") || t.contains("connection refused") ->
                    SERVER_UNREACHABLE
                t.contains("died silently") || t.contains("exited") -> UNEXPECTED_ENGINE_EXIT
                else -> ENGINE_START_FAILED
            }
        }

        fun isCancellationMessage(raw: String?): Boolean =
            classify(raw) == USER_CANCELLED
    }
}
