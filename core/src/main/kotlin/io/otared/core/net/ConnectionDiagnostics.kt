package io.otared.core.net

/**
 * Classifies raw engine errors into a specific, user-facing reason. The goal:
 * never show a generic "connection failed" when the real cause (DNS, TLS,
 * auth, REALITY, timeout, …) is identifiable from the error text.
 */
object ConnectionDiagnostics {

    enum class Reason {
        DNS_FAILURE, TLS_FAILURE, AUTH_FAILURE, REALITY_FAILURE, INVALID_UUID,
        TRANSPORT_MISMATCH, TIMEOUT, SERVER_UNREACHABLE, UNSUPPORTED_PROTOCOL,
        CORE_INIT_FAILURE, PERMISSION_MISSING, TUNNEL_BUSY, UNKNOWN,
    }

    fun classify(rawError: String?): Reason {
        val e = (rawError ?: "").lowercase()
        if (e.isBlank()) return Reason.UNKNOWN
        return when {
            // DNS
            "no such host" in e || "lookup " in e || "dns" in e && "fail" in e ||
                "resolve" in e || "unknownhost" in e || "hostname" in e -> Reason.DNS_FAILURE
            // TLS / REALITY
            "reality" in e -> Reason.REALITY_FAILURE
            "tls handshake" in e || "handshake timeout" in e || "x509" in e ||
                "certificate" in e || "bad record mac" in e || "tls: " in e ||
                "ssl" in e -> Reason.TLS_FAILURE
            // auth
            "auth" in e && ("fail" in e || "reject" in e || "denied" in e || "incorrect" in e) ||
                "401" in e || "403" in e || "unauthorized" in e || "wrong password" in e ||
                "invalid password" in e || "invalid user" in e -> Reason.AUTH_FAILURE
            // uuid / config
            "invalid uuid" in e || "uuid" in e && "invalid" in e ||
                "malformed uuid" in e -> Reason.INVALID_UUID
            // transport
            "transport" in e && ("not supported" in e || "unsupported" in e || "mismatch" in e) ||
                "xhttp" in e -> Reason.TRANSPORT_MISMATCH
            // unsupported protocol
            "unsupported protocol" in e || "unknown protocol" in e ||
                "unknown outbound type" in e || "unsupported scheme" in e -> Reason.UNSUPPORTED_PROTOCOL
            // engine init
            "start service" in e || "create service" in e || "command server" in e ||
                "setup" in e && "libbox" in e || "config invalid" in e -> Reason.CORE_INIT_FAILURE
            // permissions / busy
            "permission" in e || "vpn_not_authorized" in e || "vpn permission" in e -> Reason.PERMISSION_MISSING
            "already running" in e || "tunnel is already" in e || "busy" in e -> Reason.TUNNEL_BUSY
            // timeouts and reachability (after the specific families above)
            "timeout" in e || "timed out" in e -> Reason.TIMEOUT
            "connection refused" in e || "unreachable" in e || "connection reset" in e ||
                "connection refused" in e || "no route to host" in e ||
                "connect: " in e -> Reason.SERVER_UNREACHABLE
            else -> Reason.UNKNOWN
        }
    }
}
