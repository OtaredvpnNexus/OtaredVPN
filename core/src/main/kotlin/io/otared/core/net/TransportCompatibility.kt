package io.otared.core.net

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.Transport

/**
 * v2.9.14: rejects unsupported transport×security combos BEFORE the engine
 * starts — pure local logic, microseconds (Fast Connect safe). Returns the
 * human-readable error, or null when the combination is buildable.
 */
object TransportCompatibility {

    fun blockingError(config: ServerConfig): String? {
        val stream = config.proxy !is ProxyConfig.Wireguard && config.proxy !is ProxyConfig.Hysteria2 &&
            config.proxy !is ProxyConfig.Tuic
        val security = config.stream?.security ?: Security.NONE
        val transport = config.stream?.transport ?: Transport.TCP

        // QUIC-family protocols carry no stream settings — a non-TCP transport is meaningless.
        if (!stream && transport != Transport.TCP) {
            return "${config.type.displayName} rides QUIC — no ws/grpc/h2 transport applies"
        }
        // REALITY is a VLESS-only TLS replacement in sing-box 1.14.
        if (security == Security.REALITY && config.proxy !is ProxyConfig.Vless) {
            return "REALITY applies to VLESS only (${config.type.displayName} requested it)"
        }
        // v2.9.14 REALITY combination rules (pinned by TransportCompatibilityTest):
        // REALITY rides RAW TCP or GRPC only; the shared link must carry the
        // peer public key; xtls-rprx-vision rides RAW TCP only and is
        // incompatible with multiplex.
        if (security == Security.REALITY && config.proxy is ProxyConfig.Vless) {
            val vless = config.proxy as ProxyConfig.Vless
            if (transport != Transport.TCP && transport != Transport.GRPC) {
                return "REALITY supports raw tcp or grpc only — ws requested"
            }
            if (config.stream?.realityPublicKey.isNullOrBlank()) {
                return "REALITY requires a public key (pbk) — the shared link lacks it"
            }
            val flow = vless.flow
            if (!flow.isNullOrBlank()) {
                if (transport != Transport.TCP) {
                    return "vision flow rides raw tcp only — grpc requested"
                }
                if (config.stream?.muxEnabled == true) {
                    return "vision flow is incompatible with multiplex (mux) — disable mux"
                }
            }
        }
        // XHTTP is intentionally unsupported by the parser; reject it here too.
        if (transport == Transport.XHTTP) {
            return "xhttp transport is not supported by this build — use ws, grpc, httpupgrade, h2 or tcp"
        }
        return null
    }
}
