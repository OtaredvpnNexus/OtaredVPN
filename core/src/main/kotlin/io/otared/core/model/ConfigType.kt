package io.otared.core.model

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/** Protocol types supported by the sing-box engine (v1.14.x). */
enum class ConfigType(val scheme: String) {
    VLESS("vless"),
    VMESS("vmess"),
    TROJAN("trojan"),
    SHADOWSOCKS("ss"),
    SOCKS("socks"),
    HTTP("http"),
    HYSTERIA2("hysteria2"),
    TUIC("tuic"),
    ANYTLS("anytls"),
    HYSTERIA("hysteria"),
    WIREGUARD("wireguard"),
    SNELL("snell"),
    SSH("ssh"),
    NAIVE("naive"),
    TOR("tor");

    val displayName: String get() = when (this) {
        VLESS -> "VLESS"
        VMESS -> "VMess"
        TROJAN -> "Trojan"
        SHADOWSOCKS -> "Shadowsocks"
        SOCKS -> "SOCKS5"
        HTTP -> "HTTP"
        HYSTERIA2 -> "Hysteria2"
        TUIC -> "TUIC"
        ANYTLS -> "AnyTLS"
        HYSTERIA -> "Hysteria"
        WIREGUARD -> "WireGuard"
        SNELL -> "Snell"
        SSH -> "SSH"
        NAIVE -> "Naive"
        TOR -> "Tor"
    }

    companion object {
        fun fromScheme(scheme: String): ConfigType? = entries.firstOrNull { it.scheme == scheme.lowercase() }
    }
}

/** Transport layer for stream-based protocols. */
enum class Transport(val value: String) {
    TCP("tcp"),
    WS("ws"),
    GRPC("grpc"),
    HTTPUPGRADE("httpupgrade"),
    H2("h2"),
    XHTTP("xhttp");

    companion object {
        fun from(value: String?): Transport = when (value?.lowercase()) {
            "ws", "websocket" -> WS
            "grpc", "gun", "gunmux" -> GRPC
            "httpupgrade" -> HTTPUPGRADE
            "h2", "http" -> H2
            "xhttp", "splithttp" -> XHTTP
            else -> TCP
        }
    }
}

enum class Security { NONE, TLS, REALITY }

/** A parsed proxy configuration. One subclass per protocol. */
@Serializable
sealed class ProxyConfig {

    @Serializable
    data class Vless(
        var uuid: String,
        var flow: String? = null,
        var encryption: String? = null,
    ) : ProxyConfig()

    @Serializable
    data class Vmess(
        var uuid: String,
        var alterId: Int = 0,
        var security: String = "auto",
    ) : ProxyConfig()

    @Serializable
    data class Trojan(var password: String) : ProxyConfig()

    @Serializable
    data class Shadowsocks(
        var method: String,
        var password: String,
        /** Plugin name only, e.g. "obfs-local" (sing-box 1.14 field "plugin"). */
        var plugin: String? = null,
        /** Plugin options string, e.g. "obfs=http;obfs-host=x" (field "plugin_opts"). */
        var pluginOpts: String? = null,
    ) : ProxyConfig()

    @Serializable
    data class Socks(
        var username: String? = null,
        var password: String? = null,
        // v2.6.0: socks4 / socks4a links and the Tor (Orbot) profile set this
        var socksVersion: String = "5",
    ) : ProxyConfig()

    @Serializable
    data class Http(
        var username: String? = null,
        var password: String? = null,
    ) : ProxyConfig()

    @Serializable
    data class Hysteria2(
        var password: String,
        var upMbps: Int? = null,
        var downMbps: Int? = null,
        var obfsPassword: String? = null,
        var obfsSalamander: String? = null,
        // v130: hysteria2 port hopping (mport=) — the bundled sing-box 1.14
        // core supports server_ports/hop_interval; previously the parameter
        // was accepted at import and silently dropped. kotlinx defaults keep
        // already-stored profile JSON compatible (no migration).
        var serverPorts: List<String>? = null,
        var hopIntervalSeconds: Int? = null,
    ) : ProxyConfig()

    @Serializable
    data class AnyTls(
        var password: String,
    ) : ProxyConfig()

    @Serializable
    data class Hysteria1(
        var authString: String,
        var upMbps: Int = 0,
        var downMbps: Int = 0,
        var obfs: String? = null,
    ) : ProxyConfig()

    @Serializable
    data class Tuic(
        var uuid: String,
        var password: String,
        var congestionControl: String? = null,
        // v2.9.19 (restored v98 — sandbox recycle reverted the file): the
        // link's udp_relay_mode (native|quic) must reach the sing-box outbound.
        var udpRelayMode: String? = null,
    ) : ProxyConfig()

    @Serializable
    data class Snell(
        var psk: String,
        var version: String = "4",
        var obfs: String? = null,
        var obfsPassword: String? = null,
    ) : ProxyConfig()

    @Serializable
    data class Ssh(
        var username: String,
        var password: String? = null,
        var privateKey: String? = null,
    ) : ProxyConfig()

    @Serializable
    data class Naive(
        var username: String,
        var password: String,
    ) : ProxyConfig()

    @Serializable
    data class Wireguard(
        var privateKey: String,
        var peerPublicKey: String,
        var peerEndpoint: String,
        var addresses: List<String> = emptyList(),
        var reserved: List<Int> = emptyList(),
        var preSharedKey: String? = null,
        var mtu: Int = 1420,
        var localPort: Int = 0,
        // v2.6.0 (restored v98 — the sandbox recycle reverted the file):
        // cryptokey routing — the sing-box endpoint's allowed_ips and the
        // split-tunnel detector (wgSplitTunnel) read these.
        var allowedIps: List<String> = emptyList(),
        var persistentKeepalive: Int = 0,
        // v2.9.19: wg-quick DNS= lines — the resolver replacement set.
        var dnsServers: List<String> = emptyList(),
        // v2.6.0: AmneziaWG obfuscation parameters (wg-quick [Interface]).
        // sing-box cannot apply them — the builder FAILS the import honestly
        // instead of silently degrading the profile to plain WireGuard.
        var amneziaJc: Int? = null,
        var amneziaJmin: Int? = null,
        var amneziaJmax: Int? = null,
        var amneziaS1: Int? = null,
        var amneziaS2: Int? = null,
        var amneziaH1: Int? = null,
        var amneziaH2: Int? = null,
        var amneziaH3: Int? = null,
        var amneziaH4: Int? = null,
    ) : ProxyConfig() {
        val hasAmnezia: Boolean
            get() = amneziaJc != null || amneziaJmin != null || amneziaJmax != null ||
                amneziaS1 != null || amneziaS2 != null || amneziaH1 != null ||
                amneziaH2 != null || amneziaH3 != null || amneziaH4 != null
    }
}

/** Transport/security descriptor shared by stream protocols. */
@Serializable
data class StreamSettings(
    var transport: Transport = Transport.TCP,
    var security: Security = Security.NONE,
    var sni: String? = null,
    var fingerprint: String? = null,
    var alpn: List<String>? = null,
    var allowInsecure: Boolean = false,
    // ws / httpupgrade / xhttp
    var wsPath: String? = null,
    var wsHost: String? = null,
    var earlyDataHeaderName: String? = null,
    var maxEarlyData: Int = 0,
    // grpc
    var grpcServiceName: String? = null,
    // http (header obfuscation for tcp)
    var httpHost: List<String>? = null,
    var httpPath: String? = null,
    // reality
    var realityPublicKey: String? = null,
    var realityShortId: String? = null,
    // multiplex (vless/vmess; core supports h2mux/smux/yamux)
    var muxEnabled: Boolean = false,
    var muxProtocol: String = "h2mux",
    var muxMaxStreams: Int = 8,
    // transport the core does NOT implement (e.g. xhttp in 1.14) — honest failure
    var unsupportedTransport: String? = null,
    // Otared Multi-Engine Xray-core interoperability fields (all defaulted for zero-migration backwards compatibility)
    var cipherSuites: String? = null,
    var curvePreferences: String? = null,
    var enableSessionResumption: Boolean = false,
    var echConfigList: String? = null,
    var verifyPeerCertByName: String? = null,
    var pinnedPeerCertSha256: String? = null,
    var spiderX: String? = null,
    var mldsa65Verify: String? = null,
    var tcpUserTimeout: Int? = null,
    var xhttpMode: String? = null,
    var grpcAuthority: String? = null,
    var grpcMultiMode: Boolean = false,
) {
    val hasWsQuery: Boolean get() = transport == Transport.WS && wsPath != null
}

/** Full parsed server profile payload. */
@Serializable
data class ServerConfig(
    var type: ConfigType,
    var server: String,
    var port: Int,
    var proxy: ProxyConfig,
    var stream: StreamSettings = StreamSettings(),
    var tag: String = "proxy",
)

/** Stable identity used for de-duplication across subscription updates. */
fun ServerConfig.fingerprint(): String = buildString {
    append(type.scheme)
    append('|').append(server.lowercase())
    append('|').append(port)
    val secret: String? = when (val p = proxy) {
        is ProxyConfig.Vless -> p.uuid
        is ProxyConfig.Vmess -> p.uuid
        is ProxyConfig.Trojan -> p.password
        is ProxyConfig.Shadowsocks -> p.password
        is ProxyConfig.Socks -> p.password
        is ProxyConfig.Http -> p.password
        is ProxyConfig.Hysteria2 -> p.password
        is ProxyConfig.Tuic -> p.uuid + ":" + p.password
        is ProxyConfig.AnyTls -> p.password
        is ProxyConfig.Hysteria1 -> p.authString
        is ProxyConfig.Wireguard -> p.privateKey
        is ProxyConfig.Snell -> p.psk
        is ProxyConfig.Ssh -> p.username + ":" + (p.privateKey ?: p.password ?: "")
        is ProxyConfig.Naive -> p.username + ":" + p.password
    }
    append('|').append(secret)
    append('|').append(stream.transport.value)
    append('|').append(stream.sni ?: "")
}
