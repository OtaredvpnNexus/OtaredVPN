package io.otared.core

import io.otared.core.builder.EngineSettings
import io.otared.core.builder.SingBoxConfigBuilder
import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import org.junit.Test
import java.io.File

/**
 * Generates one sing-box config per supported protocol into
 * core/build/protocol-configs/. The CI shell then runs `sing-box check -c`
 * (built from the SAME core source we ship) on every file — support is only
 * claimed for configs the core accepts.
 */
class ProtocolConfigGenTest {

    private val outDir = File("build/protocol-configs")

    private fun write(name: String, config: ServerConfig, settings: EngineSettings = EngineSettings()) {
        outDir.mkdirs()
        val json = SingBoxConfigBuilder.build(config, settings).toString()
        File(outDir, "$name.json").writeText(json)
    }

    private fun stream(security: Security = Security.NONE, init: StreamSettings.() -> Unit = {}) =
        StreamSettings().apply { this.security = security; init() }

    @Test
    fun wgV4OnlyForcesIpv4OnlyDns() {
        val wg = ServerConfig(
            ConfigType.WIREGUARD, "wg.example.com", 443,
            ProxyConfig.Wireguard(
                privateKey = "6AmM3RUrQwqnOJKkXUmbUKXmMkQYPZCDFppr+DYJc1U=",
                peerPublicKey = "cWlPbF1cRTnLpHCRF1JM4rCIjxJUfiSZvGtxB8yLrXs=",
                peerEndpoint = "198.51.100.10:443",
                addresses = listOf("10.66.66.2/32"),
                allowedIps = listOf("0.0.0.0/0"),
            ),
        )
        val json = SingBoxConfigBuilder.build(wg, EngineSettings(dnsStrategy = "prefer_ipv4")).toString()
        val obj = kotlinx.serialization.json.Json.parseToJsonElement(json).let {
            it as kotlinx.serialization.json.JsonObject
        }
        val dnsStrategy = (obj["dns"] as kotlinx.serialization.json.JsonObject)["strategy"]!!
            .let { it as kotlinx.serialization.json.JsonPrimitive }.content
        // v104 CODE100 PARITY (reverses v102 again): the dex of BOTH verified
        // builds (code100 and code101) contains NO "domain_resolver" string —
        // the config that actually connected never carried
        // route.default_domain_resolver, and on-device sing-box v1.14.4 runs
        // fine without it (only the standalone `sing-box check` FATALs). The
        // user-ordered restoration brings the config bytes back to the
        // verified-era shape, so the field must stay ABSENT.
        check((obj["route"] as kotlinx.serialization.json.JsonObject)["default_domain_resolver"] == null) {
            "route.default_domain_resolver must stay ABSENT (code100-verified config shape)"
        }
        check(dnsStrategy == "ipv4_only") { "v4-only WG must force ipv4_only DNS, got $dnsStrategy" }
        // v2.9.20: Non-WG (stream) profiles take the v4 sink as well — see the
        // assertions below.
        val vless = ServerConfig(
            ConfigType.VLESS, "v.example.com", 443,
            ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
            StreamSettings().apply { security = Security.TLS },
        )
        // v2.9.20 → v153.2: the v4 sink for STREAM profiles is now EXPLICIT
        // (EngineSettings default = verified-era parity — no sink, user's DNS
        // strategy — because the code153 device regression showed every
        // profile "connected but dead" when the sink was forced on by
        // default). With ipv6Protect=ON the containment behaves exactly as
        // v2.9.20 intended: ipv4_only strategy + ::/0 reject.
        val vjson = SingBoxConfigBuilder.build(vless, EngineSettings(dnsStrategy = "prefer_ipv4", ipv6Protect = true)).toString()
        val vobj = kotlinx.serialization.json.Json.parseToJsonElement(vjson).let {
            it as kotlinx.serialization.json.JsonObject
        }
        val vStrategy = (vobj["dns"] as kotlinx.serialization.json.JsonObject)["strategy"]!!
            .let { it as kotlinx.serialization.json.JsonPrimitive }.content
        // ipv6Protect=ON: a VLESS server with broken IPv6 egress accepts TCP
        // then hangs the upstream v6 dial (device-proven v2.9.19: "VLESS
        // connected but Chrome dead"). The effective strategy is ipv4_only
        // regardless of the user setting, so apps never receive AAAA records
        // pointing into the dead path.
        check(vStrategy == "ipv4_only") { "VLESS with ipv6Protect must use the v4 sink (ipv4_only), got $vStrategy" }
        // The ::/0 reject rule must exist too — instant v4 fallback for any
        // residual v6 traffic instead of a black-hole.
        val routeRules = (vobj["route"] as kotlinx.serialization.json.JsonObject)["rules"] as kotlinx.serialization.json.JsonArray
        check(routeRules.any {
            val o = it as kotlinx.serialization.json.JsonObject
            (o["ip_cidr"] as? kotlinx.serialization.json.JsonArray)?.any {
                (it as kotlinx.serialization.json.JsonPrimitive).content == "::/0"
            } == true && o["action"]?.let { (it as kotlinx.serialization.json.JsonPrimitive).content } == "reject"
        }) { "VLESS must carry the ::/0 reject rule (v4 sink)" }
        // v153.2: and the DEFAULT (protection OFF) stays the verified-era
        // shape — the user's DNS strategy with NO sink rule.
        val djson = SingBoxConfigBuilder.build(vless, EngineSettings(dnsStrategy = "prefer_ipv4")).toString()
        val dobj = kotlinx.serialization.json.Json.parseToJsonElement(djson).let {
            it as kotlinx.serialization.json.JsonObject
        }
        val dStrategy = (dobj["dns"] as kotlinx.serialization.json.JsonObject)["strategy"]!!
            .let { it as kotlinx.serialization.json.JsonPrimitive }.content
        check(dStrategy == "prefer_ipv4") { "default VLESS must keep the user DNS strategy, got $dStrategy" }
        val dRules = (dobj["route"] as kotlinx.serialization.json.JsonObject)["rules"] as kotlinx.serialization.json.JsonArray
        check(dRules.none {
            val o = it as kotlinx.serialization.json.JsonObject
            (o["ip_cidr"] as? kotlinx.serialization.json.JsonArray)?.any {
                (it as kotlinx.serialization.json.JsonPrimitive).content == "::/0"
            } == true
        }) { "default VLESS must NOT carry the ::/0 sink (verified-era parity)" }
        println("wgV4OnlyForcesIpv4OnlyDns OK")
    }

    @Test
    fun generateAllProtocolConfigs() {
        // Xray family
        write("01-vless-tcp-tls", ServerConfig(
            ConfigType.VLESS, "v1.example.com", 443,
            ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
            stream(Security.TLS) { sni = "v1.example.com"; fingerprint = "chrome" },
        ))
        write("02-vless-ws-tls", ServerConfig(
            ConfigType.VLESS, "v2.example.com", 443,
            ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
            stream(Security.TLS) { transport = Transport.WS; wsPath = "/path"; wsHost = "v2.example.com" },
        ))
        write("03-vless-grpc", ServerConfig(
            ConfigType.VLESS, "v3.example.com", 443,
            ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
            stream(Security.TLS) { transport = Transport.GRPC; grpcServiceName = "grpcsvc" },
        ))
        write("04-vless-reality", ServerConfig(
            ConfigType.VLESS, "v4.example.com", 443,
            ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", "xtls-rprx-vision"),
            stream(Security.REALITY) {
                sni = "www.microsoft.com"; fingerprint = "chrome"
                realityPublicKey = "a" .repeat(43); realityShortId = "0123abcd"
            },
        ))
        write("05-vless-httpupgrade", ServerConfig(
            ConfigType.VLESS, "v5.example.com", 443,
            ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
            stream(Security.TLS) { transport = Transport.HTTPUPGRADE; wsPath = "/up"; wsHost = "v5.example.com" },
        ))
        write("06-vless-mux-ws", ServerConfig(
            ConfigType.VLESS, "v6.example.com", 443,
            ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
            stream(Security.TLS) {
                transport = Transport.WS; wsPath = "/m"
                muxEnabled = true; muxProtocol = "h2mux"; muxMaxStreams = 8
            },
        ))
        write("07-vmess-ws", ServerConfig(
            ConfigType.VMESS, "m1.example.com", 80,
            ProxyConfig.Vmess("11111111-1111-1111-1111-111111111111", 0, "auto"),
            stream { transport = Transport.WS; wsPath = "/vm"; wsHost = "m1.example.com" },
        ))
        write("08-vmess-tls-grpc", ServerConfig(
            ConfigType.VMESS, "m2.example.com", 443,
            ProxyConfig.Vmess("11111111-1111-1111-1111-111111111111", 0, "auto"),
            stream(Security.TLS) { transport = Transport.GRPC; grpcServiceName = "vsvc" },
        ))
        write("09-trojan-tls", ServerConfig(
            ConfigType.TROJAN, "t1.example.com", 443,
            ProxyConfig.Trojan("pass123"),
            stream(Security.TLS) { sni = "t1.example.com" },
        ))
        write("10-trojan-ws-tls", ServerConfig(
            ConfigType.TROJAN, "t2.example.com", 443,
            ProxyConfig.Trojan("pass123"),
            stream(Security.TLS) { transport = Transport.WS; wsPath = "/tw"; wsHost = "t2.example.com" },
        ))
        write("11-ss-chacha20", ServerConfig(
            ConfigType.SHADOWSOCKS, "s1.example.com", 8388,
            ProxyConfig.Shadowsocks("chacha20-ietf-poly1305", "strongpass"),
        ))
        write("12-ss2022", ServerConfig(
            ConfigType.SHADOWSOCKS, "s2.example.com", 8388,
            ProxyConfig.Shadowsocks("2022-blake3-aes-128-gcm", "YWJjZGVmZ2hpamtsbW5vcA=="),
        ))
        // sing-box family
        write("13-hysteria2", ServerConfig(
            ConfigType.HYSTERIA2, "h2.example.com", 443,
            ProxyConfig.Hysteria2("h2pass", 100, 500, null, null),
            stream(Security.TLS) { sni = "h2.example.com" },
        ))
        write("14-hysteria1", ServerConfig(
            ConfigType.HYSTERIA, "h1.example.com", 443,
            ProxyConfig.Hysteria1("h1auth", 100, 500, null),
        ))
        write("15-tuic", ServerConfig(
            ConfigType.TUIC, "u1.example.com", 443,
            ProxyConfig.Tuic("11111111-1111-1111-1111-111111111111", "tuicpass", "cubic"),
            stream(Security.TLS) { sni = "u1.example.com"; alpn = listOf("h3") },
        ))
        write("16-anytls", ServerConfig(
            ConfigType.ANYTLS, "a1.example.com", 443,
            ProxyConfig.AnyTls("anypass"),
            stream(Security.TLS) { sni = "a1.example.com" },
        ))
        write("17-socks", ServerConfig(
            ConfigType.SOCKS, "socks.example.com", 1080,
            ProxyConfig.Socks("user", "pass"),
        ))
        write("18-http-proxy", ServerConfig(
            ConfigType.HTTP, "proxy.example.com", 8080,
            ProxyConfig.Http("user", "pass"),
        ))
        // fragmentation route action (core-supported)
        write(
            "19-vless-tls-fragment",
            ServerConfig(
                ConfigType.VLESS, "v7.example.com", 443,
                ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
                stream(Security.TLS) { sni = "v7.example.com" },
            ),
            EngineSettings(tlsFragment = true),
        )
        // kill-switch blackhole config also re-validated
        File(outDir, "20-killswitch-blackhole.json").writeText(
            SingBoxConfigBuilder.buildKillSwitchConfig(EngineSettings()).toString(),
        )
        // xhttp must FAIL with a specific message (core does not implement it)
        var threw: String? = null
        try {
            SingBoxConfigBuilder.build(
                ServerConfig(
                    ConfigType.VLESS, "x.example.com", 443,
                    ProxyConfig.Vless("11111111-1111-1111-1111-111111111111", null),
                    stream(Security.TLS) { transport = Transport.XHTTP; wsPath = "/x" },
                ),
            )
        } catch (e: io.otared.core.parser.ParseException) {
            threw = e.message
        }
        File(outDir, "21-xhttp-unsupported.txt").writeText(
            threw ?: "ERROR: xhttp config was accepted — core-unsupported transport must fail clearly",
        )
    }
}
