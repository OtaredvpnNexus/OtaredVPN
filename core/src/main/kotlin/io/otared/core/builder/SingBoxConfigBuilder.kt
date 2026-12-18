package io.otared.core.builder

import io.otared.core.model.ConfigType
import io.otared.core.model.ProxyConfig
import io.otared.core.model.Security
import io.otared.core.model.ServerConfig
import io.otared.core.model.StreamSettings
import io.otared.core.model.Transport
import io.otared.core.parser.ParseException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/** App-level settings that influence generated config. */
data class EngineSettings(
    val mtu: Int = 9000,
    val tunStack: String = "mixed", // system | gvisor | mixed
    val dnsStrategy: String = "prefer_ipv4", // prefer_ipv4 | prefer_ipv6 | ipv4_only | ipv6_only
    val remoteDns: String = "1.1.1.1", // used for DoH via proxy
    val directDns: String = "223.5.5.5", // used for resolving server address / direct queries
    val blockAds: Boolean = false,
    // v134: 127.0.0.1:port of the active vendored tunnel core (Aether/
    // Psiphon). Non-null → the builder routes all proxy traffic into the
    // core's local SOCKS listener instead of the direct vless outbound.
    val coreSocksEndpoint: String? = null,
    // v2.9.15: QUIC fallback protection — reject tun-level UDP/443 so HTTP/3
    // clients fall back to TCP instantly instead of hanging on QUIC
    // black-holes. Applies only to transports where app UDP rides over a
    // TCP-based stream (see quicBlockingApplies); native-UDP engines
    // (WireGuard/Hysteria/TUIC) keep working HTTP/3.
    // v153.2: default now matches the USER-FACING Settings switch (OFF).
    // The old EngineSettings default ON silently rejected QUIC in EVERY
    // server config regardless of the toggle (same silent-force class as
    // the ipv6Protect regression fixed in this release).
    val blockQuic: Boolean = false,
    val allowInsecureOverride: Boolean? = null,
    val clashApiPort: Int = 0, // 0 = random high port chosen by caller; external_controller host:port
    val clashApiSecret: String = "",
    val clashApiEnabled: Boolean = true,
    val bypassLan: Boolean = true,
    val tlsFragment: Boolean = false, // TLS fragmentation route action (core-supported)
    // v2.6.1: per-app split tunneling — real VpnService allowed/disallowed
    // lists via the tun config. Default OFF = FULL DEVICE tunneling; the
    // include/exclude modes are mutually exclusive (Android restriction).
    val perAppProxyEnabled: Boolean = false,
    val perAppProxyMode: Int = 1, // 0 = include (allow-list), 1 = exclude (disallow-list)
    val perAppProxyList: List<String> = emptyList(),
    // v2.9.22-trade: REAL Trade Mode config effects — VALUE-only switches over
    // structures this builder already emits (no new sing-box fields, so the
    // config schema stays exactly the v1.14.4 schema that works). Defaults
    // TRUE reproduce the v2.9.22 config byte-for-byte.
    // v153.2 (user regression, code153 log: every server profile "connected"
    // but no page ever loaded — the documented "VLESS connected but Chrome
    // dead" family): the ::/0 in-tunnel reject + forced ipv4_only DNS were
    // applied to EVERY server profile through this DEFAULT, never wired to
    // the user-facing toggle, and the verified-era build the user confirmed
    // "connecting with excellent speed" carried NO such rule — IPv6 rode the
    // proxy itself. Default is now the verified-era parity (OFF); the Trade
    // Mode "IPv6 protection" toggle turns the containment ON explicitly and
    // is actually wired into the config build (ProfileRepository).
    val ipv6Protect: Boolean = false,    // stream protocols: reject ::/0 in-tunnel (containment)
    val dnsGuardTunnel: Boolean = true, // true = final DNS resolver rides the tunnel; false = direct resolver (faster, unprotected)
    // v2.6.2: when set, sing-box writes its core log here (tailed into the
    // engine-log export for full app-traffic visibility)
    val coreLogFile: String = "",  // see [effectiveMtu] for the TUN MTU cap
    // v86: the active network's interface name (resolved pre-tunnel by the
    // engine) — hard-binds the wireguard endpoint socket to the PHYSICAL NIC
    // via SO_BINDTODEVICE, stronger than protect() and independent of any
    // VPN-routing subtlety. Empty = omit (field absent, config unchanged).
    val bindInterfaceName: String = "",
    // v2.6.1: TCP Fast Open on the proxy outbound (server must support it)
    val tcpFastOpen: Boolean = false,
) {
    companion object {

        /**
         * v78: single source of truth for the TUN MTU cap (tested in core).
         *
         * WireGuard: 1420 — WG encapsulation adds ~60-80 B; 1420 keeps the
         * outer packet ≤ 1500 on every Ethernet-path network (PPPoE gets the
         * parser-level MTU= from the conf, still clamped here).
         * Stream protocols (VLESS/VMess/Trojan/SS…): 1400 — the TUN MTU is
         * what our inner TCP advertises as MSS to the SERVER. At 1500 the far
         * end sends ~1460-byte segments; any intermediate link < 1500 with
         * ICMP filtered (normal on mobile carriers) silently drops them and
         * long transfers stall while small pages keep working — exactly the
         * "YouTube opens, videos never play / Instagram media stalls" report.
         * MSS 1340 passes every real-world path (~4% throughput cost on clean
         * paths; QUIC-heavy traffic is already rejected to TCP by blockQuic).
         */
        fun effectiveMtu(isWireguard: Boolean, tunMtuSetting: Int): Int =
            if (isWireguard) minOf(tunMtuSetting, 1420) else minOf(tunMtuSetting, 1400)
    }
}

/**
 * Builds a complete, valid sing-box v1.14.x JSON configuration from a parsed [ServerConfig].
 *
 * Formats verified against sing-box v1.14.4 source:
 *  - DNS servers use the new typed format ({"type":"https"/"udp"/"local"}); legacy formats are removed in 1.14.
 *  - TUN inbound uses "address" (not legacy inet4_address).
 *  - DNS hijack via route rule action "hijack-dns" (dns-out outbound is deprecated).
 *  - WireGuard uses the "endpoints" array (legacy wireguard outbound removed in 1.14).
 *  - No "block" outbound (removed; route rule action "reject" instead).
 */
object SingBoxConfigBuilder {

    /** v137: tag of the secondary socks inbound the vendored core dials out through. */
    const val CORE_EGRESS_INBOUND_TAG = "core-egress"

    /** v137: the core-egress port — Otared Multi-Engine's secondary-socks offset (1819 + 3). */
    val coreEgressPort: Int = io.otared.core.engine.CoreProcessSpec.CORE_EGRESS_PORT

    fun build(config: ServerConfig, settings: EngineSettings = EngineSettings()): JsonObject {
        // v2.6.0: AmneziaWG obfuscation cannot be expressed in sing-box —
        // building it would SILENTLY degrade the profile to plain WireGuard
        // (different handshake obfuscation = server drops every packet).
        // Fail the import honestly instead.
        val wg = config.proxy as? ProxyConfig.Wireguard
        if (wg?.hasAmnezia == true) {
            throw ParseException(
                "AmneziaWG obfuscation parameters (JC/JMIN/JMAX/S1/S2/H1-H4) are not " +
                    "supported by the sing-box 1.14 core — the profile would connect as " +
                    "plain WireGuard and the server would drop it. Use the official " +
                    "AmneziaWG client for this profile.",
            )
        }
        val outbounds = mutableListOf<JsonElement>()
        val endpoints = mutableListOf<JsonElement>()

        when (val p = config.proxy) {
            is ProxyConfig.Wireguard -> endpoints += wireguardEndpoint(config, p, settings)
            // v134 (Otared Core core chain): an active vendored tunnel core
            // (Aether/Psiphon) REPLACES the direct proxy outbound with a
            // socks outbound into the core's local listener — the core IS
            // the tunnel, dialing out itself. The TUN, DNS guard, egress
            // verification and kill-switch machinery are untouched.
            else -> outbounds += if (settings.coreSocksEndpoint != null) {
                coreSocksOutbound(settings.coreSocksEndpoint)
            } else {
                proxyOutbound(config, settings)
            }
        }

        outbounds += buildJsonObject {
            put("type", "direct")
            put("tag", "direct")
        }

        if (settings.blockAds) {
            // implemented through route rules with action reject; nothing needed here
        }

        val dnsServers = mutableListOf<JsonElement>()
        var wgDnsFinal: String? = null
        // v2.9.19: wg-quick semantics — a conf with DNS= lines replaces the
        // system resolver with the tunnel's resolver (internal names must be
        // resolved INSIDE the tunnel; hardcoded intranet DNS relied on this).
        // Previously DNS= was parsed for display only and silently dropped.
        (config.proxy as? ProxyConfig.Wireguard)?.dnsServers?.takeIf { it.isNotEmpty() }?.let { confDns ->
            confDns.forEachIndexed { i, d ->
                dnsServers += buildJsonObject {
                    put("type", "udp")
                    put("tag", "dns-wg-$i")
                    put("server", d)
                    put("detour", "proxy") // dialed inside the tunnel
                }
            }
            wgDnsFinal = "dns-wg-0"
        }
        // Remote DNS resolved through the proxy (DoH) - prevents DNS leaks.
        dnsServers += buildJsonObject {
            put("type", "https")
            put("tag", "dns-remote")
            put("server", settings.remoteDns)
            put("path", "/dns-query")
            put("detour", "proxy")
        }
        // Direct DNS for resolving the proxy server's own address (breaks the loop).
        // No "detour": without one the DNS transport dials straight through the system
        // network, which is exactly what bootstrap DNS needs. Detouring to a bare
        // direct outbound is rejected at start by sing-box 1.14 ("detour to an empty
        // direct outbound makes no sense", common/dialer/detour.go).
        dnsServers += buildJsonObject {
            put("type", "udp")
            put("tag", "dns-direct")
            put("server", settings.directDns)
        }
        // System resolver as last resort (e.g. captive portals).
        dnsServers += buildJsonObject {
            put("type", "local")
            put("tag", "dns-system")
        }
        val routeRules = mutableListOf<JsonElement>()
        // v137 CORE EGRESS (the device-proven loop fix): the vendored core is
        // a CHILD process — VpnService.protect cannot reach its sockets, so
        // its direct dials enter the TUN and loop back into its own SOCKS
        // listener (code136 device log: both core sessions timed out every
        // egress probe while the core itself was up). The core therefore dials
        // through the SECONDARY socks inbound below (--upstream
        // socks5://127.0.0.1:1822, the Otared Multi-Engine pattern) and this FIRST rule
        // sends that traffic out through the PROTECTED direct outbound — the
        // loop is structurally impossible. WireGuard endpoints are untouched
        // (the endpoint path never reaches this branch).
        if (settings.coreSocksEndpoint != null) {
            routeRules += buildJsonObject {
                put("inbound", JsonArray(listOf(JsonPrimitive(CORE_EGRESS_INBOUND_TAG))))
                put("outbound", "direct")
            }
            // v140 DEVICE-PROVEN DECODE FIX (the code139 log, 16:58:23: "decode
            // config: route.rules[1].server: json: unknown field \"server\""):
            // the v138 DNS-deadlock break was written as a ROUTE rule carrying
            // `server` — `server` belongs to DNS RULES only, so the strict
            // decoder rejected the whole chain config (1319 bytes) and EVERY
            // AETHER/PSIPHON/AUTO start fell back to the direct path. The
            // intent (core-egress dials must resolve via dns-direct, never via
            // the proxy) now lives in dns.rules below — valid schema, same
            // effect.
        }
        routeRules += buildJsonObject { put("action", "sniff") }
        routeRules += buildJsonObject { put("protocol", "dns"); put("action", "hijack-dns") }
        // v2.9.19: LAN bypass runs BEFORE the QUIC reject — with bypassLan on,
        // UDP/443 to LAN hosts (local HTTP/3 services) used to be rejected
        // even though TCP to LAN went direct (rule ordering bug).
        if (settings.bypassLan) {
            routeRules += buildJsonObject {
                put("ip_is_private", true)
                put("outbound", "direct")
            }
        }
        // v2.9.15: QUIC fallback protection — Google apps are the heaviest
        // HTTP/3 users: when UDP forwarding through the stream transport is
        // unreliable, QUIC (UDP 443) black-holes and Search/Gmail hang while
        // TCP-based traffic keeps working. A REJECT (ICMP port-unreachable —
        // NOT a silent drop) makes Chrome/apps fall back to TCP HTTP/2 within
        // one RTT, and that fallback still exits through the VPN proxy, so
        // this is routing repair, not a bypass or a Google whitelist.
        if (settings.blockQuic && quicBlockingApplies(config)) {
            routeRules += buildJsonObject {
                put("network", "udp")
                put("port", 443)
                put("action", "reject")
            }
        }
        // v2.9.20: v4-only sink — reject IPv6 immediately (see v4Sink). Now
        // applies to stream protocols too, not just WireGuard.
        if (v4Sink(config, settings)) {
            routeRules += buildJsonObject {
                put("ip_cidr", buildJsonArray { add(JsonPrimitive("::/0")) })
                put("action", "reject")
            }
        }
        // v2.9.19: WireGuard SPLIT-TUNNEL support — a conf whose AllowedIPs do
        // NOT include 0.0.0.0/0 carries only those prefixes through the tunnel
        // (wg-quick semantics). The old builder sent EVERYTHING to the
        // endpoint: packets outside AllowedIPs were silently dropped by
        // cryptokey routing — total connectivity loss for split-tunnel
        // (corporate/SSH-style) configs. Non-tunnel traffic now flows over the
        // physical network exactly as wg-quick would route it.
        (config.proxy as? ProxyConfig.Wireguard)?.let { wg ->
            if (wgSplitTunnel(config)) {
                wg.allowedIps.filter { it.contains('/') }.forEach { prefix ->
                    routeRules += buildJsonObject {
                        put("ip_cidr", buildJsonArray { add(JsonPrimitive(prefix)) })
                        put("outbound", "proxy")
                    }
                }
            }
        }
        if (settings.blockAds) {
            routeRules += buildJsonObject {
                put("domain_suffix", JsonArray(listOf(
                    JsonPrimitive("doubleclick.net"),
                    JsonPrimitive("googlesyndication.com"),
                    JsonPrimitive("googleadservices.com"),
                    JsonPrimitive("taboola.com"),
                    JsonPrimitive("outbrain.com"),
                    JsonPrimitive("adnxs.com"),
                )))
                put("action", "reject")
            }
        }
        // v102: the v2.9.19 bypassLan rule above (before the QUIC reject) is
        // the authoritative one; a SECOND copy here emitted a duplicate
        // ip_is_private rule into every config (found in the 101 device dump).

        val root = buildJsonObject {
            put("log", buildJsonObject {
                // v2.9.19: WireGuard sessions run at DEBUG — the wireguard-go
                // bind logs handshake initiation/response, egress-pool and
                // socket-bind errors only at debug level, and WG diagnostics
                // (client-bind switch, protect telemetry) need them on device.
                // Non-WG engines stay at info to keep the core log lean.
                put("level", if (config.type == ConfigType.WIREGUARD) "debug" else "info")
                put("timestamp", true)
                // v2.6.2: core-level log (app inbound connections, DNS, routing)
                // tailed into the engine-log export — no more guessing which
                // stage fails for app traffic
                if (settings.coreLogFile.isNotBlank()) put("output", settings.coreLogFile)
            })
            put("dns", buildJsonObject {
                put("servers", JsonArray(dnsServers))
                put("rules", buildJsonArray {
                    // v140 (the code139 decode fix): the v138 anti-deadlock
                    // override, expressed in VALID schema — DNS queries whose
                    // connection arrived on the core-egress inbound (the vendored
                    // core's own bootstrap dials) resolve via dns-direct, never
                    // through the not-yet-up proxy.
                    if (settings.coreSocksEndpoint != null) {
                        add(buildJsonObject {
                            put("inbound", JsonArray(listOf(JsonPrimitive(CORE_EGRESS_INBOUND_TAG))))
                            put("server", JsonPrimitive("dns-direct"))
                        })
                    }
                    add(buildJsonObject {
                        put("clash_mode", JsonPrimitive("Direct"))
                        put("server", JsonPrimitive("dns-direct"))
                    })
                    // v118 (brief item 7): BOOTSTRAP RULE — the engine's OWN
                    // server domains must never be resolved through the tunnel
                    // resolver. dns-remote dials via the proxy whose address is
                    // that very domain: the proxy dial needs a lookup, the
                    // lookup's final is dns-remote, dns-remote dials via the
                    // proxy… sing-box detects it and cancels the query —
                    // "DNS query loopback in transport[dns-remote]" (the 11-27
                    // SAFE MODE log: lookup s2t.satar.sbs, from tunnel-side
                    // 172.19.0.1) — and the outbound never dials. Route every
                    // engine-owned domain (proxy server / WG endpoint, DoH
                    // host) to the physical-network bootstrap resolver instead.
                    // IP-literal addresses need no DNS and are skipped.
                    val bootstrapDomains = buildList {
                        config.server.trim().takeIf { it.isNotEmpty() && !isIpLiteral(it) }
                            ?.let { add(it) }
                        settings.remoteDns.trim().takeIf { it.contains('.') && !isIpLiteral(it) }
                            ?.let { add(it) }
                        // v140: the AETHER core's own MASQUE registration host
                        // (the code137/138 device logs) — its dials ride the
                        // core-egress inbound; belt-and-suspenders alongside the
                        // inbound DNS rule above. Gated so the direct path's
                        // resolution behavior is untouched.
                        if (settings.coreSocksEndpoint != null) add("api.cloudflareclient.com")
                    }
                    if (bootstrapDomains.isNotEmpty()) {
                        add(buildJsonObject {
                            put("domain_suffix", JsonArray(bootstrapDomains.map { JsonPrimitive(it) }))
                            put("server", JsonPrimitive("dns-direct"))
                        })
                    }
                })
                // v2.9.22-trade: DNS guard — ON (default): the final resolver
                // rides the tunnel (no leak — the v2.9.22 behavior). OFF: the
                // final resolver is the direct one (faster — no proxy RTT per
                // query; NOT leak-protected — the user's explicit choice).
                // Both tags already exist in every config; nothing new.
                put("final", wgDnsFinal ?: if (settings.dnsGuardTunnel) "dns-remote" else "dns-direct")
                // v2.9.18: a v4-only WireGuard tunnel cannot carry AAAA answers
                // usefully — apps that receive AAAA dial v6, hit the v6 sink
                // reject and fall back (extra round trips + fallback timeouts
                // on every cold page load). Query IPv4 only inside such
                // tunnels; every other engine keeps the user's choice.
                put("strategy", if (v4Sink(config, settings)) "ipv4_only" else settings.dnsStrategy)
            })
            put("inbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("address", buildJsonArray {
                        // v112 WG DATA-PLANE FIX: wg-quick assigns the conf's
                        // Address= to the TUN — the encrypted inner packets
                        // carry that source and the server's AllowedIPs accept
                        // exactly it. The old hardcoded 172.19.0.1/30 made every
                        // data packet carry a FOREIGN source: the handshake was
                        // still answered (a handshake carries no inner IP) while
                        // EVERY data packet was dropped by the server's cryptokey
                        // routing — zero bytes back while the official app worked
                        // on the same conf (device log 20:39: handshake answered
                        // in 154 ms, 13 app flows, zero return bytes).
                        val wgAddrs = (config.proxy as? ProxyConfig.Wireguard)?.addresses
                            .orEmpty().map { it.trim() }.filter { it.isNotEmpty() }
                        if (wgAddrs.isNotEmpty()) {
                            // v114: each address keeps its IP (data-plane source
                            // must stay exactly the profile address — see the
                            // v112 note above) but a /32 prefix is widened to
                            // /30 — sing-tun's system stack needs a second
                            // address in the first prefix for the TUN gateway
                            // ("need one more IPv4 address in first prefix").
                            wgAddrs.forEach { add(JsonPrimitive(normalizeTunPrefix(it))) }
                        } else {
                            add(JsonPrimitive("172.19.0.1/30"))
                        }
                        if (settings.dnsStrategy != "ipv4_only" && (tunnelCarriesV6(config) || wgV4OnlySink(config)))
                            add(JsonPrimitive("fdfe:dcba:9876::1/126"))
                    })
                    // v2.6.1: per-app split tunneling — libbox maps these to
                    // VpnService.addAllowedApplication/addDisallowedApplication
                    // through TunOptions; default (off) keeps FULL DEVICE routing
                    if (settings.perAppProxyEnabled && settings.perAppProxyList.isNotEmpty()) {
                        when (settings.perAppProxyMode) {
                            0 -> put("include_package", JsonArray(settings.perAppProxyList.map { JsonPrimitive(it) }))
                            else -> put("exclude_package", JsonArray(settings.perAppProxyList.map { JsonPrimitive(it) }))
                        }
                    }
                    // v2.6.2: mtu emission RESTORED — dropping it made libbox
                    // default the TUN to 9000 for every profile (device-proven)
                    put("mtu", settings.mtu)
                    put("auto_route", true)
                    put("strict_route", true)
                    put("stack", settings.tunStack)
                })
                // v137 CORE EGRESS: the secondary socks inbound the vendored
                // core dials its own tunnel through (--upstream). Loopback
                // only, so no device traffic can reach it; the FIRST route
                // rule sends its flows out through the protected direct
                // outbound. UDP is on (socks5 UDP ASSOCIATE) because MASQUE
                // over HTTP/3 and the upstream UDP relay need it.
                if (settings.coreSocksEndpoint != null) {
                    add(buildJsonObject {
                        put("type", "socks")
                        put("tag", CORE_EGRESS_INBOUND_TAG)
                        put("listen", "127.0.0.1")
                        put("listen_port", coreEgressPort)
                    })
                }
            })
            put("outbounds", JsonArray(outbounds))
            if (endpoints.isNotEmpty()) put("endpoints", JsonArray(endpoints))
            put("route", buildJsonObject {
                put("rules", JsonArray(routeRules))
                // v2.9.19: WireGuard split-tunnel — only AllowedIPs prefixes go
                // through the tunnel (rules above); everything else flows over
                // the underlying network, matching wg-quick routing.
                put("final", if (wgSplitTunnel(config)) "direct" else "proxy")
                put("auto_detect_interface", true)
                // v104 CODE100 PARITY: the default_domain_resolver emission
                // added in v102 is REMOVED again — the dex of BOTH verified
                // builds (code100 and code101) contains NO "domain_resolver"
                // string, so the config the user verified connecting never
                // carried it; on-device sing-box v1.14.4 runs fine without it
                // (only the standalone `sing-box check` FATALs). Per the
                // user's restoration order the config bytes go back to the
                // exact verified-era shape. (All WG endpoints arrive as
                // injected IPs via the v92 physical resolution anyway.)
            })
            if (settings.clashApiEnabled) {
                put("experimental", buildJsonObject {
                    putJsonObject("clash_api") {
                        put("external_controller", "127.0.0.1:${settings.clashApiPort}")
                        if (settings.clashApiSecret.isNotBlank()) put("secret", settings.clashApiSecret)
                        put("default_mode", "rule")
                    }
                    putJsonObject("cache_file") {
                        // DNS answer caching + reconnect state persistence:
                        // faster re-connections without weakening privacy.
                        put("enabled", true)
                        put("store_fakeip", false)
                    }
                })
            }
        }
        return root
    }

    /**
     * v2.9.15: QUIC fallback protection applies ONLY to engines whose app-UDP
     * path rides over a TCP-based stream (VLESS/VMess/Trojan/Shadowsocks/
     * SOCKS/HTTP families) where server-side UDP forwarding is frequently
     * unreliable or unsupported (xudp/mismatch). Engines with NATIVE UDP
     * paths — WireGuard endpoint, Hysteria 1/2, TUIC — carry UDP well and
     * keep working HTTP/3 untouched.
     */
    fun quicBlockingApplies(config: ServerConfig): Boolean = when (config.type) {
        ConfigType.WIREGUARD, ConfigType.HYSTERIA, ConfigType.HYSTERIA2, ConfigType.TUIC -> false
        else -> true
    }

    /**
     * Trade Mode emergency kill-switch configuration: the TUN stays up with
     * auto_route + strict_route (the device's default route still points into
     * the VPN), but EVERY connection arriving from tun-in is rejected by a
     * route rule — traffic is captured and dropped instead of leaking out on
     * the underlying network. No proxy outbound is present, so no byte can
     * reach the internet until the real profile is reloaded and verified.
     */
    /**
     * v114 TUN IPv4 FIX (brief item 2): sing-tun's system (and mixed) stack
     * derives the TUN gateway from an address INSIDE the first IPv4 prefix —
     * a /32 has exactly one address, so the stack aborts with
     * "start inbound/tun[tun-in]: need one more IPv4 address in first prefix
     * for system stack". WireGuard configs almost always export the interface
     * address as /32 (wg-quick applies it as-is; the official app runs its own
     * kernel interface and never hits this).
     *
     * The normalization keeps the IP ITSELF untouched — the inner packets
     * still carry exactly the profile address the server's cryptokey routing
     * accepts (the v112 data-plane contract) — and only widens the PREFIX so
     * a sibling address exists for the stack's gateway.
     *
     * v142 DEVICE-PROVEN COMPLETION (code141 log: the SAME /30 rule that
     * passed at code134 broke on the upgraded libbox): sing-tun's check is
     * HasNextAddress(prefix, 1) = prefix.Contains(prefix.Addr().Next())
     * (sing-tun stack.go:85, source-verified) — the address must NOT be the
     * LAST address of its prefix. A profile address ending in .247 widened
     * to /30 sits at the very END of the 172.17.1.244/30 block, so
     * .247.Next() = .248 falls OUTSIDE and the stack still aborts. The rule
     * is now exact: widen to the SMALLEST prefix (floor /20 IPv4, /112 IPv6)
     * that contains BOTH the address and its Next(); a prefix that already
     * satisfies the check (e.g. a real /30 or /31) passes through untouched.
     * Unsatisfiable inputs (e.g. 255.255.255.255, whose Next() wraps) are
     * returned unchanged so libbox reports its own precise error.
     */
    /** True for IPv4/IPv6 literals — such addresses need no DNS resolution. */
    internal fun isIpLiteral(host: String): Boolean {
        val h = host.trim().trimStart('[').trimEnd(']')
        if (h.isEmpty()) return false
        if (h.contains(':')) return h.all { it.isHexDigit() || it == ':' } && h.any { it.isDigit() }
        val parts = h.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && (p.toIntOrNull() ?: 256) <= 255 }
    }

    private fun Char.isHexDigit(): Boolean = isDigit() || this in 'a'..'f' || this in 'A'..'F'

    /**
     * The exact sing-tun HasNextAddress rule (stack.go:85): count Next()
     * steps from the prefix address must still land INSIDE the prefix.
     * Exposed (internal) so the tests pin the builder against the upstream
     * semantics instead of a private re-derivation.
     */
    internal fun tunPrefixHasNextAddress(prefixBits: Int, addressBytes: ByteArray): Boolean {
        val byteCount = addressBytes.size
        val next = addressBytes.copyOf()
        // +1 on the address (network order: last byte first); a carry past
        // the family's max address wraps to an invalid "next" — no sibling.
        var i = byteCount - 1
        while (i >= 0) {
            val v = (next[i].toInt() and 0xff) + 1
            if (v <= 0xff) { next[i] = v.toByte(); break }
            next[i] = 0
            i--
        }
        if (i < 0) return false
        // Contains(): both addresses masked to prefixBits must be equal.
        val full = prefixBits / 8
        val rem = prefixBits % 8
        for (b in 0 until byteCount) {
            val mask = when {
                b < full -> 0xff
                b == full && rem > 0 -> (0xff shl (8 - rem)) and 0xff
                else -> 0
            }
            if ((addressBytes[b].toInt() and mask) != (next[b].toInt() and mask)) return false
        }
        return true
    }

    fun normalizeTunPrefix(address: String): String {
        val trimmed = address.trim()
        val idx = trimmed.lastIndexOf('/')
        val ip = if (idx > 0) trimmed.substring(0, idx) else trimmed
        val familyBits = when {
            trimmed.contains(':') -> {
                // hex+colon shape only — never let getByName resolve a hostname
                val ok = ip.isNotEmpty() && ip.all { it.isHexDigit() || it == ':' }
                if (!ok) return trimmed
                128
            }
            else -> {
                val octets = ip.split(".")
                if (octets.size != 4 || octets.any { it.toIntOrNull()?.let { v -> v in 0..255 } != true }) return trimmed
                32
            }
        }
        val bytes = runCatching { java.net.InetAddress.getByName(ip).address }.getOrNull() ?: return trimmed
        val bits = if (idx > 0) trimmed.substring(idx + 1).toIntOrNull() ?: familyBits else familyBits
        if (bits !in 1..familyBits) return trimmed
        // v115-proven baseline first: /33.. nothing, but a /32 (bare) or /31
        // IPv4 collapses to /30 and a /128 IPv6 to /126 — the exact outputs
        // the code114→134 device sessions proved working. Then, and ONLY
        // then, the v142 sing-tun rule: if that prefix still fails
        // HasNextAddress (the address sits at the block END — .247/30!), keep
        // widening until both the address AND its Next() are inside.
        val baseFloor = if (familyBits == 128) 126 else 30
        // start from the INPUT prefix; only NARROWER-than-/30 inputs (i.e.
        // /32, /31 — fewer addresses) collapse up to the v115-proven /30
        // baseline. Wider prefixes (/24 …) pass through untouched.
        var b = if (bits > baseFloor) baseFloor else bits
        if (tunPrefixHasNextAddress(b, bytes)) return "$ip/$b"
        val floor = if (familyBits == 128) 112 else 20
        while (b > floor) {
            b--
            if (tunPrefixHasNextAddress(b, bytes)) return "$ip/$b"
        }
        return trimmed
    }

    fun buildKillSwitchConfig(settings: EngineSettings = EngineSettings()): JsonObject {
        val routeRules = mutableListOf<JsonElement>()
        routeRules += buildJsonObject { put("action", "sniff") }
        routeRules += buildJsonObject {
            put("inbound", JsonArray(listOf(JsonPrimitive("tun-in"))))
            put("action", "reject")
        }
        return buildJsonObject {
            put("log", buildJsonObject {
                put("level", "warn")
                put("timestamp", true)
            })
            put("dns", buildJsonObject {
                put("servers", buildJsonArray {
                    add(buildJsonObject {
                        put("type", "local")
                        put("tag", "dns-system")
                    })
                })
                put("final", "dns-system")
                put("strategy", settings.dnsStrategy)
            })
            put("inbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("address", buildJsonArray {
                        add(JsonPrimitive("172.19.0.1/30"))
                        // kill-switch config: capture v6 unconditionally —
                        // v6 entering tun gets REJECTED (no leak); leaving v6
                        // unclaimed would let v6-preferred apps bypass the switch
                        if (settings.dnsStrategy != "ipv4_only") add(JsonPrimitive("fdfe:dcba:9876::1/126"))
                    })
                    put("mtu", settings.mtu)
                    put("auto_route", true)
                    put("strict_route", true)
                    put("stack", settings.tunStack)
                })
            })
            // A single direct outbound satisfies the config validator; traffic
            // from tun-in never reaches it because the reject rule matches first.
            put("outbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "direct")
                    put("tag", "direct")
                })
            })
            put("route", buildJsonObject {
                put("rules", JsonArray(routeRules))
                put("final", "direct")
                put("auto_detect_interface", true)
            })
        }
    }

    // ---------- outbounds ----------

    /**
     * v134 (Otared Core core chain): the socks outbound that routes ALL proxy
     * traffic into the vendored core's local listener. Tag "proxy" so the
     * existing route final/dns-detour wiring applies unchanged.
     */
    private fun coreSocksOutbound(endpoint: String): JsonObject {
        val port = endpoint.substringAfterLast(':').toIntOrNull()
            ?: throw ParseException("invalid core socks endpoint: $endpoint")
        val host = endpoint.substringBeforeLast(':')
        return buildJsonObject {
            put("type", "socks")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
        }
    }

    /**
     * v134: Otared Core's Xray-core accepts the share-link fingerprint value
     * "unsafe" (its own fork patch); sing-box has no such uTLS fingerprint.
     * The closest semantic is "randomized" — mapped DOCUMENTED-LOSSY here
     * instead of rejecting the link (Otared Core parse parity), never silently:
     * the conversion is recorded in the import diagnostics note.
     */
    private fun uTlsFingerprint(raw: String?): String = when (raw) {
        null -> "chrome"
        "unsafe" -> "randomized"
        else -> raw
    }

    private fun proxyOutbound(config: ServerConfig, settings: EngineSettings): JsonObject = buildJsonObject {
        config.stream.unsupportedTransport?.let {
            throw ParseException(
                "transport \"$it\" is not supported by the sing-box 1.14 core — use ws, grpc or httpupgrade",
            )
        }
        val p = config.proxy
        put("type", config.type.valueForEngine)
        put("tag", "proxy")
        put("server", config.server)
        put("server_port", config.port)
        if (settings.tcpFastOpen) put("tcp_fast_open", true)
        when (p) {
            is ProxyConfig.Vless -> {
                put("uuid", p.uuid)
                p.flow?.takeIf { it.isNotBlank() }?.let { put("flow", it) }
                put("tls", tlsObject(config.stream, settings))
                transportObject(config.stream)?.let { put("transport", it) }
            }
            is ProxyConfig.Vmess -> {
                put("uuid", p.uuid)
                put("security", p.security)
                put("alter_id", p.alterId)
                put("tls", tlsObject(config.stream, settings))
                transportObject(config.stream)?.let { put("transport", it) }
            }
            is ProxyConfig.Trojan -> {
                put("password", p.password)
                put("tls", tlsObject(config.stream, settings))
                transportObject(config.stream)?.let { put("transport", it) }
            }
            is ProxyConfig.Shadowsocks -> {
                put("method", p.method)
                put("password", p.password)
                // sing-box 1.14: plugin (name) + plugin_opts (parameters) are separate strings
                p.plugin?.takeIf { it.isNotBlank() }?.let { put("plugin", it) }
                p.pluginOpts?.takeIf { it.isNotBlank() }?.let { put("plugin_opts", it) }
            }
            is ProxyConfig.Socks -> {
                p.username?.let { put("username", it) }
                p.password?.let { put("password", it) }
                put("version", p.socksVersion)
            }
            is ProxyConfig.Http -> {
                p.username?.let { put("username", it) }
                p.password?.let { put("password", it) }
            }
            is ProxyConfig.Ssh -> {
                put("user", p.username)
                p.password?.let { put("password", it) }
                p.privateKey?.takeIf { it.isNotBlank() }?.let { put("private_key", it) }
            }
            is ProxyConfig.Snell -> {
                put("psk", p.psk)
                put("version", p.version)
                p.obfs?.let { put("obfs", it) }
                p.obfsPassword?.let { put("obfs_password", it) }
            }
            is ProxyConfig.Hysteria2 -> {
                put("password", p.password)
                p.upMbps?.let { put("up_mbps", it) }
                p.downMbps?.let { put("down_mbps", it) }
                if (p.obfsSalamander != null) {
                    put("obfs", buildJsonObject {
                        put("type", "salamander")
                        put("password", p.obfsSalamander!!)
                    })
                }
                // v130: port hopping — mport ranges reach the core's
                // server_ports/hop_interval instead of vanishing at import.
                p.serverPorts?.takeIf { it.isNotEmpty() }?.let {
                    put("server_ports", JsonArray(it.map { r -> JsonPrimitive(r) }))
                }
                p.hopIntervalSeconds?.takeIf { it > 0 }?.let { put("hop_interval", "${it}s") }
                put("tls", tlsObject(config.stream, settings, forceTls = true))
            }
            is ProxyConfig.AnyTls -> {
                put("type", "anytls")
                put("server", config.server)
                put("server_port", config.port)
                put("password", p.password)
                put("tls", tlsObject(config.stream, settings, forceTls = true))
            }
            is ProxyConfig.Hysteria1 -> {
                put("type", "hysteria")
                put("server", config.server)
                put("server_port", config.port)
                put("auth_str", p.authString)
                if (p.upMbps > 0) put("up_mbps", p.upMbps)
                if (p.downMbps > 0) put("down_mbps", p.downMbps)
                p.obfs?.let { put("obfs", it) }
                // hysteria v1 is QUIC/TLS-based: the outbound requires a tls
                // block. v2.9.19 audit fix: parsed TLS attributes (SNI from
                // sni=/peer=, insecure=, alpn=) were silently dropped — links
                // with self-signed certs could never connect. Use the shared
                // tlsObject; the h3 alpn sing-box adds itself when unset.
                put("tls", tlsObject(config.stream, settings, forceTls = true))
            }
            is ProxyConfig.Tuic -> {
                put("uuid", p.uuid)
                put("password", p.password)
                p.congestionControl?.let { put("congestion_control", it) }
                // v2.9.19: preserve udp_relay_mode (native|quic) from the link
                p.udpRelayMode?.takeIf { it.isNotBlank() }?.let { put("udp_relay_mode", it) }
                put("tls", tlsObject(config.stream, settings, forceTls = true))
            }
            is ProxyConfig.Wireguard -> error("wireguard handled via endpoints")
            is ProxyConfig.Ssh -> {
                put("user", p.username)
                p.password?.let { put("password", it) }
                p.privateKey?.let { put("private_key", it) }
            }
            is ProxyConfig.Snell -> throw ParseException("snell is not supported by the bundled sing-box 1.14 core")
            is ProxyConfig.Naive -> throw ParseException("naive is not supported by the bundled sing-box 1.14 core")
        }
        // multiplex where the core supports it (vless/vmess/trojan outbounds)
        if (config.stream.muxEnabled && (config.proxy is ProxyConfig.Vless || config.proxy is ProxyConfig.Vmess || config.proxy is ProxyConfig.Trojan)) {
            put("multiplex", buildJsonObject {
                put("enabled", true)
                put("protocol", config.stream.muxProtocol)
                put("max_streams", config.stream.muxMaxStreams)
            })
        }
    }

    /**
     * v2.6.0: WG tunnels carry exactly what the peer's AllowedIPs allow
     * (cryptokey routing) — packets outside it are dropped silently by the
     * peer. Claiming v6 routes in the TUN for a v4-only server black-holes
     * every v6-preferred app (YouTube/Google). Stream protocols (VLESS etc.)
     * carry v6 inside the proxy itself, so they always pass this gate.
     */
    private fun tunnelCarriesV6(config: ServerConfig): Boolean = when (val p = config.proxy) {
        is ProxyConfig.Wireguard -> p.allowedIps.any { it.contains(":") } || p.addresses.any { it.contains(":") }
        else -> true
    }

    /**
     * v2.9.0: a v4-only FULL-TUNNEL WireGuard profile (AllowedIPs include
     * 0.0.0.0/0 and no IPv6 in AllowedIPs/Address). The TUN still takes a v6
     * address so it OWNS the ::/0 route, and every IPv6 packet is rejected by
     * a route rule — apps get an instant v4 fallback instead of hanging on a
     * dead v6 path (YouTube/some sites), nothing can bypass the VPN over the
     * physical v6 network, and the wireguard endpoint never sees v6 (no
     * "missing IPv6 local address").
     * v2.9.19: SPLIT-TUNNEL configs (AllowedIPs without 0.0.0.0/0) no longer
     * trigger the sink — their non-tunnel traffic legitimately bypasses the
     * tunnel (wg-quick semantics), and a v6 reject there only destroyed v6
     * connectivity the user's conf never asked to tunnel.
     */
    private fun wgV4OnlySink(config: ServerConfig): Boolean =
        config.proxy is ProxyConfig.Wireguard && !tunnelCarriesV6(config) && !wgSplitTunnel(config)

    /**
     * v2.9.20: the v4 sink now ALSO applies to stream protocols (VLESS etc.).
     * Device evidence (v2.9.19 core log): a VLESS server that accepts TCP but
     * has no working IPv6 egress ACCEPTS the client connection and then hangs
     * the upstream v6 dial — the core log shows endless reconnects to
     * [2a00:…]:443 while DNS (over v4) succeeds. The browser queues its
     * request behind that "connected" socket and the page never loads:
     * "VLESS connected but Chrome dead". The sink keeps the TUN owning ::/0
     * (no v6 bypass of the VPN) but rejects every v6 packet instantly
     * (ICMP unreachable → one-RTT v4 fallback) and stops handing apps AAAA
     * records, so nothing enters the dead path in the first place. v4-only
     * exit nodes are the norm for this user base; nothing is lost.
     */
    private fun v4Sink(config: ServerConfig, settings: EngineSettings): Boolean = when (val p = config.proxy) {
        is ProxyConfig.Wireguard -> wgV4OnlySink(config)
        // v2.9.22-trade: the ::/0 sink for stream protocols is the Trade Mode
        // "IPv6 protection" toggle (default ON = the exact v2.9.22 behavior).
        // OFF lets the tunnel carry IPv6 for servers with real v6 egress — a
        // v4-only server with the toggle OFF shows the documented
        // "VLESS connected but Chrome dead" symptom: the user's choice.
        else -> settings.ipv6Protect
    }

    /**
     * v2.9.19: true when a WireGuard profile carries an explicit AllowedIPs
     * list that does NOT contain the v4 default route — i.e. a real
     * split-tunnel conf (corporate/SSH-style). Empty AllowedIPs keeps the
     * historical safe fallback (full tunnel).
     */
    private fun wgSplitTunnel(config: ServerConfig): Boolean {
        val p = config.proxy as? ProxyConfig.Wireguard ?: return false
        if (p.allowedIps.isEmpty()) return false
        return p.allowedIps.none { it == "0.0.0.0/0" || it == "::/0" }
    }

    /**
     * v2.6.0: WG tunnels carry exactly what the peer's AllowedIPs allow
     * (cryptokey routing) — packets outside it are dropped silently by the
     * peer. Claiming v6 routes in the TUN for a v4-only server black-holes
     * every v6-preferred app (YouTube/Google). Stream protocols (VLESS etc.)
     * carry v6 inside the proxy itself, so they always pass this gate.
     */
    private fun wireguardEndpoint(config: ServerConfig, p: ProxyConfig.Wireguard, settings: EngineSettings): JsonObject {
        if (p.addresses.isEmpty()) throw ParseException("wireguard profile missing local address (Address= in wg config)")
        // v2.9.16: Endpoint may be host:port OR an IPv6 literal "[2001:db8::1]:51820".
        // substringBeforeLast(':') chopped IPv6 literals into host "[2001" — a
        // dead endpoint that made egress probes time out even when the server
        // was perfectly healthy (protocol: conf parser validates the same case
        // but stores the RAW endpoint string, so the builder must parse it).
        val rawEndpoint = p.peerEndpoint.trim()
        val host: String
        val port: Int
        if (rawEndpoint.startsWith("[")) {
            val close = rawEndpoint.indexOf(']')
            if (close < 0) throw ParseException("wireguard peer endpoint IPv6 literal missing ']'")
            host = rawEndpoint.substring(1, close)
            port = rawEndpoint.substring(close + 1).removePrefix(":").toIntOrNull()
                ?: throw ParseException("wireguard peer endpoint port invalid")
        } else {
            host = rawEndpoint.substringBeforeLast(':')
            port = rawEndpoint.substringAfterLast(':').toIntOrNull()
                ?: throw ParseException("wireguard peer endpoint must be host:port, got \"$rawEndpoint\"")
        }
        return buildJsonObject {
            put("type", "wireguard")
            put("tag", "proxy")
            put("address", JsonArray(p.addresses.map { JsonPrimitive(it) }))
            put("private_key", p.privateKey)
            put("mtu", p.mtu)
            if (p.localPort > 0) put("listen_port", p.localPort)
            // v109 WG ROOT-CAUSE FIX: HARD-BIND the endpoint socket to the
            // physical NIC. The v91 restore dropped bind_interface trusting
            // protect()/auto-detect — the device logs disproved that trust:
            // code107 shows NO protect() call for the endpoint socket and
            // "(wlan0, ifindex -1)" handed to libbox (the reverted v2.6.4
            // fix), while the official WireGuard app answered the SAME tunnel
            // in 26 ms — the handshake never left the phone. The v86 field is
            // re-wired by the engine from the pre-tunnel physical interface;
            // the engine restarts the session on default-network change, so
            // the baked name re-resolves on every NIC switch.
            if (settings.bindInterfaceName.isNotBlank()) {
                put("bind_interface", settings.bindInterfaceName)
            }
            put("peers", buildJsonArray {
                add(buildJsonObject {
                    put("address", host)
                    put("port", port)
                    put("public_key", p.peerPublicKey)
                    // v91 RESTORE (verified era): the approved working config
                    // always shipped 0.0.0.0/0 + ::/0 — full cryptokey routing
                    // for both families exactly like the version the user
                    // confirmed connecting on this device.
                    put("allowed_ips", JsonArray(listOf(JsonPrimitive("0.0.0.0/0"), JsonPrimitive("::/0"))))
                    // v2.6.5: keep the WG session alive across idle gaps —
                    // without keepalive every pause costs a full NEW handshake
                    // (3-7 s server round trip; device-proven DoH stalls), and
                    // TCP inside the tunnel retransmits with 1/2/4 s backoff.
                    // v2.9.19: a conf's explicit PersistentKeepalive wins; the
                    // 25 s mobile default only applies when the conf is silent.
                    put("persistent_keepalive_interval", if (p.persistentKeepalive > 0) p.persistentKeepalive else 25)
                    p.preSharedKey?.let { put("pre_shared_key", it) }
                    if (p.reserved.isNotEmpty()) {
                        put("reserved", JsonArray(p.reserved.map { JsonPrimitive(it) }))
                    }
                })
            })
        }
    }

    // ---------- shared objects ----------

    private fun tlsObject(s: StreamSettings, settings: EngineSettings, forceTls: Boolean = false): JsonElement {
        val enabled = forceTls || s.security != Security.NONE
        if (!enabled) return JsonNull
        if (s.security == Security.NONE && forceTls) {
            // hysteria2/tuic are TLS-only; a missing SNI is fine (server address used).
        }
        return buildJsonObject {
            put("enabled", true)
            s.sni?.takeIf { it.isNotBlank() }?.let { put("server_name", it) }
            val insecure = s.allowInsecure || (settings.allowInsecureOverride == true)
            if (insecure) put("insecure", true)
            s.alpn?.takeIf { it.isNotEmpty() }?.let { put("alpn", JsonArray(it.map { a -> JsonPrimitive(a) })) }
            if (s.fingerprint != null && s.security != Security.REALITY) {
                put("utls", buildJsonObject {
                    put("enabled", true)
                    put("fingerprint", uTlsFingerprint(s.fingerprint))
                })
            }
            if (s.security == Security.REALITY) {
                put("utls", buildJsonObject {
                    put("enabled", true)
                    put("fingerprint", uTlsFingerprint(s.fingerprint))
                })
                put("reality", buildJsonObject {
                    put("enabled", true)
                    put("public_key", s.realityPublicKey ?: throw ParseException("reality config missing public key"))
                    put("short_id", s.realityShortId ?: "")
                })
            }
        }
    }

    private fun transportObject(s: StreamSettings): JsonElement? = when (s.transport) {
        Transport.TCP -> {
            // v2.9.19 audit fix: v2ray "net=tcp&headerType=http" (HTTP/1.1
            // obfuscation with host/path headers) was parsed into httpHost/
            // httpPath and then SILENTLY DROPPED — the outbound dialed raw
            // TCP against a server expecting HTTP obfs (dead connection, no
            // diagnostic). sing-box's http transport implements exactly this
            // protocol; without obfs params a plain TCP outbound stays null.
            if (s.httpPath != null || !s.httpHost.isNullOrEmpty()) {
                buildJsonObject {
                    put("type", "http")
                    put("path", s.httpPath ?: "/")
                    s.httpHost?.let { put("host", JsonArray(it.map { h -> JsonPrimitive(h) })) }
                }
            } else {
                null
            }
        }
        Transport.WS -> buildJsonObject {
            put("type", "ws")
            put("path", s.wsPath ?: "/")
            if (s.wsHost != null || s.maxEarlyData > 0) {
                val headers = buildMap<String, JsonElement> {
                    s.wsHost?.let { put("Host", JsonPrimitive(it)) }
                }
                if (headers.isNotEmpty()) put("headers", JsonObject(headers))
            }
            if (s.maxEarlyData > 0) {
                put("max_early_data", s.maxEarlyData)
                put("early_data_header_name", s.earlyDataHeaderName ?: "Sec-WebSocket-Protocol")
            }
        }
        Transport.GRPC -> buildJsonObject {
            put("type", "grpc")
            put("service_name", s.grpcServiceName ?: "")
        }
        Transport.HTTPUPGRADE -> buildJsonObject {
            put("type", "httpupgrade")
            put("path", s.wsPath ?: "/")
            s.wsHost?.let { put("host", it) }
        }
        Transport.H2 -> buildJsonObject {
            put("type", "http")
            put("path", s.httpPath ?: "/")
            s.httpHost?.let { put("host", JsonArray(it.map { h -> JsonPrimitive(h) })) }
        }
        Transport.XHTTP -> throw ParseException(
            "transport \"xhttp\" (Xray-only) is not supported by the sing-box engine; " +
                "ask your panel provider for a ws/grpc/httpupgrade link"
        )
    }

    private val ConfigType.valueForEngine: String
        get() = when (this) {
            ConfigType.VLESS -> "vless"
            ConfigType.VMESS -> "vmess"
            ConfigType.TROJAN -> "trojan"
            ConfigType.SHADOWSOCKS -> "shadowsocks"
            ConfigType.SOCKS -> "socks"
            ConfigType.HTTP -> "http"
            ConfigType.HYSTERIA2 -> "hysteria2"
            ConfigType.TUIC -> "tuic"
            ConfigType.ANYTLS -> "anytls"
            ConfigType.HYSTERIA -> "hysteria"
            ConfigType.WIREGUARD -> "wireguard"
            ConfigType.SNELL -> "snell"
            ConfigType.SSH -> "ssh"
            ConfigType.NAIVE -> "naive"
            ConfigType.TOR -> "socks"
        }
}
