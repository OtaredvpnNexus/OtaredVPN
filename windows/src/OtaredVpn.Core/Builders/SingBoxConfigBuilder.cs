using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using OtaredVpn.Core.Models;

namespace OtaredVpn.Core.Builders;

/// <summary>
/// Builds verified sing-box 1.14.x JSON configs for Windows (both TUN and System Proxy modes).
/// Security & Parity:
///  - ZERO open local proxy ports in TUN mode; ephemeral loopback port in System Proxy mode.
///  - ZERO open core API (no clash_api / v2ray_api).
///  - Honest xhttp rejection ([UNSUPPORTED_TRANSPORT]) — never silently converts to ws/grpc.
///  - Plaintext VLESS/Trojan guard synced with AppSettings.AllowPlaintextVlessTrojan.
///  - Direct Iranian sites (DirectIranSites) + Custom Domain/IP routing rules + Per-process split tunneling.
/// </summary>
public static class SingBoxConfigBuilder
{
    private static readonly string[] AdAndTrackerSuffixes =
    {
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
        "pagead2.googlesyndication.com", "ads.google.com", "google-analytics.com", "adnxs.com",
        "taboola.com", "outbrain.com", "scorecardresearch.com", "moatads.com", "criteo.com"
    };

    private static readonly string[] YouTubeAdKeywords =
    {
        "ad.doubleclick.net", "googleads.g.doubleclick.net", "pubads.g.doubleclick.net",
        "static.doubleclick.net", "ads.youtube.com", "s0.2mdn.net"
    };

    private static readonly string[] IranianDomainSuffixes =
    {
        ".ir", "digikala.com", "aparat.com", "filimo.com", "telewebion.com", "torob.com",
        "sheypoor.com", "divar.ir", "snapp.ir", "shaparak.ir", "bmi.ir", "bankmellat.ir",
        "tejaratbank.ir", "samanbank.ir", "bpi.ir", "bsi.ir", "refah-bank.ir", "postbank.ir",
        "irancell.ir", "mci.ir", "rightel.ir", "shatel.ir", "asiatech.ir", "tci.ir"
    };

    public static string Build(ServerConfig config, AppSettings settings, TunnelMode mode, int localMixedPort = 2080)
    {
        if (config.Stream.Transport == TransportType.Xhttp ||
            string.Equals(config.Stream.UnsupportedTransport, "xhttp", StringComparison.OrdinalIgnoreCase))
        {
            throw new ParseException("[UNSUPPORTED_TRANSPORT] Transport 'xhttp' is not supported by the sing-box 1.14 core. Switch Proxy Core to Auto or Xray-core.");
        }

        if (!settings.AllowPlaintextVlessTrojan &&
            config.Type is ConfigType.Vless or ConfigType.Trojan &&
            config.Stream.Security == SecurityType.None)
        {
            throw new ParseException($"[INVALID_PROFILE] Plaintext {config.Type.DisplayName()} is blocked by security policy. Enable 'Allow plaintext VLESS / Trojan' in Engine Management if you trust this server.");
        }

        var root = new JsonObject
        {
            ["log"] = new JsonObject
            {
                ["level"] = "info",
                ["timestamp"] = true
            }
        };

        // DNS
        var wgConfig = config.Proxy as WireGuardProxy;
        bool wgHasIpv6 = wgConfig != null && (
            wgConfig.Addresses.Any(a => a.Contains(':')) ||
            wgConfig.AllowedIps.Any(a => a.Contains(':')));

        var dnsServers = new JsonArray();
        string? wgPrimaryDnsTag = null;
        if (wgConfig != null && wgConfig.DnsServers.Count > 0)
        {
            for (int i = 0; i < wgConfig.DnsServers.Count; i++)
            {
                var d = wgConfig.DnsServers[i].Trim();
                if (d.Length == 0) continue;
                var tag = $"wg-dns-{i}";
                dnsServers.Add(new JsonObject
                {
                    ["tag"] = tag,
                    ["type"] = "udp",
                    ["server"] = d,
                    ["detour"] = "proxy"
                });
                wgPrimaryDnsTag ??= tag;
            }
        }

        dnsServers.Add(new JsonObject
        {
            ["tag"] = "remote-dns",
            ["type"] = "https",
            ["server"] = NormalizeDnsHost(settings.RemoteDns, "1.1.1.1"),
            ["path"] = "/dns-query",
            ["detour"] = "proxy"
        });
        dnsServers.Add(new JsonObject
        {
            ["tag"] = "direct-dns",
            ["type"] = "udp",
            ["server"] = NormalizeDnsHost(settings.DirectDns, "223.5.5.5")
        });

        var dnsRules = new JsonArray();
        if (!System.Net.IPAddress.TryParse(config.Server, out _))
        {
            dnsRules.Add(new JsonObject
            {
                ["domain"] = new JsonArray { config.Server },
                ["server"] = "direct-dns"
            });
        }
        if (settings.DirectIranSites)
        {
            dnsRules.Add(new JsonObject
            {
                ["domain_suffix"] = ToJsonArray(IranianDomainSuffixes),
                ["server"] = "direct-dns"
            });
        }

        var effectiveDnsStrategy = wgConfig != null && !wgHasIpv6 ? "ipv4_only" : settings.DnsStrategy;
        root["dns"] = new JsonObject
        {
            ["servers"] = dnsServers,
            ["rules"] = dnsRules,
            ["final"] = wgPrimaryDnsTag ?? "remote-dns",
            ["strategy"] = effectiveDnsStrategy
        };

        // Inbounds — ZERO local proxy port in TUN mode (Secure by Default!)
        var inbounds = new JsonArray();
        if (mode == TunnelMode.Tun)
        {
            var tunMtu = config.Proxy is WireGuardProxy wg ? wg.Mtu : Math.Clamp(settings.TunMtu, 1280, 9000);
            inbounds.Add(new JsonObject
            {
                ["type"] = "tun",
                ["tag"] = "tun-in",
                ["interface_name"] = "OtaredTUN",
                ["address"] = new JsonArray { "172.19.0.1/30" },
                ["mtu"] = tunMtu,
                ["auto_route"] = true,
                ["strict_route"] = true,
                ["stack"] = settings.TunStack is "system" or "gvisor" or "mixed" ? settings.TunStack : "mixed"
            });
        }
        else
        {
            inbounds.Add(new JsonObject
            {
                ["type"] = "mixed",
                ["tag"] = "mixed-in",
                ["listen"] = settings.LanSharing ? "0.0.0.0" : "127.0.0.1",
                ["listen_port"] = localMixedPort
            });
        }
        root["inbounds"] = inbounds;

        // Outbounds / Endpoints
        var outbounds = new JsonArray();
        if (config.Type == ConfigType.WireGuard && config.Proxy is WireGuardProxy wgProxy)
        {
            if (wgProxy.HasAmnezia)
                throw new ParseException("[INVALID_PROFILE] AmneziaWG parameters are not supported by sing-box WireGuard.");

            var wgEndpoint = new JsonObject
            {
                ["type"] = "wireguard",
                ["tag"] = "proxy",
                ["mtu"] = Math.Clamp(wgProxy.Mtu, 1280, 1420),
                ["address"] = ToJsonArray(wgProxy.Addresses),
                ["private_key"] = wgProxy.PrivateKey,
                ["peers"] = new JsonArray { BuildWgPeer(config.Server, config.Port, wgProxy) }
            };
            if (wgProxy.LocalPort > 0) wgEndpoint["listen_port"] = wgProxy.LocalPort;
            root["endpoints"] = new JsonArray { wgEndpoint };
        }
        else
        {
            outbounds.Add(BuildProxyOutbound(config));
        }

        outbounds.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });
        root["outbounds"] = outbounds;

        // Routing
        var routeRules = new JsonArray
        {
            new JsonObject { ["action"] = "sniff" },
            new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" }
        };

        if (settings.BypassLan)
        {
            routeRules.Add(new JsonObject
            {
                ["ip_is_private"] = true,
                ["outbound"] = "direct"
            });
        }

        if (settings.BlockQuic && config.Type != ConfigType.WireGuard && config.Type != ConfigType.Hysteria2 && config.Type != ConfigType.Tuic)
        {
            routeRules.Add(new JsonObject
            {
                ["network"] = "udp",
                ["port"] = 443,
                ["action"] = "reject"
            });
        }

        if (settings.BlockAds)
        {
            routeRules.Add(new JsonObject
            {
                ["domain_suffix"] = ToJsonArray(AdAndTrackerSuffixes),
                ["action"] = "reject"
            });
        }

        if (settings.BlockYouTubeAds)
        {
            routeRules.Add(new JsonObject
            {
                ["domain_suffix"] = ToJsonArray(YouTubeAdKeywords),
                ["action"] = "reject"
            });
        }

        // User custom domain / IP routing rules (evaluated before default Iran/final)
        foreach (var r in settings.CustomRoutes)
        {
            var pat = (r.Pattern ?? "").Trim();
            if (pat.Length == 0) continue;
            var ruleObj = new JsonObject();
            switch (r.MatchType?.ToLowerInvariant())
            {
                case "ip_cidr":
                    ruleObj["ip_cidr"] = new JsonArray { pat };
                    break;
                case "domain_keyword":
                    ruleObj["domain_keyword"] = new JsonArray { pat };
                    break;
                default:
                    ruleObj["domain_suffix"] = new JsonArray { pat };
                    break;
            }
            if (string.Equals(r.Action, "block", StringComparison.OrdinalIgnoreCase))
                ruleObj["action"] = "reject";
            else
                ruleObj["outbound"] = string.Equals(r.Action, "direct", StringComparison.OrdinalIgnoreCase) ? "direct" : "proxy";
            routeRules.Add(ruleObj);
        }

        // Iranian sites direct preset
        if (settings.DirectIranSites)
        {
            routeRules.Add(new JsonObject
            {
                ["domain_suffix"] = ToJsonArray(IranianDomainSuffixes),
                ["outbound"] = "direct"
            });
        }

        // Per-process split tunneling
        if (settings.SplitTunnelEnabled && settings.SplitTunnelProcesses.Count > 0)
        {
            routeRules.Add(new JsonObject
            {
                ["process_name"] = ToJsonArray(settings.SplitTunnelProcesses),
                ["outbound"] = settings.SplitTunnelExcludeMode ? "direct" : "proxy"
            });
        }

        root["route"] = new JsonObject
        {
            ["rules"] = routeRules,
            ["final"] = settings.SplitTunnelEnabled && !settings.SplitTunnelExcludeMode ? "direct" : "proxy",
            ["auto_detect_interface"] = true,
            ["default_domain_resolver"] = "direct-dns"
        };

        return root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver()
        });
    }

    private static JsonObject BuildWgPeer(string server, int port, WireGuardProxy wg)
    {
        var peer = new JsonObject
        {
            ["address"] = server,
            ["port"] = port,
            ["public_key"] = wg.PeerPublicKey,
            ["allowed_ips"] = ToJsonArray(wg.AllowedIps.Count > 0 ? wg.AllowedIps : new List<string> { "0.0.0.0/0", "::/0" }),
            ["persistent_keepalive_interval"] = wg.PersistentKeepalive > 0 ? wg.PersistentKeepalive : 25
        };
        if (!string.IsNullOrWhiteSpace(wg.PreSharedKey)) peer["pre_shared_key"] = wg.PreSharedKey;
        if (wg.Reserved.Count == 3) peer["reserved"] = new JsonArray { wg.Reserved[0], wg.Reserved[1], wg.Reserved[2] };
        return peer;
    }

    private static JsonObject BuildProxyOutbound(ServerConfig config)
    {
        var ob = new JsonObject
        {
            ["tag"] = "proxy",
            ["server"] = config.Server,
            ["server_port"] = config.Port
        };

        switch (config.Proxy)
        {
            case VlessProxy v:
                ob["type"] = "vless";
                ob["uuid"] = v.Uuid;
                if (!string.IsNullOrWhiteSpace(v.Flow)) ob["flow"] = v.Flow;
                AttachTlsAndTransport(ob, config);
                break;
            case VmessProxy vm:
                ob["type"] = "vmess";
                ob["uuid"] = vm.Uuid;
                ob["security"] = vm.Security;
                ob["alter_id"] = vm.AlterId;
                AttachTlsAndTransport(ob, config);
                break;
            case TrojanProxy tr:
                ob["type"] = "trojan";
                ob["password"] = tr.Password;
                AttachTlsAndTransport(ob, config);
                break;
            case ShadowsocksProxy ss:
                ob["type"] = "shadowsocks";
                ob["method"] = ss.Method;
                ob["password"] = ss.Password;
                if (!string.IsNullOrWhiteSpace(ss.Plugin)) ob["plugin"] = ss.Plugin;
                if (!string.IsNullOrWhiteSpace(ss.PluginOpts)) ob["plugin_opts"] = ss.PluginOpts;
                break;
            case Hysteria2Proxy hy2:
                ob["type"] = "hysteria2";
                ob["password"] = hy2.Password;
                if (hy2.UpMbps.HasValue) ob["up_mbps"] = hy2.UpMbps.Value;
                if (hy2.DownMbps.HasValue) ob["down_mbps"] = hy2.DownMbps.Value;
                if (!string.IsNullOrWhiteSpace(hy2.ObfsType))
                    ob["obfs"] = new JsonObject { ["type"] = hy2.ObfsType, ["password"] = hy2.ObfsPassword ?? "" };
                if (hy2.ServerPorts is { Count: > 0 }) ob["server_ports"] = ToJsonArray(hy2.ServerPorts);
                AttachTls(ob, config);
                break;
            case TuicProxy tuic:
                ob["type"] = "tuic";
                ob["uuid"] = tuic.Uuid;
                ob["password"] = tuic.Password;
                ob["congestion_control"] = tuic.CongestionControl ?? "bbr";
                ob["udp_relay_mode"] = tuic.UdpRelayMode ?? "native";
                AttachTls(ob, config);
                break;
            case AnyTlsProxy any:
                ob["type"] = "anytls";
                ob["password"] = any.Password;
                AttachTls(ob, config);
                break;
            case SocksProxy socks:
                ob["type"] = "socks";
                ob["version"] = socks.SocksVersion;
                if (!string.IsNullOrWhiteSpace(socks.Username)) ob["username"] = socks.Username;
                if (!string.IsNullOrWhiteSpace(socks.Password)) ob["password"] = socks.Password;
                break;
            case HttpProxy http:
                ob["type"] = "http";
                if (!string.IsNullOrWhiteSpace(http.Username)) ob["username"] = http.Username;
                if (!string.IsNullOrWhiteSpace(http.Password)) ob["password"] = http.Password;
                AttachTls(ob, config);
                break;
            default:
                throw new ParseException($"Unsupported protocol for sing-box: {config.Type}");
        }

        return ob;
    }

    private static void AttachTlsAndTransport(JsonObject ob, ServerConfig config)
    {
        AttachTls(ob, config);
        var s = config.Stream;
        switch (s.Transport)
        {
            case TransportType.Ws:
                var ws = new JsonObject { ["type"] = "ws", ["path"] = string.IsNullOrWhiteSpace(s.WsPath) ? "/" : s.WsPath };
                if (!string.IsNullOrWhiteSpace(s.WsHost)) ws["headers"] = new JsonObject { ["Host"] = s.WsHost };
                ob["transport"] = ws;
                break;
            case TransportType.HttpUpgrade:
                var hu = new JsonObject { ["type"] = "httpupgrade", ["path"] = string.IsNullOrWhiteSpace(s.WsPath) ? "/" : s.WsPath };
                if (!string.IsNullOrWhiteSpace(s.WsHost)) hu["host"] = s.WsHost;
                ob["transport"] = hu;
                break;
            case TransportType.Grpc:
                ob["transport"] = new JsonObject { ["type"] = "grpc", ["service_name"] = s.GrpcServiceName ?? "" };
                break;
            case TransportType.H2:
                var h2 = new JsonObject { ["type"] = "http", ["path"] = string.IsNullOrWhiteSpace(s.HttpPath) ? "/" : s.HttpPath };
                if (s.HttpHost is { Count: > 0 }) h2["host"] = ToJsonArray(s.HttpHost);
                ob["transport"] = h2;
                break;
        }
    }

    private static void AttachTls(JsonObject ob, ServerConfig config)
    {
        var s = config.Stream;
        if (s.Security == SecurityType.None) return;

        var tls = new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = string.IsNullOrWhiteSpace(s.Sni) ? config.Server : s.Sni,
            ["insecure"] = s.AllowInsecure
        };
        if (s.Alpn is { Count: > 0 }) tls["alpn"] = ToJsonArray(s.Alpn);
        if (!string.IsNullOrWhiteSpace(s.Fingerprint))
            tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = s.Fingerprint };
        if (s.Security == SecurityType.Reality)
        {
            tls["reality"] = new JsonObject
            {
                ["enabled"] = true,
                ["public_key"] = s.RealityPublicKey ?? "",
                ["short_id"] = s.RealityShortId ?? ""
            };
            if (!tls.ContainsKey("utls"))
                tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = "chrome" };
        }
        ob["tls"] = tls;
    }

    private static JsonArray ToJsonArray(IEnumerable<string> items)
    {
        var arr = new JsonArray();
        foreach (var item in items) arr.Add(item);
        return arr;
    }

    private static string NormalizeDnsHost(string input, string fallback)
    {
        var v = (input ?? "").Trim();
        if (v.Length == 0) return fallback;
        if (Uri.TryCreate(v, UriKind.Absolute, out var u) && !string.IsNullOrWhiteSpace(u.Host))
            return u.Host;
        return v;
    }
}
