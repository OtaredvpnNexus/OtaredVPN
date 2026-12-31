using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using OtaredVpn.Core.Models;

namespace OtaredVpn.Core.Builders;

/// <summary>
/// Builds Xray-core 26.x JSON configs for Windows (supports VLESS flat settings, VMess, Trojan, Shadowsocks,
/// native xhttp/splithttp, REALITY, Vision, WS, gRPC, HTTPUpgrade, Iranian sites direct, and custom routes).
/// Uses ephemeral loopback ports per session and exposes ZERO open core APIs.
/// </summary>
public static class XrayConfigBuilder
{
    public static string Build(ServerConfig config, AppSettings settings, int localSocksPort = 10808, int localHttpPort = 10809)
    {
        if (!settings.AllowPlaintextVlessTrojan &&
            config.Type is ConfigType.Vless or ConfigType.Trojan &&
            config.Stream.Security == SecurityType.None)
        {
            throw new ParseException($"[INVALID_PROFILE] Plaintext {config.Type.DisplayName()} is blocked by security policy.");
        }

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray { settings.RemoteDns, settings.DirectDns }
            },
            ["inbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["tag"] = "socks-in",
                    ["listen"] = settings.LanSharing ? "0.0.0.0" : "127.0.0.1",
                    ["port"] = localSocksPort,
                    ["protocol"] = "socks",
                    ["settings"] = new JsonObject { ["udp"] = true },
                    ["sniffing"] = new JsonObject { ["enabled"] = true, ["destOverride"] = new JsonArray { "http", "tls", "quic" } }
                },
                new JsonObject
                {
                    ["tag"] = "http-in",
                    ["listen"] = settings.LanSharing ? "0.0.0.0" : "127.0.0.1",
                    ["port"] = localHttpPort,
                    ["protocol"] = "http",
                    ["sniffing"] = new JsonObject { ["enabled"] = true, ["destOverride"] = new JsonArray { "http", "tls", "quic" } }
                }
            },
            ["outbounds"] = new JsonArray
            {
                BuildOutbound(config),
                new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom" },
                new JsonObject { ["tag"] = "block", ["protocol"] = "blackhole" }
            },
            ["routing"] = new JsonObject
            {
                ["domainStrategy"] = "IPIfNonMatch",
                ["rules"] = BuildRoutingRules(settings)
            }
        };

        return root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            TypeInfoResolver = new DefaultJsonTypeInfoResolver()
        });
    }

    private static JsonArray BuildRoutingRules(AppSettings settings)
    {
        var rules = new JsonArray();
        if (settings.BypassLan)
        {
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["ip"] = new JsonArray { "geoip:private" },
                ["outboundTag"] = "direct"
            });
        }
        if (settings.BlockQuic)
        {
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["network"] = "udp",
                ["port"] = "443",
                ["outboundTag"] = "block"
            });
        }

        if (settings.BlockAds || settings.BlockYouTubeAds)
        {
            var adDomains = new JsonArray();
            if (settings.BlockAds) adDomains.Add("geosite:category-ads-all");
            if (settings.BlockYouTubeAds)
            {
                adDomains.Add("domain:doubleclick.net");
                adDomains.Add("domain:googleadservices.com");
                adDomains.Add("domain:googlesyndication.com");
                adDomains.Add("domain:ads.youtube.com");
            }
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["domain"] = adDomains,
                ["outboundTag"] = "block"
            });
        }

        // User custom domain / IP routing rules
        foreach (var r in settings.CustomRoutes)
        {
            var pat = (r.Pattern ?? "").Trim();
            if (pat.Length == 0) continue;
            var tag = r.Action?.ToLowerInvariant() switch
            {
                "block" => "block",
                "direct" => "direct",
                _ => "proxy"
            };
            var obj = new JsonObject { ["type"] = "field", ["outboundTag"] = tag };
            if (string.Equals(r.MatchType, "ip_cidr", StringComparison.OrdinalIgnoreCase))
                obj["ip"] = new JsonArray { pat };
            else if (string.Equals(r.MatchType, "domain_keyword", StringComparison.OrdinalIgnoreCase))
                obj["domain"] = new JsonArray { pat };
            else
                obj["domain"] = new JsonArray { $"domain:{pat.TrimStart('.')}" };
            rules.Add(obj);
        }

        // Direct Iranian sites (uses bundled geoip.dat / geosite.dat + .ir TLD)
        if (settings.DirectIranSites)
        {
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["domain"] = new JsonArray { "regexp:.*\\.ir$", "geosite:category-ir" },
                ["outboundTag"] = "direct"
            });
            rules.Add(new JsonObject
            {
                ["type"] = "field",
                ["ip"] = new JsonArray { "geoip:ir" },
                ["outboundTag"] = "direct"
            });
        }

        return rules;
    }

    private static JsonObject BuildOutbound(ServerConfig config)
    {
        var ob = new JsonObject { ["tag"] = "proxy" };
        switch (config.Proxy)
        {
            case VlessProxy v:
                ob["protocol"] = "vless";
                var vlessSettings = new JsonObject
                {
                    ["address"] = config.Server,
                    ["port"] = config.Port,
                    ["id"] = v.Uuid,
                    ["encryption"] = string.IsNullOrWhiteSpace(v.Encryption) ? "none" : v.Encryption
                };
                if (!string.IsNullOrWhiteSpace(v.Flow)) vlessSettings["flow"] = v.Flow;
                ob["settings"] = vlessSettings;
                break;
            case VmessProxy vm:
                ob["protocol"] = "vmess";
                ob["settings"] = new JsonObject
                {
                    ["vnext"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["address"] = config.Server,
                            ["port"] = config.Port,
                            ["users"] = new JsonArray
                            {
                                new JsonObject
                                {
                                    ["id"] = vm.Uuid,
                                    ["alterId"] = vm.AlterId,
                                    ["security"] = vm.Security
                                }
                            }
                        }
                    }
                };
                break;
            case TrojanProxy tr:
                ob["protocol"] = "trojan";
                ob["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["address"] = config.Server,
                            ["port"] = config.Port,
                            ["password"] = tr.Password
                        }
                    }
                };
                break;
            case ShadowsocksProxy ss:
                ob["protocol"] = "shadowsocks";
                ob["settings"] = new JsonObject
                {
                    ["servers"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["address"] = config.Server,
                            ["port"] = config.Port,
                            ["method"] = ss.Method,
                            ["password"] = ss.Password
                        }
                    }
                };
                break;
            default:
                throw new ParseException($"Protocol '{config.Type.DisplayName()}' is not supported by Xray-core. Switch Proxy Core to Auto or sing-box.");
        }

        ob["streamSettings"] = BuildStreamSettings(config);
        return ob;
    }

    private static JsonObject BuildStreamSettings(ServerConfig config)
    {
        var s = config.Stream;
        var net = s.Transport switch
        {
            TransportType.Ws => "ws",
            TransportType.Grpc => "grpc",
            TransportType.HttpUpgrade => "httpupgrade",
            TransportType.Xhttp => "xhttp",
            TransportType.H2 => "h2",
            _ => "raw"
        };

        var ss = new JsonObject
        {
            ["network"] = net,
            ["security"] = s.Security switch
            {
                SecurityType.Tls => "tls",
                SecurityType.Reality => "reality",
                _ => "none"
            }
        };

        if (s.Security == SecurityType.Tls)
        {
            var tls = new JsonObject
            {
                ["serverName"] = string.IsNullOrWhiteSpace(s.Sni) ? config.Server : s.Sni,
                ["allowInsecure"] = s.AllowInsecure
            };
            if (!string.IsNullOrWhiteSpace(s.Fingerprint)) tls["fingerprint"] = s.Fingerprint;
            if (s.Alpn is { Count: > 0 })
            {
                var arr = new JsonArray();
                foreach (var a in s.Alpn) arr.Add(a);
                tls["alpn"] = arr;
            }
            ss["tlsSettings"] = tls;
        }
        else if (s.Security == SecurityType.Reality)
        {
            ss["realitySettings"] = new JsonObject
            {
                ["serverName"] = string.IsNullOrWhiteSpace(s.Sni) ? config.Server : s.Sni,
                ["fingerprint"] = string.IsNullOrWhiteSpace(s.Fingerprint) ? "chrome" : s.Fingerprint,
                ["publicKey"] = s.RealityPublicKey ?? "",
                ["shortId"] = s.RealityShortId ?? "",
                ["spiderX"] = s.SpiderX ?? "/"
            };
        }

        switch (s.Transport)
        {
            case TransportType.Ws:
                var ws = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(s.WsPath) ? "/" : s.WsPath };
                if (!string.IsNullOrWhiteSpace(s.WsHost)) ws["host"] = s.WsHost;
                ss["wsSettings"] = ws;
                break;
            case TransportType.HttpUpgrade:
                var hu = new JsonObject { ["path"] = string.IsNullOrWhiteSpace(s.WsPath) ? "/" : s.WsPath };
                if (!string.IsNullOrWhiteSpace(s.WsHost)) hu["host"] = s.WsHost;
                ss["httpupgradeSettings"] = hu;
                break;
            case TransportType.Xhttp:
                var xh = new JsonObject
                {
                    ["path"] = string.IsNullOrWhiteSpace(s.WsPath) ? "/" : s.WsPath,
                    ["mode"] = string.IsNullOrWhiteSpace(s.XhttpMode) ? "auto" : s.XhttpMode
                };
                if (!string.IsNullOrWhiteSpace(s.WsHost)) xh["host"] = s.WsHost;
                ss["xhttpSettings"] = xh;
                break;
            case TransportType.Grpc:
                var grpc = new JsonObject
                {
                    ["serviceName"] = s.GrpcServiceName ?? "",
                    ["multiMode"] = s.GrpcMultiMode
                };
                if (!string.IsNullOrWhiteSpace(s.GrpcAuthority)) grpc["authority"] = s.GrpcAuthority;
                ss["grpcSettings"] = grpc;
                break;
        }

        return ss;
    }
}
