using System.Text.Json;
using OtaredVpn.Core.Models;
using YamlDotNet.RepresentationModel;

namespace OtaredVpn.Core.Parsers;

public static class JsonAndClashParsers
{
    public static List<ServerConfig> ParseJson(string jsonText)
    {
        var results = new List<ServerConfig>();
        using var doc = JsonDocument.Parse(jsonText);
        if (!doc.RootElement.TryGetProperty("outbounds", out var outbounds) || outbounds.ValueKind != JsonValueKind.Array)
            throw new ParseException("JSON config has no 'outbounds' array");

        foreach (var ob in outbounds.EnumerateArray())
        {
            var proto = (GetStr(ob, "protocol") ?? GetStr(ob, "type") ?? "").ToLowerInvariant();
            if (proto is "" or "direct" or "block" or "freedom" or "blackhole" or "dns" or "selector" or "urltest")
                continue;

            var tag = GetStr(ob, "tag") ?? proto.ToUpperInvariant();
            // sing-box style outbound
            if (ob.TryGetProperty("server", out var serverEl) && serverEl.ValueKind == JsonValueKind.String)
            {
                var server = serverEl.GetString() ?? "";
                var port = GetInt(ob, "server_port", 443);
                var cfg = ParseSingBoxOutbound(proto, tag, server, port, ob);
                if (cfg != null) results.Add(cfg);
            }
            // Xray style outbound (settings.vnext / settings.servers)
            else if (ob.TryGetProperty("settings", out var settings))
            {
                var cfg = ParseXrayOutbound(proto, tag, settings, ob);
                if (cfg != null) results.Add(cfg);
            }
        }
        return results;
    }

    private static ServerConfig? ParseSingBoxOutbound(string proto, string tag, string server, int port, JsonElement ob)
    {
        var stream = new StreamSettings();
        if (ob.TryGetProperty("tls", out var tls) && tls.ValueKind == JsonValueKind.Object && GetBool(tls, "enabled"))
        {
            stream.Security = tls.TryGetProperty("reality", out var real) && GetBool(real, "enabled")
                ? SecurityType.Reality
                : SecurityType.Tls;
            stream.Sni = GetStr(tls, "server_name");
            stream.AllowInsecure = GetBool(tls, "insecure");
            if (tls.TryGetProperty("utls", out var utls)) stream.Fingerprint = GetStr(utls, "fingerprint");
            if (stream.Security == SecurityType.Reality && tls.TryGetProperty("reality", out var r))
            {
                stream.RealityPublicKey = GetStr(r, "public_key");
                stream.RealityShortId = GetStr(r, "short_id");
            }
        }
        if (ob.TryGetProperty("transport", out var tr) && tr.ValueKind == JsonValueKind.Object)
        {
            stream.Transport = TransportExtensions.Parse(GetStr(tr, "type"));
            stream.WsPath = GetStr(tr, "path");
            stream.GrpcServiceName = GetStr(tr, "service_name");
        }

        return proto switch
        {
            "vless" => new ServerConfig
            {
                Type = ConfigType.Vless, Server = server, Port = port, Tag = tag, Stream = stream,
                Proxy = new VlessProxy { Uuid = GetStr(ob, "uuid") ?? "", Flow = GetStr(ob, "flow") }
            },
            "vmess" => new ServerConfig
            {
                Type = ConfigType.Vmess, Server = server, Port = port, Tag = tag, Stream = stream,
                Proxy = new VmessProxy { Uuid = GetStr(ob, "uuid") ?? "", Security = GetStr(ob, "security") ?? "auto" }
            },
            "trojan" => new ServerConfig
            {
                Type = ConfigType.Trojan, Server = server, Port = port, Tag = tag, Stream = stream,
                Proxy = new TrojanProxy { Password = GetStr(ob, "password") ?? "" }
            },
            "shadowsocks" => new ServerConfig
            {
                Type = ConfigType.Shadowsocks, Server = server, Port = port, Tag = tag, Stream = stream,
                Proxy = new ShadowsocksProxy { Method = GetStr(ob, "method") ?? "", Password = GetStr(ob, "password") ?? "" }
            },
            "hysteria2" => new ServerConfig
            {
                Type = ConfigType.Hysteria2, Server = server, Port = port, Tag = tag, Stream = stream,
                Proxy = new Hysteria2Proxy { Password = GetStr(ob, "password") ?? "" }
            },
            _ => null
        };
    }

    private static ServerConfig? ParseXrayOutbound(string proto, string tag, JsonElement settings, JsonElement ob)
    {
        var stream = new StreamSettings();
        if (ob.TryGetProperty("streamSettings", out var ss) && ss.ValueKind == JsonValueKind.Object)
        {
            stream.Transport = TransportExtensions.Parse(GetStr(ss, "network"));
            if (stream.Transport == TransportType.Xhttp) stream.UnsupportedTransport = "xhttp";
            var sec = (GetStr(ss, "security") ?? "").ToLowerInvariant();
            stream.Security = sec switch { "tls" => SecurityType.Tls, "reality" => SecurityType.Reality, _ => SecurityType.None };
            if (ss.TryGetProperty("tlsSettings", out var tls))
            {
                stream.Sni = GetStr(tls, "serverName");
                stream.AllowInsecure = GetBool(tls, "allowInsecure");
                stream.Fingerprint = GetStr(tls, "fingerprint");
            }
            if (ss.TryGetProperty("realitySettings", out var r))
            {
                stream.Sni = GetStr(r, "serverName");
                stream.Fingerprint = GetStr(r, "fingerprint");
                stream.RealityPublicKey = GetStr(r, "publicKey");
                stream.RealityShortId = GetStr(r, "shortId");
                stream.SpiderX = GetStr(r, "spiderX");
            }
            if (ss.TryGetProperty("wsSettings", out var ws)) stream.WsPath = GetStr(ws, "path");
            if (ss.TryGetProperty("xhttpSettings", out var xh))
            {
                stream.WsPath = GetStr(xh, "path");
                stream.WsHost = GetStr(xh, "host");
                stream.XhttpMode = GetStr(xh, "mode") ?? "auto";
            }
            if (ss.TryGetProperty("grpcSettings", out var grpc)) stream.GrpcServiceName = GetStr(grpc, "serviceName");
        }

        if (proto is "vless" or "vmess" && settings.TryGetProperty("vnext", out var vnext) && vnext.GetArrayLength() > 0)
        {
            var node = vnext[0];
            var server = GetStr(node, "address") ?? "";
            var port = GetInt(node, "port", 443);
            var user = node.GetProperty("users")[0];
            var uuid = GetStr(user, "id") ?? "";
            if (proto == "vless")
            {
                return new ServerConfig
                {
                    Type = ConfigType.Vless, Server = server, Port = port, Tag = tag, Stream = stream,
                    Proxy = new VlessProxy { Uuid = uuid, Flow = GetStr(user, "flow"), Encryption = GetStr(user, "encryption") ?? "none" }
                };
            }
            return new ServerConfig
            {
                Type = ConfigType.Vmess, Server = server, Port = port, Tag = tag, Stream = stream,
                Proxy = new VmessProxy { Uuid = uuid, Security = GetStr(user, "security") ?? "auto" }
            };
        }

        if (proto is "trojan" or "shadowsocks" && settings.TryGetProperty("servers", out var servers) && servers.GetArrayLength() > 0)
        {
            var node = servers[0];
            var server = GetStr(node, "address") ?? "";
            var port = GetInt(node, "port", 443);
            if (proto == "trojan")
            {
                return new ServerConfig
                {
                    Type = ConfigType.Trojan, Server = server, Port = port, Tag = tag, Stream = stream,
                    Proxy = new TrojanProxy { Password = GetStr(node, "password") ?? "" }
                };
            }
            return new ServerConfig
            {
                Type = ConfigType.Shadowsocks, Server = server, Port = port, Tag = tag, Stream = stream,
                Proxy = new ShadowsocksProxy { Method = GetStr(node, "method") ?? "", Password = GetStr(node, "password") ?? "" }
            };
        }

        return null;
    }

    public static (List<ServerConfig> Configs, List<string> Skipped) ParseClashYaml(string yamlText)
    {
        var configs = new List<ServerConfig>();
        var skipped = new List<string>();
        var yaml = new YamlStream();
        yaml.Load(new StringReader(yamlText));
        if (yaml.Documents.Count == 0 || yaml.Documents[0].RootNode is not YamlMappingNode root)
            throw new ParseException("Invalid Clash YAML document");

        if (!root.Children.TryGetValue(new YamlScalarNode("proxies"), out var proxiesNode) || proxiesNode is not YamlSequenceNode seq)
            throw new ParseException("Clash YAML missing 'proxies' list");

        foreach (var item in seq.Children)
        {
            if (item is not YamlMappingNode m) continue;
            var type = (GetYaml(m, "type") ?? "").ToLowerInvariant();
            var name = GetYaml(m, "name") ?? "Clash Proxy";
            var server = GetYaml(m, "server") ?? "";
            var port = int.TryParse(GetYaml(m, "port"), out var p) ? p : 443;
            if (string.IsNullOrWhiteSpace(server)) { skipped.Add($"{name}: missing server"); continue; }

            var tls = (GetYaml(m, "tls") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase);
            var stream = new StreamSettings
            {
                Transport = TransportExtensions.Parse(GetYaml(m, "network")),
                Security = tls ? SecurityType.Tls : SecurityType.None,
                Sni = GetYaml(m, "servername") ?? GetYaml(m, "sni"),
                AllowInsecure = (GetYaml(m, "skip-cert-verify") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase)
            };

            switch (type)
            {
                case "vless":
                    configs.Add(new ServerConfig { Type = ConfigType.Vless, Server = server, Port = port, Tag = name, Stream = stream, Proxy = new VlessProxy { Uuid = GetYaml(m, "uuid") ?? "", Flow = GetYaml(m, "flow") } });
                    break;
                case "vmess":
                    configs.Add(new ServerConfig { Type = ConfigType.Vmess, Server = server, Port = port, Tag = name, Stream = stream, Proxy = new VmessProxy { Uuid = GetYaml(m, "uuid") ?? "", Security = GetYaml(m, "cipher") ?? "auto" } });
                    break;
                case "trojan":
                    stream.Security = SecurityType.Tls;
                    configs.Add(new ServerConfig { Type = ConfigType.Trojan, Server = server, Port = port, Tag = name, Stream = stream, Proxy = new TrojanProxy { Password = GetYaml(m, "password") ?? "" } });
                    break;
                case "ss":
                    configs.Add(new ServerConfig { Type = ConfigType.Shadowsocks, Server = server, Port = port, Tag = name, Stream = stream, Proxy = new ShadowsocksProxy { Method = GetYaml(m, "cipher") ?? "", Password = GetYaml(m, "password") ?? "" } });
                    break;
                case "hysteria2":
                    stream.Security = SecurityType.Tls;
                    configs.Add(new ServerConfig { Type = ConfigType.Hysteria2, Server = server, Port = port, Tag = name, Stream = stream, Proxy = new Hysteria2Proxy { Password = GetYaml(m, "password") ?? "" } });
                    break;
                default:
                    skipped.Add($"{name}: unsupported type '{type}'");
                    break;
            }
        }
        return (configs, skipped);
    }

    private static string? GetStr(JsonElement el, string key) =>
        el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    private static int GetInt(JsonElement el, string key, int def) =>
        el.TryGetProperty(key, out var v) && v.TryGetInt32(out var i) ? i : def;
    private static bool GetBool(JsonElement el, string key) =>
        el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.True;
    private static string? GetYaml(YamlMappingNode m, string key) =>
        m.Children.TryGetValue(new YamlScalarNode(key), out var v) && v is YamlScalarNode sc ? sc.Value : null;
}
