using System.Net;
using System.Text;
using System.Text.Json;
using System.Web;
using OtaredVpn.Core.Models;

namespace OtaredVpn.Core.Parsers;

public sealed record ParsedLinkBatch(List<ServerConfig> Configs, List<string> Errors);

public static class LinkParser
{
    public static ParsedLinkBatch ParseMany(string text)
    {
        var configs = new List<ServerConfig>();
        var errors = new List<string>();
        var body = text.Trim();

        if (ConfigSniffer.ExtractLinkLines(body).Count == 0 && ConfigSniffer.TryDecodeBase64(body, out var decoded))
            body = decoded;

        foreach (var rawLine in body.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            try
            {
                configs.Add(ParseSingle(line));
            }
            catch (Exception ex)
            {
                errors.Add(ex.Message);
            }
        }
        return new ParsedLinkBatch(configs, errors);
    }

    public static ServerConfig ParseSingle(string rawLink)
    {
        var link = (rawLink ?? "").Trim();
        var sep = link.IndexOf("://", StringComparison.Ordinal);
        if (sep <= 0) throw new ParseException("Invalid share link: missing scheme");
        var scheme = link[..sep].ToLowerInvariant();
        return scheme switch
        {
            "vless" => ParseVless(link),
            "vmess" => ParseVmess(link),
            "trojan" => ParseTrojan(link),
            "ss" => ParseShadowsocks(link),
            "hy2" or "hysteria2" => ParseHysteria2(link),
            "tuic" => ParseTuic(link),
            "anytls" => ParseAnyTls(link),
            "socks" or "socks5" or "socks4" => ParseSocks(link, scheme),
            "http" or "https" => ParseHttp(link, scheme),
            "wg" or "wireguard" => ParseWireGuardUri(link),
            _ => throw new ParseException($"Unsupported link scheme: {scheme}")
        };
    }

    private static ServerConfig ParseVless(string link)
    {
        var uri = ParseStandardUri(link);
        var uuid = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(uuid)) throw new ParseException("VLESS link missing UUID");
        var q = ParseQuery(uri.Query);
        var stream = ParseStreamSettings(q, defaultSecurity: SecurityType.None);
        return new ServerConfig
        {
            Type = ConfigType.Vless,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 443,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new VlessProxy
            {
                Uuid = uuid,
                Flow = NullIfEmpty(q.GetValueOrDefault("flow")),
                Encryption = NullIfEmpty(q.GetValueOrDefault("encryption")) ?? "none"
            },
            Stream = stream
        };
    }

    private static ServerConfig ParseVmess(string link)
    {
        var rest = link["vmess://".Length..].Trim();
        // Standard Base64 JSON vmess://
        if (!rest.Contains('@'))
        {
            var jsonStr = DecodeBase64Loose(rest);
            using var doc = JsonDocument.Parse(jsonStr);
            var root = doc.RootElement;
            var host = GetJsonStr(root, "add") ?? throw new ParseException("VMess JSON missing 'add'");
            var port = GetJsonInt(root, "port", 443);
            var uuid = GetJsonStr(root, "id") ?? throw new ParseException("VMess JSON missing 'id'");
            var aid = GetJsonInt(root, "aid", 0);
            var scy = GetJsonStr(root, "scy") ?? "auto";
            var net = GetJsonStr(root, "net") ?? "tcp";
            var tls = GetJsonStr(root, "tls") ?? "";
            var sni = GetJsonStr(root, "sni") ?? GetJsonStr(root, "host");
            var path = GetJsonStr(root, "path");
            var hostHeader = GetJsonStr(root, "host");
            var alpn = GetJsonStr(root, "alpn");
            var fp = GetJsonStr(root, "fp");
            var ps = GetJsonStr(root, "ps") ?? $"{host}:{port}";

            var transport = TransportExtensions.Parse(net);
            var stream = new StreamSettings
            {
                Transport = transport,
                Security = tls.Equals("tls", StringComparison.OrdinalIgnoreCase) ? SecurityType.Tls : SecurityType.None,
                Sni = NullIfEmpty(sni),
                Fingerprint = NullIfEmpty(fp),
                Alpn = SplitCsv(alpn),
                WsPath = transport is TransportType.Ws or TransportType.HttpUpgrade ? NullIfEmpty(path) : null,
                WsHost = transport is TransportType.Ws or TransportType.HttpUpgrade ? NullIfEmpty(hostHeader) : null,
                GrpcServiceName = transport == TransportType.Grpc ? NullIfEmpty(path) : null,
                HttpPath = transport == TransportType.H2 ? NullIfEmpty(path) : null,
                HttpHost = transport == TransportType.H2 ? SplitCsv(hostHeader) : null
            };
            return new ServerConfig
            {
                Type = ConfigType.Vmess,
                Server = host,
                Port = port,
                Tag = ps,
                Proxy = new VmessProxy { Uuid = uuid, AlterId = aid, Security = scy },
                Stream = stream
            };
        }

        // URL-style vmess://uuid@host:port?...
        var uri = ParseStandardUri(link);
        var q = ParseQuery(uri.Query);
        return new ServerConfig
        {
            Type = ConfigType.Vmess,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 443,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new VmessProxy
            {
                Uuid = Uri.UnescapeDataString(uri.UserInfo),
                AlterId = int.TryParse(q.GetValueOrDefault("alterId"), out var a) ? a : 0,
                Security = q.GetValueOrDefault("security") ?? "auto"
            },
            Stream = ParseStreamSettings(q, defaultSecurity: SecurityType.None)
        };
    }

    private static ServerConfig ParseTrojan(string link)
    {
        var uri = ParseStandardUri(link);
        var password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(password)) throw new ParseException("Trojan link missing password");
        var q = ParseQuery(uri.Query);
        var stream = ParseStreamSettings(q, defaultSecurity: SecurityType.Tls);
        if (stream.Security == SecurityType.Tls && string.IsNullOrWhiteSpace(stream.Sni))
            stream.Sni = StripBrackets(uri.Host);
        return new ServerConfig
        {
            Type = ConfigType.Trojan,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 443,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new TrojanProxy { Password = password },
            Stream = stream
        };
    }

    private static ServerConfig ParseShadowsocks(string link)
    {
        var raw = link["ss://".Length..];
        string tag = "";
        var hashIdx = raw.IndexOf('#');
        if (hashIdx >= 0)
        {
            tag = Uri.UnescapeDataString(raw[(hashIdx + 1)..]);
            raw = raw[..hashIdx];
        }

        string queryStr = "";
        var qIdx = raw.IndexOf('?');
        if (qIdx >= 0)
        {
            queryStr = raw[(qIdx + 1)..];
            raw = raw[..qIdx];
        }

        string method, password, host;
        int port;

        var atIdx = raw.LastIndexOf('@');
        if (atIdx >= 0)
        {
            // SIP002: ss://base64(method:password)@host:port or ss://method:password@host:port
            var userPart = raw[..atIdx];
            var hostPort = raw[(atIdx + 1)..];
            var decodedUser = userPart.Contains(':') ? Uri.UnescapeDataString(userPart) : DecodeBase64Loose(userPart);
            var colon = decodedUser.IndexOf(':');
            if (colon <= 0) throw new ParseException("Invalid Shadowsocks credentials");
            method = decodedUser[..colon];
            password = decodedUser[(colon + 1)..];
            (host, port) = SplitHostPort(hostPort);
        }
        else
        {
            // Legacy Base64: ss://base64(method:password@host:port)
            var decoded = DecodeBase64Loose(raw);
            var lastAt = decoded.LastIndexOf('@');
            if (lastAt <= 0) throw new ParseException("Invalid legacy Shadowsocks link");
            var creds = decoded[..lastAt];
            var colon = creds.IndexOf(':');
            if (colon <= 0) throw new ParseException("Invalid legacy Shadowsocks credentials");
            method = creds[..colon];
            password = creds[(colon + 1)..];
            (host, port) = SplitHostPort(decoded[(lastAt + 1)..]);
        }

        var q = ParseQuery(queryStr);
        string? plugin = null;
        string? pluginOpts = null;
        if (q.TryGetValue("plugin", out var rawPlugin) && !string.IsNullOrWhiteSpace(rawPlugin))
        {
            var semi = rawPlugin.IndexOf(';');
            if (semi > 0)
            {
                plugin = rawPlugin[..semi];
                pluginOpts = rawPlugin[(semi + 1)..];
            }
            else
            {
                plugin = rawPlugin;
            }
        }

        return new ServerConfig
        {
            Type = ConfigType.Shadowsocks,
            Server = host,
            Port = port,
            Tag = string.IsNullOrWhiteSpace(tag) ? $"{host}:{port}" : tag,
            Proxy = new ShadowsocksProxy
            {
                Method = method,
                Password = password,
                Plugin = plugin,
                PluginOpts = pluginOpts
            }
        };
    }

    private static ServerConfig ParseHysteria2(string link)
    {
        var normalized = link.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase)
            ? "hysteria2://" + link["hy2://".Length..]
            : link;
        var uri = ParseStandardUri(normalized);
        var q = ParseQuery(uri.Query);
        var ports = NullIfEmpty(q.GetValueOrDefault("mport"))?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        return new ServerConfig
        {
            Type = ConfigType.Hysteria2,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 443,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new Hysteria2Proxy
            {
                Password = Uri.UnescapeDataString(uri.UserInfo),
                ObfsType = NullIfEmpty(q.GetValueOrDefault("obfs")),
                ObfsPassword = NullIfEmpty(q.GetValueOrDefault("obfs-password")),
                ServerPorts = ports
            },
            Stream = new StreamSettings
            {
                Security = SecurityType.Tls,
                Sni = NullIfEmpty(q.GetValueOrDefault("sni")) ?? StripBrackets(uri.Host),
                AllowInsecure = IsTruthy(q.GetValueOrDefault("insecure")) || IsTruthy(q.GetValueOrDefault("allowInsecure")),
                Alpn = SplitCsv(q.GetValueOrDefault("alpn"))
            }
        };
    }

    private static ServerConfig ParseTuic(string link)
    {
        var uri = ParseStandardUri(link);
        var parts = uri.UserInfo.Split(':', 2);
        if (parts.Length < 2) throw new ParseException("TUIC link missing uuid:password");
        var q = ParseQuery(uri.Query);
        return new ServerConfig
        {
            Type = ConfigType.Tuic,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 443,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new TuicProxy
            {
                Uuid = Uri.UnescapeDataString(parts[0]),
                Password = Uri.UnescapeDataString(parts[1]),
                CongestionControl = NullIfEmpty(q.GetValueOrDefault("congestion_control")) ?? "bbr",
                UdpRelayMode = NullIfEmpty(q.GetValueOrDefault("udp_relay_mode")) ?? "native"
            },
            Stream = new StreamSettings
            {
                Security = SecurityType.Tls,
                Sni = NullIfEmpty(q.GetValueOrDefault("sni")) ?? StripBrackets(uri.Host),
                Alpn = SplitCsv(q.GetValueOrDefault("alpn")) ?? new List<string> { "h3" },
                AllowInsecure = IsTruthy(q.GetValueOrDefault("allow_insecure")) || IsTruthy(q.GetValueOrDefault("insecure"))
            }
        };
    }

    private static ServerConfig ParseAnyTls(string link)
    {
        var uri = ParseStandardUri(link);
        var q = ParseQuery(uri.Query);
        return new ServerConfig
        {
            Type = ConfigType.AnyTls,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 443,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new AnyTlsProxy { Password = Uri.UnescapeDataString(uri.UserInfo) },
            Stream = ParseStreamSettings(q, defaultSecurity: SecurityType.Tls)
        };
    }

    private static ServerConfig ParseSocks(string link, string scheme)
    {
        var uri = ParseStandardUri(link);
        var parts = uri.UserInfo.Split(':', 2);
        return new ServerConfig
        {
            Type = ConfigType.Socks,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 1080,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new SocksProxy
            {
                Username = parts.Length > 0 && !string.IsNullOrEmpty(parts[0]) ? Uri.UnescapeDataString(parts[0]) : null,
                Password = parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : null,
                SocksVersion = scheme == "socks4" ? "4" : "5"
            }
        };
    }

    private static ServerConfig ParseHttp(string link, string scheme)
    {
        var uri = ParseStandardUri(link);
        var parts = uri.UserInfo.Split(':', 2);
        return new ServerConfig
        {
            Type = ConfigType.Http,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : (scheme == "https" ? 443 : 80),
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new HttpProxy
            {
                Username = parts.Length > 0 && !string.IsNullOrEmpty(parts[0]) ? Uri.UnescapeDataString(parts[0]) : null,
                Password = parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : null
            },
            Stream = new StreamSettings
            {
                Security = scheme == "https" ? SecurityType.Tls : SecurityType.None,
                Sni = scheme == "https" ? StripBrackets(uri.Host) : null
            }
        };
    }

    private static ServerConfig ParseWireGuardUri(string link)
    {
        var uri = ParseStandardUri(link);
        var q = ParseQuery(uri.Query);
        var privateKey = Uri.UnescapeDataString(uri.UserInfo);
        var pubKey = q.GetValueOrDefault("publickey") ?? q.GetValueOrDefault("peer_public_key") ?? "";
        if (string.IsNullOrWhiteSpace(privateKey) || string.IsNullOrWhiteSpace(pubKey))
            throw new ParseException("WireGuard URI missing private key or publickey");
        var addrs = SplitCsv(q.GetValueOrDefault("address")) ?? new List<string> { "10.0.0.2/32" };
        var reserved = SplitCsv(q.GetValueOrDefault("reserved"))?.Select(x => int.TryParse(x, out var v) ? v : 0).ToList() ?? new List<int>();
        var mtu = int.TryParse(q.GetValueOrDefault("mtu"), out var m) ? m : 1420;
        return new ServerConfig
        {
            Type = ConfigType.WireGuard,
            Server = StripBrackets(uri.Host),
            Port = uri.Port > 0 ? uri.Port : 51820,
            Tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}"),
            Proxy = new WireGuardProxy
            {
                PrivateKey = privateKey,
                PeerPublicKey = pubKey,
                PeerEndpoint = $"{StripBrackets(uri.Host)}:{(uri.Port > 0 ? uri.Port : 51820)}",
                Addresses = addrs,
                Reserved = reserved,
                Mtu = mtu,
                AllowedIps = new List<string> { "0.0.0.0/0", "::/0" }
            }
        };
    }

    private static StreamSettings ParseStreamSettings(Dictionary<string, string> q, SecurityType defaultSecurity)
    {
        var rawType = q.GetValueOrDefault("type") ?? q.GetValueOrDefault("net") ?? "tcp";
        var transport = TransportExtensions.Parse(rawType);
        var rawSec = (q.GetValueOrDefault("security") ?? "").ToLowerInvariant();
        var security = rawSec switch
        {
            "tls" => SecurityType.Tls,
            "reality" => SecurityType.Reality,
            "none" => SecurityType.None,
            _ => defaultSecurity
        };

        var stream = new StreamSettings
        {
            Transport = transport,
            Security = security,
            Sni = NullIfEmpty(q.GetValueOrDefault("sni")) ?? NullIfEmpty(q.GetValueOrDefault("peer")),
            Fingerprint = NullIfEmpty(q.GetValueOrDefault("fp")),
            Alpn = SplitCsv(q.GetValueOrDefault("alpn")),
            AllowInsecure = IsTruthy(q.GetValueOrDefault("allowInsecure")) || IsTruthy(q.GetValueOrDefault("insecure")),
            WsPath = transport is TransportType.Ws or TransportType.HttpUpgrade or TransportType.Xhttp ? NullIfEmpty(q.GetValueOrDefault("path")) : null,
            WsHost = transport is TransportType.Ws or TransportType.HttpUpgrade or TransportType.Xhttp ? NullIfEmpty(q.GetValueOrDefault("host")) : null,
            GrpcServiceName = transport == TransportType.Grpc ? NullIfEmpty(q.GetValueOrDefault("serviceName")) ?? NullIfEmpty(q.GetValueOrDefault("path")) : null,
            GrpcAuthority = transport == TransportType.Grpc ? NullIfEmpty(q.GetValueOrDefault("authority")) : null,
            GrpcMultiMode = (q.GetValueOrDefault("mode") ?? "").Equals("multi", StringComparison.OrdinalIgnoreCase),
            RealityPublicKey = NullIfEmpty(q.GetValueOrDefault("pbk")),
            RealityShortId = NullIfEmpty(q.GetValueOrDefault("sid")),
            SpiderX = NullIfEmpty(q.GetValueOrDefault("spx")),
            XhttpMode = transport == TransportType.Xhttp ? NullIfEmpty(q.GetValueOrDefault("mode")) ?? "auto" : null
        };

        if (transport == TransportType.Xhttp)
            stream.UnsupportedTransport = "xhttp";

        return stream;
    }

    private static Uri ParseStandardUri(string link)
    {
        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri))
            throw new ParseException("Malformed URI");
        if (string.IsNullOrWhiteSpace(uri.Host))
            throw new ParseException("URI missing host");
        return uri;
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var parsed = HttpUtility.ParseQueryString(query);
        foreach (string? key in parsed.AllKeys)
        {
            if (key != null && parsed[key] != null)
                dict[key] = parsed[key]!;
        }
        return dict;
    }

    private static (string Host, int Port) SplitHostPort(string hostPort)
    {
        hostPort = hostPort.TrimEnd('/');
        if (hostPort.StartsWith('['))
        {
            var end = hostPort.IndexOf(']');
            if (end < 0) throw new ParseException("Invalid IPv6 host");
            var host = hostPort[1..end];
            var portStr = hostPort[(end + 1)..].TrimStart(':');
            if (!int.TryParse(portStr, out var port)) throw new ParseException("Invalid port");
            return (host, port);
        }
        var idx = hostPort.LastIndexOf(':');
        if (idx <= 0 || !int.TryParse(hostPort[(idx + 1)..], out var p))
            throw new ParseException("Invalid host:port");
        return (hostPort[..idx], p);
    }

    private static string DecodeBase64Loose(string s)
    {
        var clean = s.Trim().Replace('-', '+').Replace('_', '/');
        var mod = clean.Length % 4;
        if (mod != 0) clean += new string('=', 4 - mod);
        return Encoding.UTF8.GetString(Convert.FromBase64String(clean));
    }

    private static string StripBrackets(string host) => host.Trim('[', ']');
    private static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
    private static bool IsTruthy(string? s) => s is "1" or "true" or "TRUE" or "yes";
    private static List<string>? SplitCsv(string? s) =>
        string.IsNullOrWhiteSpace(s)
            ? null
            : s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    private static string DecodeFragment(string fragment, string fallback)
    {
        var f = fragment.TrimStart('#');
        return string.IsNullOrWhiteSpace(f) ? fallback : Uri.UnescapeDataString(f);
    }
    private static string? GetJsonStr(JsonElement el, string name) =>
        el.TryGetProperty(name, out var v) ? (v.ValueKind == JsonValueKind.String ? v.GetString() : v.ToString()) : null;
    private static int GetJsonInt(JsonElement el, string name, int def) =>
        el.TryGetProperty(name, out var v) && int.TryParse(v.ToString(), out var i) ? i : def;
}
