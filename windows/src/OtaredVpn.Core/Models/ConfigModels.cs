using System.Text;
using System.Text.Json.Serialization;

namespace OtaredVpn.Core.Models;

public enum ConfigType
{
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Socks,
    Http,
    Hysteria2,
    Tuic,
    AnyTls,
    Hysteria1,
    WireGuard,
    Snell,
    Ssh,
    Naive,
    Tor
}

public static class ConfigTypeExtensions
{
    public static string Scheme(this ConfigType type) => type switch
    {
        ConfigType.Vless => "vless",
        ConfigType.Vmess => "vmess",
        ConfigType.Trojan => "trojan",
        ConfigType.Shadowsocks => "ss",
        ConfigType.Socks => "socks",
        ConfigType.Http => "http",
        ConfigType.Hysteria2 => "hysteria2",
        ConfigType.Tuic => "tuic",
        ConfigType.AnyTls => "anytls",
        ConfigType.Hysteria1 => "hysteria",
        ConfigType.WireGuard => "wireguard",
        ConfigType.Snell => "snell",
        ConfigType.Ssh => "ssh",
        ConfigType.Naive => "naive",
        ConfigType.Tor => "tor",
        _ => "unknown"
    };

    public static string DisplayName(this ConfigType type) => type switch
    {
        ConfigType.Vless => "VLESS",
        ConfigType.Vmess => "VMess",
        ConfigType.Trojan => "Trojan",
        ConfigType.Shadowsocks => "Shadowsocks",
        ConfigType.Socks => "SOCKS5",
        ConfigType.Http => "HTTP",
        ConfigType.Hysteria2 => "Hysteria2",
        ConfigType.Tuic => "TUIC",
        ConfigType.AnyTls => "AnyTLS",
        ConfigType.Hysteria1 => "Hysteria",
        ConfigType.WireGuard => "WireGuard",
        ConfigType.Snell => "Snell",
        ConfigType.Ssh => "SSH",
        ConfigType.Naive => "Naive",
        ConfigType.Tor => "Tor",
        _ => type.ToString()
    };
}

public enum TransportType
{
    Tcp,
    Ws,
    Grpc,
    HttpUpgrade,
    H2,
    Xhttp
}

public static class TransportExtensions
{
    public static TransportType Parse(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "ws" or "websocket" => TransportType.Ws,
        "grpc" or "gun" or "gunmux" => TransportType.Grpc,
        "httpupgrade" => TransportType.HttpUpgrade,
        "h2" or "http" => TransportType.H2,
        "xhttp" or "splithttp" => TransportType.Xhttp,
        _ => TransportType.Tcp
    };

    public static string WireValue(this TransportType t) => t switch
    {
        TransportType.Tcp => "tcp",
        TransportType.Ws => "ws",
        TransportType.Grpc => "grpc",
        TransportType.HttpUpgrade => "httpupgrade",
        TransportType.H2 => "h2",
        TransportType.Xhttp => "xhttp",
        _ => "tcp"
    };
}

public enum SecurityType
{
    None,
    Tls,
    Reality
}

[JsonPolymorphic(TypeDiscriminatorPropertyName = "$type")]
[JsonDerivedType(typeof(VlessProxy), "vless")]
[JsonDerivedType(typeof(VmessProxy), "vmess")]
[JsonDerivedType(typeof(TrojanProxy), "trojan")]
[JsonDerivedType(typeof(ShadowsocksProxy), "ss")]
[JsonDerivedType(typeof(SocksProxy), "socks")]
[JsonDerivedType(typeof(HttpProxy), "http")]
[JsonDerivedType(typeof(Hysteria2Proxy), "hysteria2")]
[JsonDerivedType(typeof(TuicProxy), "tuic")]
[JsonDerivedType(typeof(AnyTlsProxy), "anytls")]
[JsonDerivedType(typeof(WireGuardProxy), "wireguard")]
public abstract class ProxyConfig
{
    public abstract string SecretForFingerprint();
}

public sealed class VlessProxy : ProxyConfig
{
    public string Uuid { get; set; } = "";
    public string? Flow { get; set; }
    public string? Encryption { get; set; }
    public override string SecretForFingerprint() => Uuid;
}

public sealed class VmessProxy : ProxyConfig
{
    public string Uuid { get; set; } = "";
    public int AlterId { get; set; }
    public string Security { get; set; } = "auto";
    public override string SecretForFingerprint() => Uuid;
}

public sealed class TrojanProxy : ProxyConfig
{
    public string Password { get; set; } = "";
    public override string SecretForFingerprint() => Password;
}

public sealed class ShadowsocksProxy : ProxyConfig
{
    public string Method { get; set; } = "";
    public string Password { get; set; } = "";
    public string? Plugin { get; set; }
    public string? PluginOpts { get; set; }
    public override string SecretForFingerprint() => Password;
}

public sealed class SocksProxy : ProxyConfig
{
    public string? Username { get; set; }
    public string? Password { get; set; }
    public string SocksVersion { get; set; } = "5";
    public override string SecretForFingerprint() => Password ?? "";
}

public sealed class HttpProxy : ProxyConfig
{
    public string? Username { get; set; }
    public string? Password { get; set; }
    public override string SecretForFingerprint() => Password ?? "";
}

public sealed class Hysteria2Proxy : ProxyConfig
{
    public string Password { get; set; } = "";
    public int? UpMbps { get; set; }
    public int? DownMbps { get; set; }
    public string? ObfsType { get; set; }
    public string? ObfsPassword { get; set; }
    public List<string>? ServerPorts { get; set; }
    public int? HopIntervalSeconds { get; set; }
    public override string SecretForFingerprint() => Password;
}

public sealed class TuicProxy : ProxyConfig
{
    public string Uuid { get; set; } = "";
    public string Password { get; set; } = "";
    public string? CongestionControl { get; set; }
    public string? UdpRelayMode { get; set; }
    public override string SecretForFingerprint() => $"{Uuid}:{Password}";
}

public sealed class AnyTlsProxy : ProxyConfig
{
    public string Password { get; set; } = "";
    public override string SecretForFingerprint() => Password;
}

public sealed class WireGuardProxy : ProxyConfig
{
    public string PrivateKey { get; set; } = "";
    public string PeerPublicKey { get; set; } = "";
    public string PeerEndpoint { get; set; } = "";
    public List<string> Addresses { get; set; } = new();
    public List<int> Reserved { get; set; } = new();
    public string? PreSharedKey { get; set; }
    public int Mtu { get; set; } = 1420;
    public int LocalPort { get; set; }
    public List<string> AllowedIps { get; set; } = new();
    public int PersistentKeepalive { get; set; }
    public List<string> DnsServers { get; set; } = new();
    public bool HasAmnezia { get; set; }
    public override string SecretForFingerprint() => PrivateKey;
}

public sealed class StreamSettings
{
    public TransportType Transport { get; set; } = TransportType.Tcp;
    public SecurityType Security { get; set; } = SecurityType.None;
    public string? Sni { get; set; }
    public string? Fingerprint { get; set; }
    public List<string>? Alpn { get; set; }
    public bool AllowInsecure { get; set; }

    public string? WsPath { get; set; }
    public string? WsHost { get; set; }
    public string? EarlyDataHeaderName { get; set; }
    public int MaxEarlyData { get; set; }

    public string? GrpcServiceName { get; set; }
    public string? GrpcAuthority { get; set; }
    public bool GrpcMultiMode { get; set; }

    public List<string>? HttpHost { get; set; }
    public string? HttpPath { get; set; }

    public string? RealityPublicKey { get; set; }
    public string? RealityShortId { get; set; }
    public string? SpiderX { get; set; }

    public string? XhttpMode { get; set; }
    public string? UnsupportedTransport { get; set; }

    public bool MuxEnabled { get; set; }
    public string MuxProtocol { get; set; } = "h2mux";
    public int MuxMaxStreams { get; set; } = 8;
}

public sealed class ServerConfig
{
    public ConfigType Type { get; set; }
    public string Server { get; set; } = "";
    public int Port { get; set; }
    public ProxyConfig Proxy { get; set; } = new VlessProxy();
    public StreamSettings Stream { get; set; } = new();
    public string Tag { get; set; } = "proxy";

    public string Fingerprint()
    {
        var sb = new StringBuilder();
        sb.Append(Type.Scheme()).Append('|')
          .Append(Server.ToLowerInvariant()).Append('|')
          .Append(Port).Append('|')
          .Append(Proxy.SecretForFingerprint()).Append('|')
          .Append(Stream.Transport.WireValue()).Append('|')
          .Append(Stream.Sni ?? "");
        return sb.ToString();
    }
}

public sealed class ParseException : Exception
{
    public ParseException(string message) : base(message) { }
    public ParseException(string message, Exception inner) : base(message, inner) { }
}
