using OtaredVpn.Core.Models;

namespace OtaredVpn.Core.Parsers;

public static class WireGuardConfParser
{
    private static readonly string[] AmneziaKeys = { "jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4" };

    public static bool LooksLikeConf(string text) =>
        text.Contains("[Interface]", StringComparison.OrdinalIgnoreCase) &&
        text.Contains("[Peer]", StringComparison.OrdinalIgnoreCase);

    public static ServerConfig Parse(string confText, string? name = null)
    {
        if (!LooksLikeConf(confText))
            throw new ParseException("Invalid WireGuard config: missing [Interface] or [Peer]");

        var wg = new WireGuardProxy();
        var section = "";
        foreach (var rawLine in confText.Split('\n'))
        {
            var line = rawLine.Split('#', 2)[0].Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim().ToLowerInvariant();
                continue;
            }
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var key = line[..eq].Trim().ToLowerInvariant();
            var val = line[(eq + 1)..].Trim();

            if (section == "interface")
            {
                if (AmneziaKeys.Contains(key)) wg.HasAmnezia = true;
                switch (key)
                {
                    case "privatekey": wg.PrivateKey = val; break;
                    case "address":
                        wg.Addresses.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                        break;
                    case "dns":
                        wg.DnsServers.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                        break;
                    case "mtu":
                        if (int.TryParse(val, out var mtu)) wg.Mtu = mtu;
                        break;
                    case "listenport":
                        if (int.TryParse(val, out var lp)) wg.LocalPort = lp;
                        break;
                }
            }
            else if (section == "peer")
            {
                switch (key)
                {
                    case "publickey": wg.PeerPublicKey = val; break;
                    case "presharedkey": wg.PreSharedKey = val; break;
                    case "endpoint": wg.PeerEndpoint = val; break;
                    case "allowedips":
                        wg.AllowedIps.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                        break;
                    case "persistentkeepalive":
                        if (int.TryParse(val, out var ka)) wg.PersistentKeepalive = ka;
                        break;
                }
            }
        }

        if (wg.HasAmnezia)
            throw new ParseException("AmneziaWG obfuscation parameters (Jc/Jmin/Jmax/S1/S2/H1-H4) are not supported by standard WireGuard/sing-box. Refusing to silently degrade.");

        if (string.IsNullOrWhiteSpace(wg.PrivateKey)) throw new ParseException("WireGuard config missing PrivateKey");
        if (string.IsNullOrWhiteSpace(wg.PeerPublicKey)) throw new ParseException("WireGuard config missing Peer PublicKey");
        if (string.IsNullOrWhiteSpace(wg.PeerEndpoint)) throw new ParseException("WireGuard config missing Peer Endpoint");
        if (wg.Addresses.Count == 0) throw new ParseException("WireGuard config missing Interface Address");

        var (host, port) = SplitEndpoint(wg.PeerEndpoint);
        return new ServerConfig
        {
            Type = ConfigType.WireGuard,
            Server = host,
            Port = port,
            Tag = string.IsNullOrWhiteSpace(name) ? $"WG-{host}" : name.Trim(),
            Proxy = wg
        };
    }

    private static (string Host, int Port) SplitEndpoint(string endpoint)
    {
        if (endpoint.StartsWith('['))
        {
            var end = endpoint.IndexOf(']');
            if (end < 0) throw new ParseException("Invalid IPv6 endpoint");
            var host = endpoint[1..end];
            var p = int.Parse(endpoint[(end + 2)..]);
            return (host, p);
        }
        var idx = endpoint.LastIndexOf(':');
        if (idx <= 0 || !int.TryParse(endpoint[(idx + 1)..], out var port))
            throw new ParseException("Invalid WireGuard Endpoint host:port");
        return (endpoint[..idx], port);
    }
}
