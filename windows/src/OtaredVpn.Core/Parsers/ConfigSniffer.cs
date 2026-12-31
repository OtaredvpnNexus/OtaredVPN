using System.Text;

namespace OtaredVpn.Core.Parsers;

public enum SniffKind
{
    ShareLink,
    LinkList,
    JsonConfig,
    ClashYaml,
    WireGuardConf,
    OpenVpnConf,
    Unknown
}

public sealed record SniffResult(SniffKind Kind, string Protocol, string Text);

public static class ConfigSniffer
{
    private static readonly string[] LinkSchemes =
    {
        "vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://",
        "tuic://", "anytls://", "socks://", "socks5://", "socks4://", "http://",
        "https://", "wg://", "wireguard://"
    };

    public static SniffResult Sniff(string rawInput)
    {
        var text = (rawInput ?? "").Trim();
        if (text.Length == 0) return new SniffResult(SniffKind.Unknown, "unknown", text);

        // 1. JSON (Xray or sing-box)
        if ((text.StartsWith('{') && text.EndsWith('}')) || (text.StartsWith('[') && text.EndsWith(']')))
        {
            if (text.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("\"protocol\"", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("\"server\"", StringComparison.OrdinalIgnoreCase))
            {
                return new SniffResult(SniffKind.JsonConfig, "json", text);
            }
        }

        // 2. WireGuard wg-quick .conf
        if (WireGuardConfParser.LooksLikeConf(text))
            return new SniffResult(SniffKind.WireGuardConf, "wireguard", text);

        // 3. OpenVPN .ovpn
        if (OpenVpnConfParser.LooksLikeOvpn(text))
            return new SniffResult(SniffKind.OpenVpnConf, "openvpn", text);

        // 4. Clash / Clash Meta YAML
        if (LooksLikeClashYaml(text))
            return new SniffResult(SniffKind.ClashYaml, "clash", text);

        // 5. Direct share link or multi-line link list
        var linkLines = ExtractLinkLines(text);
        if (linkLines.Count == 1)
        {
            var scheme = linkLines[0][..linkLines[0].IndexOf("://", StringComparison.Ordinal)].ToLowerInvariant();
            return new SniffResult(SniffKind.ShareLink, scheme, linkLines[0]);
        }
        if (linkLines.Count > 1)
        {
            return new SniffResult(SniffKind.LinkList, "list", string.Join('\n', linkLines));
        }

        // 6. Base64-encoded subscription list
        if (TryDecodeBase64(text, out var decoded))
        {
            var decodedLinks = ExtractLinkLines(decoded);
            if (decodedLinks.Count == 1)
            {
                var scheme = decodedLinks[0][..decodedLinks[0].IndexOf("://", StringComparison.Ordinal)].ToLowerInvariant();
                return new SniffResult(SniffKind.ShareLink, scheme, decodedLinks[0]);
            }
            if (decodedLinks.Count > 1)
            {
                return new SniffResult(SniffKind.LinkList, "list", string.Join('\n', decodedLinks));
            }
        }

        return new SniffResult(SniffKind.Unknown, "unknown", text);
    }

    public static List<string> ExtractLinkLines(string text)
    {
        var results = new List<string>();
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (LinkSchemes.Any(s => line.StartsWith(s, StringComparison.OrdinalIgnoreCase)) &&
                !line.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !line.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                results.Add(line);
            }
        }
        return results;
    }

    private static bool LooksLikeClashYaml(string text)
    {
        return text.Contains("proxies:", StringComparison.OrdinalIgnoreCase) &&
               (text.Contains("server:", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("type:", StringComparison.OrdinalIgnoreCase));
    }

    public static bool TryDecodeBase64(string input, out string decoded)
    {
        decoded = "";
        var clean = input.Replace("\r", "").Replace("\n", "").Trim();
        if (clean.Length < 12) return false;
        clean = clean.Replace('-', '+').Replace('_', '/');
        var mod = clean.Length % 4;
        if (mod != 0) clean += new string('=', 4 - mod);
        try
        {
            var bytes = Convert.FromBase64String(clean);
            decoded = Encoding.UTF8.GetString(bytes);
            return decoded.Contains("://", StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }
}
