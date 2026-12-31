using OtaredVpn.Core.Models;

namespace OtaredVpn.Core.Parsers;

public sealed record ParsedOpenVpn(
    string Name,
    string ConfigText,
    string Host,
    int Port,
    string Proto,
    bool NeedsUserPass,
    List<string> ExternalRefs
);

public static class OpenVpnConfParser
{
    private static readonly string[] FileDirectives = { "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "extra-certs" };

    public static bool LooksLikeOvpn(string text)
    {
        var hasClientOrRemote = text.Contains("remote ", StringComparison.OrdinalIgnoreCase) &&
                                (text.Contains("client", StringComparison.OrdinalIgnoreCase) ||
                                 text.Contains("<ca>", StringComparison.OrdinalIgnoreCase) ||
                                 text.Contains("dev tun", StringComparison.OrdinalIgnoreCase));
        return hasClientOrRemote;
    }

    public static ParsedOpenVpn Parse(string configText, string? name = null)
    {
        if (!LooksLikeOvpn(configText))
            throw new ParseException("Invalid OpenVPN profile: missing remote/client/dev tun directives");

        string host = "";
        int port = 1194;
        string proto = "udp";
        bool needsUserPass = false;
        var externalRefs = new List<string>();
        bool insideInlineBlock = false;

        foreach (var rawLine in configText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
            if (line.StartsWith("</")) { insideInlineBlock = false; continue; }
            if (line.StartsWith('<') && line.EndsWith('>')) { insideInlineBlock = true; continue; }
            if (insideInlineBlock) continue;

            var tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) continue;
            var directive = tokens[0].ToLowerInvariant();

            switch (directive)
            {
                case "remote" when tokens.Length >= 2 && string.IsNullOrEmpty(host):
                    host = tokens[1];
                    if (tokens.Length >= 3 && int.TryParse(tokens[2], out var p)) port = p;
                    if (tokens.Length >= 4) proto = tokens[3].ToLowerInvariant();
                    break;
                case "proto" when tokens.Length >= 2:
                    proto = tokens[1].ToLowerInvariant();
                    break;
                case "port" when tokens.Length >= 2 && int.TryParse(tokens[1], out var p2):
                    port = p2;
                    break;
                case "auth-user-pass":
                    needsUserPass = true;
                    break;
                default:
                    if (FileDirectives.Contains(directive) && tokens.Length >= 2 && !tokens[1].Equals("[inline]", StringComparison.OrdinalIgnoreCase))
                    {
                        externalRefs.Add($"{directive} {tokens[1]}");
                    }
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(host))
            throw new ParseException("OpenVPN profile missing 'remote' host");

        return new ParsedOpenVpn(
            Name: string.IsNullOrWhiteSpace(name) ? $"{host}:{port}" : name.Trim(),
            ConfigText: configText,
            Host: host,
            Port: port,
            Proto: proto,
            NeedsUserPass: needsUserPass,
            ExternalRefs: externalRefs
        );
    }
}
