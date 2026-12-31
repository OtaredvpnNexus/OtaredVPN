using System.Text.RegularExpressions;

namespace OtaredVpn.Core.Security;

/// <summary>
/// Strict secret redactor for logs, diagnostics exports, and support messages.
/// Mirrors Android SupportRedactor.kt so private keys, UUIDs, passwords,
/// tokens, raw share links, and subscription URLs never leak.
/// </summary>
public static partial class SupportRedactor
{
    public static string Mask(string input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var s = input;
        s = ShareLinkRegex().Replace(s, "$1://[REDACTED]");
        s = PemBlockRegex().Replace(s, "-----BEGIN [REDACTED]-----\n[REDACTED]\n-----END [REDACTED]-----");
        s = UuidRegex().Replace(s, "[UUID-REDACTED]");
        s = KeyValueSecretRegex().Replace(s, "$1=[REDACTED]");
        s = WgKeyLineRegex().Replace(s, "$1 = [REDACTED]");
        s = AuthHeaderRegex().Replace(s, "$1: [REDACTED]");
        return s;
    }

    [GeneratedRegex(@"\b(vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|wg|wireguard)://[^\s""'<>]+", RegexOptions.IgnoreCase)]
    private static partial Regex ShareLinkRegex();

    [GeneratedRegex(@"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----", RegexOptions.Multiline)]
    private static partial Regex PemBlockRegex();

    [GeneratedRegex(@"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", RegexOptions.IgnoreCase)]
    private static partial Regex UuidRegex();

    [GeneratedRegex(@"\b(password|passwd|secret|token|pbk|private_key|pre_shared_key|auth_str|license)\s*[:=]\s*[^\s,;""']+", RegexOptions.IgnoreCase)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(@"\b(PrivateKey|PresharedKey)\s*=\s*\S+", RegexOptions.IgnoreCase)]
    private static partial Regex WgKeyLineRegex();

    [GeneratedRegex(@"\b(Authorization|X-Api-Key)\s*:\s*[^\r\n]+", RegexOptions.IgnoreCase)]
    private static partial Regex AuthHeaderRegex();
}
