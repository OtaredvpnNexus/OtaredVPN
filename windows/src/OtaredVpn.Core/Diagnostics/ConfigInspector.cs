using System.Net;
using OtaredVpn.Core.Models;

namespace OtaredVpn.Core.Diagnostics;

public enum WarningSeverity { Info, Medium, High }

public sealed record ConfigWarning(
    WarningSeverity Severity,
    string Code,
    string MessageEn,
    string MessageFa
);

/// <summary>
/// Inspects a server config and active app settings before connecting,
/// warning on allowInsecure, unencrypted transport, suspicious DNS, or risky routes.
/// </summary>
public static class ConfigInspector
{
    private static readonly HashSet<string> TrustedDns = new(StringComparer.OrdinalIgnoreCase)
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "223.5.5.5", "223.6.6.6",
        "94.140.14.14", "94.140.15.15", "76.76.2.0", "cloudflare-dns.com", "dns.google"
    };

    public static List<ConfigWarning> Inspect(ServerConfig config, AppSettings settings)
    {
        var list = new List<ConfigWarning>();

        // 1. allowInsecure
        if (config.Stream.AllowInsecure)
        {
            list.Add(new ConfigWarning(
                WarningSeverity.High,
                "ALLOW_INSECURE",
                "TLS certificate verification is disabled (allowInsecure=true). Traffic may be vulnerable to interception.",
                "بررسی گواهی TLS غیرفعال است (allowInsecure). احتمال شنود میانی وجود دارد."));
        }

        // 2. Unencrypted VLESS / Trojan / HTTP
        if (config.Type is ConfigType.Vless or ConfigType.Trojan or ConfigType.Http &&
            config.Stream.Security == SecurityType.None)
        {
            list.Add(new ConfigWarning(
                WarningSeverity.High,
                "NO_ENCRYPTION",
                $"{config.Type.DisplayName()} is configured without TLS/REALITY encryption (plaintext).",
                $"کانفیگ {config.Type.DisplayName()} بدون رمزنگاری TLS/REALITY است (متن ساده)."));
        }

        // 3. Suspicious / unknown remote DNS
        var remoteDns = (settings.RemoteDns ?? "").Trim();
        if (string.IsNullOrWhiteSpace(remoteDns))
        {
            list.Add(new ConfigWarning(
                WarningSeverity.Medium,
                "EMPTY_DNS",
                "Remote DNS is empty; DNS queries may leak to your ISP.",
                "آدرس DNS ریموت خالی است؛ احتمال نشت DNS به اپراتور وجود دارد."));
        }
        else if (!TrustedDns.Contains(remoteDns) && !remoteDns.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (IPAddress.TryParse(remoteDns, out var ip) && IsPrivateIp(ip))
            {
                list.Add(new ConfigWarning(
                    WarningSeverity.High,
                    "SUSPICIOUS_DNS",
                    $"Remote DNS ({remoteDns}) points to a local/private IP, which can cause DNS leaks.",
                    $"آدرس DNS ریموت ({remoteDns}) یک IP محلی است و ممکن است باعث نشت DNS شود."));
            }
            else
            {
                list.Add(new ConfigWarning(
                    WarningSeverity.Info,
                    "CUSTOM_DNS",
                    $"Non-standard Remote DNS configured: {remoteDns}.",
                    $"از DNS غیرمعمول استفاده شده است: {remoteDns}."));
            }
        }

        // 4. Suspicious custom route (e.g. 0.0.0.0/0 direct)
        if (settings.CustomRoutes.Any(r =>
                r.Action.Equals("direct", StringComparison.OrdinalIgnoreCase) &&
                r.Pattern.Trim() is "0.0.0.0/0" or "::/0" or "*"))
        {
            list.Add(new ConfigWarning(
                WarningSeverity.High,
                "SUSPICIOUS_ROUTE",
                "A custom routing rule sends ALL traffic (0.0.0.0/0) directly, bypassing the VPN.",
                "یک قانون مسیریابی کل ترافیک (0.0.0.0/0) را مستقیم می‌کند و VPN را دور می‌زند."));
        }

        return list;
    }

    private static bool IsPrivateIp(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length != 4) return false;
        return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || b[0] == 127;
    }
}
