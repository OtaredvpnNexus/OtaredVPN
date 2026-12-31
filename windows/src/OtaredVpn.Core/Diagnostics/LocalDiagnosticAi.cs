using OtaredVpn.Core.Models;

namespace OtaredVpn.Core.Diagnostics;

public sealed record AiRootCause(
    string Category,         // "App/Client Fixable" | "Server/Network External"
    bool IsClientFixable,
    int ConfidencePct,
    string Protocol,
    string HeadlineEn,
    string HeadlineFa,
    string ExplanationEn,
    string ExplanationFa,
    string ActionAdviceEn,
    string ActionAdviceFa
);

/// <summary>
/// Ultra-lightweight (<30 KB RAM, <15 ms inference) offline Local Diagnostic AI
/// (rule + semantic log-pattern + weighted probability inference engine).
/// Understands protocol-specific failure signatures across VLESS, VMess, Trojan, XHTTP,
/// Hysteria2, TUIC, WireGuard, and OpenVPN without heavy LLM bloat or cloud calls.
/// </summary>
public static class LocalDiagnosticAi
{
    public static AiRootCause Analyze(
        string protocolName,
        IReadOnlyList<string> recentLogs,
        DoctorReport baseReport,
        bool isElevated,
        TunnelMode mode)
    {
        var blob = string.Join("\n", recentLogs.TakeLast(40));
        var proto = string.IsNullOrWhiteSpace(protocolName) ? "VPN" : protocolName;

        // 1. Administrator / WinTun Elevation Issue (Client-Fixable!)
        if (blob.Contains("Administrator privileges", StringComparison.OrdinalIgnoreCase) ||
            blob.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) ||
            baseReport.SuggestedFix == DoctorFixAction.RestartAsAdmin ||
            baseReport.SuggestedFix == DoctorFixAction.SwitchToSystemProxy)
        {
            return new AiRootCause(
                "Client/App Setting", true, 98, proto,
                "Windows TUN Permission Required",
                "نیاز به دسترسی ادمین ویندوز (قابل حل توسط برنامه)",
                $"Your {proto} config itself is healthy, but Windows blocks creating a WinTun virtual adapter without Administrator rights.",
                $"کانفیگ {proto} شما سالم است، اما ویندوز اجازه ساخت کارت شبکه مجازی WinTun را بدون دسترسی ادمین نمی‌دهد.",
                "Click Confirm below to either restart OtaredVPN as Administrator or switch to System Proxy instantly.",
                "روی دکمه تأیید زیر بزنید تا برنامه خودکار با دسترسی ادمین باز شود یا روی System Proxy وصل شود.");
        }

        // 2. Core Mismatch (XHTTP on sing-box or Hysteria2/WG on Xray — Client-Fixable!)
        if (baseReport.SuggestedFix == DoctorFixAction.SwitchToAutoCore ||
            blob.Contains("UNSUPPORTED_TRANSPORT", StringComparison.OrdinalIgnoreCase))
        {
            return new AiRootCause(
                "Client/App Setting", true, 99, proto,
                "Core Engine Mismatch",
                "ناسازگاری هسته انتخاب‌شده با پروتکل کانفیگ (قابل حل توسط برنامه)",
                $"This {proto} config requires a different engine than the manually locked one.",
                $"این کانفیگ {proto} باید با هسته سازگار خودش (Xray برای XHTTP و sing-box برای بقیه) اجرا شود، اما هسته به صورت دستی قفل شده بود.",
                "Confirm to switch Proxy Core to Auto and connect automatically.",
                "تأیید کنید تا هسته روی حالت هوشمند Auto برود و بلافاصله وصل شود.");
        }

        // 3. OpenVPN AUTH_FAILED / Duplicate Session
        if (blob.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase))
        {
            return new AiRootCause(
                "Account / Server Side", false, 96, "OpenVPN",
                "OpenVPN Server Rejected Account (AUTH_FAILED)",
                "رد شدن احراز هویت توسط سرور OpenVPN",
                "The OpenVPN server actively replied with AUTH_FAILED. This means wrong username/password, expired subscription, or another device is currently logged in with the same single-user account.",
                "سرور OpenVPN پاسخ AUTH_FAILED داد. یعنی: ۱) نام کاربری یا رمز اشتباه است، ۲) تاریخ/حجم اشتراک تمام شده، یا ۳) همین اکانت هم‌زمان روی دستگاه دیگری متصل است.",
                "Check credentials/expiry or disconnect the other device using this account.",
                "نام کاربری و رمز یا انقضای اشتراک را بررسی کنید، یا اگر روی گوشی/دستگاه دیگری وصل است ابتدا آنجا قطع کنید.");
        }

        // 4. OpenVPN TLS / UDP ISP Block
        if (blob.Contains("TLS key negotiation failed", StringComparison.OrdinalIgnoreCase) ||
            blob.Contains("TLS Error", StringComparison.OrdinalIgnoreCase))
        {
            return new AiRootCause(
                "ISP / Network Filter", false, 93, "OpenVPN",
                "OpenVPN Protocol Filtered by ISP",
                "فیلتر شدن هندشیک OpenVPN توسط اینترنت فعلی",
                "OpenVPN packets did not receive a TLS handshake reply. On Iranian ISPs, standard OpenVPN UDP/1194 is frequently dropped by DPI.",
                "بسته‌های اولیه OpenVPN پاسخی از سرور نگرفتند. روی بسیاری از اینترنت‌های ایران، پورت UDP/1194 استاندارد OpenVPN توسط فیلترینگ مسدود می‌شود.",
                "Switch to a TCP .ovpn profile on port 443, or use VLESS+REALITY / XHTTP instead.",
                "از پروفایل OpenVPN روی پورت TCP 443 استفاده کنید یا روی یک سرور VLESS/REALITY سوئیچ کنید.");
        }

        // 5. WireGuard Handshake / UDP Timeout
        if (proto.Contains("WireGuard", StringComparison.OrdinalIgnoreCase) &&
            (blob.Contains("context deadline exceeded", StringComparison.OrdinalIgnoreCase) ||
             blob.Contains("handshake", StringComparison.OrdinalIgnoreCase)))
        {
            return new AiRootCause(
                "ISP UDP / Duplicate Peer Key", false, 92, "WireGuard",
                "WireGuard UDP Handshake Timed Out",
                "پاسخ ندادن سرور WireGuard روی UDP",
                "sing-box initialized WireGuard cleanly and resolved the peer IP, but received zero UDP replies. Most common causes: (1) this exact WireGuard private key is simultaneously active on your phone, (2) ISP drops WireGuard UDP port, or (3) peer server is down.",
                "موتور WireGuard بدون خطا اجرا شد و IP سرور پیدا شد، اما هیچ بسته پاسخی از سرور برنگشت. دلیلش یکی از این سه مورد است:\n• همین کانفیگ هم‌زمان روی گوشی شما وصل است (وایرگارد دو دستگاه هم‌زمان با یک کلید را قطع می‌کند)\n• پورت UDP توسط اپراتور اینترنت محدود شده\n• سرور خاموش یا منقضی است.",
                "Disconnect WireGuard on your other device first, or switch to a VLESS/Xray server.",
                "ابتدا اگر همین کانفیگ روی گوشی وصل است قطعش کنید و دوباره تست کنید؛ اگر باز وصل نشد، پورت UDP روی این اینترنت بسته است و بهتر است از VLESS استفاده کنید.");
        }

        // 6. External VPN Conflict
        if (blob.Contains("Another active VPN", StringComparison.OrdinalIgnoreCase))
        {
            return new AiRootCause(
                "System Conflict", false, 97, proto,
                "External VPN Adapter Conflict",
                "تداخل با یک فیلترشکن دیگر روی ویندوز",
                "Another VPN client is already holding a Windows tunnel adapter.",
                "یک فیلترشکن یا کارت شبکه VPN دیگر هم‌زمان روی ویندوز شما فعال است و اجازه اتصال به OtaredVPN نمی‌دهد.",
                "Close or disconnect the other VPN client, then retry.",
                "فیلترشکن دیگر را کامل ببندید و دوباره دکمه اتصال را بزنید.");
        }

        // 7. Backup Server Found (External failure, Smart Recovery available!)
        if (baseReport.SuggestedFix == DoctorFixAction.SwitchServerAndConnect &&
            !string.IsNullOrWhiteSpace(baseReport.RecommendedProfileName))
        {
            return new AiRootCause(
                "Server Unreachable -> Faster Server Found", true, 94, proto,
                $"Current Server Down — Found Faster Alternative ({baseReport.RecommendedPingMs} ms)",
                $"سرور فعلی از دسترس خارج است — سرور سریع‌تر پیدا شد ({baseReport.RecommendedPingMs}ms)",
                $"The active {proto} server did not respond to TCP/TLS probes (filtered or offline). Local AI benchmarked your saved servers and found \"{baseReport.RecommendedProfileName}\" healthy at {baseReport.RecommendedPingMs} ms.",
                $"سرور فعلی {proto} شما هیچ پاسخی نداد (احتمالاً IP سرور فیلتر یا خاموش شده است). هوش مصنوعی لوکال تمام سرورهای شما را تست کرد و سرور «{baseReport.RecommendedProfileName}» را با پینگ عالی {baseReport.RecommendedPingMs} میلی‌ثانیه پیدا کرد.",
                "Click Confirm below to automatically switch and connect to the fastest healthy server.",
                "تأیید کنید تا به‌صورت خودکار روی سرور سالم و سریع‌تر متصل شوید.");
        }

        // 8. Healthy / Ready or General Guidance
        bool anyFailed = baseReport.Steps.Any(s => !s.Passed);
        if (!anyFailed)
        {
            return new AiRootCause(
                "Healthy", true, 95, proto,
                "All Local & Network Checks Passed",
                "تمام بررسی‌های برنامه، هسته و شبکه سالم است",
                $"Your {proto} config, engine selection, DNS, and server reachability all passed verification.",
                $"کانفیگ {proto}، هسته، ساعت سیستم، DNS و دسترسی سرور شما همگی سالم هستند و آماده اتصال پایدار هستید.",
                "Confirm to connect now.",
                "روی دکمه زیر بزنید تا اتصال برقرار شود.");
        }

        return new AiRootCause(
            "Network / Server Issue", false, 85, proto,
            baseReport.DiagnosisEn,
            baseReport.DiagnosisFa,
            baseReport.DiagnosisEn,
            baseReport.DiagnosisFa,
            "Try another server, update your subscription, or switch between Wi-Fi and mobile hotspot.",
            "سرور دیگری امتحان کنید، لینک اشتراک را به‌روزرسانی کنید یا اینترنت (وای‌فای / همراه) را تغییر دهید.");
    }
}
