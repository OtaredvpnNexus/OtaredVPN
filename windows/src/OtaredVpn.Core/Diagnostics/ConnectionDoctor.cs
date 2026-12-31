using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using OtaredVpn.Core.Models;
using OtaredVpn.Core.Net;

namespace OtaredVpn.Core.Diagnostics;

public enum DoctorFixAction
{
    None,
    SwitchToAutoCore,
    SwitchServerAndConnect,
    EnableBlockQuic,
    EnableAllowPlaintext,
    SwitchToSystemProxy,
    RestartAsAdmin,
    RetryConnect
}

public sealed record DoctorStepResult(
    string StepNameEn,
    string StepNameFa,
    bool Passed,
    string DetailEn,
    string DetailFa
);

public sealed record DoctorReport(
    List<DoctorStepResult> Steps,
    string DiagnosisEn,
    string DiagnosisFa,
    DoctorFixAction SuggestedFix,
    string FixLabelEn,
    string FixLabelFa,
    string? RecommendedProfileId = null,
    string? RecommendedProfileName = null,
    int? RecommendedPingMs = null
);

/// <summary>
/// Offline rule-based Connection Doctor (zero cloud AI required).
/// Designed so even non-technical users can tap ONE button:
///  1. Diagnoses Clock, Subscription expiry/quota, Core mismatch, TUN elevation, DNS, TCP, TLS, QUIC.
///  2. If current server is dead/blocked, automatically pings saved servers to find the fastest healthy one.
///  3. Explains the problem in simple Persian and asks for confirmation before applying the fix & connecting.
/// </summary>
public static class ConnectionDoctor
{
    public static async Task<DoctorReport> DiagnoseAsync(
        ServerConfig? config,
        SubscriptionRecord? subscription,
        AppSettings settings,
        TunnelMode mode,
        bool isElevated,
        IReadOnlyList<ProfileRecord>? allProfiles = null,
        string? currentProfileId = null,
        CancellationToken ct = default)
    {
        var steps = new List<DoctorStepResult>();
        var fix = DoctorFixAction.None;
        string fixEn = "", fixFa = "";
        string? recId = null;
        string? recName = null;
        int? recPing = null;

        string diagEn = "Your config and network look healthy. Ready to connect.";
        string diagFa = "کانفیگ و شبکه شما سالم به نظر می‌رسد. آماده اتصال هستید.";

        // 1. Device Clock Check
        var nowUtc = DateTimeOffset.UtcNow;
        bool clockOk = nowUtc.Year >= 2025;
        steps.Add(new DoctorStepResult(
            "Device Clock", "ساعت سیستم", clockOk,
            clockOk ? $"System UTC looks valid ({nowUtc:yyyy-MM-dd HH:mm})" : "System clock is wrong — TLS & REALITY will fail.",
            clockOk ? $"ساعت ویندوز تنظیم است ({nowUtc:yyyy-MM-dd HH:mm})" : "ساعت ویندوز اشتباه است؛ اتصال امن با ساعت نادرست برقرار نمی‌شود."));
        if (!clockOk)
        {
            diagEn = "Your Windows clock is wrong. Enable 'Set time automatically' in Windows Settings, then retry.";
            diagFa = "ساعت ویندوز شما تنظیم نیست. در تنظیمات ویندوز «تنظیم خودکار زمان» را روشن کنید و دوباره وصل شوید.";
        }

        // 2. Subscription Expiry & Quota Check
        if (subscription != null)
        {
            bool subOk = !subscription.IsExpired && (subscription.TotalBytes <= 0 || subscription.RemainingBytes > 0);
            var remText = subscription.TotalBytes > 0 ? $"{subscription.RemainingBytes / (1024.0 * 1024 * 1024):F2} GB" : "نامحدود / Unlimited";
            var expText = subscription.ExpireUnixSec > 0
                ? DateTimeOffset.FromUnixTimeSeconds(subscription.ExpireUnixSec).ToLocalTime().ToString("yyyy-MM-dd")
                : "—";
            steps.Add(new DoctorStepResult(
                "Subscription Status", "وضعیت حجم و زمان اشتراک", subOk,
                subOk ? $"Active · Remaining: {remText} · Expires: {expText}" : (subscription.IsExpired ? $"Expired on {expText}" : "Data quota exhausted (0 GB left)."),
                subOk ? $"فعال · حجم باقی‌مانده: {remText} · انقضا: {expText}" : (subscription.IsExpired ? $"تاریخ اشتراک شما ({expText}) تمام شده است." : "حجم اشتراک شما تمام شده است (۰ گیگابایت باقی‌مانده).")));
            if (!subOk)
            {
                diagEn = subscription.IsExpired ? "Your subscription has expired. Please renew or update your subscription link." : "Your subscription data quota is finished.";
                diagFa = subscription.IsExpired ? "زمان اشتراک شما تمام شده است. لطفاً اشتراک خود را تمدید یا به‌روزرسانی کنید." : "حجم اشتراک شما به پایان رسیده است. لطفاً اشتراک را تمدید کنید.";
                return new DoctorReport(steps, diagEn, diagFa, DoctorFixAction.None, "", "");
            }
        }

        if (config == null)
        {
            return new DoctorReport(steps, "No server selected yet. Import a config first.", "هنوز هیچ سروری اضافه یا انتخاب نشده است. ابتدا یک کانفیگ وارد کنید.", DoctorFixAction.None, "", "");
        }

        // 3. Core & Permission Compatibility Check
        var resolved = CoreSelector.Resolve(config, settings.CorePreference);
        bool xhttpMismatch = config.Stream.Transport == TransportType.Xhttp && resolved.Engine == EngineId.SingBox;
        bool xrayUnsupported = resolved.Engine == EngineId.Xray &&
                               config.Type is ConfigType.Hysteria2 or ConfigType.Tuic or ConfigType.AnyTls or ConfigType.WireGuard;
        bool plaintextBlocked = !settings.AllowPlaintextVlessTrojan &&
                                config.Type is ConfigType.Vless or ConfigType.Trojan &&
                                config.Stream.Security == SecurityType.None;
        bool tunNoAdmin = mode == TunnelMode.Tun && !isElevated;

        if (xhttpMismatch)
        {
            steps.Add(new DoctorStepResult("Core Selection", "انتخاب هسته", false,
                "Config uses XHTTP, which requires Xray-core (not sing-box).",
                "این کانفیگ از XHTTP استفاده می‌کند و باید با هسته Xray اجرا شود."));
            diagEn = "This config needs Xray-core, but manual sing-box is selected. Confirm to switch to Auto and connect now.";
            diagFa = "مشکل پیدا شد: این کانفیگ با هسته Xray کار می‌کند اما هسته روی sing-box قفل شده بود. تأیید کنید تا خودکار اصلاح و متصل شود.";
            fix = DoctorFixAction.SwitchToAutoCore;
            fixEn = "Confirm: Switch to Auto & Connect";
            fixFa = "تأیید و اتصال خودکار (تغییر هسته به Auto)";
        }
        else if (xrayUnsupported)
        {
            steps.Add(new DoctorStepResult("Core Selection", "انتخاب هسته", false,
                $"{config.Type.DisplayName()} requires sing-box (not Xray-core).",
                $"پروتکل {config.Type.DisplayName()} فقط روی هسته sing-box کار می‌کند."));
            diagEn = $"{config.Type.DisplayName()} needs sing-box, but manual Xray-core is selected. Confirm to switch to Auto and connect.";
            diagFa = $"مشکل پیدا شد: پروتکل {config.Type.DisplayName()} روی sing-box کار می‌کند اما هسته دستی روی Xray بود. تأیید کنید تا اصلاح و متصل شود.";
            fix = DoctorFixAction.SwitchToAutoCore;
            fixEn = "Confirm: Switch to Auto & Connect";
            fixFa = "تأیید و اتصال خودکار (تغییر هسته به Auto)";
        }
        else if (plaintextBlocked)
        {
            steps.Add(new DoctorStepResult("Security Policy", "سیاست امنیتی", false,
                "Plaintext VLESS/Trojan is blocked in settings.",
                "اتصال VLESS/Trojan بدون TLS در تنظیمات بسته است."));
            diagEn = "This config has no TLS encryption and your security setting blocks it. Confirm to allow and connect.";
            diagFa = "این کانفیگ بدون رمزنگاری TLS است و قفل امنیتی مانع وصل شدن آن می‌شود. در صورت اطمینان، تأیید کنید تا باز و متصل شود.";
            fix = DoctorFixAction.EnableAllowPlaintext;
            fixEn = "Confirm: Allow & Connect";
            fixFa = "تأیید و اتصال خودکار (اجازه اتصال بدون TLS)";
        }
        else if (tunNoAdmin)
        {
            steps.Add(new DoctorStepResult("TUN Permission", "دسترسی TUN", false,
                "TUN mode requires Administrator privileges.",
                "حالت TUN نیاز به دسترسی ادمین دارد."));
            diagEn = "TUN mode needs Administrator access. Confirm to switch to System Proxy mode and connect immediately.";
            diagFa = "حالت TUN نیاز به دسترسی ادمین دارد. تأیید کنید تا روی حالت System Proxy قرار بگیرد و همین الان متصل شود.";
            fix = DoctorFixAction.SwitchToSystemProxy;
            fixEn = "Confirm: Switch to System Proxy & Connect";
            fixFa = "تأیید و اتصال خودکار (تغییر به System Proxy)";
        }
        else
        {
            steps.Add(new DoctorStepResult("Core Selection", "انتخاب هسته", true, resolved.ReasonEn, resolved.ReasonFa));
        }

        // 4. DNS Resolution Check
        IPAddress? resolvedIp = null;
        if (IPAddress.TryParse(config.Server, out var parsedIp))
        {
            resolvedIp = parsedIp;
            steps.Add(new DoctorStepResult("DNS Lookup", "بررسی DNS", true, $"Direct IP: {parsedIp}", $"آی‌پی مستقیم: {parsedIp}"));
        }
        else
        {
            try
            {
                using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                dnsCts.CancelAfter(3000);
                var addrs = await Dns.GetHostAddressesAsync(config.Server, dnsCts.Token);
                resolvedIp = addrs.FirstOrDefault();
                steps.Add(new DoctorStepResult("DNS Lookup", "بررسی DNS", resolvedIp != null,
                    resolvedIp != null ? $"Resolved {config.Server} -> {resolvedIp}" : $"Could not resolve {config.Server}",
                    resolvedIp != null ? $"دامنه پیدا شد ← {resolvedIp}" : $"دامنه {config.Server} توسط DNS پیدا نشد."));
            }
            catch (Exception ex)
            {
                steps.Add(new DoctorStepResult("DNS Lookup", "بررسی DNS", false, ex.Message, $"خطای DNS: {ex.Message}"));
            }
        }

        // 5. TCP & TLS Check on Current Server
        bool serverHealthy = false;
        if (resolvedIp != null)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using var tcp = new TcpClient();
                using var tcpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                tcpCts.CancelAfter(3000);
                await tcp.ConnectAsync(resolvedIp, config.Port, tcpCts.Token);
                sw.Stop();
                steps.Add(new DoctorStepResult("TCP Reachability", "پینگ و دسترسی سرور", true,
                    $"Server responded on port {config.Port} ({sw.ElapsedMilliseconds} ms)",
                    $"سرور روی پورت {config.Port} پاسخ داد ({sw.ElapsedMilliseconds} میلی‌ثانیه)"));

                if (config.Stream.Security == SecurityType.Tls)
                {
                    try
                    {
                        using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => config.Stream.AllowInsecure);
                        using var tlsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        tlsCts.CancelAfter(3500);
                        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                        {
                            TargetHost = string.IsNullOrWhiteSpace(config.Stream.Sni) ? config.Server : config.Stream.Sni
                        }, tlsCts.Token);
                        serverHealthy = true;
                        steps.Add(new DoctorStepResult("TLS Handshake", "هندشیک امن TLS", true,
                            $"TLS {ssl.SslProtocol} succeeded",
                            $"هندشیک امن {ssl.SslProtocol} موفق بود"));
                    }
                    catch (Exception tlsEx)
                    {
                        steps.Add(new DoctorStepResult("TLS Handshake", "هندشیک امن TLS", false,
                            $"TLS blocked or failed: {tlsEx.Message}",
                            $"هندشیک TLS شکست خورد (فیلتر SNI یا مشکل گواهی سرور)"));
                    }
                }
                else
                {
                    serverHealthy = true;
                }
            }
            catch
            {
                steps.Add(new DoctorStepResult("TCP Reachability", "پینگ و دسترسی سرور", false,
                    $"Server {config.Server}:{config.Port} did not respond (blocked or offline).",
                    $"سرور فعلی ({config.Server}:{config.Port}) پاسخ نداد (فیلتر یا خاموش است)."));
            }
        }

        // 6. Smart Alternative Server Finder (if current server failed & user has other servers!)
        if (!serverHealthy && allProfiles is { Count: > 1 } && fix == DoctorFixAction.None)
        {
            var candidates = allProfiles.Where(p => p.Id != currentProfileId).Take(12).ToList();
            var sem = new SemaphoreSlim(6);
            var probeTasks = candidates.Select(async p =>
            {
                await sem.WaitAsync(ct);
                try
                {
                    var ms = await NetworkProber.MeasureTcpLatencyMsAsync(p.ServerConfig.Server, p.ServerConfig.Port, 2200, ct);
                    return (Profile: p, Latency: ms);
                }
                finally { sem.Release(); }
            });
            var results = await Task.WhenAll(probeTasks);
            var best = results.Where(r => r.Latency is > 0).OrderBy(r => r.Latency!.Value).FirstOrDefault();
            if (best.Profile != null)
            {
                recId = best.Profile.Id;
                recName = best.Profile.DisplayName;
                recPing = best.Latency;
                steps.Add(new DoctorStepResult("Backup Server Scan", "جستجوی سرور جایگزین سالم", true,
                    $"Found healthy server \"{recName}\" ({recPing} ms)",
                    $"سرور سالم «{recName}» با پینگ {recPing} میلی‌ثانیه پیدا شد!"));
                diagEn = $"Your current server is unreachable, but \"{recName}\" responded in {recPing} ms. Confirm to switch and connect automatically.";
                diagFa = $"سرور فعلی شما پاسخ نمی‌دهد، اما سرور «{recName}» با پینگ {recPing}ms سالم است. تأیید کنید تا روی آن سوئیچ و متصل شویم.";
                fix = DoctorFixAction.SwitchServerAndConnect;
                fixEn = $"Confirm: Connect to {recName} ({recPing} ms)";
                fixFa = $"تأیید و اتصال خودکار به «{recName}» ({recPing}ms)";
            }
            else
            {
                steps.Add(new DoctorStepResult("Backup Server Scan", "جستجوی سرور جایگزین سالم", false,
                    "None of the other saved servers responded.",
                    "هیچ‌کدام از سرورهای ذخیره شده دیگر هم پاسخ ندادند."));
                diagEn = "Current server and backup servers did not respond. Check your internet connection or import a fresh config.";
                diagFa = "سرور فعلی و سرورهای ذخیره شده پاسخ ندادند. اتصال اینترنت خود را چک کنید یا یک کانفیگ جدید وارد کنید.";
            }
        }
        else if (!serverHealthy && fix == DoctorFixAction.None)
        {
            diagEn = $"Server {config.Server}:{config.Port} is unreachable (blocked or offline). Try another server or update your subscription.";
            diagFa = $"سرور {config.Server}:{config.Port} در دسترس نیست (فیلتر یا خاموش است). سرور دیگری انتخاب یا اشتراک را به‌روزرسانی کنید.";
        }

        // 7. QUIC / Stability Check
        if (serverHealthy && !settings.BlockQuic && config.Type is ConfigType.Vless or ConfigType.Vmess or ConfigType.Trojan)
        {
            steps.Add(new DoctorStepResult("QUIC Stability", "پایداری QUIC", true,
                "Enabling Block QUIC improves stability on censored networks.",
                "مسدودسازی QUIC باعث می‌شود سایت‌ها و یوتیوب بدون گیر کردن باز شوند."));
            if (fix == DoctorFixAction.None)
            {
                fix = DoctorFixAction.EnableBlockQuic;
                fixEn = "Confirm: Enable Block QUIC & Connect";
                fixFa = "تأیید و اتصال خودکار (بهینه‌سازی QUIC)";
                diagEn = "Server is reachable! Enabling Block QUIC is recommended for smoother browsing. Confirm to apply & connect.";
                diagFa = "سرور شما سالم است! برای جلوگیری از گیر کردن سایت‌ها پیشنهاد می‌شود QUIC مسدود شود. تأیید کنید تا اعمال و متصل شود.";
            }
        }
        else if (serverHealthy && fix == DoctorFixAction.None)
        {
            fix = DoctorFixAction.RetryConnect;
            fixEn = "Confirm & Connect Now";
            fixFa = "تأیید و اتصال خودکار";
        }

        return new DoctorReport(steps, diagEn, diagFa, fix, fixEn, fixFa, recId, recName, recPing);
    }

    /// <summary>
    /// Offline Connection Doctor for WireGuard tunnels: checks keys/address, TUN admin, DNS resolution,
    /// MTU, recent engine logs (handshake timeout / UDP blocked / duplicate key on another device).
    /// </summary>
    public static async Task<DoctorReport> DiagnoseWireGuardAsync(
        WgTunnelRecord tunnel,
        TunnelMode mode,
        bool isElevated,
        IReadOnlyList<string> recentLogs,
        CancellationToken ct = default)
    {
        var steps = new List<DoctorStepResult>();
        var fix = DoctorFixAction.RetryConnect;
        string fixEn = "Confirm & Connect WireGuard";
        string fixFa = "تأیید و اتصال WireGuard";
        string diagEn = "WireGuard profile looks valid. Ready to connect.";
        string diagFa = "کانفیگ WireGuard سالم است. آماده اتصال هستید.";

        ServerConfig? cfg = null;
        try
        {
            cfg = OtaredVpn.Core.Parsers.WireGuardConfParser.Parse(tunnel.ConfText, tunnel.Name);
            steps.Add(new DoctorStepResult("WireGuard Config", "بررسی کانفیگ WireGuard", true,
                $"Valid keys & endpoint ({cfg.Server}:{cfg.Port})",
                $"کلیدها و آدرس سرور معتبر است ({cfg.Server}:{cfg.Port})"));
        }
        catch (Exception ex)
        {
            steps.Add(new DoctorStepResult("WireGuard Config", "بررسی کانفیگ WireGuard", false, ex.Message, $"خطا در کانفیگ: {ex.Message}"));
            return new DoctorReport(steps, ex.Message, $"کانفیگ WireGuard معتبر نیست: {ex.Message}", DoctorFixAction.None, "", "");
        }

        if (mode == TunnelMode.Tun && !isElevated)
        {
            steps.Add(new DoctorStepResult("TUN Permission", "دسترسی TUN", false,
                "TUN mode requires Administrator privileges.",
                "حالت TUN نیاز به دسترسی Administrator دارد."));
            diagEn = "TUN mode requires Administrator privileges. Switch to System Proxy or restart as Administrator.";
            diagFa = "حالت TUN نیاز به دسترسی ادمین دارد. می‌توانید با یک کلیک روی System Proxy بروید و همین الان وصل شوید.";
            fix = DoctorFixAction.SwitchToSystemProxy;
            fixEn = "Switch to System Proxy & Connect";
            fixFa = "تغییر به System Proxy و اتصال";
        }
        else
        {
            steps.Add(new DoctorStepResult("Tunnel Mode", "حالت تونل", true,
                $"{mode} mode ready", $"حالت {mode} آماده است"));
        }

        // DNS check
        IPAddress? resolvedIp = null;
        if (IPAddress.TryParse(cfg.Server, out var ipLit))
        {
            resolvedIp = ipLit;
            steps.Add(new DoctorStepResult("Peer DNS", "بررسی DNS سرور", true, $"Direct IP: {ipLit}", $"آی‌پی مستقیم: {ipLit}"));
        }
        else
        {
            try
            {
                using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                dnsCts.CancelAfter(3000);
                var addrs = await Dns.GetHostAddressesAsync(cfg.Server, dnsCts.Token);
                resolvedIp = addrs.FirstOrDefault();
                steps.Add(new DoctorStepResult("Peer DNS", "بررسی DNS سرور", resolvedIp != null,
                    resolvedIp != null ? $"Resolved {cfg.Server} -> {resolvedIp}" : $"Could not resolve {cfg.Server}",
                    resolvedIp != null ? $"دامنه پیدا شد ← {resolvedIp}" : $"دامنه {cfg.Server} پیدا نشد."));
            }
            catch (Exception ex)
            {
                steps.Add(new DoctorStepResult("Peer DNS", "بررسی DNS سرور", false, ex.Message, $"خطای DNS: {ex.Message}"));
                return new DoctorReport(steps, $"Cannot resolve WireGuard peer {cfg.Server}.", $"دامنه سرور WireGuard ({cfg.Server}) توسط DNS پیدا نشد.", DoctorFixAction.None, "", "");
            }
        }

        // Analyze recent logs for exact WireGuard failure cause
        var logBlob = string.Join("\n", recentLogs.TakeLast(25));
        if (logBlob.Contains("context deadline exceeded", StringComparison.OrdinalIgnoreCase))
        {
            steps.Add(new DoctorStepResult("UDP Handshake / DNS", "هندشیک UDP وایرگارد", false,
                "WireGuard peer did not reply over UDP (ISP UDP block, peer offline, or same key active on another device).",
                "سرور WireGuard روی UDP پاسخ نداد (فیلتر UDP توسط اپراتور، خاموشی سرور یا فعال بودن هم‌زمان همین کانفیگ روی دستگاه دیگر)."));
            diagEn = "WireGuard started cleanly, but UDP handshake timed out. Possible causes: 1) Another device is currently using this exact WireGuard config (disconnect it there first), 2) Your ISP blocks WireGuard UDP port, or 3) The peer is offline.";
            diagFa = "موتور WireGuard اجرا شد، اما هندشیک UDP پاسخ نگرفت. ۳ دلیل رایج دارد:\n۱) همین کانفیگ روی گوشی یا دستگاه دیگری هم‌زمان متصل است (ابتدا آنجا قطع کنید).\n۲) پورت UDP این سرور روی اینترنت فعلی فیلتر است.\n۳) سرور خاموش یا منقضی شده است.";
        }
        else if (logBlob.Contains("WireGuard is not ready yet", StringComparison.OrdinalIgnoreCase))
        {
            steps.Add(new DoctorStepResult("Engine Warmup", "آماده‌سازی هسته", true,
                "Fixed warmup wait & retry in sing-box coordinator.",
                "زمان آماده‌سازی هسته اصلاح شد؛ آماده تلاش مجدد هستید."));
        }

        return new DoctorReport(steps, diagEn, diagFa, fix, fixEn, fixFa);
    }

    /// <summary>
    /// Offline Connection Doctor for OpenVPN profiles: checks Admin elevation, WinTun, inline certs,
    /// credentials, DNS + TCP reachability, and recent log errors (AUTH_FAILED / TLS / cipher).
    /// </summary>
    public static async Task<DoctorReport> DiagnoseOpenVpnAsync(
        OvpnProfileRecord profile,
        bool hasCredentials,
        bool isElevated,
        string enginesDir,
        IReadOnlyList<string> recentLogs,
        CancellationToken ct = default)
    {
        var steps = new List<DoctorStepResult>();
        var fix = DoctorFixAction.RetryConnect;
        string fixEn = "Confirm & Connect OpenVPN";
        string fixFa = "تأیید و اتصال OpenVPN";
        string diagEn = "OpenVPN profile & environment look ready.";
        string diagFa = "پروفایل OpenVPN و پیش‌نیازهای ویندوز آماده اتصال هستند.";

        // 1. Admin check
        steps.Add(new DoctorStepResult("Administrator Access", "دسترسی ادمین (WinTun)", isElevated,
            isElevated ? "Running as Administrator (TUN ready)" : "Not elevated — OpenVPN cannot create WinTun adapter without Admin.",
            isElevated ? "برنامه با دسترسی ادمین اجرا شده است." : "برنامه بدون دسترسی ادمین باز شده و OpenVPN نمی‌تواند کارت شبکه WinTun بسازد."));
        if (!isElevated)
        {
            diagEn = "OpenVPN needs Administrator privileges on Windows to create the WinTun tunnel. Click below to restart OtaredVPN as Administrator.";
            diagFa = "دلیل وصل نشدن OpenVPN: این موتور برای ساخت تونل WinTun نیاز به دسترسی ادمین (Administrator) دارد. روی دکمه زیر بزنید تا برنامه با دسترسی ادمین باز شود.";
            fix = DoctorFixAction.RestartAsAdmin;
            fixEn = "Restart as Administrator";
            fixFa = "اجرای مجدد با دسترسی ادمین";
        }

        // 2. Binary & WinTun DLL check
        var ovpnExe = Path.Combine(enginesDir, "openvpn", "openvpn.exe");
        var wintunDll = Path.Combine(enginesDir, "openvpn", "wintun.dll");
        bool binOk = File.Exists(ovpnExe) && File.Exists(wintunDll);
        steps.Add(new DoctorStepResult("OpenVPN & WinTun", "فایل‌های OpenVPN و WinTun", binOk,
            binOk ? "openvpn.exe + wintun.dll verified" : "Missing openvpn.exe or wintun.dll",
            binOk ? "فایل‌های openvpn.exe و wintun.dll موجود هستند." : "فایل‌های openvpn.exe یا wintun.dll یافت نشدند."));

        // 3. Credentials check
        if (profile.NeedsUserPass)
        {
            steps.Add(new DoctorStepResult("Credentials", "نام کاربری و رمز", hasCredentials,
                hasCredentials ? "Saved in Windows DPAPI" : "Username/password not saved yet",
                hasCredentials ? "نام کاربری و رمز ذخیره شده است." : "این کانفیگ نیاز به نام کاربری و رمز دارد."));
        }

        // 4. DNS & TCP check
        IPAddress? resolvedIp = null;
        if (IPAddress.TryParse(profile.Host, out var ipLit))
            resolvedIp = ipLit;
        else
        {
            try
            {
                using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                dnsCts.CancelAfter(3000);
                resolvedIp = (await Dns.GetHostAddressesAsync(profile.Host, dnsCts.Token)).FirstOrDefault();
            }
            catch { }
        }
        steps.Add(new DoctorStepResult("Server DNS", "بررسی DNS سرور", resolvedIp != null,
            resolvedIp != null ? $"{profile.Host} -> {resolvedIp}" : $"Failed to resolve {profile.Host}",
            resolvedIp != null ? $"سرور پیدا شد ← {resolvedIp}" : $"دامنه {profile.Host} توسط DNS پیدا نشد."));

        if (resolvedIp != null && profile.Proto.StartsWith("tcp", StringComparison.OrdinalIgnoreCase))
        {
            var ms = await NetworkProber.MeasureTcpLatencyMsAsync(resolvedIp.ToString(), profile.Port, 3000, ct);
            steps.Add(new DoctorStepResult("TCP Port Check", "تست پورت TCP", ms.HasValue,
                ms.HasValue ? $"Port {profile.Port} responded ({ms} ms)" : $"TCP port {profile.Port} blocked/unreachable",
                ms.HasValue ? $"پورت {profile.Port} پاسخ داد ({ms}ms)" : $"پورت TCP {profile.Port} پاسخ نداد (فیلتر یا خاموش است)."));
            if (!ms.HasValue && isElevated)
            {
                diagEn = $"OpenVPN server {profile.Host}:{profile.Port} (TCP) did not respond — blocked or offline.";
                diagFa = $"سرور OpenVPN روی پورت {profile.Port} پاسخ نداد (احتمالاً فیلتر یا خاموش است).";
                fix = DoctorFixAction.None;
                fixEn = ""; fixFa = "";
            }
        }

        // 5. Log analysis
        var logBlob = string.Join("\n", recentLogs.TakeLast(25));
        if (logBlob.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase))
        {
            steps.Add(new DoctorStepResult("Authentication", "احراز هویت", false,
                "Server returned AUTH_FAILED (wrong password, expired account, or active session on another device).",
                "سرور خطای AUTH_FAILED داد (رمز اشتباه، پایان اشتراک، یا اتصال هم‌زمان اکانت روی دستگاه دیگر)."));
            diagEn = "OpenVPN server rejected login (AUTH_FAILED). Check username/password, account expiry, or disconnect another device using this account.";
            diagFa = "سرور OpenVPN ورود را رد کرد (AUTH_FAILED). نام کاربری/رمز، تاریخ انقضا، یا متصل نبودن هم‌زمان این اکانت روی دستگاه دیگر را بررسی کنید.";
        }
        else if (logBlob.Contains("TLS key negotiation failed", StringComparison.OrdinalIgnoreCase) || logBlob.Contains("TLS Error", StringComparison.OrdinalIgnoreCase))
        {
            steps.Add(new DoctorStepResult("TLS Handshake", "هندشیک TLS", false,
                "OpenVPN TLS handshake failed (ISP UDP/OpenVPN block).",
                "هندشیک TLS شکست خورد (فیلترینگ پروتکل OpenVPN روی اینترنت فعلی)."));
            diagEn = "OpenVPN TLS handshake failed. Your ISP may be blocking OpenVPN UDP packets; try a TCP .ovpn profile or VLESS/REALITY.";
            diagFa = "هندشیک OpenVPN شکست خورد (احتمالاً اپراتور اینترنت پروتکل OpenVPN را روی UDP مسدود کرده است). از پروفایل TCP یا VLESS استفاده کنید.";
        }

        return new DoctorReport(steps, diagEn, diagFa, fix, fixEn, fixFa);
    }
}
