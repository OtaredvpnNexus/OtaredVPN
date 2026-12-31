using OtaredVpn.Core.Models;
using OtaredVpn.Core.Net;

namespace OtaredVpn.Service;

public sealed record TradeMonitorSnapshot(
    bool IsActive,
    string? LockedExitIp,
    string? CurrentExitIp,
    string? ExitCountryCode,
    bool IsSanctionedCountry,
    bool TimezoneMatchesIp,
    bool IpDriftDetected,
    int? BrokerLatencyMs,
    int ConsecutiveFailures,
    bool KillSwitchTripped,
    string LastEventMessage
);

public sealed record PreTradeCheckItem(string TitleEn, string TitleFa, bool Passed, string DetailEn, string DetailFa);

public sealed record PreTradeAuditResult(
    bool SafeToTrade,
    int ScorePct,
    string VerdictEn,
    string VerdictFa,
    string? ExitIp,
    string? Country,
    string? CountryCode,
    int? ExchangeLatencyMs,
    List<PreTradeCheckItem> Checks
);

/// <summary>
/// Real background Trade Mode Pro engine for Windows:
///  - Locks baseline exit IP on connect and monitors for exit IP drift.
///  - Probes configured Broker/Exchange endpoint (e.g. api.binance.com:443) for real latency.
///  - Triggers automatic Failover callback after FailoverThreshold consecutive failures.
///  - Enforces Kill Switch blackhole (127.0.0.1:9) on unexpected drop or IP drift when armed.
/// </summary>
public sealed class TradeModeMonitor : IDisposable
{
    private readonly ConnectionCoordinator _coordinator;
    private readonly SystemProxyManager _proxyManager;
    private CancellationTokenSource? _loopCts;
    private TradeModeSettings _settings = new();
    private int _failures;
    private string? _lockedIp;
    private bool _killSwitchTripped;

    public TradeMonitorSnapshot Current { get; private set; } = new(false, null, null, null, false, true, false, null, 0, false, "Trade Mode OFF");
    public event Action<TradeMonitorSnapshot>? Updated;
    public event Action? FailoverRequested;

    public TradeModeMonitor(ConnectionCoordinator coordinator, SystemProxyManager proxyManager)
    {
        _coordinator = coordinator;
        _proxyManager = proxyManager;
        _coordinator.StateChanged += OnCoordinatorStateChanged;
    }

    public void Configure(TradeModeSettings settings)
    {
        _settings = settings;
        if (!settings.Enabled)
        {
            StopLoop();
            DisarmKillSwitch();
            Publish(new TradeMonitorSnapshot(false, null, null, null, false, true, false, null, 0, false, "Trade Mode OFF"));
        }
        else if (_coordinator.Snapshot.State == ConnectionState.Connected)
        {
            StartLoop();
        }
        else
        {
            Publish(new TradeMonitorSnapshot(false, _lockedIp, null, null, false, true, false, null, 0, _killSwitchTripped, "Armed — waiting for VPN connection"));
        }
    }

    public void DisarmKillSwitch()
    {
        _killSwitchTripped = false;
        _proxyManager.RestoreIfDirty();
        Publish(Current with { KillSwitchTripped = false, LastEventMessage = "Kill Switch disarmed & proxy restored" });
    }

    private void OnCoordinatorStateChanged(ConnectionSnapshot snap)
    {
        if (!_settings.Enabled) return;

        if (snap.State == ConnectionState.Connected)
        {
            _failures = 0;
            _killSwitchTripped = false;
            StartLoop();
        }
        else if (snap.State == ConnectionState.Error && _settings.KillSwitchArmed)
        {
            StopLoop();
            TripKillSwitch("Unexpected tunnel drop — Kill Switch blackhole engaged (zero IP leak)");
        }
        else if (snap.State == ConnectionState.Disconnected)
        {
            StopLoop();
            if (!_killSwitchTripped)
                Publish(new TradeMonitorSnapshot(false, _lockedIp, null, null, false, true, false, null, 0, false, "Armed — Disconnected"));
        }
    }

    private void TripKillSwitch(string reason)
    {
        _killSwitchTripped = true;
        // Point Windows System Proxy to discard loopback so browser/trader apps cannot leak real IP
        _proxyManager.Enable("127.0.0.1:9");
        Publish(Current with { IsActive = false, KillSwitchTripped = true, LastEventMessage = reason });
    }

    private void StartLoop()
    {
        StopLoop();
        _loopCts = new CancellationTokenSource();
        var token = _loopCts.Token;
        _ = Task.Run(() => MonitorLoopAsync(token), token);
    }

    private void StopLoop()
    {
        try { _loopCts?.Cancel(); } catch { }
        _loopCts?.Dispose();
        _loopCts = null;
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var snap = _coordinator.Snapshot;
            if (snap.State != ConnectionState.Connected) break;

            string? proxyUrl = snap.Mode == TunnelMode.SystemProxy && snap.ActiveProxyPort > 0
                ? $"http://127.0.0.1:{snap.ActiveProxyPort}"
                : null;

            string? currentIp = Current.CurrentExitIp;
            string? exitCc = Current.ExitCountryCode;
            bool isSanctioned = false;
            bool tzMatch = true;
            bool ipDrift = false;
            int? brokerMs = null;
            bool healthy = true;

            // 1. Exit IP Lock + Sanctioned Country + Timezone Alignment Check
            if (_settings.IpMonitor || _settings.IpLock || _settings.SanctionedCountryGuard)
            {
                var info = await NetworkProber.ProbePublicIpAsync(proxyUrl, ct);
                currentIp = info.Ipv4;
                exitCc = info.CountryCode;
                if (string.IsNullOrWhiteSpace(currentIp))
                {
                    healthy = false;
                }
                else
                {
                    isSanctioned = !string.IsNullOrWhiteSpace(exitCc) && NetworkProber.TradingRestrictedCountries.Contains(exitCc);
                    if (info.UtcOffsetSec.HasValue)
                    {
                        var localOffsetSec = (int)TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow).TotalSeconds;
                        tzMatch = Math.Abs(localOffsetSec - info.UtcOffsetSec.Value) <= 1800;
                    }

                    if (_settings.SanctionedCountryGuard && isSanctioned)
                    {
                        if (_settings.KillSwitchArmed)
                        {
                            TripKillSwitch($"SANCTIONED COUNTRY ({exitCc}) DETECTED — Kill Switch engaged to protect exchange account!");
                            await _coordinator.DisconnectAsync();
                            return;
                        }
                    }

                    if (string.IsNullOrWhiteSpace(_lockedIp))
                    {
                        _lockedIp = string.IsNullOrWhiteSpace(_settings.ApprovedExitIp)
                            ? currentIp
                            : _settings.ApprovedExitIp.Trim();
                    }
                    else if (_settings.IpLock && !string.Equals(currentIp, _lockedIp, StringComparison.OrdinalIgnoreCase))
                    {
                        ipDrift = true;
                        if (_settings.KillSwitchArmed || string.Equals(_settings.IpLockPolicy, "blackhole", StringComparison.OrdinalIgnoreCase))
                        {
                            TripKillSwitch($"IP DRIFT DETECTED ({_lockedIp} -> {currentIp}) — Kill Switch engaged!");
                            await _coordinator.DisconnectAsync();
                            return;
                        }
                    }
                }
            }

            // 2. Broker / Exchange Latency Check
            if (_settings.BrokerMonitor)
            {
                var (bHost, bPort) = ParseBrokerEndpoint(_settings.BrokerEndpoint);
                brokerMs = await NetworkProber.MeasureTcpLatencyMsAsync(bHost, bPort, 2500, ct);
                if (!brokerMs.HasValue) healthy = false;
            }

            if (healthy) _failures = 0;
            else _failures++;

            var msg = isSanctioned
                ? $"DANGER: Exit IP is in restricted country ({exitCc}) — DO NOT open Binance/Prop Firm!"
                : ipDrift
                    ? $"WARNING: Exit IP drifted ({_lockedIp} -> {currentIp})"
                    : healthy
                        ? $"Safe · IP: {currentIp ?? "—"} ({exitCc ?? "—"}) · Broker: {(brokerMs.HasValue ? $"{brokerMs} ms" : "—")}" + (tzMatch ? "" : " · TZ mismatch")
                        : $"Degraded ({_failures}/{_settings.FailoverThreshold} failures)";

            Publish(new TradeMonitorSnapshot(true, _lockedIp, currentIp, exitCc, isSanctioned, tzMatch, ipDrift, brokerMs, _failures, false, msg));

            if (_settings.Failover && _failures >= Math.Max(1, _settings.FailoverThreshold))
            {
                _failures = 0;
                FailoverRequested?.Invoke();
                return;
            }

            var intervalSec = Math.Clamp(_settings.HealthIntervalSec, 15, 120);
            try { await Task.Delay(TimeSpan.FromSeconds(intervalSec), ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    public static async Task<PreTradeAuditResult> RunPreTradeAuditAsync(
        string? proxyUrl,
        string brokerEndpoint,
        CancellationToken ct = default)
    {
        var checks = new List<PreTradeCheckItem>();
        var ipHealth = await NetworkProber.RunMultiSourceIpHealthAsync(proxyUrl, ct);
        var (bHost, bPort) = ParseBrokerEndpoint(brokerEndpoint);
        var brokerMs = await NetworkProber.MeasureTcpLatencyMsAsync(bHost, bPort, 3000, ct);

        // 1. Non-sanctioned country
        bool countryOk = !string.IsNullOrWhiteSpace(ipHealth.CountryCode) && !ipHealth.IsSanctionedForTrading;
        checks.Add(new PreTradeCheckItem(
            "Sanctioned Country Guard", "بررسی کشورهای تحریم‌شده", countryOk,
            countryOk ? $"Safe trading location: {ipHealth.Country} ({ipHealth.CountryCode})" : $"RESTRICTED country detected: {ipHealth.Country ?? "Unknown"} ({ipHealth.CountryCode ?? "?"}) — exchanges ban this region!",
            countryOk ? $"لوکیشن امن برای ترید: {ipHealth.Country} ({ipHealth.CountryCode})" : $"خطر! لوکیشن ({ipHealth.CountryCode ?? "?"}) در لیست تحریم صرافی‌ها/پراپ‌فرم‌هاست — صرافی را باز نکنید!"));

        // 2. Zero IPv6 Leak
        bool v6Ok = string.IsNullOrWhiteSpace(ipHealth.Ipv6);
        checks.Add(new PreTradeCheckItem(
            "Zero IPv6 Leak", "عدم نشت IPv6", v6Ok,
            v6Ok ? "No IPv6 detected (zero IPv6 leak)" : $"IPv6 visible ({ipHealth.Ipv6}) — may leak real ISP identity!",
            v6Ok ? "بدون نشت IPv6 (ایمن)" : $"نشت IPv6 دیده شد ({ipHealth.Ipv6}) — ممکن است هویت اینترنت شما لو برود!"));

        // 3. IP Reputation & Risk Score
        bool riskOk = ipHealth.RiskScorePct <= 35;
        checks.Add(new PreTradeCheckItem(
            "IP Reputation & Risk", "اعتبار و درصد ریسک IP", riskOk,
            $"Health: {ipHealth.HealthScorePct}% · Risk: {ipHealth.RiskScorePct}% · ISP: {ipHealth.Isp ?? "—"}",
            $"سلامت IP: {ipHealth.HealthScorePct}% · ریسک: {ipHealth.RiskScorePct}% · سرویس‌دهنده: {ipHealth.Isp ?? "—"}"));

        // 4. Timezone Alignment (Windows clock vs Exit IP timezone)
        var localOffset = TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow);
        bool tzOk = !ipHealth.UtcOffsetSec.HasValue || Math.Abs((int)localOffset.TotalSeconds - ipHealth.UtcOffsetSec.Value) <= 1800;
        var ipTzStr = ipHealth.UtcOffsetSec.HasValue ? FormatUtcOffset(TimeSpan.FromSeconds(ipHealth.UtcOffsetSec.Value)) : "—";
        var winTzStr = FormatUtcOffset(localOffset);
        checks.Add(new PreTradeCheckItem(
            "Timezone & Fingerprint Match", "تطابق ساعت ویندوز با IP", tzOk,
            tzOk ? $"Windows ({winTzStr}) matches IP ({ipHealth.TimezoneId ?? ipTzStr})" : $"Mismatch: Windows is {winTzStr} while IP is {ipHealth.TimezoneId ?? ipTzStr} (exchanges check this!)",
            tzOk ? $"ساعت ویندوز ({winTzStr}) با لوکیشن IP هماهنگ است" : $"عدم تطابق ساعت! ویندوز روی {winTzStr} است اما IP روی {ipHealth.TimezoneId ?? ipTzStr} (صرافی‌ها و پراپ‌فرم‌ها حساس‌اند)"));

        // 5. Exchange / Broker Latency
        bool brokerOk = brokerMs is > 0 and < 350;
        checks.Add(new PreTradeCheckItem(
            $"Exchange Ping ({bHost})", $"پینگ صرافی/بروکر ({bHost})", brokerOk,
            brokerMs.HasValue ? $"{brokerMs} ms" : "Unreachable / blocked",
            brokerMs.HasValue ? $"{brokerMs} میلی‌ثانیه" : "پاسخ نداد (مسدود یا قطع)"));

        int passedCount = checks.Count(c => c.Passed);
        int score = (int)Math.Round(passedCount * 100.0 / checks.Count);
        bool safe = countryOk && v6Ok && ipHealth.Ipv4 != null && brokerMs.HasValue;

        string verdictEn = safe
            ? (tzOk ? "SAFE TO TRADE — Your IP, leak guard & exchange route passed." : "CAUTION — IP is clean, but align Windows timezone to match your IP before logging in.")
            : "DO NOT OPEN EXCHANGE — Fix the red security items below before trading!";
        string verdictFa = safe
            ? (tzOk ? "آماده ترید (ایمن) — آی‌پی، عدم نشت و مسیر صرافی تأیید شد." : "احتیاط — آی‌پی تمیز است، اما بهتر است منطقه زمانی ویندوز را با لوکیشن IP هم‌زمان کنید.")
            : "خطر مسدودی حساب! قبل از باز کردن صرافی یا متاتریدر، موارد قرمز زیر را برطرف کنید.";

        return new PreTradeAuditResult(safe, score, verdictEn, verdictFa, ipHealth.Ipv4, ipHealth.Country, ipHealth.CountryCode, brokerMs, checks);
    }

    private static string FormatUtcOffset(TimeSpan offset)
    {
        var sign = offset < TimeSpan.Zero ? "-" : "+";
        var abs = offset.Duration();
        return $"UTC{sign}{abs.Hours:00}:{abs.Minutes:00}";
    }

    private static (string Host, int Port) ParseBrokerEndpoint(string raw)
    {
        var v = (raw ?? "").Trim();
        if (v.Length == 0) return ("api.binance.com", 443);
        var idx = v.LastIndexOf(':');
        if (idx > 0 && int.TryParse(v[(idx + 1)..], out var p))
            return (v[..idx], p);
        return (v, 443);
    }

    private void Publish(TradeMonitorSnapshot snap)
    {
        Current = snap;
        Updated?.Invoke(snap);
    }

    public void Dispose()
    {
        StopLoop();
        _coordinator.StateChanged -= OnCoordinatorStateChanged;
    }
}
