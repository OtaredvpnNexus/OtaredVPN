using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Text.Json;
using Microsoft.Win32;
using OtaredVpn.Core.Models;
using OtaredVpn.Core.Parsers;
using OtaredVpn.Core.Security;
using OtaredVpn.Service;

namespace OtaredVpn.App.Services;

public sealed class AppState : IDisposable
{
    // Domain-separated SHA-256("otared-license-v3:" + license) — plaintext key never stored in source
    private const string LicenseDigestHex = "4AD5D5EA28F4D7BBCD6DCF4B86377924F1B5BF845B531D82793AD3905284B0E6";

    public DpapiStore Vault { get; }
    public LicenseGate License { get; }
    public SoundEngine Sound { get; }
    public SystemProxyManager ProxyManager { get; }
    public ConnectionCoordinator Coordinator { get; }
    public TradeModeMonitor TradeMonitor { get; }
    public AppAutoRunMonitor AutoRunMonitor { get; }
    public string EnginesDir { get; }

    public AppSettings Settings { get; private set; }
    public TradeModeSettings TradeMode { get; private set; }
    public List<ProfileRecord> Profiles { get; private set; }
    public List<SubscriptionRecord> Subscriptions { get; private set; }
    public List<WgTunnelRecord> WgTunnels { get; private set; }
    public List<OvpnProfileRecord> OvpnProfiles { get; private set; }
    public string? SelectedProfileId { get; set; }
    public string UserId { get; }

    public event Action? DataChanged;

    public AppState()
    {
        Vault = new DpapiStore();
        License = new LicenseGate(Vault, LicenseDigestHex);
        Sound = new SoundEngine();
        ProxyManager = new SystemProxyManager();
        EnginesDir = ResolveEnginesDir();
        Coordinator = new ConnectionCoordinator(EnginesDir, ProxyManager);
        TradeMonitor = new TradeModeMonitor(Coordinator, ProxyManager);
        AutoRunMonitor = new AppAutoRunMonitor();

        Settings = Vault.GetJson<AppSettings>("settings") ?? new AppSettings();
        TradeMode = Vault.GetJson<TradeModeSettings>("trademode") ?? new TradeModeSettings();
        Profiles = Vault.GetJson<List<ProfileRecord>>("profiles") ?? new List<ProfileRecord>();
        Subscriptions = Vault.GetJson<List<SubscriptionRecord>>("subscriptions") ?? new List<SubscriptionRecord>();
        WgTunnels = Vault.GetJson<List<WgTunnelRecord>>("wgtunnels") ?? new List<WgTunnelRecord>();
        OvpnProfiles = Vault.GetJson<List<OvpnProfileRecord>>("ovpnprofiles") ?? new List<OvpnProfileRecord>();
        SelectedProfileId = Vault.GetString("selected_profile_id");

        UserId = Vault.GetString("user_id") ?? "";
        if (string.IsNullOrWhiteSpace(UserId))
        {
            UserId = "OT-" + Guid.NewGuid().ToString("N")[..10].ToUpperInvariant();
            Vault.PutString("user_id", UserId);
        }

        Sound.Enabled = Settings.SoundEffectsEnabled;
        TradeMonitor.Configure(TradeMode);
        AutoRunMonitor.UpdateEnabledApps(Settings.AppAutoRunProcesses);
        Coordinator.StateChanged += snap =>
        {
            Sound.PlayForState(snap.State);
        };
    }

    public ServerConfig GetEffectiveServerConfig(ProfileRecord profile)
    {
        if (string.IsNullOrWhiteSpace(profile.CleanIpOverride))
            return profile.ServerConfig;

        // Clone via JSON so original config stays intact; keep original SNI/WsHost and override only entry address
        var json = JsonSerializer.Serialize(profile.ServerConfig);
        var cloned = JsonSerializer.Deserialize<ServerConfig>(json)!;
        if (string.IsNullOrWhiteSpace(cloned.Stream.Sni)) cloned.Stream.Sni = cloned.Server;
        if (string.IsNullOrWhiteSpace(cloned.Stream.WsHost) && cloned.Stream.Transport is TransportType.Ws or TransportType.HttpUpgrade or TransportType.Xhttp)
            cloned.Stream.WsHost = cloned.Server;
        cloned.Server = profile.CleanIpOverride.Trim();
        return cloned;
    }

    public ProfileRecord? SelectedProfile =>
        Profiles.FirstOrDefault(p => p.Id == SelectedProfileId) ?? Profiles.FirstOrDefault();

    public void SaveSettings()
    {
        Sound.Enabled = Settings.SoundEffectsEnabled;
        AutoRunMonitor.UpdateEnabledApps(Settings.AppAutoRunProcesses);
        Vault.PutJson("settings", Settings);
        ApplyStartWithWindows(Settings.StartWithWindows);
        DataChanged?.Invoke();
    }

    public void SaveTradeMode()
    {
        Vault.PutJson("trademode", TradeMode);
        TradeMonitor.Configure(TradeMode);
        DataChanged?.Invoke();
    }

    public void SaveProfiles()
    {
        Vault.PutJson("profiles", Profiles);
        if (SelectedProfileId != null) Vault.PutString("selected_profile_id", SelectedProfileId);
        DataChanged?.Invoke();
    }

    public void SaveSubscriptions()
    {
        Vault.PutJson("subscriptions", Subscriptions);
        DataChanged?.Invoke();
    }

    public void SaveWgTunnels()
    {
        Vault.PutJson("wgtunnels", WgTunnels);
        DataChanged?.Invoke();
    }

    public void SaveOvpnProfiles()
    {
        Vault.PutJson("ovpnprofiles", OvpnProfiles);
        DataChanged?.Invoke();
    }

    public (string? User, string? Pass) GetOvpnCreds(string profileId)
    {
        var raw = Vault.GetString("ovpn_creds_" + profileId);
        if (string.IsNullOrEmpty(raw)) return (null, null);
        var parts = raw.Split('\n', 2);
        return (parts[0], parts.Length > 1 ? parts[1] : "");
    }

    public void SetOvpnCreds(string profileId, string user, string pass)
    {
        Vault.PutString("ovpn_creds_" + profileId, $"{user}\n{pass}");
    }

    public string SmartImportText(string rawText, string? nameHint = null, string? subscriptionId = null)
    {
        var sniff = ConfigSniffer.Sniff(rawText);
        switch (sniff.Kind)
        {
            case SniffKind.ShareLink:
            case SniffKind.LinkList:
            {
                var batch = LinkParser.ParseMany(sniff.Text);
                if (batch.Configs.Count == 0)
                    throw new ParseException("No valid proxy links found: " + string.Join("; ", batch.Errors.Take(3)));
                int added = AddServerConfigs(batch.Configs, batch.Configs.Count == 1 ? nameHint : null, subscriptionId);
                return $"{added} profile(s) imported" + (batch.Errors.Count > 0 ? $" ({batch.Errors.Count} skipped)" : "");
            }
            case SniffKind.JsonConfig:
            {
                var list = JsonAndClashParsers.ParseJson(sniff.Text);
                if (list.Count == 0) throw new ParseException("JSON config contains no proxy outbounds.");
                int added = AddServerConfigs(list, list.Count == 1 ? nameHint : null, subscriptionId);
                return $"{added} profile(s) imported from JSON";
            }
            case SniffKind.ClashYaml:
            {
                var (list, skipped) = JsonAndClashParsers.ParseClashYaml(sniff.Text);
                if (list.Count == 0) throw new ParseException("Clash YAML contains no supported proxies.");
                int added = AddServerConfigs(list, list.Count == 1 ? nameHint : null, subscriptionId);
                return $"{added} profile(s) imported from Clash YAML" + (skipped.Count > 0 ? $" ({skipped.Count} skipped)" : "");
            }
            case SniffKind.WireGuardConf:
            {
                var cfg = WireGuardConfParser.Parse(sniff.Text, nameHint);
                var rec = new WgTunnelRecord
                {
                    Name = cfg.Tag,
                    ConfText = sniff.Text,
                    Endpoint = $"{cfg.Server}:{cfg.Port}"
                };
                WgTunnels.Add(rec);
                SaveWgTunnels();
                return $"WireGuard tunnel \"{rec.Name}\" imported";
            }
            case SniffKind.OpenVpnConf:
            {
                var parsed = OpenVpnConfParser.Parse(sniff.Text, nameHint);
                if (parsed.ExternalRefs.Count > 0)
                    throw new ParseException("OpenVPN profile references external files (must be self-contained inline): " + string.Join(", ", parsed.ExternalRefs));
                var rec = new OvpnProfileRecord
                {
                    Name = parsed.Name,
                    ConfigText = parsed.ConfigText,
                    Host = parsed.Host,
                    Port = parsed.Port,
                    Proto = parsed.Proto,
                    NeedsUserPass = parsed.NeedsUserPass
                };
                OvpnProfiles.Add(rec);
                SaveOvpnProfiles();
                return $"OpenVPN profile \"{rec.Name}\" imported";
            }
            default:
                throw new ParseException("Unrecognized config format (not a share link, JSON, Clash YAML, WireGuard .conf, or OpenVPN .ovpn).");
        }
    }

    public async Task<string> ImportSubscriptionAsync(string name, string url)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("OtaredVPN-Windows/2.2.0");
        using var resp = await http.GetAsync(url.Trim());
        resp.EnsureSuccessStatusCode();
        var bytes = await resp.Content.ReadAsByteArrayAsync();
        if (bytes.Length > 4 * 1024 * 1024)
            throw new ParseException("Subscription response exceeded 4 MiB safety limit.");
        var body = System.Text.Encoding.UTF8.GetString(bytes);

        var sub = Subscriptions.FirstOrDefault(s => s.Url.Equals(url.Trim(), StringComparison.OrdinalIgnoreCase));
        if (sub == null)
        {
            sub = new SubscriptionRecord { Name = string.IsNullOrWhiteSpace(name) ? new Uri(url).Host : name.Trim(), Url = url.Trim() };
            Subscriptions.Add(sub);
        }
        else
        {
            Profiles.RemoveAll(p => p.SubscriptionId == sub.Id);
        }

        if (resp.Headers.TryGetValues("subscription-userinfo", out var userInfoVals))
        {
            ParseSubscriptionUserInfo(string.Join(";", userInfoVals), sub);
        }

        var summary = SmartImportText(body, null, sub.Id);
        sub.LastUpdatedUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        sub.ProfileCount = Profiles.Count(p => p.SubscriptionId == sub.Id);
        SaveSubscriptions();
        return $"{sub.Name}: {summary}";
    }

    public string ExportBackupJson()
    {
        var payload = new
        {
            version = "2.2.0-windows",
            settings = Settings,
            tradeMode = TradeMode,
            profiles = Profiles,
            subscriptions = Subscriptions,
            wgTunnels = WgTunnels,
            ovpnProfiles = OvpnProfiles
        };
        return JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
    }

    public int ImportBackupJson(string json)
    {
        using var doc = JsonDocument.Parse(json);
        int count = 0;
        if (doc.RootElement.TryGetProperty("profiles", out var pEl))
        {
            var imported = JsonSerializer.Deserialize<List<ProfileRecord>>(pEl.GetRawText()) ?? new();
            foreach (var p in imported)
            {
                if (!Profiles.Any(x => x.ServerConfig.Fingerprint() == p.ServerConfig.Fingerprint()))
                {
                    Profiles.Add(p);
                    count++;
                }
            }
            SaveProfiles();
        }
        return count;
    }

    public string BuildSupportMessage(string topicTitle, string userNotes, bool isPersian)
    {
        var snap = Coordinator.Snapshot;
        var osVer = Environment.OSVersion.VersionString;
        var raw = isPersian
            ? $"""
               سلام پشتیبانی OtaredVPN

               شناسه کاربری: {UserId}
               نسخه برنامه: 2.2.0 (Windows)
               سیستم‌عامل: {osVer}
               هسته فعال: {snap.ActiveEngine?.ToString() ?? Settings.CorePreference.ToString()}
               حالت تونل: {snap.Mode}
               وضعیت اتصال: {snap.State}
               کد خطا: {snap.ErrorCategory?.ToString() ?? "-"}
               موضوع انتخاب‌شده: {topicTitle}

               توضیحات کاربر:
               {(string.IsNullOrWhiteSpace(userNotes) ? "-" : userNotes.Trim())}
               """
            : $"""
               Hello OtaredVPN Support

               User ID: {UserId}
               App Version: 2.2.0 (Windows)
               OS: {osVer}
               Active Core: {snap.ActiveEngine?.ToString() ?? Settings.CorePreference.ToString()}
               Tunnel Mode: {snap.Mode}
               Connection Status: {snap.State}
               Error Code: {snap.ErrorCategory?.ToString() ?? "-"}
               Selected Topic: {topicTitle}

               User Notes:
               {(string.IsNullOrWhiteSpace(userNotes) ? "-" : userNotes.Trim())}
               """;
        return SupportRedactor.Mask(raw);
    }

    private int AddServerConfigs(List<ServerConfig> configs, string? nameHint, string? subId)
    {
        var existing = Profiles.Select(p => p.ServerConfig.Fingerprint()).ToHashSet();
        int added = 0;
        foreach (var c in configs)
        {
            var fp = c.Fingerprint();
            if (existing.Contains(fp)) continue;
            existing.Add(fp);
            var rec = new ProfileRecord
            {
                DisplayName = string.IsNullOrWhiteSpace(nameHint) ? (string.IsNullOrWhiteSpace(c.Tag) ? $"{c.Server}:{c.Port}" : c.Tag) : nameHint,
                ServerConfig = c,
                SubscriptionId = subId
            };
            Profiles.Add(rec);
            if (SelectedProfileId == null) SelectedProfileId = rec.Id;
            added++;
        }
        SaveProfiles();
        return added;
    }

    private static void ParseSubscriptionUserInfo(string header, SubscriptionRecord sub)
    {
        foreach (var part in header.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var kv = part.Split('=', 2);
            if (kv.Length != 2 || !long.TryParse(kv[1].Trim(), out var val)) continue;
            switch (kv[0].Trim().ToLowerInvariant())
            {
                case "upload": sub.UploadBytes = val; break;
                case "download": sub.DownloadBytes = val; break;
                case "total": sub.TotalBytes = val; break;
                case "expire": sub.ExpireUnixSec = val; break;
            }
        }
    }

    private static void ApplyStartWithWindows(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
            if (key == null) return;
            if (enable)
            {
                var exe = Environment.ProcessPath;
                if (!string.IsNullOrWhiteSpace(exe))
                    key.SetValue("OtaredVPN", $"\"{exe}\" --minimized");
            }
            else
            {
                key.DeleteValue("OtaredVPN", throwOnMissingValue: false);
            }
        }
        catch { /* best-effort */ }
    }

    private static string ResolveEnginesDir()
    {
        var local = Path.Combine(AppContext.BaseDirectory, "engines");
        if (Directory.Exists(local)) return local;
        var dev = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "engines"));
        return Directory.Exists(dev) ? dev : local;
    }

    public void Dispose()
    {
        TradeMonitor.Dispose();
        Coordinator.Dispose();
    }
}
