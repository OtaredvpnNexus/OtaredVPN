namespace OtaredVpn.Core.Models;

public sealed class RoutingRuleRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string MatchType { get; set; } = "domain_suffix"; // domain_suffix | domain_keyword | ip_cidr
    public string Pattern { get; set; } = "";
    public string Action { get; set; } = "direct"; // direct | proxy | block
}

public sealed class AppSettings
{
    public int TunMtu { get; set; } = 9000;
    public string TunStack { get; set; } = "mixed"; // system | gvisor | mixed
    public string DnsStrategy { get; set; } = "prefer_ipv4"; // prefer_ipv4 | prefer_ipv6 | ipv4_only | ipv6_only
    public string RemoteDns { get; set; } = "1.1.1.1";
    public string DirectDns { get; set; } = "223.5.5.5";
    public bool BlockAds { get; set; }
    public bool BlockYouTubeAds { get; set; }
    public bool BlockQuic { get; set; }
    public bool BypassLan { get; set; } = true;
    public bool DirectIranSites { get; set; } = true;
    public bool LanSharing { get; set; }
    public bool TlsFragment { get; set; }
    public string UtlsFingerprint { get; set; } = "chrome"; // chrome | firefox | safari | ios | random | none
    public bool AllowBypass { get; set; }
    public bool AutoReconnect { get; set; } = true;
    public bool AutoConnect { get; set; }
    public int ConnectTimeoutSec { get; set; } = 6;

    // 3-way Proxy Core Preference: Auto (default) | SingBox | Xray
    // OpenVPN and WireGuard remain completely separate engines.
    public ProxyCorePreference CorePreference { get; set; } = ProxyCorePreference.Auto;
    public TunnelMode PreferredTunnelMode { get; set; } = TunnelMode.SystemProxy;
    public bool AllowPlaintextVlessTrojan { get; set; } = true;

    // Custom domain / IP routing rules
    public List<RoutingRuleRecord> CustomRoutes { get; set; } = new();

    // Per-process split tunneling (Windows equivalent of Android per-app proxy)
    public bool SplitTunnelEnabled { get; set; }
    public bool SplitTunnelExcludeMode { get; set; } = true;
    public List<string> SplitTunnelProcesses { get; set; } = new();

    // App Auto-Run (اپ‌ران) — empty by default so ALL apps start OFF on fresh install
    public List<string> AppAutoRunProcesses { get; set; } = new();

    // UI, localization, motion, sound
    public string Language { get; set; } = "system"; // system | en | fa
    public string Theme { get; set; } = "system"; // system | dark | light
    public bool SimpleMode { get; set; }
    public bool FirstRunGuideDismissed { get; set; }
    public bool AnimationsEnabled { get; set; } = true;
    public bool SoundEffectsEnabled { get; set; } = true;
    public bool StartWithWindows { get; set; }
    public bool StartMinimizedToTray { get; set; }

    // Subscriptions
    public bool SubAutoUpdate { get; set; } = true;
    public int SubAutoUpdateHours { get; set; } = 12;
}

public sealed class TradeModeSettings
{
    public bool Enabled { get; set; }
    public int HealthIntervalSec { get; set; } = 30;
    public bool TimelineEnabled { get; set; } = true;
    public bool RecorderEnabled { get; set; } = true;
    public string? PrimaryProfileId { get; set; }
    public bool HandoverGuard { get; set; } = true;
    public int SessionQuotaMb { get; set; }
    public bool SmartFailback { get; set; } = true;
    public bool BrokerMonitor { get; set; } = true;
    public string BrokerEndpoint { get; set; } = "";
    public bool MtuOptimizer { get; set; } = true;
    public bool StabilityMonitor { get; set; } = true;
    public int StallThresholdSec { get; set; } = 20;
    public bool InterruptionAlerts { get; set; } = true;
    public bool IpLock { get; set; }
    public string ApprovedExitIp { get; set; } = "";
    public string BaselineExitIp { get; set; } = "";
    public bool IpChangeAlerts { get; set; } = true;
    public string IpLockPolicy { get; set; } = "alert"; // alert | recover | blackhole
    public bool Failover { get; set; } = true;
    public int FailoverThreshold { get; set; } = 2;
    public bool KillSwitchArmed { get; set; }
    public bool DnsGuard { get; set; } = true;
    public bool IntegrityMonitor { get; set; } = true;
    public bool Guardian { get; set; } = true;
    public bool ClockGuard { get; set; } = true;
    public bool IpMonitor { get; set; } = true;
    public bool SmartSelection { get; set; } = true;
    public string ProtectionMode { get; set; } = "standard"; // standard | strict_ip | maximum
    public bool SmartRecovery { get; set; } = true;
    public bool Ipv6Protect { get; set; } = true;
    public bool AuditGate { get; set; }
    /// <summary>Blocks/warns if exit IP lands in exchange-sanctioned countries (IR, US, CA, GB, KP, SY, CU, RU, BY).</summary>
    public bool SanctionedCountryGuard { get; set; } = true;
    /// <summary>Verifies Windows system timezone matches exit IP timezone to prevent exchange/prop-firm fingerprint flags.</summary>
    public bool TimezoneMatchGuard { get; set; } = true;
}

public sealed class ProfileRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string DisplayName { get; set; } = "";
    public ServerConfig ServerConfig { get; set; } = new();
    /// <summary>
    /// Optional verified Clean-IP / custom entry IPv4 override (keeps original SNI/Host intact).
    /// </summary>
    public string? CleanIpOverride { get; set; }
    public string? SubscriptionId { get; set; }
    public bool Favorite { get; set; }
    public int? LastLatencyMs { get; set; }
    public long AddedAtUnixMs { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
}

public sealed class SubscriptionRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public long LastUpdatedUnixMs { get; set; }
    public int ProfileCount { get; set; }

    // Parsed from subscription-userinfo HTTP header
    public long UploadBytes { get; set; }
    public long DownloadBytes { get; set; }
    public long TotalBytes { get; set; }
    public long ExpireUnixSec { get; set; }

    public long UsedBytes => UploadBytes + DownloadBytes;
    public long RemainingBytes => TotalBytes > 0 ? Math.Max(0, TotalBytes - UsedBytes) : -1;
    public bool IsExpired => ExpireUnixSec > 0 && ExpireUnixSec < DateTimeOffset.UtcNow.ToUnixTimeSeconds();
}

public sealed class WgTunnelRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public string ConfText { get; set; } = "";
    public string Endpoint { get; set; } = "";
    public long AddedAtUnixMs { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
}

public sealed class OvpnProfileRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "";
    public string ConfigText { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Proto { get; set; } = "udp";
    public bool NeedsUserPass { get; set; }
    public long AddedAtUnixMs { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
}
