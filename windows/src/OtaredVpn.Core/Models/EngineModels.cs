namespace OtaredVpn.Core.Models;

public enum EngineId
{
    SingBox,
    Xray,
    WireGuard,
    OpenVpn
}

/// <summary>
/// Proxy core selection mode (OpenVPN and WireGuard remain completely independent).
/// </summary>
public enum ProxyCorePreference
{
    Auto,
    SingBox,
    Xray
}

public sealed record CoreSelectionResult(EngineId Engine, string ReasonEn, string ReasonFa, bool IsAuto);

public static class CoreSelector
{
    public static CoreSelectionResult Resolve(ServerConfig config, ProxyCorePreference preference)
    {
        if (preference == ProxyCorePreference.SingBox)
            return new CoreSelectionResult(EngineId.SingBox, "Manual selection: sing-box", "انتخاب دستی: sing-box", false);

        if (preference == ProxyCorePreference.Xray)
            return new CoreSelectionResult(EngineId.Xray, "Manual selection: Xray-core", "انتخاب دستی: Xray-core", false);

        // Auto mode: pick the best core for the protocol & transport
        if (config.Stream.Transport == TransportType.Xhttp ||
            string.Equals(config.Stream.UnsupportedTransport, "xhttp", StringComparison.OrdinalIgnoreCase))
        {
            return new CoreSelectionResult(
                EngineId.Xray,
                "Auto: Xray-core selected for native XHTTP/SplitHTTP transport",
                "خودکار: Xray-core برای پشتیبانی بومی از XHTTP انتخاب شد",
                true);
        }

        if (config.Type is ConfigType.Hysteria2 or ConfigType.Tuic or ConfigType.AnyTls or ConfigType.WireGuard
            or ConfigType.Hysteria1 or ConfigType.Socks or ConfigType.Http or ConfigType.Snell or ConfigType.Ssh or ConfigType.Naive)
        {
            return new CoreSelectionResult(
                EngineId.SingBox,
                $"Auto: sing-box selected for {config.Type.DisplayName()}",
                $"خودکار: sing-box برای پروتکل {config.Type.DisplayName()} انتخاب شد",
                true);
        }

        return new CoreSelectionResult(
            EngineId.SingBox,
            "Auto: sing-box selected (default proxy core)",
            "خودکار: sing-box انتخاب شد (هسته پیش‌فرض)",
            true);
    }
}

public enum ConnectionState
{
    Disconnected,
    Connecting,
    Verifying,
    Connected,
    Reconnecting,
    Disconnecting,
    Error
}

public enum TunnelMode
{
    SystemProxy,
    Tun
}

public enum EngineErrorCategory
{
    UnsupportedTransport,
    InvalidProfile,
    CoreInitializationFailed,
    ExternalVpnConflict,
    AuthenticationFailed,
    ServerUnreachable,
    TunCreationFailed,
    EngineStartFailed,
    ConnectionTimeout,
    UnexpectedEngineExit,
    UserCancelled
}

public static class EngineErrorClassifier
{
    public static bool IsFailure(EngineErrorCategory category) =>
        category != EngineErrorCategory.UserCancelled;

    public static EngineErrorCategory Classify(string? raw)
    {
        var t = (raw ?? "").Trim().ToLowerInvariant();
        if (t.Contains("user_cancelled") || t.Contains("connect cancelled") || t.Contains("operation was canceled"))
            return EngineErrorCategory.UserCancelled;
        if (t.Contains("not supported by the sing-box") || t.Contains("unsupported_transport") || t.Contains("unsupported transport") || (t.Contains("xhttp") && t.Contains("not supported")))
            return EngineErrorCategory.UnsupportedTransport;
        if (t.Contains("another vpn") || t.Contains("external_vpn_active") || t.Contains("external_vpn_conflict"))
            return EngineErrorCategory.ExternalVpnConflict;
        if (t.Contains("auth_failed") || t.Contains("authentication failed") || t.Contains("wrong username") || t.Contains("wrong password") || t.Contains("already active"))
            return EngineErrorCategory.AuthenticationFailed;
        if (t.Contains("missing") || t.Contains("invalid") || t.Contains("malformed"))
            return EngineErrorCategory.InvalidProfile;
        if (t.Contains("tun") && (t.Contains("fail") || t.Contains("access is denied") || t.Contains("administrator") || t.Contains("elevation")))
            return EngineErrorCategory.TunCreationFailed;
        if (t.Contains("timeout") || t.Contains("timed out") || t.Contains("no data passed"))
            return EngineErrorCategory.ConnectionTimeout;
        if (t.Contains("binary not found") || t.Contains("init failed") || t.Contains("checksum"))
            return EngineErrorCategory.CoreInitializationFailed;
        if (t.Contains("did not respond") || t.Contains("unreachable") || t.Contains("connection refused"))
            return EngineErrorCategory.ServerUnreachable;
        if (t.Contains("died silently") || t.Contains("exited unexpectedly"))
            return EngineErrorCategory.UnexpectedEngineExit;
        return EngineErrorCategory.EngineStartFailed;
    }
}

public sealed record ConnectionSnapshot(
    ConnectionState State,
    EngineId? ActiveEngine,
    TunnelMode Mode,
    string? ProfileName,
    EngineErrorCategory? ErrorCategory,
    string? ErrorMessage,
    DateTimeOffset? ConnectedAtUtc,
    long RxBytes,
    long TxBytes,
    double DownloadBps,
    double UploadBps,
    int ActiveProxyPort = 0
);
