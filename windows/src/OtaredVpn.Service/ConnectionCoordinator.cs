using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using OtaredVpn.Core.Builders;
using OtaredVpn.Core.Models;
using OtaredVpn.Core.Parsers;

namespace OtaredVpn.Service;

/// <summary>
/// Single-TUN / single-owner ConnectionCoordinator:
///  - SemaphoreSlim arbitration mutex + monotonic transitionSeq
///  - Auto / Manual Proxy Core selection (sing-box vs Xray-core; WireGuard & OpenVPN stay independent)
///  - Zero open local proxy ports in TUN mode; ephemeral random loopback port in System Proxy mode
///  - Real "Connected" gate (Connecting -> Verifying -> Connected only after real data passes through)
///  - Guaranteed System Proxy / DNS / temp-file cleanup on stop or crash
/// </summary>
public sealed class ConnectionCoordinator : IDisposable
{
    private readonly string _enginesDir;
    private readonly SystemProxyManager _proxyManager;
    private readonly EngineProcessHost _host = new();
    private readonly SemaphoreSlim _mutex = new(1, 1);
    private long _transitionSeq;
    private DateTimeOffset _lastOwnTeardownUtc = DateTimeOffset.MinValue;
    private CancellationTokenSource? _activeConnectCts;

    private ConnectionSnapshot _snapshot = new(
        ConnectionState.Disconnected, null, TunnelMode.SystemProxy, null, null, null, null, 0, 0, 0, 0, 0);

    public event Action<ConnectionSnapshot>? StateChanged;
    public event Action<string>? LogEmitted;

    public ConnectionCoordinator(string enginesDir, SystemProxyManager? proxyManager = null)
    {
        _enginesDir = enginesDir;
        _proxyManager = proxyManager ?? new SystemProxyManager();
        _proxyManager.RestoreIfDirty();

        _host.LogReceived += line => LogEmitted?.Invoke(line);
        _host.ExitedUnexpectedly += code =>
        {
            if (_snapshot.State is ConnectionState.Connected or ConnectionState.Connecting or ConnectionState.Verifying)
            {
                _ = HandleUnexpectedExitAsync(code);
            }
        };
    }

    public ConnectionSnapshot Snapshot => _snapshot;
    public IReadOnlyList<string> GetRecentLogs() => _host.SnapshotLogs();

    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static int PickFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    public async Task<ConnectionSnapshot> ConnectProxyAsync(
        ServerConfig config,
        AppSettings settings,
        EngineId? explicitEngine,
        TunnelMode mode,
        CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        var seq = Interlocked.Increment(ref _transitionSeq);
        var engine = explicitEngine ?? CoreSelector.Resolve(config, settings.CorePreference).Engine;
        try
        {
            _activeConnectCts?.Cancel();
            _activeConnectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var token = _activeConnectCts.Token;

            await StopInternalLockedAsync();

            if (mode == TunnelMode.Tun && !IsElevated())
            {
                return PublishError(engine, mode, config.Tag, EngineErrorCategory.TunCreationFailed,
                    "TUN mode requires Administrator privileges. Switch to System Proxy mode or run as Administrator.");
            }

            if (HasExternalVpnConflict())
            {
                return PublishError(engine, mode, config.Tag, EngineErrorCategory.ExternalVpnConflict,
                    "Another active VPN adapter was detected. Disconnect the external VPN first.");
            }

            // Xray-core 26.12.22 prohibits plaintext VLESS (security=none) on public IPs;
            // auto-fallback to sing-box 1.14.11 so the user's plaintext VLESS config connects cleanly!
            if (engine == EngineId.Xray &&
                config.Type == ConfigType.Vless &&
                config.Stream.Security == SecurityType.None &&
                config.Stream.Transport != TransportType.Xhttp)
            {
                LogEmitted?.Invoke("[Otared] Xray 26.12.22 blocks plaintext VLESS on public IPs — auto-switching to sing-box 1.14.11.");
                engine = EngineId.SingBox;
            }

            Publish(new ConnectionSnapshot(ConnectionState.Connecting, engine, mode, config.Tag, null, null, null, 0, 0, 0, 0, 0));

            int activeHttpPort = 0;
            if (engine == EngineId.Xray)
            {
                if (mode == TunnelMode.Tun)
                {
                    return PublishError(engine, mode, config.Tag, EngineErrorCategory.TunCreationFailed,
                        "Xray-core runs in System Proxy mode on Windows. Switch Tunnel Mode to System Proxy.");
                }
                int socksPort = PickFreeLoopbackPort();
                int httpPort = PickFreeLoopbackPort();
                while (httpPort == socksPort) httpPort = PickFreeLoopbackPort();

                var xrayJson = XrayConfigBuilder.Build(config, settings, socksPort, httpPort);
                var cfgPath = _host.WriteTempConfig("xray_runtime.json", xrayJson);
                var xrayExe = Path.Combine(_enginesDir, "xray.exe");
                await _host.StartAsync(xrayExe, $"run -c \"{cfgPath}\"", _enginesDir, token);
                await Task.Delay(700, token);
                if (!_host.IsRunning)
                    throw new InvalidOperationException("xray.exe exited immediately — check logs or run Connection Doctor.");
                activeHttpPort = httpPort;
                _proxyManager.Enable($"127.0.0.1:{httpPort}");
            }
            else
            {
                // sing-box handles both proxy protocols and WireGuard (core-mode)
                // ZERO local proxy ports in TUN mode; ephemeral port in System Proxy mode
                int mixedPort = mode == TunnelMode.SystemProxy ? PickFreeLoopbackPort() : 0;
                var sbJson = SingBoxConfigBuilder.Build(config, settings, mode, mixedPort);
                var cfgPath = _host.WriteTempConfig("singbox_runtime.json", sbJson);
                var sbExe = Path.Combine(_enginesDir, "sing-box.exe");

                var startedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                void OnSbLog(string line)
                {
                    if (line.Contains("sing-box started", StringComparison.OrdinalIgnoreCase))
                        startedTcs.TrySetResult(true);
                }
                _host.LogReceived += OnSbLog;
                try
                {
                    await _host.StartAsync(sbExe, $"run -c \"{cfgPath}\"", _enginesDir, token);
                    using var startTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    startTimeout.CancelAfter(config.Type == ConfigType.WireGuard ? 5000 : 2500);
                    using var reg = startTimeout.Token.Register(() => startedTcs.TrySetResult(false));
                    await startedTcs.Task;
                }
                finally
                {
                    _host.LogReceived -= OnSbLog;
                }

                // WireGuard needs a short settle window after "sing-box started" so its peer socket initializes
                if (config.Type == ConfigType.WireGuard)
                    await Task.Delay(1200, token);
                else
                    await Task.Delay(350, token);

                if (!_host.IsRunning)
                    throw new InvalidOperationException("sing-box.exe exited immediately — check logs or run Connection Doctor.");
                if (mode == TunnelMode.SystemProxy)
                {
                    activeHttpPort = mixedPort;
                    _proxyManager.Enable($"127.0.0.1:{mixedPort}");
                }
            }

            if (seq != Volatile.Read(ref _transitionSeq))
                return _snapshot;

            // Real "Connected" gate: verify actual data passes through the tunnel before turning green!
            Publish(new ConnectionSnapshot(ConnectionState.Verifying, engine, mode, config.Tag, null, null, null, 0, 0, 0, 0, activeHttpPort));
            var proxyUrl = mode == TunnelMode.SystemProxy && activeHttpPort > 0 ? $"http://127.0.0.1:{activeHttpPort}" : null;
            int maxRounds = config.Type == ConfigType.WireGuard ? 3 : 2;
            bool dataPassed = await VerifyRealEgressAsync(proxyUrl, Math.Clamp(settings.ConnectTimeoutSec, 5, 15), maxRounds, token);
            if (!dataPassed)
            {
                var recent = string.Join(" | ", _host.SnapshotLogs().TakeLast(8));
                if (config.Type == ConfigType.WireGuard)
                {
                    if (recent.Contains("WireGuard is not ready yet", StringComparison.OrdinalIgnoreCase))
                        throw new TimeoutException("WireGuard endpoint did not finish initializing (DNS/peer handshake timeout). Run Connection Doctor.");
                    throw new TimeoutException("WireGuard handshake/DNS timed out — UDP port may be blocked by your ISP, peer is offline, or another device is using the same WireGuard key. Run Connection Doctor.");
                }
                throw new TimeoutException("Core started, but no data passed through the tunnel (egress verification timed out). Run Connection Doctor.");
            }

            if (seq != Volatile.Read(ref _transitionSeq))
                return _snapshot;

            Publish(new ConnectionSnapshot(ConnectionState.Connected, engine, mode, config.Tag, null, null, DateTimeOffset.UtcNow, 0, 0, 0, 0, activeHttpPort));
            return _snapshot;
        }
        catch (OperationCanceledException)
        {
            await StopInternalLockedAsync();
            Publish(new ConnectionSnapshot(ConnectionState.Disconnected, null, mode, null, null, null, null, 0, 0, 0, 0, 0));
            return _snapshot;
        }
        catch (Exception ex)
        {
            await StopInternalLockedAsync();
            var cat = EngineErrorClassifier.Classify(ex.Message);
            return PublishError(engine, mode, config.Tag, cat, ex.Message);
        }
        finally
        {
            _mutex.Release();
        }
    }

    private static async Task<bool> VerifyRealEgressAsync(string? proxyUrl, int timeoutSec, int maxRounds, CancellationToken ct)
    {
        string[] probeUrls = { "https://cp.cloudflare.com/generate_204", "https://www.gstatic.com/generate_204" };
        using var handler = new HttpClientHandler();
        if (!string.IsNullOrWhiteSpace(proxyUrl))
        {
            handler.Proxy = new WebProxy(proxyUrl);
            handler.UseProxy = true;
        }
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("OtaredVPN-Probe/2.2");

        for (int round = 0; round < Math.Max(1, maxRounds); round++)
        {
            foreach (var url in probeUrls)
            {
                try
                {
                    using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                    if ((int)resp.StatusCode is >= 200 and < 400)
                        return true;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch { /* try fallback probe */ }
            }
            if (round + 1 < maxRounds)
                await Task.Delay(1200, ct);
        }
        return false;
    }

    public async Task<ConnectionSnapshot> ConnectOpenVpnAsync(
        OvpnProfileRecord profile,
        string? username,
        string? password,
        CancellationToken ct = default)
    {
        await _mutex.WaitAsync(ct);
        var seq = Interlocked.Increment(ref _transitionSeq);
        try
        {
            _activeConnectCts?.Cancel();
            _activeConnectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var token = _activeConnectCts.Token;

            await StopInternalLockedAsync();

            if (!IsElevated())
            {
                return PublishError(EngineId.OpenVpn, TunnelMode.Tun, profile.Name, EngineErrorCategory.TunCreationFailed,
                    "OpenVPN TUN mode requires Administrator privileges. Click 'Restart as Administrator' or run Connection Doctor.");
            }

            if (HasExternalVpnConflict())
            {
                return PublishError(EngineId.OpenVpn, TunnelMode.Tun, profile.Name, EngineErrorCategory.ExternalVpnConflict,
                    "Another active VPN adapter was detected on this PC. Disconnect the other VPN first.");
            }

            var parsed = OpenVpnConfParser.Parse(profile.ConfigText, profile.Name);
            if (parsed.ExternalRefs.Count > 0)
            {
                return PublishError(EngineId.OpenVpn, TunnelMode.Tun, profile.Name, EngineErrorCategory.InvalidProfile,
                    $"OpenVPN profile is not self-contained: {string.Join(", ", parsed.ExternalRefs)}");
            }

            Publish(new ConnectionSnapshot(ConnectionState.Connecting, EngineId.OpenVpn, TunnelMode.Tun, profile.Name, null, null, null, 0, 0, 0, 0, 0));

            var ovpnExe = Path.Combine(_enginesDir, "openvpn", "openvpn.exe");
            // Strip bare 'auth-user-pass' line so OpenVPN 2.7 never prompts stdin when we pass --auth-user-pass <file>
            var cleanedOvpn = string.Join("\n", parsed.ConfigText
                .Split('\n')
                .Where(l => !l.Trim().Equals("auth-user-pass", StringComparison.OrdinalIgnoreCase)));
            var cfgPath = _host.WriteTempConfig("otared_runtime.ovpn", cleanedOvpn);
            var args = $"--config \"{cfgPath}\" --windows-driver wintun --auth-retry nointeract --verb 3";
            if (!cleanedOvpn.Contains("data-ciphers", StringComparison.OrdinalIgnoreCase))
                args += " --data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC";

            if (parsed.NeedsUserPass)
            {
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                {
                    return PublishError(EngineId.OpenVpn, TunnelMode.Tun, profile.Name, EngineErrorCategory.AuthenticationFailed,
                        "OpenVPN profile requires username and password.");
                }
                var authPath = _host.WriteTempConfig("ovpn_auth.txt", $"{username}\n{password}\n");
                args += $" --auth-user-pass \"{authPath}\"";
            }

            var connectedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            string? fatalReason = null;
            void OnLog(string line)
            {
                if (line.Contains("Initialization Sequence Completed", StringComparison.OrdinalIgnoreCase))
                    connectedTcs.TrySetResult(true);
                else if (line.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase))
                {
                    fatalReason = "AUTH_FAILED: Username/password rejected or account expired/in use on another device.";
                    connectedTcs.TrySetResult(false);
                }
                else if (line.Contains("TLS key negotiation failed", StringComparison.OrdinalIgnoreCase) ||
                         line.Contains("TLS Error", StringComparison.OrdinalIgnoreCase))
                {
                    fatalReason = "TLS handshake failed — OpenVPN UDP/TCP port may be blocked by your ISP or server is offline.";
                    connectedTcs.TrySetResult(false);
                }
                else if (line.Contains("Exiting due to fatal error", StringComparison.OrdinalIgnoreCase))
                {
                    fatalReason ??= line;
                    connectedTcs.TrySetResult(false);
                }
            }

            _host.LogReceived += OnLog;
            try
            {
                await _host.StartAsync(ovpnExe, args, Path.Combine(_enginesDir, "openvpn"), token);
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
                using var reg = timeoutCts.Token.Register(() => connectedTcs.TrySetCanceled());
                var ok = await connectedTcs.Task;
                if (!ok) throw new InvalidOperationException(fatalReason ?? "OpenVPN failed to establish tunnel.");
            }
            catch (TaskCanceledException) when (!token.IsCancellationRequested)
            {
                throw new TimeoutException(fatalReason ?? "OpenVPN handshake timed out (25s) — server unreachable or port blocked.");
            }
            finally
            {
                _host.LogReceived -= OnLog;
            }

            if (seq != Volatile.Read(ref _transitionSeq))
                return _snapshot;

            Publish(new ConnectionSnapshot(ConnectionState.Verifying, EngineId.OpenVpn, TunnelMode.Tun, profile.Name, null, null, null, 0, 0, 0, 0, 0));
            bool dataPassed = await VerifyRealEgressAsync(null, 8, 2, token);
            if (!dataPassed)
                throw new TimeoutException("OpenVPN tunnel established, but no data passed through.");

            Publish(new ConnectionSnapshot(ConnectionState.Connected, EngineId.OpenVpn, TunnelMode.Tun, profile.Name, null, null, DateTimeOffset.UtcNow, 0, 0, 0, 0, 0));
            return _snapshot;
        }
        catch (OperationCanceledException)
        {
            await StopInternalLockedAsync();
            Publish(new ConnectionSnapshot(ConnectionState.Disconnected, null, TunnelMode.Tun, null, null, null, null, 0, 0, 0, 0, 0));
            return _snapshot;
        }
        catch (Exception ex)
        {
            await StopInternalLockedAsync();
            var cat = EngineErrorClassifier.Classify(ex.Message);
            return PublishError(EngineId.OpenVpn, TunnelMode.Tun, profile.Name, cat, ex.Message);
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async Task<ConnectionSnapshot> DisconnectAsync()
    {
        Interlocked.Increment(ref _transitionSeq);
        _activeConnectCts?.Cancel();
        await _mutex.WaitAsync();
        try
        {
            Publish(_snapshot with { State = ConnectionState.Disconnecting });
            await StopInternalLockedAsync();
            Publish(new ConnectionSnapshot(ConnectionState.Disconnected, null, _snapshot.Mode, null, null, null, null, 0, 0, 0, 0, 0));
            return _snapshot;
        }
        finally
        {
            _mutex.Release();
        }
    }

    private async Task StopInternalLockedAsync()
    {
        await _host.StopAsync();
        _proxyManager.RestoreIfDirty();
        _lastOwnTeardownUtc = DateTimeOffset.UtcNow;
    }

    private async Task HandleUnexpectedExitAsync(int exitCode)
    {
        await _mutex.WaitAsync();
        try
        {
            if (_snapshot.State is ConnectionState.Disconnected or ConnectionState.Disconnecting) return;
            _proxyManager.RestoreIfDirty();
            _lastOwnTeardownUtc = DateTimeOffset.UtcNow;
            PublishError(_snapshot.ActiveEngine ?? EngineId.SingBox, _snapshot.Mode, _snapshot.ProfileName,
                EngineErrorCategory.UnexpectedEngineExit, $"Engine exited unexpectedly (exit code {exitCode}). System proxy restored.");
        }
        finally
        {
            _mutex.Release();
        }
    }

    private bool HasExternalVpnConflict()
    {
        if ((DateTimeOffset.UtcNow - _lastOwnTeardownUtc).TotalSeconds < 10) return false;
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(ni =>
                ni.OperationalStatus == OperationalStatus.Up &&
                ni.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel &&
                !ni.Name.Contains("Otared", StringComparison.OrdinalIgnoreCase) &&
                !ni.Description.Contains("Teredo", StringComparison.OrdinalIgnoreCase) &&
                !ni.Description.Contains("Microsoft", StringComparison.OrdinalIgnoreCase));
        }
        catch { return false; }
    }

    private ConnectionSnapshot PublishError(EngineId engine, TunnelMode mode, string? profile, EngineErrorCategory cat, string msg)
    {
        var snap = new ConnectionSnapshot(ConnectionState.Error, engine, mode, profile, cat, msg, null, 0, 0, 0, 0, 0);
        Publish(snap);
        return snap;
    }

    private void Publish(ConnectionSnapshot snap)
    {
        _snapshot = snap;
        StateChanged?.Invoke(snap);
    }

    public void Dispose()
    {
        _activeConnectCts?.Cancel();
        _host.Dispose();
        _proxyManager.RestoreIfDirty();
        _mutex.Dispose();
    }
}
