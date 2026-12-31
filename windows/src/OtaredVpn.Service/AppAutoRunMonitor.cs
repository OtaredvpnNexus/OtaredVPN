using System.Diagnostics;
using System.Runtime.InteropServices;

namespace OtaredVpn.Service;

public sealed record DesktopAutoRunApp(string ExeName, string NameEn, string NameFa, string CategoryFa);

/// <summary>
/// Real App Auto-Run (اپ‌ران) monitor for Windows:
///  - All apps are OFF by default on first install (0% idle CPU).
///  - When >= 1 app is enabled, checks the active foreground window process every 2s
///    using native Win32 GetForegroundWindow (zero Admin required).
///  - Automatically triggers VPN connection when the user opens any enabled app.
/// </summary>
public sealed class AppAutoRunMonitor : IDisposable
{
    public static readonly IReadOnlyList<DesktopAutoRunApp> Catalog = new List<DesktopAutoRunApp>
    {
        new("Telegram.exe", "Telegram Desktop", "تلگرام دسکتاپ", "پیام‌رسان"),
        new("Discord.exe", "Discord", "دیسکورد", "پیام‌رسان"),
        new("WhatsApp.exe", "WhatsApp", "واتساپ", "پیام‌رسان"),
        new("Spotify.exe", "Spotify", "اسپاتیفای", "موسیقی و استریم"),
        new("Binance.exe", "Binance Desktop", "بایننس دسکتاپ", "صرافی و ترید"),
        new("terminal64.exe", "MetaTrader 5", "متاتریدر ۵", "صرافی و ترید"),
        new("terminal.exe", "MetaTrader 4", "متاتریدر ۴", "صرافی و ترید"),
        new("TradingView.exe", "TradingView", "تریدینگ‌ویو", "صرافی و ترید"),
        new("chrome.exe", "Google Chrome", "گوگل کروم", "مرورگر"),
        new("msedge.exe", "Microsoft Edge", "مایکروسافت اج", "مرورگر"),
        new("firefox.exe", "Mozilla Firefox", "فایرفاکس", "مرورگر"),
        new("brave.exe", "Brave Browser", "بریو", "مرورگر"),
        new("Cursor.exe", "Cursor AI IDE", "کرسر AI", "هوش مصنوعی و کدنویسی"),
        new("Code.exe", "VS Code", "وی‌اس کد", "هوش مصنوعی و کدنویسی"),
        new("steam.exe", "Steam", "استیم", "بازی"),
        new("EpicGamesLauncher.exe", "Epic Games", "اپیک گیمز", "بازی"),
        new("Postman.exe", "Postman", "پست‌من", "ابزار توسعه")
    };

    private HashSet<string> _enabledExes = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _cts;
    private string? _lastTriggeredExe;
    private DateTimeOffset _lastTriggeredAt = DateTimeOffset.MinValue;

    public event Action<string>? AutoConnectRequested;

    public void UpdateEnabledApps(IEnumerable<string> exeNames)
    {
        _enabledExes = new HashSet<string>(
            exeNames.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim()),
            StringComparer.OrdinalIgnoreCase);

        if (_enabledExes.Count == 0)
        {
            Stop();
        }
        else if (_cts == null)
        {
            Start();
        }
    }

    private void Start()
    {
        Stop();
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    if (_enabledExes.Count > 0)
                    {
                        var exe = GetForegroundExeName();
                        if (!string.IsNullOrWhiteSpace(exe) && _enabledExes.Contains(exe))
                        {
                            var now = DateTimeOffset.UtcNow;
                            if (!string.Equals(exe, _lastTriggeredExe, StringComparison.OrdinalIgnoreCase) ||
                                (now - _lastTriggeredAt).TotalSeconds > 20)
                            {
                                _lastTriggeredExe = exe;
                                _lastTriggeredAt = now;
                                AutoConnectRequested?.Invoke(exe);
                            }
                        }
                        else if (!string.IsNullOrWhiteSpace(exe) &&
                                 !exe.Equals("OtaredVPN.exe", StringComparison.OrdinalIgnoreCase))
                        {
                            _lastTriggeredExe = null;
                        }
                    }
                    await Task.Delay(2000, ct);
                }
                catch (OperationCanceledException) { break; }
                catch { }
            }
        }, ct);
    }

    private void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        _cts?.Dispose();
        _cts = null;
    }

    private static string? GetForegroundExeName()
    {
        try
        {
            var hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return null;
            _ = GetWindowThreadProcessId(hwnd, out uint pid);
            if (pid == 0) return null;
            using var proc = Process.GetProcessById((int)pid);
            return proc.ProcessName + ".exe";
        }
        catch { return null; }
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    public void Dispose() => Stop();
}
