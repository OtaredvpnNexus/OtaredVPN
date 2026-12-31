using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;
using WpfApp = System.Windows.Application;
using WpfColor = System.Windows.Media.Color;

namespace OtaredVpn.App.Services;

/// <summary>
/// Exact OtaredVPN Unified Design System (from Android Theme.kt):
/// Graphite/Alabaster surfaces + Champagne Gold accents + Semantic VPN state colors.
/// Applies instantly without restart and syncs Windows 11 DWM title bar dark mode.
/// </summary>
public static class ThemeManager
{
    public static bool IsDarkActive { get; private set; } = true;

    public static bool ResolveDark(string themeSetting) => themeSetting?.ToLowerInvariant() switch
    {
        "dark" => true,
        "light" => false,
        _ => IsWindowsDarkMode()
    };

    public static void Apply(string themeSetting, Window? window = null)
    {
        var dark = ResolveDark(themeSetting);
        IsDarkActive = dark;
        var res = WpfApp.Current.Resources;

        if (dark)
        {
            SetBrush(res, "BgBrush", "#090B10");
            SetBrush(res, "SurfaceBrush", "#11151E");
            SetBrush(res, "SurfaceHiBrush", "#191F2C");
            SetBrush(res, "BorderBrushToken", "#283142");
            SetBrush(res, "TextPrimaryBrush", "#F4F6FA");
            SetBrush(res, "TextSecondaryBrush", "#A8B3C5");
            SetBrush(res, "TextFaintBrush", "#8290A6");
            SetBrush(res, "AccentGoldBrush", "#DFC080");
            SetBrush(res, "AccentGoldSoftBrush", "#29DFC080");
            SetBrush(res, "ButtonPrimaryBgBrush", "#DFC080");
            SetBrush(res, "ButtonPrimaryFgBrush", "#090B10");
            SetBrush(res, "LiveBrush", "#34D399");
            SetBrush(res, "LiveSoftBrush", "#2434D399");
            SetBrush(res, "InfoBrush", "#38BDF8");
            SetBrush(res, "InfoSoftBrush", "#2438BDF8");
            SetBrush(res, "WarningBrush", "#FBBF24");
            SetBrush(res, "WarningSoftBrush", "#24FBBF24");
            SetBrush(res, "DangerBrush", "#F87171");
            SetBrush(res, "DangerSoftBrush", "#24F87171");
        }
        else
        {
            SetBrush(res, "BgBrush", "#F5F4F0");
            SetBrush(res, "SurfaceBrush", "#FFFFFF");
            SetBrush(res, "SurfaceHiBrush", "#EAE8E1");
            SetBrush(res, "BorderBrushToken", "#D6D3C9");
            SetBrush(res, "TextPrimaryBrush", "#111318");
            SetBrush(res, "TextSecondaryBrush", "#474E5C");
            SetBrush(res, "TextFaintBrush", "#636B7A");
            SetBrush(res, "AccentGoldBrush", "#9A7430");
            SetBrush(res, "AccentGoldSoftBrush", "#229A7430");
            SetBrush(res, "ButtonPrimaryBgBrush", "#9A7430");
            SetBrush(res, "ButtonPrimaryFgBrush", "#FFFFFF");
            SetBrush(res, "LiveBrush", "#059669");
            SetBrush(res, "LiveSoftBrush", "#1E059669");
            SetBrush(res, "InfoBrush", "#0284C7");
            SetBrush(res, "InfoSoftBrush", "#1E0284C7");
            SetBrush(res, "WarningBrush", "#D97706");
            SetBrush(res, "WarningSoftBrush", "#1ED97706");
            SetBrush(res, "DangerBrush", "#DC2626");
            SetBrush(res, "DangerSoftBrush", "#1EDC2626");
        }

        if (window != null) ApplyWindowDarkTitleBar(window, dark);
    }

    public static void ApplyWindowDarkTitleBar(Window window, bool dark)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero) return;
            int val = dark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, 20, ref val, sizeof(int));
        }
        catch { /* older Windows build */ }
    }

    private static void SetBrush(ResourceDictionary res, string key, string hex)
    {
        var color = (WpfColor)System.Windows.Media.ColorConverter.ConvertFromString(hex);
        res[key] = new SolidColorBrush(color);
    }

    private static bool IsWindowsDarkMode()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            var val = key?.GetValue("AppsUseLightTheme");
            return val is int i && i == 0;
        }
        catch { return true; }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
