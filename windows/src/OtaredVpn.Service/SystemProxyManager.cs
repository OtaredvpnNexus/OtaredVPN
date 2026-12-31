using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;

namespace OtaredVpn.Service;

/// <summary>
/// Manages Windows System Proxy (WinINet + HKCU Internet Settings) with crash-safe
/// backup and guaranteed restoration on disconnect, crash, or reboot.
/// </summary>
public sealed class SystemProxyManager
{
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private readonly string _journalPath;

    public SystemProxyManager(string? stateDir = null)
    {
        var dir = stateDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "OtaredVPN",
            "state");
        Directory.CreateDirectory(dir);
        _journalPath = Path.Combine(dir, "proxy_backup.json");
    }

    private sealed record ProxyBackup(int ProxyEnable, string? ProxyServer, string? ProxyOverride);

    public void Enable(string proxyHostPort, string bypassList = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>")
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
        if (key == null) return;

        // Save original user settings only once before overwriting
        if (!File.Exists(_journalPath))
        {
            var backup = new ProxyBackup(
                ProxyEnable: Convert.ToInt32(key.GetValue("ProxyEnable", 0)),
                ProxyServer: key.GetValue("ProxyServer") as string,
                ProxyOverride: key.GetValue("ProxyOverride") as string);
            File.WriteAllText(_journalPath, JsonSerializer.Serialize(backup));
        }

        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        key.SetValue("ProxyServer", proxyHostPort, RegistryValueKind.String);
        key.SetValue("ProxyOverride", bypassList, RegistryValueKind.String);
        NotifyWinInet();
    }

    public void RestoreIfDirty()
    {
        if (!File.Exists(_journalPath)) return;
        try
        {
            var backup = JsonSerializer.Deserialize<ProxyBackup>(File.ReadAllText(_journalPath));
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true);
            if (key != null && backup != null)
            {
                key.SetValue("ProxyEnable", backup.ProxyEnable, RegistryValueKind.DWord);
                if (backup.ProxyServer != null) key.SetValue("ProxyServer", backup.ProxyServer, RegistryValueKind.String);
                else key.DeleteValue("ProxyServer", throwOnMissingValue: false);
                if (backup.ProxyOverride != null) key.SetValue("ProxyOverride", backup.ProxyOverride, RegistryValueKind.String);
                else key.DeleteValue("ProxyOverride", throwOnMissingValue: false);
                NotifyWinInet();
            }
        }
        finally
        {
            try { File.Delete(_journalPath); } catch { /* best-effort */ }
        }
    }

    private static void NotifyWinInet()
    {
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
    }

    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_REFRESH = 37;

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
