using System.Drawing;
using System.IO;
using System.Windows.Forms;
using OtaredVpn.Core.Models;

namespace OtaredVpn.App.Services;

/// <summary>
/// Windows System Tray icon & context menu (replaces Android Notification + Quick Tile + Widget).
/// </summary>
public sealed class TrayService : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _toggleItem;

    public event Action? ShowRequested;
    public event Action? ToggleConnectRequested;
    public event Action? QuitRequested;

    public TrayService()
    {
        var icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "otared.ico");
        _icon = new NotifyIcon
        {
            Icon = File.Exists(icoPath) ? new Icon(icoPath) : SystemIcons.Shield,
            Text = "OtaredVPN — Disconnected",
            Visible = true
        };

        var menu = new ContextMenuStrip();
        _statusItem = new ToolStripMenuItem("OtaredVPN · Disconnected") { Enabled = false };
        _toggleItem = new ToolStripMenuItem("Connect", null, (_, _) => ToggleConnectRequested?.Invoke());
        var showItem = new ToolStripMenuItem("Open OtaredVPN", null, (_, _) => ShowRequested?.Invoke());
        var quitItem = new ToolStripMenuItem("Quit (Disconnect & Restore)", null, (_, _) => QuitRequested?.Invoke());

        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_toggleItem);
        menu.Items.Add(showItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(quitItem);

        _icon.ContextMenuStrip = menu;
        _icon.DoubleClick += (_, _) => ShowRequested?.Invoke();
    }

    public void UpdateState(ConnectionSnapshot snap, bool isPersian)
    {
        var stateLabel = snap.State switch
        {
            ConnectionState.Connected => isPersian ? "متصل" : "Connected",
            ConnectionState.Connecting => isPersian ? "در حال اتصال..." : "Connecting...",
            ConnectionState.Reconnecting => isPersian ? "اتصال مجدد..." : "Reconnecting...",
            ConnectionState.Error => isPersian ? "خطا" : "Error",
            _ => isPersian ? "قطع" : "Disconnected"
        };
        var suffix = string.IsNullOrWhiteSpace(snap.ProfileName) ? "" : $" ({snap.ProfileName})";
        var text = $"OtaredVPN — {stateLabel}{suffix}";
        _icon.Text = text.Length > 63 ? text[..63] : text;
        _statusItem.Text = text;
        _toggleItem.Text = snap.State is ConnectionState.Connected or ConnectionState.Connecting
            ? (isPersian ? "قطع اتصال" : "Disconnect")
            : (isPersian ? "اتصال" : "Connect");
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }
}
