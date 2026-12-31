using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;
using OtaredVpn.App.Services;
using OtaredVpn.Core.Diagnostics;
using OtaredVpn.Core.Models;
using OtaredVpn.Core.Net;
using OtaredVpn.Core.Parsers;
using OtaredVpn.Service;
using IOPath = System.IO.Path;
using WpfBrush = System.Windows.Media.Brush;
using WpfButton = System.Windows.Controls.Button;
using WpfCheckBox = System.Windows.Controls.CheckBox;
using WpfClipboard = System.Windows.Clipboard;
using WpfColor = System.Windows.Media.Color;
using WpfFlowDirection = System.Windows.FlowDirection;
using WpfHorizontalAlignment = System.Windows.HorizontalAlignment;
using WpfOrientation = System.Windows.Controls.Orientation;
using WpfPoint = System.Windows.Point;
using WpfTextBox = System.Windows.Controls.TextBox;

namespace OtaredVpn.App;

public partial class MainWindow : Window
{
    private readonly AppState _state;
    private readonly DispatcherTimer _uiTimer;
    private int _activeTab;
    private string _serverSearch = "";
    private bool _onlyFavorites;
    private int _sortMode;
    private SpeedBenchmarkResult? _lastBenchmark;
    private bool _benchmarkRunning;
    private MultiSourceIpHealthResult? _lastIpHealth;
    private bool _ipHealthRunning;
    private PreTradeAuditResult? _lastTradeAudit;
    private bool _tradeAuditRunning;
    private ServiceSuiteReport? _lastAiSuite;
    private bool _aiSuiteRunning;
    private ServiceSuiteReport? _lastBrokerSuite;
    private bool _brokerSuiteRunning;
    private ServiceSuiteReport? _lastSocialSuite;
    private bool _socialSuiteRunning;
    private AiRootCause? _lastAiCause;
    private int? _homeMeasuredPingMs;
    private bool _isConnectingUi;
    private DoctorReport? _lastDoctorReport;
    private bool _doctorRunning;
    private bool _showHomeDoctorCard;

    private long _prevRxBytes;
    private long _prevTxBytes;
    private double _dlBps;
    private double _ulBps;
    private readonly List<(double Dl, double Ul)> _speedHistory = new(64);

    private TextBlock? _homeTimerText;
    private TextBlock? _homeDlText;
    private TextBlock? _homeUlText;
    private TextBlock? _tabTimerText;
    private TextBlock? _tabDlText;
    private TextBlock? _tabUlText;
    private Canvas? _trafficChartCanvas;
    private TextBlock? _trafficSpeedSummary;

    public MainWindow(AppState state)
    {
        InitializeComponent();
        _state = state;

        SourceInitialized += (_, _) => ThemeManager.ApplyWindowDarkTitleBar(this, ThemeManager.IsDarkActive);
        Closing += (_, e) => { e.Cancel = true; Hide(); };
        IsVisibleChanged += (_, _) => SyncPowerSavingTimers();
        StateChanged += (_, _) => SyncPowerSavingTimers();
        Drop += OnWindowDrop;
        KeyDown += OnWindowKeyDown;

        _state.TradeMonitor.Updated += _ =>
        {
            if (_activeTab == 6) Dispatcher.InvokeAsync(() => RenderActivePage(animate: false));
        };
        _state.AutoRunMonitor.AutoConnectRequested += exeName => Dispatcher.InvokeAsync(() =>
        {
            if (!_state.License.IsUnlocked()) return;
            var snap = _state.Coordinator.Snapshot;
            if (snap.State == ConnectionState.Disconnected && _state.SelectedProfile != null)
            {
                ShowToast(L.T($"App Auto-Run: {exeName} opened — connecting VPN...", $"اپ‌ران: برنامه {exeName} باز شد — در حال اتصال خودکار..."));
                TogglePrimaryConnection();
            }
        });
        _state.TradeMonitor.FailoverRequested += () => Dispatcher.InvokeAsync(async () =>
        {
            var next = _state.Profiles.FirstOrDefault(p => p.Id != _state.SelectedProfile?.Id && (p.LastLatencyMs is null or > 0));
            if (next != null)
            {
                _state.SelectedProfileId = next.Id;
                _state.SaveProfiles();
                ShowToast(L.T($"Trade Failover: switching to {next.DisplayName}...", $"تعویض خودکار ترید به سرور {next.DisplayName}..."));
                await _state.Coordinator.ConnectProxyAsync(_state.GetEffectiveServerConfig(next), _state.Settings, null, _state.Settings.PreferredTunnelMode);
            }
        });

        _state.Coordinator.StateChanged += snap => Dispatcher.Invoke(() =>
        {
            if (snap.State == ConnectionState.Connected)
            {
                (_prevRxBytes, _prevTxBytes) = SampleTotalNicBytes();
                _speedHistory.Clear();
                _showHomeDoctorCard = false;
            }
            else if (snap.State == ConnectionState.Disconnected)
            {
                _dlBps = 0; _ulBps = 0;
            }
            UpdateRailStatus(snap);
            if (_activeTab is 0 or 2 or 3 or 5 or 6) RenderActivePage(animate: false);
        });
        _state.Coordinator.LogEmitted += _ =>
        {
            if (_activeTab == 5) Dispatcher.InvokeAsync(() => RenderActivePage(animate: false));
        };

        _uiTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _uiTimer.Tick += OnLiveTick;
        SyncPowerSavingTimers();

        ApplyLocalizationAndLayout();
        RefreshLicenseGate();
        UpdateRailStatus(_state.Coordinator.Snapshot);
        SelectTab(0);
    }

    private bool EffectiveAnimationsEnabled =>
        _state.Settings.AnimationsEnabled && SystemParameters.ClientAreaAnimation;

    /// <summary>
    /// Zero-idle-CPU battery optimization: pauses 1Hz telemetry timer and ambient GPU drift
    /// whenever the window is hidden in System Tray or minimized.
    /// </summary>
    private void SyncPowerSavingTimers()
    {
        bool visible = IsVisible && WindowState != WindowState.Minimized;
        if (visible)
        {
            if (!_uiTimer.IsEnabled) _uiTimer.Start();
            if (EffectiveAnimationsEnabled && AmbientOrb1Shift != null)
            {
                var drift = new DoubleAnimation(-42, 42, TimeSpan.FromSeconds(9))
                {
                    AutoReverse = true,
                    RepeatBehavior = RepeatBehavior.Forever,
                    EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut }
                };
                AmbientOrb1Shift.BeginAnimation(TranslateTransform.XProperty, drift);
            }
            else
            {
                AmbientOrb1Shift?.BeginAnimation(TranslateTransform.XProperty, null);
            }
        }
        else
        {
            _uiTimer.Stop();
            AmbientOrb1Shift?.BeginAnimation(TranslateTransform.XProperty, null);
        }
    }

    private void OnLiveTick(object? sender, EventArgs e)
    {
        var snap = _state.Coordinator.Snapshot;
        if (snap.State != ConnectionState.Connected) return;

        var (rx, tx) = SampleTotalNicBytes();
        if (_prevRxBytes > 0)
        {
            _dlBps = Math.Max(0, rx - _prevRxBytes);
            _ulBps = Math.Max(0, tx - _prevTxBytes);
            if (_speedHistory.Count >= 60) _speedHistory.RemoveAt(0);
            _speedHistory.Add((_dlBps, _ulBps));
        }
        _prevRxBytes = rx;
        _prevTxBytes = tx;

        var durStr = snap.ConnectedAtUtc.HasValue
            ? (DateTimeOffset.UtcNow - snap.ConnectedAtUtc.Value).ToString(@"hh\:mm\:ss")
            : "00:00:00";
        if (_homeTimerText != null) _homeTimerText.Text = durStr;
        if (_homeDlText != null) _homeDlText.Text = FormatSpeed(_dlBps);
        if (_homeUlText != null) _homeUlText.Text = FormatSpeed(_ulBps);
        if (_tabTimerText != null) _tabTimerText.Text = durStr;
        if (_tabDlText != null) _tabDlText.Text = FormatSpeed(_dlBps);
        if (_tabUlText != null) _tabUlText.Text = FormatSpeed(_ulBps);
        if (_trafficChartCanvas != null) DrawThroughputChart(_trafficChartCanvas);
        if (_trafficSpeedSummary != null)
            _trafficSpeedSummary.Text = $"↓ {FormatSpeed(_dlBps)}   ·   ↑ {FormatSpeed(_ulBps)}";
    }

    private static (long Rx, long Tx) SampleTotalNicBytes()
    {
        long rx = 0, tx = 0;
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var st = ni.GetIPv4Statistics();
                rx += st.BytesReceived;
                tx += st.BytesSent;
            }
        }
        catch { }
        return (rx, tx);
    }

    private static string FormatSpeed(double bps)
    {
        if (bps >= 1024 * 1024) return $"{bps / (1024 * 1024):F2} MB/s";
        if (bps >= 1024) return $"{bps / 1024:F1} KB/s";
        return $"{bps:F0} B/s";
    }

    private void RefreshLicenseGate()
    {
        var unlocked = _state.License.IsUnlocked();
        LicenseOverlay.Visibility = unlocked ? Visibility.Collapsed : Visibility.Visible;
        MainShell.Visibility = unlocked ? Visibility.Visible : Visibility.Collapsed;
    }

    private void LicenseActivate_Click(object sender, RoutedEventArgs e)
    {
        var (ok, code) = _state.License.Activate(LicenseKeyBox.Text);
        if (ok)
        {
            LicenseErrorText.Visibility = Visibility.Collapsed;
            _state.Sound.PlayForState(ConnectionState.Connected);
            RefreshLicenseGate();
            ShowToast(L.T("License activated successfully.", "لایسنس با موفقیت فعال شد."));
        }
        else
        {
            _state.Sound.PlayForState(ConnectionState.Error);
            LicenseErrorText.Text = L.T($"Invalid license key (ref: {code}).", $"کلید لایسنس نامعتبر است (کد: {code}).");
            LicenseErrorText.Visibility = Visibility.Visible;
        }
    }

    private void ModeSimple_Click(object sender, RoutedEventArgs e)
    {
        _state.Sound.PlayToggle();
        _state.Settings.SimpleMode = true;
        _state.SaveSettings();
        if (_activeTab is 2 or 3 or 4 or 5 or 6) _activeTab = 0;
        ApplyLocalizationAndLayout();
        RenderActivePage(animate: true);
    }

    private void ModeExpert_Click(object sender, RoutedEventArgs e)
    {
        _state.Sound.PlayToggle();
        _state.Settings.SimpleMode = false;
        _state.SaveSettings();
        ApplyLocalizationAndLayout();
        RenderActivePage(animate: true);
    }

    private void QuickTheme_Click(object sender, RoutedEventArgs e)
    {
        _state.Sound.PlayToggle();
        ChangeTheme(ThemeManager.IsDarkActive ? "light" : "dark");
    }

    private void QuickLang_Click(object sender, RoutedEventArgs e)
    {
        _state.Sound.PlayToggle();
        ChangeLanguage(L.IsPersian ? "en" : "fa");
    }

    private void ApplyLocalizationAndLayout()
    {
        FlowDirection = L.IsPersian ? WpfFlowDirection.RightToLeft : WpfFlowDirection.LeftToRight;
        bool simple = _state.Settings.SimpleMode;

        ModeSimpleBtn.Content = L.T("Simple", "ساده");
        ModeExpertBtn.Content = L.T("Expert", "حرفه‌ای");
        ModeSimpleBtn.Style = (Style)FindResource(simple ? "PrimaryBtn" : "GhostBtn");
        ModeExpertBtn.Style = (Style)FindResource(!simple ? "PrimaryBtn" : "GhostBtn");

        SetNavContent(NavHome, "\uE80F", L.T("Home", "صفحه اصلی"), _activeTab == 0);
        SetNavContent(NavServers, "\uE968", L.T("Servers & Subs", "سرورها و اشتراک‌ها"), _activeTab == 1);
        SetNavContent(NavOpenVpn, "\uE72E", "OpenVPN", _activeTab == 2);
        SetNavContent(NavWireGuard, "\uE83D", "WireGuard", _activeTab == 3);
        SetNavContent(NavTraffic, "\uE9D9", L.T("Traffic Mode", "ترافیک مود"), _activeTab == 4);
        SetNavContent(NavEngines, "\uE950", L.T("Engines & Doctor", "موتورها و دکتر اتصال"), _activeTab == 5);
        SetNavContent(NavTrade, "\uEA18", L.T("Trade Mode", "ترید مود"), _activeTab == 6);
        SetNavContent(NavSettings, "\uE713", L.T("Settings & Support", "تنظیمات و پشتیبانی"), _activeTab == 7);

        var expertVis = simple ? Visibility.Collapsed : Visibility.Visible;
        NavOpenVpn.Visibility = expertVis;
        NavWireGuard.Visibility = expertVis;
        NavTraffic.Visibility = expertVis;
        NavDivider.Visibility = expertVis;
        NavEngines.Visibility = expertVis;
        NavTrade.Visibility = expertVis;

        QuickThemeBtn.Content = ThemeManager.IsDarkActive ? L.T("☀ Light", "☀ روشن") : L.T("☾ Dark", "☾ تاریک");
        QuickLangBtn.Content = L.IsPersian ? "English" : "فارسی";
        LicTitleText.Text = L.T("License Activation", "فعالسازی لایسنس");
        LicSubText.Text = L.T("Enter your OtaredVPN license key to unlock all engines offline.", "کلید لایسنس OtaredVPN را برای فعالسازی آفلاین وارد کنید.");
        LicenseActivateBtn.Content = L.T("Activate License", "فعالسازی لایسنس");
    }

    private void SetNavContent(WpfButton btn, string glyph, string label, bool active)
    {
        var panel = new Grid();
        panel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
        panel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(28) });
        panel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var bar = new Border
        {
            Width = 3, Height = 16, CornerRadius = new CornerRadius(2),
            Background = active ? (WpfBrush)FindResource("AccentGoldBrush") : System.Windows.Media.Brushes.Transparent,
            HorizontalAlignment = WpfHorizontalAlignment.Left
        };
        Grid.SetColumn(bar, 0);
        panel.Children.Add(bar);

        var icon = new TextBlock
        {
            Text = glyph, FontFamily = (System.Windows.Media.FontFamily)FindResource("IconFont"),
            FontSize = 14, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = WpfHorizontalAlignment.Center,
            Foreground = active ? (WpfBrush)FindResource("AccentGoldBrush") : (WpfBrush)FindResource("TextSecondaryBrush")
        };
        Grid.SetColumn(icon, 1);
        panel.Children.Add(icon);

        var text = new TextBlock
        {
            Text = label, FontSize = 13, FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal,
            VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0),
            Foreground = active ? (WpfBrush)FindResource("TextPrimaryBrush") : (WpfBrush)FindResource("TextSecondaryBrush")
        };
        Grid.SetColumn(text, 2);
        panel.Children.Add(text);

        btn.Content = panel;
        btn.Background = active ? (WpfBrush)FindResource("AccentGoldSoftBrush") : System.Windows.Media.Brushes.Transparent;
        btn.BorderBrush = active ? (WpfBrush)FindResource("AccentGoldBrush") : System.Windows.Media.Brushes.Transparent;
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is WpfButton btn && int.TryParse(btn.Tag?.ToString(), out var tab))
            SelectTab(tab);
    }

    private void SelectTab(int tab)
    {
        _activeTab = tab;
        ApplyLocalizationAndLayout();
        RenderActivePage(animate: true);
    }

    private void UpdateRailStatus(ConnectionSnapshot snap)
    {
        RailStatusText.Text = snap.State switch
        {
            ConnectionState.Connected => L.T("Connected", "متصل"),
            ConnectionState.Verifying => L.T("Verifying...", "در حال تأیید..."),
            ConnectionState.Connecting => L.T("Connecting...", "در حال اتصال..."),
            ConnectionState.Reconnecting => L.T("Reconnecting...", "اتصال مجدد..."),
            ConnectionState.Disconnecting => L.T("Disconnecting...", "در حال قطع..."),
            ConnectionState.Error => L.T("Error", "خطا"),
            _ => L.T("Disconnected", "قطع")
        };
        RailStatusDot.Fill = snap.State switch
        {
            ConnectionState.Connected => (WpfBrush)FindResource("LiveBrush"),
            ConnectionState.Connecting or ConnectionState.Reconnecting or ConnectionState.Verifying => (WpfBrush)FindResource("WarningBrush"),
            ConnectionState.Error => (WpfBrush)FindResource("DangerBrush"),
            _ => (WpfBrush)FindResource("TextFaintBrush")
        };
        RailModeText.Text = $"{snap.ActiveEngine?.ToString() ?? _state.Settings.CorePreference.ToString()} · {_state.Settings.PreferredTunnelMode}";
    }

    private void ShowToast(string message)
    {
        ToastText.Text = message;
        ToastBanner.Visibility = Visibility.Visible;
        if (EffectiveAnimationsEnabled)
        {
            ToastBanner.Opacity = 0;
            ToastBanner.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180)));
        }
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3.5) };
        timer.Tick += (_, _) => { ToastBanner.Visibility = Visibility.Collapsed; timer.Stop(); };
        timer.Start();
    }

    private void OnWindowDrop(object sender, System.Windows.DragEventArgs e)
    {
        if (!_state.License.IsUnlocked()) return;
        if (e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop))
        {
            var files = (string[])e.Data.GetData(System.Windows.DataFormats.FileDrop);
            foreach (var f in files)
            {
                try { ShowToast(_state.SmartImportText(File.ReadAllText(f), IOPath.GetFileNameWithoutExtension(f))); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
            RenderActivePage(animate: false);
        }
    }

    private void OnWindowKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (!_state.License.IsUnlocked()) return;
        if (Keyboard.Modifiers == ModifierKeys.Control)
        {
            if (e.Key == Key.Space) { TogglePrimaryConnection(); e.Handled = true; }
            else if (e.Key >= Key.D1 && e.Key <= Key.D8) { SelectTab(e.Key - Key.D1); e.Handled = true; }
        }
    }

    public async void TogglePrimaryConnection()
    {
        if (!_state.License.IsUnlocked()) return;
        var snap = _state.Coordinator.Snapshot;
        if (snap.State is ConnectionState.Connected or ConnectionState.Connecting or ConnectionState.Verifying)
        {
            await _state.Coordinator.DisconnectAsync();
            return;
        }
        var profile = _state.SelectedProfile;
        if (profile == null)
        {
            ShowToast(L.T("No server selected. Import or select a server first.", "سروری انتخاب نشده است. ابتدا یک سرور اضافه کنید."));
            SelectTab(1);
            return;
        }
        if (_isConnectingUi) return;
        _isConnectingUi = true;
        try
        {
            await _state.Coordinator.ConnectProxyAsync(_state.GetEffectiveServerConfig(profile), _state.Settings, null, _state.Settings.PreferredTunnelMode);
        }
        finally { _isConnectingUi = false; }
    }

    private void RenderActivePage(bool animate)
    {
        _homeTimerText = null;
        _homeDlText = null;
        _homeUlText = null;
        _tabTimerText = null;
        _tabDlText = null;
        _tabUlText = null;
        _trafficChartCanvas = null;
        _trafficSpeedSummary = null;

        UIElement page = _activeTab switch
        {
            0 => BuildHomePage(),
            1 => BuildServersPage(),
            2 => BuildOpenVpnPage(),
            3 => BuildWireGuardPage(),
            4 => BuildTrafficPage(),
            5 => BuildEnginesPage(),
            6 => BuildTradeModePage(),
            _ => BuildSettingsPage()
        };

        PageHost.Content = page;
        if (animate && EffectiveAnimationsEnabled && page is FrameworkElement fe)
        {
            var tt = new TranslateTransform(0, 12);
            fe.RenderTransform = tt;
            fe.Opacity = 0;
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            fe.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease });
            tt.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(12, 0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease });
        }
    }

    // ==================== 0. HOME PAGE (SIMPLE + EXPERT + INLINE DOCTOR) ====================
    private UIElement BuildHomePage()
    {
        var snap = _state.Coordinator.Snapshot;
        var selected = _state.SelectedProfile;
        bool connected = snap.State == ConnectionState.Connected;
        bool connecting = snap.State is ConnectionState.Connecting or ConnectionState.Verifying or ConnectionState.Reconnecting;
        bool simple = _state.Settings.SimpleMode;

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var root = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = WpfHorizontalAlignment.Center, Width = 620, Margin = new Thickness(0, 6, 0, 16) };

        // First-Run Welcome Guide (dismissible)
        if (!_state.Settings.FirstRunGuideDismissed)
        {
            var guide = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("AccentGoldBrush"), Margin = new Thickness(0, 0, 0, 14) };
            var gd = new DockPanel();
            var closeGuide = MakeGhostBtn(L.T("Got it", "متوجه شدم"), () =>
            {
                _state.Settings.FirstRunGuideDismissed = true;
                _state.SaveSettings();
                RenderActivePage(animate: false);
            });
            DockPanel.SetDock(closeGuide, Dock.Right);
            gd.Children.Add(closeGuide);
            var gs = new StackPanel();
            gs.Children.Add(new TextBlock { Text = L.T("Welcome to OtaredVPN — Quick 3-Step Guide", "خوش آمدید به OtaredVPN — راهنمای سریع"), FontSize = 13.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush") });
            gs.Children.Add(new TextBlock { Text = L.T("1. Paste a link or drop a config file.  2. Tap Connect.  3. If it fails, tap Connection Doctor for automatic diagnosis & 1-click fix.", "۱. لینک یا فایل کانفیگ را وارد کنید.  ۲. دکمه اتصال را بزنید.  ۳. اگر وصل نشد، «دکتر اتصال» را بزنید تا خودش مشکل را پیدا و با تأیید شما وصل کند."), FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 12, 0) });
            gd.Children.Add(gs);
            guide.Child = gd;
            root.Children.Add(guide);
        }

        // Status Pill Badge
        var badgeBrush = snap.State switch
        {
            ConnectionState.Connected => (WpfBrush)FindResource("LiveBrush"),
            ConnectionState.Connecting or ConnectionState.Reconnecting or ConnectionState.Verifying => (WpfBrush)FindResource("WarningBrush"),
            ConnectionState.Error => (WpfBrush)FindResource("DangerBrush"),
            _ => (WpfBrush)FindResource("TextSecondaryBrush")
        };
        root.Children.Add(new Border
        {
            HorizontalAlignment = WpfHorizontalAlignment.Center,
            Background = connected ? (WpfBrush)FindResource("LiveSoftBrush") : snap.State == ConnectionState.Error ? (WpfBrush)FindResource("DangerSoftBrush") : (WpfBrush)FindResource("SurfaceHiBrush"),
            BorderBrush = badgeBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(20),
            Padding = new Thickness(16, 6, 16, 6), Margin = new Thickness(0, 0, 0, 14),
            Child = new StackPanel
            {
                Orientation = WpfOrientation.Horizontal,
                Children =
                {
                    new Ellipse { Width = 8, Height = 8, Fill = badgeBrush, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center },
                    new TextBlock
                    {
                        Text = snap.State switch
                        {
                            ConnectionState.Connected => L.T("PROTECTED · CONNECTED", "محافظت‌شده · متصل (داده تأیید شد)"),
                            ConnectionState.Verifying => L.T("VERIFYING REAL TRAFFIC...", "در حال تأیید عبور داده واقعی..."),
                            ConnectionState.Connecting => L.T("ESTABLISHING TUNNEL...", "در حال برقراری تونل..."),
                            ConnectionState.Reconnecting => L.T("RECONNECTING...", "در حال اتصال مجدد..."),
                            ConnectionState.Error => L.T("CONNECTION FAILED", "اتصال برقرار نشد"),
                            _ => L.T("READY · DISCONNECTED", "آماده اتصال")
                        },
                        FontSize = 12, FontWeight = FontWeights.SemiBold, Foreground = badgeBrush
                    }
                }
            }
        });

        // Expert Quick Pills (hidden in Simple Mode for zero clutter!)
        if (!simple)
        {
            var coreLabel = _state.Settings.CorePreference switch
            {
                ProxyCorePreference.Auto => selected != null ? $"Auto ({CoreSelector.Resolve(selected.ServerConfig, ProxyCorePreference.Auto).Engine})" : "Auto",
                ProxyCorePreference.SingBox => "sing-box",
                ProxyCorePreference.Xray => "Xray-core",
                _ => "Auto"
            };
            var pillRow = new StackPanel { Orientation = WpfOrientation.Horizontal, HorizontalAlignment = WpfHorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 18) };
            pillRow.Children.Add(WrapMargin(MakeGhostBtn($"{L.T("Core", "هسته")}: {coreLabel}", () => SelectTab(5))));
            pillRow.Children.Add(WrapMargin(MakeGhostBtn($"{L.T("Mode", "حالت")}: {_state.Settings.PreferredTunnelMode}", () =>
            {
                _state.Sound.PlayToggle();
                _state.Settings.PreferredTunnelMode = _state.Settings.PreferredTunnelMode == TunnelMode.SystemProxy ? TunnelMode.Tun : TunnelMode.SystemProxy;
                _state.SaveSettings();
                UpdateRailStatus(_state.Coordinator.Snapshot);
                RenderActivePage(animate: false);
            })));
            if (selected != null)
            {
                var pingText = _homeMeasuredPingMs.HasValue ? $"{L.T("Ping", "پینگ")}: {_homeMeasuredPingMs} ms" : L.T("Test Ping", "تست پینگ");
                pillRow.Children.Add(WrapMargin(MakeGhostBtn(pingText, async () =>
                {
                    _homeMeasuredPingMs = await NetworkProber.MeasureTcpLatencyMsAsync(selected.ServerConfig.Server, selected.ServerConfig.Port);
                    ShowToast(_homeMeasuredPingMs.HasValue ? $"{selected.DisplayName}: {_homeMeasuredPingMs} ms" : L.T("Server unreachable (TCP timeout).", "سرور در دسترس نیست."));
                    RenderActivePage(animate: false);
                })));
            }
            root.Children.Add(pillRow);
        }

        // Dual-Ring Kinetic Hero Connect Chamber
        var heroBox = new Grid { Width = 236, Height = 236, HorizontalAlignment = WpfHorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 16) };
        var glowColor = connected ? WpfColor.FromArgb(72, 52, 211, 153)
                      : connecting ? WpfColor.FromArgb(80, 212, 181, 120)
                      : WpfColor.FromArgb(26, 212, 181, 120);
        var ambientGlow = new Ellipse { Width = 232, Height = 232, Fill = new RadialGradientBrush(glowColor, WpfColor.FromArgb(0, 0, 0, 0)) };
        if (connected && EffectiveAnimationsEnabled)
        {
            ambientGlow.BeginAnimation(OpacityProperty, new DoubleAnimation(0.55, 1.0, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever });
        }
        heroBox.Children.Add(ambientGlow);

        // Original Otared "Orbital Gyro-Constellation" Connecting Animation:
        // 3 counter-rotating golden-ratio orbital rings + glowing satellite nodes + expanding sonar pulse
        if (connecting && EffectiveAnimationsEnabled)
        {
            var sonarRing = new Ellipse
            {
                Width = 172, Height = 172,
                Stroke = (WpfBrush)FindResource("AccentGoldBrush"),
                StrokeThickness = 2.0,
                RenderTransformOrigin = new WpfPoint(0.5, 0.5)
            };
            var sonarScale = new ScaleTransform(1.0, 1.0);
            sonarRing.RenderTransform = sonarScale;
            var easeOut = new CubicEase { EasingMode = EasingMode.EaseOut };
            sonarScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1.0, 1.42, TimeSpan.FromSeconds(1.618)) { RepeatBehavior = RepeatBehavior.Forever, EasingFunction = easeOut });
            sonarScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1.0, 1.42, TimeSpan.FromSeconds(1.618)) { RepeatBehavior = RepeatBehavior.Forever, EasingFunction = easeOut });
            sonarRing.BeginAnimation(OpacityProperty, new DoubleAnimation(0.75, 0.0, TimeSpan.FromSeconds(1.618)) { RepeatBehavior = RepeatBehavior.Forever, EasingFunction = easeOut });
            heroBox.Children.Add(sonarRing);

            void AddOrbitalTrack(double diameter, double sec, bool reverse, string brushKey, DoubleCollection dash, double dotSize)
            {
                var orbitGrid = new Grid { Width = diameter, Height = diameter, RenderTransformOrigin = new WpfPoint(0.5, 0.5) };
                orbitGrid.Children.Add(new Ellipse
                {
                    Width = diameter, Height = diameter,
                    Stroke = (WpfBrush)FindResource(brushKey),
                    StrokeThickness = 2.2,
                    StrokeDashArray = dash,
                    Opacity = 0.85
                });
                orbitGrid.Children.Add(new Ellipse
                {
                    Width = dotSize, Height = dotSize,
                    Fill = (WpfBrush)FindResource(brushKey),
                    HorizontalAlignment = WpfHorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Top,
                    Margin = new Thickness(0, -dotSize / 2.0, 0, 0)
                });
                var rot = new RotateTransform();
                orbitGrid.RenderTransform = rot;
                rot.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(reverse ? 360 : 0, reverse ? 0 : 360, TimeSpan.FromSeconds(sec)) { RepeatBehavior = RepeatBehavior.Forever });
                heroBox.Children.Add(orbitGrid);
            }

            AddOrbitalTrack(222, 1.618, false, "AccentGoldBrush", new DoubleCollection { 18, 12, 4, 12 }, 8);
            AddOrbitalTrack(204, 2.618, true, "InfoBrush", new DoubleCollection { 10, 16 }, 6.5);
            AddOrbitalTrack(188, 4.236, false, "LiveBrush", new DoubleCollection { 6, 18 }, 5.5);
        }
        else
        {
            var outerRing = new Ellipse
            {
                Width = 204, Height = 204,
                Stroke = connected ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("BorderBrushToken"),
                StrokeThickness = connected ? 3 : 1.5
            };
            heroBox.Children.Add(outerRing);
        }

        var heroBtn = new WpfButton
        {
            Width = 166, Height = 166, Cursor = System.Windows.Input.Cursors.Hand, BorderThickness = new Thickness(0),
            Background = connected ? (WpfBrush)FindResource("AccentGoldBrush") : (WpfBrush)FindResource("SurfaceBrush"),
            Content = new StackPanel
            {
                VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = WpfHorizontalAlignment.Center,
                Children =
                {
                    new TextBlock
                    {
                        Text = "\uE7E8", FontFamily = (System.Windows.Media.FontFamily)FindResource("IconFont"), FontSize = 36,
                        Foreground = connected ? new SolidColorBrush(WpfColor.FromRgb(14, 15, 17)) : (WpfBrush)FindResource("AccentGoldBrush"),
                        HorizontalAlignment = WpfHorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 8)
                    },
                    new TextBlock
                    {
                        Text = connected ? L.T("DISCONNECT", "قطع اتصال") : connecting ? L.T("CANCEL", "لغو") : L.T("CONNECT", "اتصال"),
                        FontSize = 15, FontWeight = FontWeights.SemiBold,
                        Foreground = connected ? new SolidColorBrush(WpfColor.FromRgb(14, 15, 17)) : (WpfBrush)FindResource("TextPrimaryBrush"),
                        HorizontalAlignment = WpfHorizontalAlignment.Center
                    }
                }
            }
        };
        heroBtn.Template = BuildRoundHeroTemplate();
        heroBtn.Click += (_, _) => TogglePrimaryConnection();
        heroBox.Children.Add(heroBtn);
        root.Children.Add(heroBox);

        // One-Tap Grandma-Friendly Connection Doctor Button (right on Home!)
        var docTriggerRow = new StackPanel { Orientation = WpfOrientation.Horizontal, HorizontalAlignment = WpfHorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 16) };
        var homeDocBtn = MakeGhostBtn(
            _doctorRunning
                ? L.T("⏳ Doctor is inspecting your connection...", "⏳ دکتر اتصال در حال بررسی است...")
                : L.T("🩺 Not connecting? Tap Connection Doctor", "🩺 وصل نمی‌شود؟ روی «دکتر اتصال» بزنید"),
            async () =>
            {
                _showHomeDoctorCard = true;
                await RunDoctorAsync();
            });
        homeDocBtn.IsEnabled = !_doctorRunning;
        homeDocBtn.BorderBrush = (WpfBrush)FindResource("AccentGoldBrush");
        docTriggerRow.Children.Add(homeDocBtn);
        root.Children.Add(docTriggerRow);

        // Inline Interactive Connection Doctor Result Card (with Confirm & Auto-Connect!)
        if (_showHomeDoctorCard && _lastDoctorReport != null)
        {
            root.Children.Add(BuildDoctorCard(_lastDoctorReport));
        }

        // Framed 3-Column Live Telemetry Strip
        var telemetryCard = new Border { Style = (Style)FindResource("CardStyle"), Padding = new Thickness(16, 12, 16, 12), Margin = new Thickness(0, 0, 0, 12) };
        var tGrid = new Grid();
        tGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        tGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        tGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        _homeDlText = new TextBlock { Text = connected ? FormatSpeed(_dlBps) : "0 B/s", FontSize = 15.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("LiveBrush"), HorizontalAlignment = WpfHorizontalAlignment.Center };
        var dlCell = MakeTelemetryCell(L.T("↓ DOWNLOAD", "↓ دانلود"), _homeDlText);
        Grid.SetColumn(dlCell, 0);
        tGrid.Children.Add(dlCell);

        _homeTimerText = new TextBlock { Text = connected && snap.ConnectedAtUtc.HasValue ? (DateTimeOffset.UtcNow - snap.ConnectedAtUtc.Value).ToString(@"hh\:mm\:ss") : "00:00:00", FontSize = 15.5, FontWeight = FontWeights.Medium, HorizontalAlignment = WpfHorizontalAlignment.Center };
        var timeCell = MakeTelemetryCell(L.T("SESSION", "مدت اتصال"), _homeTimerText);
        Grid.SetColumn(timeCell, 1);
        tGrid.Children.Add(timeCell);

        _homeUlText = new TextBlock { Text = connected ? FormatSpeed(_ulBps) : "0 B/s", FontSize = 15.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush"), HorizontalAlignment = WpfHorizontalAlignment.Center };
        var ulCell = MakeTelemetryCell(L.T("↑ UPLOAD", "↑ آپلود"), _homeUlText);
        Grid.SetColumn(ulCell, 2);
        tGrid.Children.Add(ulCell);

        telemetryCard.Child = tGrid;
        root.Children.Add(telemetryCard);

        // Actionable Error Banner (if error and Doctor not yet open)
        if (snap.State == ConnectionState.Error && !string.IsNullOrWhiteSpace(snap.ErrorMessage) && !_showHomeDoctorCard)
        {
            var errCard = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("DangerBrush"), Background = (WpfBrush)FindResource("DangerSoftBrush"), Margin = new Thickness(0, 0, 0, 12) };
            var errStack = new StackPanel();
            errStack.Children.Add(new TextBlock { Text = $"[{snap.ErrorCategory}] {snap.ErrorMessage}", Foreground = (WpfBrush)FindResource("DangerBrush"), TextWrapping = TextWrapping.Wrap, FontSize = 12.5 });
            var runBtn = MakePrimaryBtn(L.T("🩺 Diagnose & Fix Automatically", "🩺 بررسی و رفع خودکار با دکتر اتصال"), async () => { _showHomeDoctorCard = true; await RunDoctorAsync(); });
            runBtn.HorizontalAlignment = WpfHorizontalAlignment.Left;
            runBtn.Margin = new Thickness(0, 10, 0, 0);
            errStack.Children.Add(runBtn);
            errCard.Child = errStack;
            root.Children.Add(errCard);
        }

        // Config Inspector Warning Card
        if (selected != null && !simple)
        {
            var highOrMed = ConfigInspector.Inspect(selected.ServerConfig, _state.Settings).Where(w => w.Severity != WarningSeverity.Info).ToList();
            if (highOrMed.Count > 0)
            {
                var warnCard = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("WarningBrush"), Padding = new Thickness(14, 10, 14, 10), Margin = new Thickness(0, 0, 0, 12) };
                var ws = new StackPanel();
                ws.Children.Add(new TextBlock { Text = L.T("⚠ Config Inspector Warning", "⚠ هشدار بازرس کانفیگ"), FontSize = 12, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("WarningBrush") });
                foreach (var w in highOrMed.Take(2))
                    ws.Children.Add(new TextBlock { Text = "• " + (L.IsPersian ? w.MessageFa : w.MessageEn), FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 0) });
                warnCard.Child = ws;
                root.Children.Add(warnCard);
            }
        }

        // Selected Server Framed Card
        var srvCard = new Border { Style = (Style)FindResource("CardStyle") };
        var srvDock = new DockPanel();
        var changeBtn = MakeGhostBtn(L.T("Change Server", "تغییر سرور"), () => SelectTab(1));
        DockPanel.SetDock(changeBtn, Dock.Right);
        srvDock.Children.Add(changeBtn);
        var srvInfo = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        srvInfo.Children.Add(new TextBlock { Text = selected?.DisplayName ?? L.T("No server configured", "سروری اضافه نشده است"), FontSize = 14.5, FontWeight = FontWeights.SemiBold });
        srvInfo.Children.Add(new TextBlock
        {
            Text = selected != null
                ? $"{selected.ServerConfig.Type.DisplayName()} · {selected.ServerConfig.Server}:{selected.ServerConfig.Port} · {selected.ServerConfig.Stream.Transport.WireValue().ToUpperInvariant()}"
                : L.T("Drag & drop a config file here or open Servers to import links.", "فایل کانفیگ را اینجا رها کنید یا از بخش سرورها لینک وارد کنید."),
            FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), Margin = new Thickness(0, 3, 0, 0)
        });
        srvDock.Children.Add(srvInfo);
        srvCard.Child = srvDock;
        root.Children.Add(srvCard);

        scroll.Content = root;
        return scroll;
    }

    private Border BuildDoctorCard(DoctorReport report)
    {
        var ai = _lastAiCause ?? LocalDiagnosticAi.Analyze(
            _state.SelectedProfile?.ServerConfig.Type.DisplayName() ?? "VPN",
            _state.Coordinator.GetRecentLogs(),
            report,
            ConnectionCoordinator.IsElevated(),
            _state.Settings.PreferredTunnelMode);

        var card = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("AccentGoldBrush"), Margin = new Thickness(0, 0, 0, 14) };
        var st = new StackPanel();
        var head = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var closeBtn = MakeGhostBtn("✕", () => { _showHomeDoctorCard = false; RenderActivePage(animate: false); });
        DockPanel.SetDock(closeBtn, Dock.Right);
        head.Children.Add(closeBtn);

        var badgeWrap = new StackPanel { Orientation = WpfOrientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        badgeWrap.Children.Add(new TextBlock
        {
            Text = L.T("🩺 Local AI Connection Doctor", "🩺 دکتر اتصال هوشمند (هوش مصنوعی لوکال)"),
            FontSize = 14, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush"),
            VerticalAlignment = VerticalAlignment.Center
        });
        badgeWrap.Children.Add(new Border
        {
            Background = ai.IsClientFixable ? (WpfBrush)FindResource("InfoSoftBrush") : (WpfBrush)FindResource("WarningSoftBrush"),
            BorderBrush = ai.IsClientFixable ? (WpfBrush)FindResource("InfoBrush") : (WpfBrush)FindResource("WarningBrush"),
            BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 2, 8, 2), Margin = new Thickness(10, 0, 0, 0),
            Child = new TextBlock
            {
                Text = $"{ai.Protocol} · {ai.ConfidencePct}% " + (ai.IsClientFixable ? L.T("Auto-Fixable", "قابل حل توسط برنامه") : L.T("Server/ISP", "مشکل سرور/شبکه")),
                FontSize = 10.5, FontWeight = FontWeights.SemiBold,
                Foreground = ai.IsClientFixable ? (WpfBrush)FindResource("InfoBrush") : (WpfBrush)FindResource("WarningBrush")
            }
        });
        head.Children.Add(badgeWrap);
        st.Children.Add(head);

        st.Children.Add(new TextBlock { Text = L.IsPersian ? ai.HeadlineFa : ai.HeadlineEn, FontSize = 13.5, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 4) });
        st.Children.Add(new TextBlock { Text = L.IsPersian ? ai.ExplanationFa : ai.ExplanationEn, FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 6) });
        st.Children.Add(new TextBlock { Text = "💡 " + (L.IsPersian ? ai.ActionAdviceFa : ai.ActionAdviceEn), FontSize = 12, Foreground = (WpfBrush)FindResource("InfoBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) });

        foreach (var step in report.Steps)
        {
            var rowFrame = new Border { Style = (Style)FindResource("RowFrameStyle"), Padding = new Thickness(10, 6, 10, 6), Margin = new Thickness(0, 2, 0, 2) };
            rowFrame.Child = new TextBlock
            {
                Text = $"{(step.Passed ? "✓" : "✕")}  {(L.IsPersian ? step.StepNameFa : step.StepNameEn)}: {(L.IsPersian ? step.DetailFa : step.DetailEn)}",
                FontSize = 11.5,
                Foreground = step.Passed ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("DangerBrush"),
                TextWrapping = TextWrapping.Wrap
            };
            st.Children.Add(rowFrame);
        }

        if (report.SuggestedFix != DoctorFixAction.None)
        {
            var confirmBtn = MakePrimaryBtn(L.IsPersian ? report.FixLabelFa : report.FixLabelEn, () => ConfirmDoctorFixAndConnect(report));
            confirmBtn.Margin = new Thickness(0, 12, 0, 0);
            st.Children.Add(confirmBtn);
        }

        card.Child = st;
        return card;
    }

    private Border? BuildInTabSessionCard(EngineId targetEngine)
    {
        var snap = _state.Coordinator.Snapshot;
        bool isThisEngine = snap.ActiveEngine == targetEngine &&
                            snap.State is ConnectionState.Connected or ConnectionState.Connecting or ConnectionState.Verifying or ConnectionState.Reconnecting;
        if (!isThisEngine) return null;

        bool connected = snap.State == ConnectionState.Connected;
        var card = new Border
        {
            Style = (Style)FindResource("CardStyle"),
            BorderBrush = connected ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("WarningBrush"),
            Background = connected ? (WpfBrush)FindResource("LiveSoftBrush") : (WpfBrush)FindResource("WarningSoftBrush"),
            Margin = new Thickness(0, 10, 0, 0),
            Padding = new Thickness(16, 12, 16, 12)
        };
        var dock = new DockPanel();
        var stopBtn = MakeDangerBtn(L.T("Disconnect", "قطع اتصال"), async () =>
        {
            await _state.Coordinator.DisconnectAsync();
            RenderActivePage(animate: false);
        });
        DockPanel.SetDock(stopBtn, Dock.Right);
        stopBtn.VerticalAlignment = VerticalAlignment.Center;
        dock.Children.Add(stopBtn);

        var left = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
        left.Children.Add(new TextBlock
        {
            Text = (connected ? "● " + L.T("CONNECTED", "متصل") : "◐ " + L.T("CONNECTING...", "در حال اتصال...")) + $"  ·  {snap.ProfileName ?? targetEngine.ToString()}",
            FontSize = 13.5, FontWeight = FontWeights.SemiBold,
            Foreground = connected ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("WarningBrush")
        });

        var statsRow = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
        _tabTimerText = new TextBlock
        {
            Text = snap.ConnectedAtUtc.HasValue ? (DateTimeOffset.UtcNow - snap.ConnectedAtUtc.Value).ToString(@"hh\:mm\:ss") : "00:00:00",
            FontSize = 12.5, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 16, 0)
        };
        _tabDlText = new TextBlock { Text = FormatSpeed(_dlBps), FontSize = 12.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("LiveBrush"), Margin = new Thickness(0, 0, 16, 0) };
        _tabUlText = new TextBlock { Text = FormatSpeed(_ulBps), FontSize = 12.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("InfoBrush") };

        statsRow.Children.Add(new TextBlock { Text = L.T("Duration: ", "زمان اتصال: "), FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush") });
        statsRow.Children.Add(_tabTimerText);
        statsRow.Children.Add(new TextBlock { Text = "↓ ", FontSize = 12, Foreground = (WpfBrush)FindResource("LiveBrush") });
        statsRow.Children.Add(_tabDlText);
        statsRow.Children.Add(new TextBlock { Text = "↑ ", FontSize = 12, Foreground = (WpfBrush)FindResource("InfoBrush") });
        statsRow.Children.Add(_tabUlText);
        left.Children.Add(statsRow);

        dock.Children.Add(left);
        card.Child = dock;
        return card;
    }

    private UIElement MakeTelemetryCell(string label, TextBlock valueBlock)
    {
        var sp = new StackPanel { HorizontalAlignment = WpfHorizontalAlignment.Center };
        sp.Children.Add(new TextBlock { Text = label, FontSize = 10, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("TextFaintBrush"), HorizontalAlignment = WpfHorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 4) });
        sp.Children.Add(valueBlock);
        return sp;
    }

    private static ControlTemplate BuildRoundHeroTemplate()
    {
        var tmpl = new ControlTemplate(typeof(WpfButton));
        var border = new FrameworkElementFactory(typeof(Border));
        border.Name = "HeroBd";
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(90));
        border.SetBinding(Border.BackgroundProperty, new System.Windows.Data.Binding("Background") { RelativeSource = new System.Windows.Data.RelativeSource(System.Windows.Data.RelativeSourceMode.TemplatedParent) });
        border.SetValue(Border.BorderBrushProperty, new SolidColorBrush(WpfColor.FromArgb(115, 212, 181, 120)));
        border.SetValue(Border.BorderThicknessProperty, new Thickness(1.5));
        border.SetValue(UIElement.RenderTransformOriginProperty, new WpfPoint(0.5, 0.5));
        var cp = new FrameworkElementFactory(typeof(ContentPresenter));
        cp.SetValue(ContentPresenter.HorizontalAlignmentProperty, WpfHorizontalAlignment.Center);
        cp.SetValue(ContentPresenter.VerticalAlignmentProperty, VerticalAlignment.Center);
        border.AppendChild(cp);
        tmpl.VisualTree = border;

        var pressTrigger = new Trigger { Property = WpfButton.IsPressedProperty, Value = true };
        pressTrigger.Setters.Add(new Setter(UIElement.RenderTransformProperty, new ScaleTransform(0.96, 0.96), "HeroBd"));
        tmpl.Triggers.Add(pressTrigger);
        return tmpl;
    }

    // ==================== 1. SERVERS & SUBSCRIPTIONS (WITH REMAINING GB & EXPIRY) ====================
    private UIElement BuildServersPage()
    {
        var dock = new DockPanel();
        var top = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        DockPanel.SetDock(top, Dock.Top);

        top.Children.Add(new TextBlock { Text = L.T("Servers & Subscriptions", "سرورها و اشتراک‌ها"), FontSize = 22, FontWeight = FontWeights.Light, Margin = new Thickness(0, 0, 0, 10) });

        var actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        actions.Children.Add(WrapMargin(MakePrimaryBtn(L.T("+ Paste Clipboard", "+ از کلیپ‌بورد"), () =>
        {
            var clip = WpfClipboard.GetText();
            if (string.IsNullOrWhiteSpace(clip)) { ShowToast(L.T("Clipboard is empty.", "کلیپ‌بورد خالی است.")); return; }
            try { ShowToast(_state.SmartImportText(clip)); RenderActivePage(animate: false); }
            catch (Exception ex) { ShowToast(ex.Message); }
        })));
        actions.Children.Add(WrapMargin(MakeGhostBtn(L.T("Add Link / Text", "افزودن لینک"), () =>
        {
            var input = PromptDialog(L.T("Import Config Link or JSON", "وارد کردن لینک یا کانفیگ"), L.T("Paste vless://, vmess://, trojan://, ss://, hy2://, tuic://, JSON, or YAML:", "لینک یا متن کانفیگ را وارد کنید:"));
            if (!string.IsNullOrWhiteSpace(input))
            {
                try { ShowToast(_state.SmartImportText(input)); RenderActivePage(animate: false); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
        })));
        actions.Children.Add(WrapMargin(MakeGhostBtn(L.T("Import File", "فایل"), () =>
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "All Configs|*.*|JSON|*.json|YAML|*.yaml;*.yml|WireGuard|*.conf|OpenVPN|*.ovpn" };
            if (dlg.ShowDialog() == true)
            {
                try { ShowToast(_state.SmartImportText(File.ReadAllText(dlg.FileName), IOPath.GetFileNameWithoutExtension(dlg.FileName))); RenderActivePage(animate: false); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
        })));
        actions.Children.Add(WrapMargin(MakeGhostBtn(L.T("+ Subscription URL", "+ لینک اشتراک"), async () =>
        {
            var url = PromptDialog(L.T("Add Subscription", "افزودن اشتراک"), L.T("Enter HTTPS subscription URL:", "آدرس HTTPS اشتراک را وارد کنید:"));
            if (!string.IsNullOrWhiteSpace(url))
            {
                try { ShowToast(await _state.ImportSubscriptionAsync("", url)); RenderActivePage(animate: false); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
        })));
        actions.Children.Add(WrapMargin(MakeGhostBtn(L.T("Test All Latency", "تست پینگ همه"), async () =>
        {
            ShowToast(L.T("Testing TCP reachability...", "در حال تست پینگ واقعی سرورها..."));
            var sem = new SemaphoreSlim(8);
            await Task.WhenAll(_state.Profiles.Select(async p =>
            {
                await sem.WaitAsync();
                try { p.LastLatencyMs = await NetworkProber.MeasureTcpLatencyMsAsync(p.ServerConfig.Server, p.ServerConfig.Port, 2500) ?? -1; }
                finally { sem.Release(); }
            }));
            _state.SaveProfiles();
            RenderActivePage(animate: false);
            ShowToast(L.T("Latency test completed.", "تست پینگ تکمیل شد."));
        })));
        top.Children.Add(actions);

        // Subscriptions Summary Cards (with Remaining GB & Expiry Date)
        if (_state.Subscriptions.Count > 0)
        {
            foreach (var sub in _state.Subscriptions.ToList())
            {
                var subCard = new Border { Style = (Style)FindResource("RowFrameStyle"), Margin = new Thickness(0, 0, 0, 8) };
                var sr = new DockPanel();
                var sb = new StackPanel { Orientation = WpfOrientation.Horizontal };
                DockPanel.SetDock(sb, Dock.Right);
                sb.Children.Add(WrapMargin(MakeGhostBtn(L.T("Update", "به‌روزرسانی"), async () =>
                {
                    try { ShowToast(await _state.ImportSubscriptionAsync(sub.Name, sub.Url)); RenderActivePage(animate: false); }
                    catch (Exception ex) { ShowToast(ex.Message); }
                })));
                sb.Children.Add(WrapMargin(MakeGhostBtn("✕", () =>
                {
                    _state.Subscriptions.Remove(sub);
                    _state.Profiles.RemoveAll(p => p.SubscriptionId == sub.Id);
                    _state.SaveSubscriptions();
                    _state.SaveProfiles();
                    RenderActivePage(animate: false);
                })));
                sr.Children.Add(sb);

                var rem = sub.TotalBytes > 0 ? $"{sub.RemainingBytes / (1024.0 * 1024 * 1024):F2} GB / {sub.TotalBytes / (1024.0 * 1024 * 1024):F1} GB" : L.T("Unlimited", "نامحدود");
                var exp = sub.ExpireUnixSec > 0 ? DateTimeOffset.FromUnixTimeSeconds(sub.ExpireUnixSec).ToLocalTime().ToString("yyyy-MM-dd") : "—";
                var si = new StackPanel();
                si.Children.Add(new TextBlock { Text = $"📦 {sub.Name} ({sub.ProfileCount})", FontSize = 13, FontWeight = FontWeights.SemiBold });
                si.Children.Add(new TextBlock
                {
                    Text = $"{L.T("Remaining", "حجم باقی‌مانده")}: {rem}   ·   {L.T("Expires", "انقضا")}: {exp}" + (sub.IsExpired ? "  [EXPIRED]" : ""),
                    FontSize = 11.5,
                    Foreground = sub.IsExpired ? (WpfBrush)FindResource("DangerBrush") : (WpfBrush)FindResource("AccentGoldBrush")
                });
                sr.Children.Add(si);
                subCard.Child = sr;
                top.Children.Add(subCard);
            }
        }

        // Search & Filter Row
        var filterRow = new DockPanel();
        var favBtn = MakeGhostBtn(_onlyFavorites ? "★ " + L.T("Favorites", "علاقه‌مندی‌ها") : "☆ " + L.T("All", "همه"), () => { _onlyFavorites = !_onlyFavorites; RenderActivePage(animate: false); });
        DockPanel.SetDock(favBtn, Dock.Right);
        favBtn.Margin = new Thickness(6, 0, 0, 0);
        filterRow.Children.Add(favBtn);

        var sortBtn = MakeGhostBtn(L.T("Sort: ", "مرتب‌سازی: ") + (_sortMode == 0 ? "Name" : _sortMode == 1 ? "Latency" : "Added"), () => { _sortMode = (_sortMode + 1) % 3; RenderActivePage(animate: false); });
        DockPanel.SetDock(sortBtn, Dock.Right);
        sortBtn.Margin = new Thickness(6, 0, 0, 0);
        filterRow.Children.Add(sortBtn);

        var searchBox = new WpfTextBox { Text = _serverSearch };
        searchBox.TextChanged += (_, _) => _serverSearch = searchBox.Text;
        searchBox.KeyDown += (_, e) => { if (e.Key == Key.Enter) RenderActivePage(animate: false); };
        filterRow.Children.Add(searchBox);
        top.Children.Add(filterRow);
        dock.Children.Add(top);

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var list = new StackPanel();
        var filtered = _state.Profiles
            .Where(p => !_onlyFavorites || p.Favorite)
            .Where(p => string.IsNullOrWhiteSpace(_serverSearch) ||
                        p.DisplayName.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
                        p.ServerConfig.Server.Contains(_serverSearch, StringComparison.OrdinalIgnoreCase) ||
                        p.ServerConfig.Type.DisplayName().Contains(_serverSearch, StringComparison.OrdinalIgnoreCase));
        filtered = _sortMode switch
        {
            1 => filtered.OrderBy(p => p.LastLatencyMs is > 0 ? p.LastLatencyMs.Value : int.MaxValue),
            2 => filtered.OrderByDescending(p => p.AddedAtUnixMs),
            _ => filtered.OrderBy(p => p.DisplayName)
        };

        foreach (var p in filtered)
        {
            bool isSel = p.Id == _state.SelectedProfile?.Id;
            var card = new Border
            {
                Style = (Style)FindResource("RowFrameStyle"),
                BorderBrush = isSel ? (WpfBrush)FindResource("AccentGoldBrush") : (WpfBrush)FindResource("BorderBrushToken"),
                Margin = new Thickness(0, 0, 0, 7)
            };
            var row = new DockPanel();
            var btns = new StackPanel { Orientation = WpfOrientation.Horizontal };
            DockPanel.SetDock(btns, Dock.Right);

            var latBrush = p.LastLatencyMs switch { > 0 and < 120 => (WpfBrush)FindResource("LiveBrush"), >= 120 => (WpfBrush)FindResource("WarningBrush"), < 0 => (WpfBrush)FindResource("DangerBrush"), _ => (WpfBrush)FindResource("TextFaintBrush") };
            var latText = p.LastLatencyMs switch { null => "—", < 0 => L.T("unreachable", "عدم پاسخ"), var ms => $"{ms} ms" };
            btns.Children.Add(new TextBlock { Text = latText, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0), Foreground = latBrush, FontWeight = FontWeights.SemiBold, FontSize = 12 });
            btns.Children.Add(WrapMargin(MakeGhostBtn(string.IsNullOrWhiteSpace(p.CleanIpOverride) ? "IP" : $"IP: {p.CleanIpOverride}", async () =>
            {
                var ip = PromptDialog(
                    L.T("Clean-IP Entry Override", "تنظیم IP تمیز ورودی (CDN/Entry)"),
                    L.T("Enter a clean IPv4 to test & use as entry address (keeps original SNI/Host; leave empty to reset):", "یک IPv4 تمیز وارد کنید تا تست و روی ورودی این کانفیگ تنظیم شود (برای حذف خالی بگذارید):"));
                if (ip == null) return;
                ip = ip.Trim();
                if (ip.Length == 0) { p.CleanIpOverride = null; _state.SaveProfiles(); RenderActivePage(animate: false); return; }
                if (!System.Net.IPAddress.TryParse(ip, out _)) { ShowToast(L.T("Invalid IP address.", "آی‌پی نامعتبر است.")); return; }
                ShowToast(L.T($"Testing {ip}:{p.ServerConfig.Port}...", $"در حال تست سلامت {ip}:{p.ServerConfig.Port}..."));
                var ms = await NetworkProber.MeasureTcpLatencyMsAsync(ip, p.ServerConfig.Port, 2500);
                if (ms.HasValue)
                {
                    p.CleanIpOverride = ip;
                    p.LastLatencyMs = ms;
                    _state.SaveProfiles();
                    ShowToast(L.T($"Verified! {ip} responded in {ms} ms and applied.", $"تأیید شد! {ip} با پینگ {ms}ms سالم است و روی کانفیگ نشست."));
                    RenderActivePage(animate: false);
                }
                else
                {
                    ShowToast(L.T($"{ip}:{p.ServerConfig.Port} did not respond — override rejected.", $"آی‌پی {ip} پاسخ نداد و اعمال نشد."));
                }
            })));
            btns.Children.Add(WrapMargin(MakeGhostBtn(p.Favorite ? "★" : "☆", () => { p.Favorite = !p.Favorite; _state.SaveProfiles(); RenderActivePage(animate: false); })));
            btns.Children.Add(WrapMargin(MakePrimaryBtn(isSel ? L.T("Selected", "انتخاب‌شده") : L.T("Select", "انتخاب"), () => { _state.SelectedProfileId = p.Id; _state.SaveProfiles(); SelectTab(0); })));
            btns.Children.Add(WrapMargin(MakeGhostBtn("✕", () => { _state.Profiles.Remove(p); _state.SaveProfiles(); RenderActivePage(animate: false); })));
            row.Children.Add(btns);

            var info = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            info.Children.Add(new TextBlock { Text = p.DisplayName, FontSize = 13.5, FontWeight = FontWeights.Medium });
            info.Children.Add(new TextBlock { Text = $"{p.ServerConfig.Type.DisplayName()} · {p.ServerConfig.Server}:{p.ServerConfig.Port} · {p.ServerConfig.Stream.Transport.WireValue().ToUpperInvariant()}", FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush") });
            row.Children.Add(info);
            card.Child = row;
            list.Children.Add(card);
        }

        if (list.Children.Count == 0)
            list.Children.Add(new TextBlock { Text = L.T("No servers yet. Paste from clipboard or drag & drop a config file.", "هنوز سروری ندارید. از کلیپ‌بورد اضافه کنید یا فایل کانفیگ را اینجا رها کنید."), Foreground = (WpfBrush)FindResource("TextFaintBrush"), Margin = new Thickness(4, 20, 0, 0) });

        scroll.Content = list;
        dock.Children.Add(scroll);
        return dock;
    }

    // ==================== 2. OPENVPN PAGE ====================
    private UIElement BuildOpenVpnPage()
    {
        var dock = new DockPanel();
        var top = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        DockPanel.SetDock(top, Dock.Top);
        top.Children.Add(new TextBlock { Text = "OpenVPN (Official 2.7.10 · WinTun)", FontSize = 22, FontWeight = FontWeights.Light });
        top.Children.Add(new TextBlock { Text = L.T("Self-contained inline .ovpn profiles with DPAPI credential storage. Run as Administrator for TUN mode.", "پروفایل‌های inline .ovpn با ذخیره امن رمز در DPAPI. برای حالت TUN با دسترسی Administrator اجرا کنید."), FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), Margin = new Thickness(0, 2, 0, 10) });

        var bar = new WrapPanel();
        bar.Children.Add(WrapMargin(MakePrimaryBtn(L.T("+ Import .ovpn File", "+ ایمپورت فایل .ovpn"), () =>
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "OpenVPN Profile|*.ovpn;*.conf|All|*.*" };
            if (dlg.ShowDialog() == true)
            {
                try { ShowToast(_state.SmartImportText(File.ReadAllText(dlg.FileName), IOPath.GetFileNameWithoutExtension(dlg.FileName))); RenderActivePage(animate: false); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
        })));
        bar.Children.Add(WrapMargin(MakeGhostBtn(L.T("Paste .ovpn Text", "چسباندن متن .ovpn"), () =>
        {
            var txt = PromptDialog("OpenVPN", L.T("Paste inline .ovpn config:", "متن کانفیگ .ovpn را وارد کنید:"));
            if (!string.IsNullOrWhiteSpace(txt))
            {
                try { ShowToast(_state.SmartImportText(txt)); RenderActivePage(animate: false); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
        })));
        top.Children.Add(bar);

        // Live in-tab OpenVPN session card (Connect/Disconnect + Duration + DL/UL right inside tab!)
        var ovpnSessionCard = BuildInTabSessionCard(EngineId.OpenVpn);
        if (ovpnSessionCard != null) top.Children.Add(ovpnSessionCard);

        // Live status / error banner on OpenVPN tab so errors never hide silently!
        var snap = _state.Coordinator.Snapshot;
        if (!ConnectionCoordinator.IsElevated())
        {
            var admBanner = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("WarningBrush"), Margin = new Thickness(0, 10, 0, 0), Padding = new Thickness(14, 10, 14, 10) };
            var ad = new DockPanel();
            var admBtn = MakePrimaryBtn(L.T("Restart as Admin", "اجرا با دسترسی ادمین"), RestartAsAdmin);
            DockPanel.SetDock(admBtn, Dock.Right);
            ad.Children.Add(admBtn);
            ad.Children.Add(new TextBlock
            {
                Text = L.T("OpenVPN TUN needs Administrator access on Windows. Click to restart elevated.", "OpenVPN برای ساخت تونل WinTun روی ویندوز نیاز به دسترسی ادمین دارد. برای اجرا با دسترسی ادمین کلیک کنید."),
                FontSize = 12, Foreground = (WpfBrush)FindResource("WarningBrush"), TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0)
            });
            admBanner.Child = ad;
            top.Children.Add(admBanner);
        }
        if (snap.State == ConnectionState.Error && snap.ActiveEngine == EngineId.OpenVpn && !string.IsNullOrWhiteSpace(snap.ErrorMessage))
        {
            var errCard = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("DangerBrush"), Margin = new Thickness(0, 10, 0, 0), Padding = new Thickness(14, 10, 14, 10) };
            errCard.Child = new TextBlock { Text = $"✕  {snap.ErrorMessage}", FontSize = 12, Foreground = (WpfBrush)FindResource("DangerBrush"), TextWrapping = TextWrapping.Wrap };
            top.Children.Add(errCard);
        }
        if (_lastDoctorReport != null && _showHomeDoctorCard)
        {
            var docWrap = BuildDoctorCard(_lastDoctorReport);
            docWrap.Margin = new Thickness(0, 10, 0, 0);
            top.Children.Add(docWrap);
        }
        dock.Children.Add(top);

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var list = new StackPanel();
        foreach (var p in _state.OvpnProfiles)
        {
            var card = new Border { Style = (Style)FindResource("RowFrameStyle"), Margin = new Thickness(0, 0, 0, 7) };
            var row = new DockPanel();
            var btns = new StackPanel { Orientation = WpfOrientation.Horizontal };
            DockPanel.SetDock(btns, Dock.Right);
            btns.Children.Add(WrapMargin(MakeGhostBtn(L.T("🩺 Doctor", "🩺 دکتر اتصال"), async () =>
            {
                ShowToast(L.T("Diagnosing OpenVPN profile...", "دکتر اتصال در حال بررسی OpenVPN..."));
                var (u, pw) = _state.GetOvpnCreds(p.Id);
                _lastDoctorReport = await ConnectionDoctor.DiagnoseOpenVpnAsync(
                    p, !string.IsNullOrWhiteSpace(u) && !string.IsNullOrWhiteSpace(pw),
                    ConnectionCoordinator.IsElevated(), _state.EnginesDir, _state.Coordinator.GetRecentLogs());
                _lastAiCause = LocalDiagnosticAi.Analyze("OpenVPN", _state.Coordinator.GetRecentLogs(), _lastDoctorReport, ConnectionCoordinator.IsElevated(), TunnelMode.Tun);
                _showHomeDoctorCard = true;
                _state.Sound.PlayDoctorReady();
                RenderActivePage(animate: false);
            })));
            btns.Children.Add(WrapMargin(MakePrimaryBtn(L.T("Connect", "اتصال"), async () =>
            {
                var (u, pw) = _state.GetOvpnCreds(p.Id);
                if (p.NeedsUserPass && (string.IsNullOrWhiteSpace(u) || string.IsNullOrWhiteSpace(pw)))
                {
                    u = PromptDialog("OpenVPN Username", L.T("Enter username:", "نام کاربری:")) ?? "";
                    pw = PromptDialog("OpenVPN Password", L.T("Enter password:", "رمز عبور:")) ?? "";
                    if (!string.IsNullOrWhiteSpace(u)) _state.SetOvpnCreds(p.Id, u, pw);
                }
                var res = await _state.Coordinator.ConnectOpenVpnAsync(p, u, pw);
                if (res.State == ConnectionState.Error && !string.IsNullOrWhiteSpace(res.ErrorMessage))
                    ShowToast(res.ErrorMessage);
                RenderActivePage(animate: false);
            })));
            btns.Children.Add(WrapMargin(MakeGhostBtn("✕", () => { _state.OvpnProfiles.Remove(p); _state.SaveOvpnProfiles(); RenderActivePage(animate: false); })));
            row.Children.Add(btns);

            var info = new StackPanel();
            info.Children.Add(new TextBlock { Text = p.Name, FontSize = 14, FontWeight = FontWeights.Medium });
            info.Children.Add(new TextBlock { Text = $"{p.Host}:{p.Port} · {p.Proto.ToUpperInvariant()}" + (p.NeedsUserPass ? " · Auth Required" : ""), FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush") });
            row.Children.Add(info);
            card.Child = row;
            list.Children.Add(card);
        }
        scroll.Content = list;
        dock.Children.Add(scroll);
        return dock;
    }

    // ==================== 3. WIREGUARD PAGE ====================
    private UIElement BuildWireGuardPage()
    {
        var dock = new DockPanel();
        var top = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        DockPanel.SetDock(top, Dock.Top);
        top.Children.Add(new TextBlock { Text = "WireGuard (sing-box core-mode)", FontSize = 22, FontWeight = FontWeights.Light });
        top.Children.Add(new TextBlock { Text = L.T("Standard wg-quick .conf and wg:// tunnels. Supports both System Proxy and TUN modes.", "تونل‌های استاندارد .conf و wg:// با پشتیبانی از System Proxy و TUN."), FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), Margin = new Thickness(0, 2, 0, 10) });

        var bar = new WrapPanel();
        bar.Children.Add(WrapMargin(MakePrimaryBtn(L.T("+ Import .conf File", "+ ایمپورت فایل .conf"), () =>
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "WireGuard Config|*.conf|All|*.*" };
            if (dlg.ShowDialog() == true)
            {
                try { ShowToast(_state.SmartImportText(File.ReadAllText(dlg.FileName), IOPath.GetFileNameWithoutExtension(dlg.FileName))); RenderActivePage(animate: false); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
        })));
        bar.Children.Add(WrapMargin(MakeGhostBtn(L.T("Paste .conf", "چسباندن .conf"), () =>
        {
            var txt = PromptDialog("WireGuard", L.T("Paste wg-quick .conf:", "متن کانفیگ WireGuard را وارد کنید:"));
            if (!string.IsNullOrWhiteSpace(txt))
            {
                try { ShowToast(_state.SmartImportText(txt)); RenderActivePage(animate: false); }
                catch (Exception ex) { ShowToast(ex.Message); }
            }
        })));
        top.Children.Add(bar);
        // Live in-tab WireGuard session card (Connect/Disconnect + Duration + DL/UL right inside tab!)
        var wgSessionCard = BuildInTabSessionCard(EngineId.WireGuard);
        if (wgSessionCard != null) top.Children.Add(wgSessionCard);

        var wgSnap = _state.Coordinator.Snapshot;
        if (wgSnap.State == ConnectionState.Error && wgSnap.ActiveEngine == EngineId.WireGuard && !string.IsNullOrWhiteSpace(wgSnap.ErrorMessage))
        {
            var errCard = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("DangerBrush"), Margin = new Thickness(0, 10, 0, 0), Padding = new Thickness(14, 10, 14, 10) };
            errCard.Child = new TextBlock { Text = $"✕  {wgSnap.ErrorMessage}", FontSize = 12, Foreground = (WpfBrush)FindResource("DangerBrush"), TextWrapping = TextWrapping.Wrap };
            top.Children.Add(errCard);
        }
        if (_lastDoctorReport != null && _showHomeDoctorCard)
        {
            var docWrap = BuildDoctorCard(_lastDoctorReport);
            docWrap.Margin = new Thickness(0, 10, 0, 0);
            top.Children.Add(docWrap);
        }
        dock.Children.Add(top);

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var list = new StackPanel();
        foreach (var t in _state.WgTunnels)
        {
            var card = new Border { Style = (Style)FindResource("RowFrameStyle"), Margin = new Thickness(0, 0, 0, 7) };
            var row = new DockPanel();
            var btns = new StackPanel { Orientation = WpfOrientation.Horizontal };
            DockPanel.SetDock(btns, Dock.Right);
            btns.Children.Add(WrapMargin(MakeGhostBtn(L.T("🩺 Doctor", "🩺 دکتر اتصال"), async () =>
            {
                ShowToast(L.T("Diagnosing WireGuard tunnel...", "دکتر اتصال در حال بررسی WireGuard..."));
                _lastDoctorReport = await ConnectionDoctor.DiagnoseWireGuardAsync(
                    t, _state.Settings.PreferredTunnelMode, ConnectionCoordinator.IsElevated(), _state.Coordinator.GetRecentLogs());
                _lastAiCause = LocalDiagnosticAi.Analyze("WireGuard", _state.Coordinator.GetRecentLogs(), _lastDoctorReport, ConnectionCoordinator.IsElevated(), _state.Settings.PreferredTunnelMode);
                _showHomeDoctorCard = true;
                _state.Sound.PlayDoctorReady();
                RenderActivePage(animate: false);
            })));
            btns.Children.Add(WrapMargin(MakePrimaryBtn(L.T("Connect", "اتصال"), async () =>
            {
                var cfg = WireGuardConfParser.Parse(t.ConfText, t.Name);
                var res = await _state.Coordinator.ConnectProxyAsync(cfg, _state.Settings, EngineId.WireGuard, _state.Settings.PreferredTunnelMode);
                if (res.State == ConnectionState.Error && !string.IsNullOrWhiteSpace(res.ErrorMessage))
                    ShowToast(res.ErrorMessage);
                RenderActivePage(animate: false);
            })));
            btns.Children.Add(WrapMargin(MakeGhostBtn("✕", () => { _state.WgTunnels.Remove(t); _state.SaveWgTunnels(); RenderActivePage(animate: false); })));
            row.Children.Add(btns);

            var info = new StackPanel();
            info.Children.Add(new TextBlock { Text = t.Name, FontSize = 14, FontWeight = FontWeights.Medium });
            info.Children.Add(new TextBlock { Text = $"Endpoint: {t.Endpoint}", FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush") });
            row.Children.Add(info);
            card.Child = row;
            list.Children.Add(card);
        }
        scroll.Content = list;
        dock.Children.Add(scroll);
        return dock;
    }

    // ==================== 4. PRO TRAFFIC, BENCHMARK & 10-SOURCE IP HEALTH ====================
    private UIElement BuildTrafficPage()
    {
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var stack = new StackPanel();
        stack.Children.Add(new TextBlock { Text = L.T("Traffic Mode", "ترافیک مود"), FontSize = 22, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 12) });

        string? GetActiveProxyUrl()
        {
            var snap = _state.Coordinator.Snapshot;
            return snap.State == ConnectionState.Connected && snap.Mode == TunnelMode.SystemProxy && snap.ActiveProxyPort > 0
                ? $"http://127.0.0.1:{snap.ActiveProxyPort}"
                : null;
        }

        // 1. Luxury Gradient Throughput Chart
        var chartCard = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 12) };
        var chartStack = new StackPanel();
        var chartHead = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        _trafficSpeedSummary = new TextBlock { Text = $"↓ {FormatSpeed(_dlBps)}   ·   ↑ {FormatSpeed(_ulBps)}", FontSize = 13.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("LiveBrush") };
        DockPanel.SetDock(_trafficSpeedSummary, Dock.Right);
        chartHead.Children.Add(_trafficSpeedSummary);
        chartHead.Children.Add(new TextBlock { Text = L.T("Real-Time Throughput (60s)", "نمودار زنده سرعت دانلود و آپلود (۶۰ ثانیه)"), FontSize = 14.5, FontWeight = FontWeights.SemiBold });
        chartStack.Children.Add(chartHead);

        var chartBorder = new Border { CornerRadius = new CornerRadius(12), ClipToBounds = true, Background = (WpfBrush)FindResource("SurfaceHiBrush"), BorderBrush = (WpfBrush)FindResource("BorderBrushToken"), BorderThickness = new Thickness(1) };
        _trafficChartCanvas = new Canvas { Height = 148, ClipToBounds = true };
        _trafficChartCanvas.SizeChanged += (_, _) => DrawThroughputChart(_trafficChartCanvas);
        chartBorder.Child = _trafficChartCanvas;
        chartStack.Children.Add(chartBorder);
        chartCard.Child = chartStack;
        stack.Children.Add(chartCard);

        // 2. Real Speed Benchmark Card
        var benchCard = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 12) };
        var benchStack = new StackPanel();
        var benchHead = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var benchBtn = MakePrimaryBtn(_benchmarkRunning ? L.T("Running Benchmark...", "در حال بنچ‌مارک...") : L.T("⚡ Run Speed Benchmark", "⚡ اجرای بنچ‌مارک سرعت"), async () =>
        {
            if (_benchmarkRunning) return;
            _benchmarkRunning = true;
            RenderActivePage(animate: false);
            try
            {
                _lastBenchmark = await NetworkProber.RunSpeedBenchmarkAsync(GetActiveProxyUrl());
                _state.Sound.PlayDoctorReady();
            }
            finally { _benchmarkRunning = false; RenderActivePage(animate: false); }
        });
        DockPanel.SetDock(benchBtn, Dock.Right);
        benchHead.Children.Add(benchBtn);
        benchHead.Children.Add(new TextBlock { Text = L.T("Real Speed Benchmark (Cloudflare Edge)", "بنچ‌مارک واقعی سرعت، پینگ و پکت‌لاس"), FontSize = 14.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
        benchStack.Children.Add(benchHead);

        var bGrid = new Grid();
        for (int c = 0; c < 5; c++) bGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        void AddKpi(int col, string label, string val, string brushKey)
        {
            var box = new Border { Style = (Style)FindResource("RowFrameStyle"), Margin = new Thickness(3, 0, 3, 0), Padding = new Thickness(10, 10, 10, 10) };
            var sp = new StackPanel { HorizontalAlignment = WpfHorizontalAlignment.Center };
            sp.Children.Add(new TextBlock { Text = label, FontSize = 10.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), HorizontalAlignment = WpfHorizontalAlignment.Center });
            sp.Children.Add(new TextBlock { Text = val, FontSize = 15, FontWeight = FontWeights.Bold, Foreground = (WpfBrush)FindResource(brushKey), HorizontalAlignment = WpfHorizontalAlignment.Center, Margin = new Thickness(0, 4, 0, 0) });
            box.Child = sp;
            Grid.SetColumn(box, col);
            bGrid.Children.Add(box);
        }
        AddKpi(0, L.T("Download", "دانلود"), _lastBenchmark?.DownloadMbps is double dl ? $"{dl:F2} Mbps" : "—", "LiveBrush");
        AddKpi(1, L.T("Upload", "آپلود"), _lastBenchmark?.UploadMbps is double ul ? $"{ul:F2} Mbps" : "—", "InfoBrush");
        AddKpi(2, L.T("Ping", "پینگ"), _lastBenchmark?.PingMs is double pg ? $"{pg:F0} ms" : "—", "AccentGoldBrush");
        AddKpi(3, L.T("Jitter", "جیتر"), _lastBenchmark?.JitterMs is double jt ? $"{jt:F1} ms" : "—", "TextPrimaryBrush");
        AddKpi(4, L.T("Packet Loss", "پکت‌لاس"), _lastBenchmark != null ? $"{_lastBenchmark.PacketLossPct:F0}%" : "—", _lastBenchmark?.PacketLossPct > 0 ? "DangerBrush" : "LiveBrush");
        benchStack.Children.Add(bGrid);
        benchCard.Child = benchStack;
        stack.Children.Add(benchCard);

        // 3. 10-Source Global IP Health, Risk & Leak Audit Card
        var ipCard = new Border { Style = (Style)FindResource("CardStyle") };
        var ipStack = new StackPanel();
        var ipHead = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var ipBtn = MakePrimaryBtn(_ipHealthRunning ? L.T("Testing 10 Global Sources...", "در حال تست ۱۰ منبع جهانی...") : L.T("🛡 Run 10-Source IP Health Test", "🛡 تست سلامت IP (۱۰ منبع جهانی)"), async () =>
        {
            if (_ipHealthRunning) return;
            _ipHealthRunning = true;
            RenderActivePage(animate: false);
            try
            {
                _lastIpHealth = await NetworkProber.RunMultiSourceIpHealthAsync(GetActiveProxyUrl());
                _state.Sound.PlayDoctorReady();
            }
            finally { _ipHealthRunning = false; RenderActivePage(animate: false); }
        });
        DockPanel.SetDock(ipBtn, Dock.Right);
        ipHead.Children.Add(ipBtn);
        ipHead.Children.Add(new TextBlock { Text = L.T("Multi-Source IP Health, Risk & Leak Score", "امتیاز سلامت IP، درصد ریسک و نشت (آلمان، آمریکا، اروپا و کلودفلر)"), FontSize = 14.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
        ipStack.Children.Add(ipHead);

        if (_lastIpHealth != null)
        {
            var h = _lastIpHealth;
            var scoreBrushKey = h.HealthScorePct >= 75 ? "LiveBrush" : h.HealthScorePct >= 45 ? "WarningBrush" : "DangerBrush";
            var scoreGrid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            for (int c = 0; c < 4; c++) scoreGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            void AddScoreKpi(int col, string label, string val, string brushKey)
            {
                var box = new Border { Style = (Style)FindResource("RowFrameStyle"), Margin = new Thickness(3, 0, 3, 0), Padding = new Thickness(10, 10, 10, 10) };
                var sp = new StackPanel { HorizontalAlignment = WpfHorizontalAlignment.Center };
                sp.Children.Add(new TextBlock { Text = label, FontSize = 10.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), HorizontalAlignment = WpfHorizontalAlignment.Center });
                sp.Children.Add(new TextBlock { Text = val, FontSize = 16, FontWeight = FontWeights.Bold, Foreground = (WpfBrush)FindResource(brushKey), HorizontalAlignment = WpfHorizontalAlignment.Center, Margin = new Thickness(0, 4, 0, 0) });
                box.Child = sp;
                Grid.SetColumn(box, col);
                scoreGrid.Children.Add(box);
            }
            AddScoreKpi(0, L.T("IP Health", "سلامت IP"), $"{h.HealthScorePct}%", scoreBrushKey);
            AddScoreKpi(1, L.T("IP Risk", "ریسک IP"), $"{h.RiskScorePct}%", h.RiskScorePct <= 25 ? "LiveBrush" : h.RiskScorePct <= 55 ? "WarningBrush" : "DangerBrush");
            AddScoreKpi(2, L.T("Leak Score", "درصد نشت"), $"{h.LeakScorePct}%", h.LeakScorePct == 0 ? "LiveBrush" : "DangerBrush");
            AddScoreKpi(3, L.T("Packet Loss", "پکت‌لاس"), $"{h.PacketLossPct:F0}%", h.PacketLossPct == 0 ? "LiveBrush" : "WarningBrush");
            ipStack.Children.Add(scoreGrid);

            var detailFrame = new Border { Style = (Style)FindResource("RowFrameStyle"), Margin = new Thickness(0, 0, 0, 8) };
            var detSt = new StackPanel();
            detSt.Children.Add(new TextBlock { Text = $"IPv4: {h.Ipv4 ?? "No IPv4"}   ·   IPv6: {h.Ipv6 ?? "No IPv6 (Zero Leak)"}", FontSize = 13, FontWeight = FontWeights.SemiBold });
            detSt.Children.Add(new TextBlock { Text = $"{L.T("Country", "کشور")}: {h.Country ?? "—"} ({h.CountryCode ?? "—"}) {h.City}   ·   ISP: {h.Isp ?? "—"}   ·   TZ: {h.TimezoneId ?? "—"}", FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), Margin = new Thickness(0, 4, 0, 0), TextWrapping = TextWrapping.Wrap });
            detailFrame.Child = detSt;
            ipStack.Children.Add(detailFrame);

            ipStack.Children.Add(new TextBlock { Text = L.T($"Global Source Breakdown ({h.SourcesAgreed}/{h.SourcesQueried} agreed):", $"جزئیات ۱۰ منبع جهانی ({h.SourcesAgreed} از {h.SourcesQueried} هم‌نظر):"), FontSize = 11.5, Foreground = (WpfBrush)FindResource("AccentGoldBrush"), Margin = new Thickness(0, 4, 0, 4) });
            foreach (var src in h.Sources)
            {
                var r = new Border { Style = (Style)FindResource("RowFrameStyle"), Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(0, 2, 0, 2) };
                r.Child = new TextBlock
                {
                    Text = $"{(src.Succeeded ? "✓" : "✕")}  {src.SourceName} ({src.Region})  —  {src.ObservedIp ?? "—"}  ·  {src.LatencyMs}ms  ·  {src.Note}",
                    FontSize = 11.5,
                    Foreground = src.Succeeded ? (WpfBrush)FindResource("TextPrimaryBrush") : (WpfBrush)FindResource("TextFaintBrush")
                };
                ipStack.Children.Add(r);
            }
        }
        else
        {
            ipStack.Children.Add(new TextBlock { Text = L.T("Click the button above to test your exit IP across 10 independent Germany/US/EU sources and compute your real IP Health, Risk & Leak scores.", "برای بررسی IP خروجی روی ۱۰ منبع مستقل (آلمان، آمریکا، اروپا و کلودفلر) و دریافت درصد سلامت، ریسک و نشت IP روی دکمه بالا کلیک کنید."), FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap });
        }

        ipCard.Child = ipStack;
        stack.Children.Add(ipCard);

        // 4. Dedicated AI Services Readiness Test (Gemini, Claude, ChatGPT, Perplexity, AI Studio, Grok...)
        stack.Children.Add(BuildServiceSuiteCard(
            L.T("🤖 AI Services Readiness Test", "🤖 تست هوش مصنوعی‌ها (جمینای، کلود، چت‌جی‌پی‌تی...)"),
            L.T("Checks if your IP can enter Gemini, Claude, ChatGPT, Perplexity, Grok & Copilot + computes AI ban risk %.", "بررسی ورود به Gemini، Claude، ChatGPT، Perplexity، Grok و Copilot + محاسبه درصد ریسک شناسایی IP."),
            _aiSuiteRunning ? L.T("Testing AI Services...", "در حال تست هوش مصنوعی‌ها...") : L.T("🤖 Run AI Test", "🤖 اجرای تست AI"),
            _aiSuiteRunning,
            _lastAiSuite,
            async () =>
            {
                if (_aiSuiteRunning) return;
                _aiSuiteRunning = true; RenderActivePage(animate: false);
                try { _lastAiSuite = await NetworkProber.RunAiServicesTestAsync(GetActiveProxyUrl()); _state.Sound.PlayDoctorReady(); }
                finally { _aiSuiteRunning = false; RenderActivePage(animate: false); }
            }));

        // 5. Dedicated Broker & Crypto Exchange Test (Binance, Bybit, OKX, BingX, CoinEx, FTMO...)
        stack.Children.Add(BuildServiceSuiteCard(
            L.T("📈 Broker & Exchange Suitability Test", "📈 تست بروکرها و صرافی‌ها (بایننس، بای‌بیت، پراپ‌فرم)"),
            L.T("Tests reachability, latency & sanctioned-country risk across major crypto exchanges and Forex prop firms.", "بررسی دسترسی، پینگ و ریسک تحریم IP برای صرافی‌های کریپتو و پراپ‌فرم‌های فارکس."),
            _brokerSuiteRunning ? L.T("Testing Brokers...", "در حال تست بروکرها...") : L.T("📈 Run Broker Test", "📈 اجرای تست بروکر"),
            _brokerSuiteRunning,
            _lastBrokerSuite,
            async () =>
            {
                if (_brokerSuiteRunning) return;
                _brokerSuiteRunning = true; RenderActivePage(animate: false);
                try { _lastBrokerSuite = await NetworkProber.RunBrokerSuiteTestAsync(GetActiveProxyUrl()); _state.Sound.PlayDoctorReady(); }
                finally { _brokerSuiteRunning = false; RenderActivePage(animate: false); }
            }));

        // 6. Social Media & Streaming Unblock Test (Telegram, YouTube, Instagram, X, TikTok, Discord...)
        stack.Children.Add(BuildServiceSuiteCard(
            L.T("🌐 Social Media & Streaming Test", "🌐 تست شبکه‌های اجتماعی و استریم"),
            L.T("Real live reachability check for Telegram, YouTube, Instagram, X (Twitter), TikTok, Discord & Spotify.", "بررسی زنده دسترسی به تلگرام، یوتیوب، اینستاگرام، ایکس (توییتر)، تیک‌تاک، دیسکورد و اسپاتیفای."),
            _socialSuiteRunning ? L.T("Testing Social...", "در حال تست...") : L.T("🌐 Run Social Test", "🌐 تست شبکه‌های اجتماعی"),
            _socialSuiteRunning,
            _lastSocialSuite,
            async () =>
            {
                if (_socialSuiteRunning) return;
                _socialSuiteRunning = true; RenderActivePage(animate: false);
                try { _lastSocialSuite = await NetworkProber.RunSocialMediaTestAsync(GetActiveProxyUrl()); _state.Sound.PlayDoctorReady(); }
                finally { _socialSuiteRunning = false; RenderActivePage(animate: false); }
            }));

        scroll.Content = stack;
        return scroll;
    }

    private Border BuildServiceSuiteCard(string title, string subtitle, string btnLabel, bool running, ServiceSuiteReport? report, Func<Task> onRun)
    {
        var card = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 12, 0, 0) };
        var st = new StackPanel();
        var head = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var btn = MakePrimaryBtn(btnLabel, async () => await onRun());
        btn.IsEnabled = !running;
        DockPanel.SetDock(btn, Dock.Right);
        head.Children.Add(btn);
        head.Children.Add(new TextBlock { Text = title, FontSize = 14.5, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center });
        st.Children.Add(head);

        if (report == null)
        {
            st.Children.Add(new TextBlock { Text = subtitle, FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap });
        }
        else
        {
            var summaryBar = new Border
            {
                Style = (Style)FindResource("RowFrameStyle"),
                BorderBrush = report.OverallScorePct >= 75 ? (WpfBrush)FindResource("LiveBrush") : report.OverallScorePct >= 45 ? (WpfBrush)FindResource("WarningBrush") : (WpfBrush)FindResource("DangerBrush"),
                Margin = new Thickness(0, 0, 0, 6)
            };
            summaryBar.Child = new TextBlock
            {
                Text = $"{L.T("Readiness", "آمادگی")}: {report.OverallScorePct}%   ·   {L.T("Avg Risk", "میانگین ریسک")}: {report.AverageRiskPct}%   ·   IP: {report.ExitIp ?? "—"} ({report.CountryCode ?? "—"})",
                FontSize = 12.5, FontWeight = FontWeights.SemiBold,
                Foreground = report.OverallScorePct >= 75 ? (WpfBrush)FindResource("LiveBrush") : report.OverallScorePct >= 45 ? (WpfBrush)FindResource("WarningBrush") : (WpfBrush)FindResource("DangerBrush")
            };
            st.Children.Add(summaryBar);

            foreach (var item in report.Items)
            {
                var rowFrame = new Border { Style = (Style)FindResource("RowFrameStyle"), Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(0, 2, 0, 2) };
                var dock = new DockPanel();
                var riskBadge = new TextBlock
                {
                    Text = $"{L.T("Risk", "ریسک")}: {item.RiskPct}%",
                    FontSize = 11.5, FontWeight = FontWeights.SemiBold,
                    Foreground = item.RiskPct <= 25 ? (WpfBrush)FindResource("LiveBrush") : item.RiskPct <= 55 ? (WpfBrush)FindResource("WarningBrush") : (WpfBrush)FindResource("DangerBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                };
                DockPanel.SetDock(riskBadge, Dock.Right);
                dock.Children.Add(riskBadge);

                dock.Children.Add(new TextBlock
                {
                    Text = $"{(item.Accessible ? "✓" : "✕")}  {item.Name} ({item.Category})  —  {(L.IsPersian ? item.StatusNoteFa : item.StatusNoteEn)}",
                    FontSize = 12,
                    Foreground = item.Accessible ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("DangerBrush"),
                    VerticalAlignment = VerticalAlignment.Center
                });
                rowFrame.Child = dock;
                st.Children.Add(rowFrame);
            }
        }

        card.Child = st;
        return card;
    }

    private void DrawThroughputChart(Canvas canvas)
    {
        canvas.Children.Clear();
        double w = canvas.ActualWidth > 10 ? canvas.ActualWidth : 660;
        double h = canvas.ActualHeight > 10 ? canvas.ActualHeight : 148;
        var gridBrush = (WpfBrush)FindResource("BorderBrushToken");
        for (int i = 1; i <= 3; i++)
            canvas.Children.Add(new Line { X1 = 0, Y1 = h * i / 4.0, X2 = w, Y2 = h * i / 4.0, Stroke = gridBrush, StrokeThickness = 0.7, Opacity = 0.55, StrokeDashArray = new DoubleCollection { 4, 4 } });
        if (_speedHistory.Count < 2) return;

        double maxVal = Math.Max(1024, _speedHistory.Max(p => Math.Max(p.Dl, p.Ul)) * 1.18);
        double stepX = w / 59.0;

        var dlLine = new Polyline { Stroke = (WpfBrush)FindResource("LiveBrush"), StrokeThickness = 2.4, StrokeLineJoin = PenLineJoin.Round };
        var ulLine = new Polyline { Stroke = (WpfBrush)FindResource("InfoBrush"), StrokeThickness = 2.0, StrokeLineJoin = PenLineJoin.Round };
        var dlArea = new Polygon
        {
            Fill = new LinearGradientBrush(
                WpfColor.FromArgb(88, 52, 211, 153),
                WpfColor.FromArgb(4, 52, 211, 153),
                new WpfPoint(0.5, 0), new WpfPoint(0.5, 1))
        };
        var ulArea = new Polygon
        {
            Fill = new LinearGradientBrush(
                WpfColor.FromArgb(64, 56, 189, 248),
                WpfColor.FromArgb(4, 56, 189, 248),
                new WpfPoint(0.5, 0), new WpfPoint(0.5, 1))
        };

        dlArea.Points.Add(new WpfPoint(0, h));
        ulArea.Points.Add(new WpfPoint(0, h));
        for (int i = 0; i < _speedHistory.Count; i++)
        {
            double x = i * stepX;
            double yDl = h - (_speedHistory[i].Dl / maxVal) * (h - 14) - 5;
            double yUl = h - (_speedHistory[i].Ul / maxVal) * (h - 14) - 5;
            dlLine.Points.Add(new WpfPoint(x, yDl));
            ulLine.Points.Add(new WpfPoint(x, yUl));
            dlArea.Points.Add(new WpfPoint(x, yDl));
            ulArea.Points.Add(new WpfPoint(x, yUl));
        }
        double lastX = (_speedHistory.Count - 1) * stepX;
        dlArea.Points.Add(new WpfPoint(lastX, h));
        ulArea.Points.Add(new WpfPoint(lastX, h));

        canvas.Children.Add(ulArea);
        canvas.Children.Add(dlArea);
        canvas.Children.Add(ulLine);
        canvas.Children.Add(dlLine);
    }

    // ==================== 5. ENGINES, DOCTOR & LOGS ====================
    private UIElement BuildEnginesPage()
    {
        var dock = new DockPanel();
        var top = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        DockPanel.SetDock(top, Dock.Top);
        top.Children.Add(new TextBlock { Text = L.T("Engines, Connection Doctor & Live Logs", "مدیریت موتورها، دکتر اتصال و لاگ زنده"), FontSize = 22, FontWeight = FontWeights.Light, Margin = new Thickness(0, 0, 0, 10) });

        var card = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 10) };
        var st = new StackPanel();
        st.Children.Add(new TextBlock { Text = "Latest Verified Binaries: sing-box 1.14.11 · Xray-core 26.12.22 · WireGuard · OpenVPN 2.7.10 · WinTun 0.14.1", FontSize = 12, Foreground = (WpfBrush)FindResource("AccentGoldBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) });

        var coreRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        coreRow.Children.Add(new TextBlock { Text = L.T("Proxy Core (OpenVPN/WG stay independent): ", "هسته پروکسی (OpenVPN و WireGuard جدا هستند): "), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 6) });
        coreRow.Children.Add(WrapMargin(MakeToggleChip(L.T("Auto (Recommended)", "خودکار (Auto)"), _state.Settings.CorePreference == ProxyCorePreference.Auto, () => { _state.Sound.PlayToggle(); _state.Settings.CorePreference = ProxyCorePreference.Auto; _state.SaveSettings(); UpdateRailStatus(_state.Coordinator.Snapshot); RenderActivePage(animate: false); })));
        coreRow.Children.Add(WrapMargin(MakeToggleChip("sing-box (1.14.11)", _state.Settings.CorePreference == ProxyCorePreference.SingBox, () => { _state.Sound.PlayToggle(); _state.Settings.CorePreference = ProxyCorePreference.SingBox; _state.SaveSettings(); UpdateRailStatus(_state.Coordinator.Snapshot); RenderActivePage(animate: false); })));
        coreRow.Children.Add(WrapMargin(MakeToggleChip("Xray-core (26.12.22 · xhttp)", _state.Settings.CorePreference == ProxyCorePreference.Xray, () => { _state.Sound.PlayToggle(); _state.Settings.CorePreference = ProxyCorePreference.Xray; _state.SaveSettings(); UpdateRailStatus(_state.Coordinator.Snapshot); RenderActivePage(animate: false); })));
        st.Children.Add(coreRow);

        st.Children.Add(MakeFramedSwitch(L.T("Allow plaintext VLESS / Trojan", "اجازه اتصال VLESS / Trojan بدون TLS"), L.T("Show warning when TLS/REALITY is missing", "هشدار امنیتی هنگام نبود رمزنگاری نمایش داده می‌شود"), _state.Settings.AllowPlaintextVlessTrojan, v => { _state.Settings.AllowPlaintextVlessTrojan = v; _state.SaveSettings(); }));
        st.Children.Add(new TextBlock { Text = L.T("Upcoming (Coming Soon): Aether · Psiphon · Tor / Arti · v2fly", "موتورهای آینده (به‌زودی): Aether · Psiphon · Tor / Arti · v2fly"), FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextFaintBrush"), Margin = new Thickness(0, 8, 0, 0) });
        card.Child = st;
        top.Children.Add(card);

        if (_lastDoctorReport != null)
            top.Children.Add(BuildDoctorCard(_lastDoctorReport));

        var logActions = new WrapPanel();
        logActions.Children.Add(WrapMargin(MakePrimaryBtn(_doctorRunning ? L.T("Diagnosing...", "در حال بررسی...") : L.T("🩺 Run Connection Doctor", "🩺 اجرای دکتر اتصال"), async () => await RunDoctorAsync())));
        logActions.Children.Add(WrapMargin(MakeGhostBtn(L.T("Copy Redacted Logs", "کپی لاگ سانسورشده"), () =>
        {
            WpfClipboard.SetText(string.Join(Environment.NewLine, _state.Coordinator.GetRecentLogs()));
            ShowToast(L.T("Logs copied (all secrets masked).", "لاگ با سانسور کلیدها کپی شد."));
        })));
        top.Children.Add(logActions);
        dock.Children.Add(top);

        var logBox = new WpfTextBox
        {
            IsReadOnly = true, AcceptsReturn = true, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            FontFamily = new System.Windows.Media.FontFamily("Consolas"), FontSize = 11.5,
            Text = string.Join(Environment.NewLine, _state.Coordinator.GetRecentLogs())
        };
        dock.Children.Add(logBox);
        return dock;
    }

    // ==================== 6. TRADE MODE PRO (IRANIAN TRADER & PROP-FIRM SUITE) ====================
    private UIElement BuildTradeModePage()
    {
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var st = new StackPanel();
        var tm = _state.TradeMode;
        bool active = tm.Enabled && _state.Coordinator.Snapshot.State == ConnectionState.Connected;

        st.Children.Add(new TextBlock { Text = L.T("Trade Mode", "ترید مود"), FontSize = 22, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 10) });

        // Live Monitor Status Card
        var statusCard = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 10) };
        var mon = _state.TradeMonitor.Current;
        var stStatus = new StackPanel();
        var row = new StackPanel { Orientation = WpfOrientation.Horizontal };
        row.Children.Add(new Ellipse { Width = 12, Height = 12, Fill = mon.KillSwitchTripped || mon.IsSanctionedCountry ? (WpfBrush)FindResource("DangerBrush") : active ? (WpfBrush)FindResource("LiveBrush") : tm.Enabled ? (WpfBrush)FindResource("WarningBrush") : (WpfBrush)FindResource("TextFaintBrush"), Margin = new Thickness(0, 0, 10, 0) });
        row.Children.Add(new TextBlock { Text = mon.KillSwitchTripped ? L.T("KILL SWITCH ENGAGED — Traffic Blocked", "KILL SWITCH فعال شد — ترافیک مسدود است") : mon.IsSanctionedCountry ? L.T("DANGER — Restricted Country IP Detected!", "خطر! آی‌پی کشور تحریم‌شده تشخیص داده شد") : active ? L.T("ACTIVE — Live Trade Monitor Running", "فعال — مانیتور زنده ترید در حال اجراست") : tm.Enabled ? L.T("ARMED — Waiting for VPN connection", "آماده‌باش — در انتظار اتصال") : L.T("OFF", "خاموش"), FontWeight = FontWeights.SemiBold });
        stStatus.Children.Add(row);
        stStatus.Children.Add(new TextBlock { Text = $"{mon.LastEventMessage}  |  {L.T("Locked IP", "آی‌پی قفل‌شده")}: {mon.LockedExitIp ?? "—"} ({mon.ExitCountryCode ?? "—"})  |  {L.T("Broker", "صرافی")}: {(mon.BrokerLatencyMs.HasValue ? $"{mon.BrokerLatencyMs} ms" : "—")}", FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap });
        if (mon.KillSwitchTripped)
        {
            var disarmBtn = MakePrimaryBtn(L.T("Disarm Kill Switch & Restore Internet", "غیرفعالسازی Kill Switch و بازگردانی اینترنت"), () => { _state.TradeMonitor.DisarmKillSwitch(); RenderActivePage(animate: false); });
            disarmBtn.Margin = new Thickness(0, 8, 0, 0);
            disarmBtn.HorizontalAlignment = WpfHorizontalAlignment.Left;
            stStatus.Children.Add(disarmBtn);
        }
        statusCard.Child = stStatus;
        st.Children.Add(statusCard);

        // Pre-Trade Safety Audit Card (Binance / Bybit / OKX / BingX / CoinEx / Prop Firms)
        var auditCard = new Border { Style = (Style)FindResource("CardStyle"), BorderBrush = (WpfBrush)FindResource("AccentGoldBrush"), Margin = new Thickness(0, 0, 0, 10) };
        var auditSt = new StackPanel();
        var auditHead = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        var auditBtn = MakePrimaryBtn(_tradeAuditRunning ? L.T("Auditing...", "در حال بررسی...") : L.T("🛡 Pre-Trade Safety Check", "🛡 چک‌لیست امنیتی قبل از ترید"), async () =>
        {
            if (_tradeAuditRunning) return;
            _tradeAuditRunning = true;
            RenderActivePage(animate: false);
            try
            {
                var snap = _state.Coordinator.Snapshot;
                string? proxyUrl = snap.State == ConnectionState.Connected && snap.Mode == TunnelMode.SystemProxy && snap.ActiveProxyPort > 0
                    ? $"http://127.0.0.1:{snap.ActiveProxyPort}"
                    : null;
                _lastTradeAudit = await TradeModeMonitor.RunPreTradeAuditAsync(proxyUrl, tm.BrokerEndpoint);
                _state.Sound.PlayDoctorReady();
            }
            finally { _tradeAuditRunning = false; RenderActivePage(animate: false); }
        });
        DockPanel.SetDock(auditBtn, Dock.Right);
        auditHead.Children.Add(auditBtn);
        auditHead.Children.Add(new TextBlock { Text = L.T("Pre-Trade Safety Audit (Before Opening Exchange / MetaTrader)", "بررسی ایمنی حساب قبل از باز کردن صرافی یا متاتریدر"), FontSize = 14, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush"), VerticalAlignment = VerticalAlignment.Center });
        auditSt.Children.Add(auditHead);

        // Exchange Target Presets
        var presetRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        foreach (var (label, host) in new[] { ("Binance", "api.binance.com:443"), ("Bybit", "api.bybit.com:443"), ("OKX", "www.okx.com:443"), ("BingX", "open-api.bingx.com:443"), ("CoinEx", "api.coinex.com:443"), ("FTMO / Prop", "ftmo.com:443") })
        {
            bool sel = string.Equals(tm.BrokerEndpoint, host, StringComparison.OrdinalIgnoreCase);
            presetRow.Children.Add(WrapMargin(MakeToggleChip(label, sel, () => { tm.BrokerEndpoint = host; _state.SaveTradeMode(); RenderActivePage(animate: false); })));
        }
        auditSt.Children.Add(presetRow);

        if (_lastTradeAudit != null)
        {
            var a = _lastTradeAudit;
            var vCard = new Border
            {
                Style = (Style)FindResource("RowFrameStyle"),
                Background = a.SafeToTrade ? (WpfBrush)FindResource("LiveSoftBrush") : (WpfBrush)FindResource("DangerSoftBrush"),
                BorderBrush = a.SafeToTrade ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("DangerBrush"),
                Margin = new Thickness(0, 0, 0, 6)
            };
            vCard.Child = new TextBlock
            {
                Text = $"{(a.SafeToTrade ? "✓" : "⚠")}  {(L.IsPersian ? a.VerdictFa : a.VerdictEn)}  ({a.ScorePct}%)",
                FontSize = 12.5, FontWeight = FontWeights.SemiBold,
                Foreground = a.SafeToTrade ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("DangerBrush"),
                TextWrapping = TextWrapping.Wrap
            };
            auditSt.Children.Add(vCard);

            foreach (var c in a.Checks)
            {
                var cf = new Border { Style = (Style)FindResource("RowFrameStyle"), Padding = new Thickness(10, 6, 10, 6), Margin = new Thickness(0, 2, 0, 2) };
                cf.Child = new TextBlock
                {
                    Text = $"{(c.Passed ? "✓" : "✕")}  {(L.IsPersian ? c.TitleFa : c.TitleEn)}: {(L.IsPersian ? c.DetailFa : c.DetailEn)}",
                    FontSize = 11.5,
                    Foreground = c.Passed ? (WpfBrush)FindResource("LiveBrush") : (WpfBrush)FindResource("DangerBrush"),
                    TextWrapping = TextWrapping.Wrap
                };
                auditSt.Children.Add(cf);
            }

            auditSt.Children.Add(WrapMargin(MakeGhostBtn(L.T("Open Windows Date & Time Settings", "باز کردن تنظیمات ساعت و منطقه زمانی ویندوز"), () =>
            {
                try { Process.Start(new ProcessStartInfo("ms-settings:dateandtime") { UseShellExecute = true }); } catch { }
            })));
        }
        auditCard.Child = auditSt;
        st.Children.Add(auditCard);

        // Real Working Protection Switches
        var card = new Border { Style = (Style)FindResource("CardStyle") };
        var opts = new StackPanel();
        opts.Children.Add(MakeFramedSwitch(L.T("Enable Trade Mode", "فعالسازی حالت ترید"), L.T("Real-time exit IP, sanctioned country & broker monitor", "پایش لحظه‌ای IP ثابت، کشورهای تحریم و پینگ صرافی"), tm.Enabled, v => { tm.Enabled = v; _state.SaveTradeMode(); RenderActivePage(animate: false); }));
        opts.Children.Add(MakeFramedSwitch(L.T("Sanctioned Country Guard", "نگهبان کشورهای تحریم‌شده (IR/US/CA/GB)"), L.T("Alert or blackhole if exit IP lands in exchange-banned countries", "جلوگیری از باز شدن صرافی با IP ایران، آمریکا، کانادا یا انگلیس"), tm.SanctionedCountryGuard, v => { tm.SanctionedCountryGuard = v; _state.SaveTradeMode(); }));
        opts.Children.Add(MakeFramedSwitch(L.T("Timezone & Clock Match Check", "کنترل تطابق منطقه زمانی با IP"), L.T("Detect Tehran UTC+3:30 vs foreign IP timezone mismatch", "تشخیص اختلاف ساعت ویندوز با لوکیشن IP برای جلوگیری از فلگ صرافی"), tm.TimezoneMatchGuard, v => { tm.TimezoneMatchGuard = v; _state.SaveTradeMode(); }));
        opts.Children.Add(MakeFramedSwitch(L.T("IP Lock (Static IP Enforcement)", "قفل آی‌پی خروجی (جلوگیری از تغییر IP)"), L.T("Alert or blackhole if exit IP drifts mid-trade", "هشدار یا قطع فوری در صورت تغییر IP وسط معامله"), tm.IpLock, v => { tm.IpLock = v; _state.SaveTradeMode(); }));
        opts.Children.Add(MakeFramedSwitch(L.T("Kill Switch Armed (Zero Leak)", "فعال‌سازی Kill Switch واقعی"), L.T("Blackhole traffic (127.0.0.1:9) on unexpected drop or IP drift", "مسدودسازی فوری ترافیک در صورت قطعی ناگهانی یا تغییر IP"), tm.KillSwitchArmed, v => { tm.KillSwitchArmed = v; _state.SaveTradeMode(); }));
        opts.Children.Add(MakeFramedSwitch(L.T("DNS Guard & IPv6 Leak Protect", "محافظت کامل DNS و نشت IPv6"), L.T("Keep DNS strictly inside tunnel and block IPv6 leaks", "عبور تمام DNS از تونل و جلوگیری از نشت IPv6"), tm.Ipv6Protect, v => { tm.Ipv6Protect = v; tm.DnsGuard = v; _state.SaveTradeMode(); }));
        opts.Children.Add(MakeFramedSwitch(L.T("Smart Failover", "تعویض هوشمند سرور هنگام اختلال"), L.T("Switch automatically when broker probe fails repeatedly", "تغییر خودکار به سرور سالم در صورت قطعی پی‌درپی"), tm.Failover, v => { tm.Failover = v; _state.SaveTradeMode(); }));
        card.Child = opts;
        st.Children.Add(card);

        scroll.Content = st;
        return scroll;
    }

    // ==================== 7. SETTINGS, ROUTING & SUPPORT ====================
    private UIElement BuildSettingsPage()
    {
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        var st = new StackPanel();
        var s = _state.Settings;

        st.Children.Add(new TextBlock { Text = L.T("Settings, Routing & Support", "تنظیمات، مسیریابی و پشتیبانی"), FontSize = 22, FontWeight = FontWeights.Light, Margin = new Thickness(0, 0, 0, 12) });

        var uiCard = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 12) };
        var uiSt = new StackPanel();
        uiSt.Children.Add(new TextBlock { Text = L.T("Appearance, Language, Motion & Sound", "ظاهر، زبان، انیمیشن و صدا"), FontSize = 14.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush"), Margin = new Thickness(0, 0, 0, 10) });

        var langRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        langRow.Children.Add(WrapMargin(MakeToggleChip("System", s.Language == "system", () => ChangeLanguage("system"))));
        langRow.Children.Add(WrapMargin(MakeToggleChip("English", s.Language == "en", () => ChangeLanguage("en"))));
        langRow.Children.Add(WrapMargin(MakeToggleChip("فارسی", s.Language == "fa", () => ChangeLanguage("fa"))));
        uiSt.Children.Add(langRow);

        var themeRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
        themeRow.Children.Add(WrapMargin(MakeToggleChip(L.T("System Theme", "تم سیستم"), s.Theme == "system", () => ChangeTheme("system"))));
        themeRow.Children.Add(WrapMargin(MakeToggleChip(L.T("Dark", "تاریک"), s.Theme == "dark", () => ChangeTheme("dark"))));
        themeRow.Children.Add(WrapMargin(MakeToggleChip(L.T("Light", "روشن"), s.Theme == "light", () => ChangeTheme("light"))));
        uiSt.Children.Add(themeRow);

        uiSt.Children.Add(MakeFramedSwitch(L.T("Enable UI Animations", "فعالسازی انیمیشن‌های برنامه"), L.T("Smooth 150–300 ms transitions (honors Windows Reduced Motion)", "انیمیشن‌های نرم و روان (قابل خاموش کردن)"), s.AnimationsEnabled, v => { s.AnimationsEnabled = v; _state.SaveSettings(); SyncPowerSavingTimers(); }));
        uiSt.Children.Add(MakeFramedSwitch(L.T("Enable Sound Effects (WAV)", "فعالسازی افکت‌های صوتی (WAV)"), L.T("Quiet tactile feedback for connect, disconnect, switches & Doctor", "افکت‌های صوتی کوتاه و شیک هنگام اتصال و کلیدها"), s.SoundEffectsEnabled, v => { s.SoundEffectsEnabled = v; _state.SaveSettings(); }));
        uiSt.Children.Add(MakeFramedSwitch(L.T("Start with Windows", "اجرای خودکار با ویندوز"), L.T("Launch OtaredVPN silently in tray on Windows sign-in", "شروع خودکار پس از روشن شدن ویندوز"), s.StartWithWindows, v => { s.StartWithWindows = v; _state.SaveSettings(); }));
        uiCard.Child = uiSt;
        st.Children.Add(uiCard);

        var netCard = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 12) };
        var netSt = new StackPanel();
        netSt.Children.Add(new TextBlock { Text = L.T("Network, Iranian Sites Direct & Custom Routing", "شبکه، سایت‌های ایرانی مستقیم و قوانین مسیر"), FontSize = 14.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush"), Margin = new Thickness(0, 0, 0, 10) });
        netSt.Children.Add(MakeFramedSwitch(L.T("YouTube Ad Blocker", "مسدودسازی تبلیغات یوتیوب"), L.T("Block YouTube ad & DoubleClick tracking endpoints at core level", "حذف دامنه‌های تبلیغاتی یوتیوب در سطح هسته sing-box و Xray"), s.BlockYouTubeAds, v => { s.BlockYouTubeAds = v; _state.SaveSettings(); }));
        netSt.Children.Add(MakeFramedSwitch(L.T("Global Ad & Tracker Blocker", "مسدودسازی تبلیغات و ردیاب‌ها (AdBlock)"), L.T("Block major ad networks & analytics trackers across all apps", "مسدودسازی شبکه‌های تبلیغاتی و ترکرها در کل سیستم"), s.BlockAds, v => { s.BlockAds = v; _state.SaveSettings(); }));
        netSt.Children.Add(MakeFramedSwitch(L.T("Direct Iranian Sites", "سایت‌های ایرانی مستقیم"), L.T("Route .ir domains, banks & domestic services directly", "باز شدن مستقیم سایت‌های .ir، بانک‌ها و سرویس‌های داخلی"), s.DirectIranSites, v => { s.DirectIranSites = v; _state.SaveSettings(); }));
        netSt.Children.Add(MakeFramedSwitch(L.T("Bypass LAN", "عبور مستقیم شبکه محلی (LAN)"), L.T("Keep private local network IPs direct", "آی‌پی‌های شبکه داخلی مستقیم بمانند"), s.BypassLan, v => { s.BypassLan = v; _state.SaveSettings(); }));
        netSt.Children.Add(MakeFramedSwitch(L.T("Block QUIC (UDP/443)", "مسدودسازی QUIC (UDP/443)"), L.T("Force TCP fallback for higher stability on restricted networks", "پایداری بیشتر در شبکه‌های محدود"), s.BlockQuic, v => { s.BlockQuic = v; _state.SaveSettings(); }));
        netSt.Children.Add(MakeFramedSwitch(L.T("Allow LAN Sharing (PS5 / TV / Phone)", "اشتراک‌گذاری VPN روی شبکه Wi-Fi (پلی‌استیشن / تلویزیون)"), L.T("Listen on 0.0.0.0 in System Proxy mode so local devices can connect", "اجازه اتصال دستگاه‌های هم‌شبکه به پروکسی ویندوز (در حالت عادی بسته است)"), s.LanSharing, v => { s.LanSharing = v; _state.SaveSettings(); }));

        // DoH Remote DNS Presets + MTU Presets
        var dnsPresetRow = new WrapPanel { Margin = new Thickness(0, 8, 0, 4) };
        dnsPresetRow.Children.Add(new TextBlock { Text = L.T("Remote DoH DNS: ", "DNS امن (DoH): "), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 4), FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush") });
        foreach (var (lbl, ip) in new[] { ("Cloudflare (1.1.1.1)", "1.1.1.1"), ("Google (8.8.8.8)", "8.8.8.8"), ("Quad9 (9.9.9.9)", "9.9.9.9"), ("AdGuard AdBlock (94.140.14.14)", "94.140.14.14") })
            dnsPresetRow.Children.Add(WrapMargin(MakeToggleChip(lbl, s.RemoteDns == ip, () => { s.RemoteDns = ip; _state.SaveSettings(); RenderActivePage(animate: false); })));
        netSt.Children.Add(dnsPresetRow);

        var mtuRow = new WrapPanel { Margin = new Thickness(0, 4, 0, 6) };
        mtuRow.Children.Add(new TextBlock { Text = L.T("Tunnel MTU: ", "اندازه MTU: "), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 4), FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush") });
        foreach (var (lbl, mtu) in new[] { ("Censored ISP (1280)", 1280), ("Balanced (1420)", 1420), ("Fiber / Fast (1500)", 1500), ("Auto (9000)", 9000) })
            mtuRow.Children.Add(WrapMargin(MakeToggleChip(lbl, s.TunMtu == mtu, () => { s.TunMtu = mtu; _state.SaveSettings(); RenderActivePage(animate: false); })));
        netSt.Children.Add(mtuRow);

        // Quick Maintenance & Privacy Tools
        var toolsRow = new WrapPanel { Margin = new Thickness(0, 6, 0, 4) };
        toolsRow.Children.Add(WrapMargin(MakeGhostBtn(L.T("Flush Windows DNS Cache", "پاکسازی کش DNS ویندوز"), () =>
        {
            try { Process.Start(new ProcessStartInfo("ipconfig.exe", "/flushdns") { CreateNoWindow = true, UseShellExecute = false }); ShowToast(L.T("Windows DNS cache flushed.", "کش DNS ویندوز پاکسازی شد.")); } catch { }
        })));
        toolsRow.Children.Add(WrapMargin(MakeGhostBtn(L.T("Emergency Restore Proxy", "بازگردانی اضطراری پروکسی ویندوز"), () =>
        {
            _state.ProxyManager.RestoreIfDirty();
            ShowToast(L.T("Windows system proxy restored to clean state.", "تنظیمات پروکسی ویندوز به حالت عادی بازگردانده شد."));
        })));
        toolsRow.Children.Add(WrapMargin(MakeGhostBtn(L.T("Remove Dead Servers", "حذف سرورهای مرده"), () =>
        {
            int removed = _state.Profiles.RemoveAll(p => p.LastLatencyMs is < 0);
            _state.SaveProfiles();
            ShowToast(L.T($"Removed {removed} unreachable server(s).", $"{removed} سرور غیرفعال حذف شد."));
        })));
        toolsRow.Children.Add(WrapMargin(MakeGhostBtn(L.T("Remove Duplicate Servers", "حذف سرورهای تکراری"), () =>
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int before = _state.Profiles.Count;
            _state.Profiles.RemoveAll(p => !seen.Add($"{p.ServerConfig.Type}:{p.ServerConfig.Server}:{p.ServerConfig.Port}"));
            _state.SaveProfiles();
            ShowToast(L.T($"Removed {before - _state.Profiles.Count} duplicate(s).", $"{before - _state.Profiles.Count} سرور تکراری حذف شد."));
        })));
        netSt.Children.Add(toolsRow);

        var routeBar = new WrapPanel { Margin = new Thickness(0, 8, 0, 4) };
        routeBar.Children.Add(WrapMargin(MakeGhostBtn(L.T("+ Direct Domain/IP", "+ قانون مستقیم"), () => AddCustomRoute("direct"))));
        routeBar.Children.Add(WrapMargin(MakeGhostBtn(L.T("+ Proxy Domain/IP", "+ قانون پراکسی"), () => AddCustomRoute("proxy"))));
        routeBar.Children.Add(WrapMargin(MakeGhostBtn(L.T("+ Block Domain/IP", "+ قانون مسدود"), () => AddCustomRoute("block"))));
        netSt.Children.Add(routeBar);
        foreach (var r in s.CustomRoutes.ToList())
        {
            var rFrame = new Border { Style = (Style)FindResource("RowFrameStyle"), Padding = new Thickness(12, 6, 12, 6) };
            var rRow = new DockPanel();
            var del = MakeGhostBtn("✕", () => { s.CustomRoutes.Remove(r); _state.SaveSettings(); RenderActivePage(animate: false); });
            DockPanel.SetDock(del, Dock.Right);
            rRow.Children.Add(del);
            rRow.Children.Add(new TextBlock { Text = $"[{r.Action.ToUpperInvariant()}] {r.MatchType}: {r.Pattern}", VerticalAlignment = VerticalAlignment.Center, FontSize = 12, Foreground = (WpfBrush)FindResource("TextSecondaryBrush") });
            rFrame.Child = rRow;
            netSt.Children.Add(rFrame);
        }

        netSt.Children.Add(MakeFramedSwitch(L.T("Per-Process Split Tunneling", "تونل تفکیکی برنامه‌ها (.exe)"), L.T("Include or exclude Windows executables in sing-box TUN mode", "مستثنی کردن فایل‌های اجرایی در حالت TUN"), s.SplitTunnelEnabled, v => { s.SplitTunnelEnabled = v; _state.SaveSettings(); RenderActivePage(animate: false); }));
        if (s.SplitTunnelEnabled)
        {
            var procBox = new WpfTextBox { Text = string.Join(", ", s.SplitTunnelProcesses), Margin = new Thickness(0, 6, 0, 6) };
            netSt.Children.Add(procBox);
            netSt.Children.Add(MakeGhostBtn(L.T("Save Process List", "ذخیره لیست برنامه‌ها"), () =>
            {
                s.SplitTunnelProcesses = procBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                _state.SaveSettings();
                ShowToast(L.T("Split-tunnel process list saved.", "لیست برنامه‌ها ذخیره شد."));
            }));
        }
        netCard.Child = netSt;
        st.Children.Add(netCard);

        // App Auto-Run (اپ‌ران خودکار) Card — ALL apps OFF by default on fresh install
        var autoRunCard = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 12) };
        var autoRunSt = new StackPanel();
        var arHead = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
        if (s.AppAutoRunProcesses.Count > 0)
        {
            var clearAr = MakeGhostBtn(L.T("Turn All OFF", "خاموش کردن همه"), () =>
            {
                s.AppAutoRunProcesses.Clear();
                _state.SaveSettings();
                RenderActivePage(animate: false);
            });
            DockPanel.SetDock(clearAr, Dock.Right);
            arHead.Children.Add(clearAr);
        }
        arHead.Children.Add(new TextBlock
        {
            Text = L.T($"App Auto-Run ({s.AppAutoRunProcesses.Count} active)", $"اپ‌ران خودکار — اتصال با باز شدن برنامه ({s.AppAutoRunProcesses.Count} فعال)"),
            FontSize = 14.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush"),
            VerticalAlignment = VerticalAlignment.Center
        });
        autoRunSt.Children.Add(arHead);
        autoRunSt.Children.Add(new TextBlock
        {
            Text = L.T("All apps start OFF by default. Enable any app below and OtaredVPN will auto-connect the moment you open it.", "در نصب اولیه همه برنامه‌ها خاموش هستند. هر برنامه‌ای را روشن کنید، به‌محض باز کردنش VPN به‌صورت خودکار متصل می‌شود."),
            FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8)
        });
        foreach (var app in AppAutoRunMonitor.Catalog)
        {
            bool isOn = s.AppAutoRunProcesses.Any(x => x.Equals(app.ExeName, StringComparison.OrdinalIgnoreCase));
            autoRunSt.Children.Add(MakeFramedSwitch(
                L.T(app.NameEn, app.NameFa),
                $"{app.CategoryFa} · {app.ExeName}",
                isOn,
                enabled =>
                {
                    s.AppAutoRunProcesses.RemoveAll(x => x.Equals(app.ExeName, StringComparison.OrdinalIgnoreCase));
                    if (enabled) s.AppAutoRunProcesses.Add(app.ExeName);
                    _state.SaveSettings();
                }));
        }
        autoRunCard.Child = autoRunSt;
        st.Children.Add(autoRunCard);

        var supCard = new Border { Style = (Style)FindResource("CardStyle"), Margin = new Thickness(0, 0, 0, 12) };
        var supSt = new StackPanel();
        supSt.Children.Add(new TextBlock { Text = $"{L.T("Support Center & Backup", "مرکز پشتیبانی و بکاپ")} · User ID: {_state.UserId}", FontSize = 14.5, FontWeight = FontWeights.SemiBold, Foreground = (WpfBrush)FindResource("AccentGoldBrush"), Margin = new Thickness(0, 0, 0, 10) });
        var supBtns = new WrapPanel();
        supBtns.Children.Add(WrapMargin(MakePrimaryBtn(L.T("Copy Safe Report & Open Telegram", "کپی گزارش امن و باز کردن تلگرام"), () =>
        {
            WpfClipboard.SetText(_state.BuildSupportMessage("Windows Support Request", "", L.IsPersian));
            Process.Start(new ProcessStartInfo("https://t.me/Otaredwp") { UseShellExecute = true });
            ShowToast(L.T("Redacted support report copied.", "گزارش سانسورشده کپی شد."));
        })));
        supBtns.Children.Add(WrapMargin(MakeGhostBtn(L.T("Export Backup JSON", "خروجی بکاپ JSON"), () =>
        {
            var dlg = new Microsoft.Win32.SaveFileDialog { FileName = "otared-windows-backup.json", Filter = "JSON|*.json" };
            if (dlg.ShowDialog() == true) { File.WriteAllText(dlg.FileName, _state.ExportBackupJson()); ShowToast(L.T("Backup exported.", "بکاپ ذخیره شد.")); }
        })));
        supBtns.Children.Add(WrapMargin(MakeGhostBtn(L.T("Import Backup JSON", "بازیابی بکاپ JSON"), () =>
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "JSON|*.json" };
            if (dlg.ShowDialog() == true) { int c = _state.ImportBackupJson(File.ReadAllText(dlg.FileName)); ShowToast($"{c} profile(s) restored."); }
        })));
        supSt.Children.Add(supBtns);
        supCard.Child = supSt;
        st.Children.Add(supCard);

        var aboutCard = new Border { Style = (Style)FindResource("CardStyle") };
        aboutCard.Child = new StackPanel
        {
            Children =
            {
                new TextBlock { Text = "OtaredVPN Desktop v2.2.0 (Windows x64)", FontSize = 14, FontWeight = FontWeights.SemiBold },
                new TextBlock { Text = "GPL-3.0 · sing-box 1.14.11 (GPL-3.0) · Xray-core 26.12.22 (MPL-2.0) · OpenVPN 2.7.10 (GPL-2.0) · WinTun 0.14.1 · https://t.me/otaredvpn", FontSize = 11.5, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) }
            }
        };
        st.Children.Add(aboutCard);

        scroll.Content = st;
        return scroll;
    }

    private async Task RunDoctorAsync()
    {
        if (_doctorRunning) return;
        _doctorRunning = true;
        RenderActivePage(animate: false);
        try
        {
            var sel = _state.SelectedProfile;
            var sub = sel?.SubscriptionId != null ? _state.Subscriptions.FirstOrDefault(x => x.Id == sel.SubscriptionId) : null;
            _lastDoctorReport = await ConnectionDoctor.DiagnoseAsync(
                sel?.ServerConfig, sub, _state.Settings, _state.Settings.PreferredTunnelMode,
                ConnectionCoordinator.IsElevated(), _state.Profiles, sel?.Id);
            _lastAiCause = LocalDiagnosticAi.Analyze(
                sel?.ServerConfig.Type.DisplayName() ?? "VPN",
                _state.Coordinator.GetRecentLogs(),
                _lastDoctorReport,
                ConnectionCoordinator.IsElevated(),
                _state.Settings.PreferredTunnelMode);
            _state.Sound.PlayDoctorReady();
        }
        finally
        {
            _doctorRunning = false;
            RenderActivePage(animate: false);
        }
    }

    private void ConfirmDoctorFixAndConnect(DoctorReport report)
    {
        _state.Sound.PlayToggle();
        switch (report.SuggestedFix)
        {
            case DoctorFixAction.SwitchToAutoCore:
                _state.Settings.CorePreference = ProxyCorePreference.Auto;
                _state.SaveSettings();
                ShowToast(L.T("Proxy Core switched to Auto — connecting...", "هسته به Auto تغییر کرد — در حال اتصال..."));
                break;
            case DoctorFixAction.SwitchServerAndConnect when !string.IsNullOrWhiteSpace(report.RecommendedProfileId):
                _state.SelectedProfileId = report.RecommendedProfileId;
                _state.SaveProfiles();
                ShowToast(L.T($"Switched to {report.RecommendedProfileName} — connecting...", $"به سرور «{report.RecommendedProfileName}» تغییر کرد — در حال اتصال..."));
                break;
            case DoctorFixAction.EnableBlockQuic:
                _state.Settings.BlockQuic = true;
                _state.SaveSettings();
                ShowToast(L.T("Block QUIC enabled — connecting...", "مسدودسازی QUIC فعال شد — در حال اتصال..."));
                break;
            case DoctorFixAction.EnableAllowPlaintext:
                _state.Settings.AllowPlaintextVlessTrojan = true;
                _state.SaveSettings();
                ShowToast(L.T("Plaintext allowed — connecting...", "اجازه اتصال بدون TLS فعال شد — در حال اتصال..."));
                break;
            case DoctorFixAction.SwitchToSystemProxy:
                _state.Settings.PreferredTunnelMode = TunnelMode.SystemProxy;
                _state.SaveSettings();
                ShowToast(L.T("Switched to System Proxy — connecting...", "به System Proxy تغییر کرد — در حال اتصال..."));
                break;
            case DoctorFixAction.RestartAsAdmin:
                RestartAsAdmin();
                return;
        }
        _showHomeDoctorCard = false;
        UpdateRailStatus(_state.Coordinator.Snapshot);
        SelectTab(0);
        // Immediately connect automatically after user confirmation!
        TogglePrimaryConnection();
    }

    private void RestartAsAdmin()
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe)) return;
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            System.Windows.Application.Current.Shutdown();
        }
        catch
        {
            ShowToast(L.T("Administrator elevation was cancelled.", "درخواست دسترسی ادمین لغو شد."));
        }
    }

    private void AddCustomRoute(string action)
    {
        var pat = PromptDialog(
            L.T($"Add {action.ToUpperInvariant()} Rule", $"افزودن قانون {action}"),
            L.T("Enter domain suffix (e.g. bankmellat.ir) or IP CIDR (e.g. 192.168.0.0/16):", "دامنه (مثلاً bankmellat.ir) یا رنج IP (مثلاً 10.0.0.0/8) را وارد کنید:"));
        if (string.IsNullOrWhiteSpace(pat)) return;
        var clean = pat.Trim();
        var matchType = clean.Contains('/') ? "ip_cidr" : "domain_suffix";
        _state.Settings.CustomRoutes.Add(new RoutingRuleRecord { MatchType = matchType, Pattern = clean, Action = action });
        _state.SaveSettings();
        RenderActivePage(animate: false);
    }

    private void ChangeLanguage(string lang)
    {
        _state.Settings.Language = lang;
        _state.SaveSettings();
        L.SetLanguage(lang);
        ApplyLocalizationAndLayout();
        UpdateRailStatus(_state.Coordinator.Snapshot);
        RenderActivePage(animate: false);
    }

    private void ChangeTheme(string theme)
    {
        _state.Settings.Theme = theme;
        _state.SaveSettings();
        ThemeManager.Apply(theme, this);
        ApplyLocalizationAndLayout();
        RenderActivePage(animate: false);
    }

    private Border MakeFramedSwitch(string title, string subtitle, bool isChecked, Action<bool> onChanged)
    {
        var frame = new Border { Style = (Style)FindResource("RowFrameStyle") };
        var dock = new DockPanel();
        var sw = new WpfCheckBox { Style = (Style)FindResource("OtaredToggleSwitch"), IsChecked = isChecked };
        sw.Click += (_, _) =>
        {
            _state.Sound.PlayToggle();
            onChanged(sw.IsChecked == true);
        };
        DockPanel.SetDock(sw, Dock.Right);
        dock.Children.Add(sw);

        var textSt = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
        textSt.Children.Add(new TextBlock { Text = title, FontSize = 13, FontWeight = FontWeights.Medium });
        if (!string.IsNullOrWhiteSpace(subtitle))
            textSt.Children.Add(new TextBlock { Text = subtitle, FontSize = 11, Foreground = (WpfBrush)FindResource("TextSecondaryBrush"), Margin = new Thickness(0, 2, 0, 0), TextWrapping = TextWrapping.Wrap });
        dock.Children.Add(textSt);
        frame.Child = dock;
        return frame;
    }

    private WpfButton MakePrimaryBtn(string text, Action onClick)
    {
        var b = new WpfButton { Content = text, Style = (Style)FindResource("PrimaryBtn") };
        b.Click += (_, _) => onClick();
        return b;
    }

    private WpfButton MakeDangerBtn(string text, Action onClick)
    {
        var b = new WpfButton { Content = text, Style = (Style)FindResource("DangerBtn") };
        b.Click += (_, _) => onClick();
        return b;
    }

    private WpfButton MakeGhostBtn(string text, Action onClick)
    {
        var b = new WpfButton { Content = text, Style = (Style)FindResource("GhostBtn") };
        b.Click += (_, _) => onClick();
        return b;
    }

    private WpfButton MakeToggleChip(string text, bool active, Action onClick)
    {
        var b = new WpfButton { Content = text, Style = (Style)FindResource(active ? "PrimaryBtn" : "GhostBtn") };
        b.Click += (_, _) => onClick();
        return b;
    }

    private static UIElement WrapMargin(FrameworkElement el)
    {
        el.Margin = new Thickness(0, 0, 8, 6);
        return el;
    }

    private string? PromptDialog(string title, string label)
    {
        var win = new Window
        {
            Title = title, Width = 480, Height = 260, Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = (WpfBrush)FindResource("BgBrush"), Foreground = (WpfBrush)FindResource("TextPrimaryBrush"), FlowDirection = FlowDirection
        };
        ThemeManager.ApplyWindowDarkTitleBar(win, ThemeManager.IsDarkActive);
        var tb = new WpfTextBox { AcceptsReturn = true, Height = 100, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(0, 8, 0, 12) };
        string? result = null;
        var ok = MakePrimaryBtn(L.T("Import", "تأیید"), () => { result = tb.Text; win.DialogResult = true; win.Close(); });
        var cancel = MakeGhostBtn(L.T("Cancel", "انصراف"), () => win.Close());
        cancel.Margin = new Thickness(8, 0, 0, 0);

        var sp = new StackPanel { Margin = new Thickness(18) };
        sp.Children.Add(new TextBlock { Text = label, FontSize = 13 });
        sp.Children.Add(tb);
        var row = new StackPanel { Orientation = WpfOrientation.Horizontal, HorizontalAlignment = WpfHorizontalAlignment.Right };
        row.Children.Add(ok);
        row.Children.Add(cancel);
        sp.Children.Add(row);
        win.Content = sp;
        return win.ShowDialog() == true ? result : null;
    }
}
