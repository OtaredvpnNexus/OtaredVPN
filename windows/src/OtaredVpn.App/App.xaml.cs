using System.Windows;
using OtaredVpn.App.Services;

namespace OtaredVpn.App;

public partial class App : System.Windows.Application
{
    private Mutex? _singleInstanceMutex;
    public AppState State { get; private set; } = null!;
    public TrayService Tray { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        bool createdNew;
        _singleInstanceMutex = new Mutex(true, "OtaredVPN_Windows_SingleInstance_Mutex", out createdNew);
        if (!createdNew)
        {
            System.Windows.MessageBox.Show("OtaredVPN is already running in the system tray.", "OtaredVPN");
            Shutdown();
            return;
        }

        base.OnStartup(e);
        // Global crash shield: never drop the user to desktop on an unhandled UI/async exception
        DispatcherUnhandledException += (_, exArgs) =>
        {
            exArgs.Handled = true;
            try
            {
                System.Windows.MessageBox.Show(
                    $"Recovered from unexpected error:\n{exArgs.Exception.Message}",
                    "OtaredVPN",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
            catch { }
        };
        TaskScheduler.UnobservedTaskException += (_, exArgs) => exArgs.SetObserved();

        State = new AppState();
        L.SetLanguage(State.Settings.Language);
        ThemeManager.Apply(State.Settings.Theme);

        var mainWin = new MainWindow(State);
        MainWindow = mainWin;

        Tray = new TrayService();
        Tray.ShowRequested += () => Dispatcher.Invoke(() =>
        {
            mainWin.Show();
            mainWin.WindowState = WindowState.Normal;
            mainWin.Activate();
        });
        Tray.ToggleConnectRequested += () => Dispatcher.Invoke(() => mainWin.TogglePrimaryConnection());
        Tray.QuitRequested += async () =>
        {
            await State.Coordinator.DisconnectAsync();
            Dispatcher.Invoke(() => Shutdown());
        };
        State.Coordinator.StateChanged += snap => Dispatcher.Invoke(() => Tray.UpdateState(snap, L.IsPersian));

        bool startMinimized = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
        if (!startMinimized)
        {
            mainWin.Show();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { Tray?.Dispose(); } catch { }
        try { State?.Dispose(); } catch { }
        try { _singleInstanceMutex?.ReleaseMutex(); _singleInstanceMutex?.Dispose(); } catch { }
        base.OnExit(e);
    }
}
