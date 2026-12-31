using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using OtaredVpn.Core.Models;
using OtaredVpn.Core.Parsers;

namespace OtaredVpn.Service;

/// <summary>
/// Named Pipe IPC host + Windows Service entry point.
/// Keeps TUN elevation isolated in OtaredVpn.Service while the WinUI 3 UI runs unelevated.
/// </summary>
public static class Program
{
    public const string PipeName = "OtaredVpnServicePipe";

    public static async Task<int> Main(string[] args)
    {
        var enginesDir = ResolveEnginesDir(args);
        using var coordinator = new ConnectionCoordinator(enginesDir);

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        AppDomain.CurrentDomain.ProcessExit += (_, _) => coordinator.Dispose();

        Console.WriteLine($"[OtaredVpn.Service] Ready | Engines={enginesDir} | Elevated={ConnectionCoordinator.IsElevated()}");
        Console.WriteLine($"[OtaredVpn.Service] Listening on pipe \\\\.\\pipe\\{PipeName}");

        while (!cts.IsCancellationRequested)
        {
            try
            {
                await using var server = new NamedPipeServerStream(
                    PipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Message, PipeOptions.Asynchronous);
                await server.WaitForConnectionAsync(cts.Token);
                _ = HandleClientAsync(server, coordinator, cts.Token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[OtaredVpn.Service] Pipe error: {ex.Message}");
                await Task.Delay(500, cts.Token);
            }
        }

        await coordinator.DisconnectAsync();
        return 0;
    }

    private static async Task HandleClientAsync(NamedPipeServerStream pipe, ConnectionCoordinator coordinator, CancellationToken ct)
    {
        try
        {
            using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
            using var writer = new StreamWriter(pipe, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
            var line = await reader.ReadLineAsync(ct);
            if (string.IsNullOrWhiteSpace(line)) return;

            var req = JsonSerializer.Deserialize<ServiceCommand>(line);
            object response = req?.Action?.ToLowerInvariant() switch
            {
                "status" => coordinator.Snapshot,
                "logs" => coordinator.GetRecentLogs(),
                "disconnect" => await coordinator.DisconnectAsync(),
                "connect_proxy" when req.ServerConfig != null =>
                    await coordinator.ConnectProxyAsync(req.ServerConfig, req.Settings ?? new AppSettings(), req.Engine, req.Mode, ct),
                "connect_ovpn" when req.OvpnProfile != null =>
                    await coordinator.ConnectOpenVpnAsync(req.OvpnProfile, req.Username, req.Password, ct),
                _ => new { error = "unknown_action" }
            };

            await writer.WriteLineAsync(JsonSerializer.Serialize(response));
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[OtaredVpn.Service] Client error: {ex.Message}");
        }
    }

    private static string ResolveEnginesDir(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i] == "--engines") return args[i + 1];
        var local = Path.Combine(AppContext.BaseDirectory, "engines");
        if (Directory.Exists(local)) return local;
        return Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "engines"));
    }

    private sealed class ServiceCommand
    {
        public string Action { get; set; } = "";
        public EngineId Engine { get; set; } = EngineId.SingBox;
        public TunnelMode Mode { get; set; } = TunnelMode.SystemProxy;
        public ServerConfig? ServerConfig { get; set; }
        public AppSettings? Settings { get; set; }
        public OvpnProfileRecord? OvpnProfile { get; set; }
        public string? Username { get; set; }
        public string? Password { get; set; }
    }
}
