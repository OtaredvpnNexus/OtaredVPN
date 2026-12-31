using System.Diagnostics;
using System.Runtime.InteropServices;
using OtaredVpn.Core.Builders;
using OtaredVpn.Core.Diagnostics;
using OtaredVpn.Core.Models;
using OtaredVpn.Core.Net;
using OtaredVpn.Core.Parsers;

namespace OtaredVpn.Unix;

/// <summary>
/// OtaredVPN Cross-Platform Client for Linux (x64) and macOS (Apple Silicon + Intel).
/// Shares 100% of OtaredVpn.Core: parsers, sing-box/Xray config builders, Local Diagnostic AI,
/// 10-source IP Health, AI Readiness Test, Broker Suite Test, Speed Benchmark & Config Risk Scanner.
/// </summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintHelp();
            return 0;
        }

        var cmd = args[0].ToLowerInvariant();
        var proxyUrl = GetArg(args, "--proxy");

        switch (cmd)
        {
            case "version":
                Console.WriteLine($"OtaredVPN v2.2.0 ({RuntimeInformation.OSDescription} · {RuntimeInformation.OSArchitecture})");
                return 0;

            case "doctor":
                return await RunDoctorAsync(args);

            case "ip-health":
                return await RunIpHealthAsync(proxyUrl);

            case "ai-test":
                return await RunSuiteAsync("AI Services", () => NetworkProber.RunAiServicesTestAsync(proxyUrl));

            case "broker-test":
                return await RunSuiteAsync("Broker & Exchanges", () => NetworkProber.RunBrokerSuiteTestAsync(proxyUrl));

            case "social-test":
                return await RunSuiteAsync("Social Media", () => NetworkProber.RunSocialMediaTestAsync(proxyUrl));

            case "benchmark":
                return await RunBenchmarkAsync(proxyUrl);

            case "build-config":
                return BuildConfig(args);

            case "connect":
                return await ConnectAsync(args);

            default:
                Console.Error.WriteLine($"Unknown command: {cmd}");
                PrintHelp();
                return 1;
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
        OtaredVPN v2.2.0 — Cross-Platform VPN Engine (Linux & macOS)
        ─────────────────────────────────────────────────────────────
        Commands:
          otaredvpn version                           Show OS/arch & version
          otaredvpn connect <link|file> [--tun]       Connect via sing-box / Xray (Auto core selection)
          otaredvpn build-config <link|file>          Generate & print verified sing-box/Xray JSON
          otaredvpn doctor <link|file>                Run Offline Local AI Connection Doctor
          otaredvpn ip-health [--proxy URL]           Run 10-Source Global IP Health, Risk & Leak Test
          otaredvpn ai-test [--proxy URL]             Test Gemini, Claude, ChatGPT, Perplexity, Grok
          otaredvpn broker-test [--proxy URL]         Test Binance, Bybit, OKX, BingX, CoinEx, FTMO
          otaredvpn social-test [--proxy URL]         Test Telegram, YouTube, Instagram, X, TikTok
          otaredvpn benchmark [--proxy URL]           Run Real Cloudflare Download/Upload/Ping Benchmark
        """);
    }

    private static string? GetArg(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        return null;
    }

    private static ServerConfig ParseInput(string input)
    {
        var text = File.Exists(input) ? File.ReadAllText(input) : input;
        if (WireGuardConfParser.LooksLikeConf(text))
            return WireGuardConfParser.Parse(text);
        return LinkParser.ParseSingle(text);
    }

    private static int BuildConfig(string[] args)
    {
        if (args.Length < 2) { Console.Error.WriteLine("Usage: otaredvpn build-config <link|file>"); return 1; }
        var cfg = ParseInput(args[1]);
        var settings = new AppSettings();
        var sel = CoreSelector.Resolve(cfg, settings.CorePreference);
        var json = sel.Engine == EngineId.Xray
            ? XrayConfigBuilder.Build(cfg, settings, 10808, 10809)
            : SingBoxConfigBuilder.Build(cfg, settings, TunnelMode.SystemProxy, 2080);
        Console.WriteLine(json);
        return 0;
    }

    private static async Task<int> ConnectAsync(string[] args)
    {
        if (args.Length < 2) { Console.Error.WriteLine("Usage: otaredvpn connect <link|file> [--tun]"); return 1; }
        bool tun = args.Any(a => a.Equals("--tun", StringComparison.OrdinalIgnoreCase));
        var cfg = ParseInput(args[1]);
        var settings = new AppSettings();
        var sel = CoreSelector.Resolve(cfg, settings.CorePreference);
        var mode = tun ? TunnelMode.Tun : TunnelMode.SystemProxy;
        var baseDir = AppContext.BaseDirectory;

        string exeName = sel.Engine == EngineId.Xray ? "xray" : "sing-box";
        string exePath = Path.Combine(baseDir, "engines", exeName);
        if (!File.Exists(exePath)) exePath = exeName; // fallback to PATH

        string json = sel.Engine == EngineId.Xray
            ? XrayConfigBuilder.Build(cfg, settings, 10808, 10809)
            : SingBoxConfigBuilder.Build(cfg, settings, mode, 2080);

        var tmp = Path.Combine(Path.GetTempPath(), $"otared_{exeName}_runtime.json");
        await File.WriteAllTextAsync(tmp, json);

        Console.WriteLine($"[OtaredVPN] Starting {exeName} ({sel.ReasonEn}) in {mode} mode...");
        if (!tun) Console.WriteLine($"[OtaredVPN] Local proxy listening on 127.0.0.1:{(sel.Engine == EngineId.Xray ? 10809 : 2080)}");
        Console.WriteLine("[OtaredVPN] Press Ctrl+C to disconnect cleanly.");

        using var proc = Process.Start(new ProcessStartInfo(exePath, $"run -c \"{tmp}\"") { UseShellExecute = false });
        if (proc == null) { Console.Error.WriteLine($"Failed to start {exePath}"); return 1; }
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; try { proc.Kill(true); } catch { } };
        await proc.WaitForExitAsync();
        try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        return proc.ExitCode;
    }

    private static async Task<int> RunDoctorAsync(string[] args)
    {
        if (args.Length < 2) { Console.Error.WriteLine("Usage: otaredvpn doctor <link|file>"); return 1; }
        var cfg = ParseInput(args[1]);
        var settings = new AppSettings();
        var rep = await ConnectionDoctor.DiagnoseAsync(cfg, null, settings, TunnelMode.SystemProxy, false);
        var ai = LocalDiagnosticAi.Analyze(cfg.Type.DisplayName(), Array.Empty<string>(), rep, false, TunnelMode.SystemProxy);
        Console.WriteLine($"[Local AI · {ai.ConfidencePct}%] {ai.HeadlineEn}");
        Console.WriteLine($"  {ai.ExplanationEn}");
        foreach (var s in rep.Steps)
            Console.WriteLine($"  {(s.Passed ? "✓" : "✕")} {s.StepNameEn}: {s.DetailEn}");
        return 0;
    }

    private static async Task<int> RunIpHealthAsync(string? proxyUrl)
    {
        Console.WriteLine("Probing 10 global IP & reputation sources...");
        var h = await NetworkProber.RunMultiSourceIpHealthAsync(proxyUrl);
        Console.WriteLine($"IPv4: {h.Ipv4 ?? "No IPv4"} | IPv6: {h.Ipv6 ?? "No IPv6 (Zero Leak)"}");
        Console.WriteLine($"Location: {h.Country ?? "—"} ({h.CountryCode ?? "—"}) {h.City} | ISP: {h.Isp ?? "—"}");
        Console.WriteLine($"Health: {h.HealthScorePct}% | Risk: {h.RiskScorePct}% | Leak: {h.LeakScorePct}% | Loss: {h.PacketLossPct:F0}%");
        foreach (var s in h.Sources)
            Console.WriteLine($"  {(s.Succeeded ? "✓" : "✕")} {s.SourceName,-18} ({s.Region,-12}) -> {s.ObservedIp ?? "—",-16} {s.LatencyMs}ms  {s.Note}");
        return 0;
    }

    private static async Task<int> RunSuiteAsync(string title, Func<Task<ServiceSuiteReport>> fn)
    {
        Console.WriteLine($"Running {title} test...");
        var r = await fn();
        Console.WriteLine($"{r.SuiteNameEn} | Readiness: {r.OverallScorePct}% | Avg Risk: {r.AverageRiskPct}% | IP: {r.ExitIp ?? "—"} ({r.CountryCode ?? "—"})");
        foreach (var i in r.Items)
            Console.WriteLine($"  {(i.Accessible ? "✓" : "✕")} {i.Name,-18} Risk: {i.RiskPct,2}%  {i.StatusNoteEn}");
        return 0;
    }

    private static async Task<int> RunBenchmarkAsync(string? proxyUrl)
    {
        Console.WriteLine("Running real Cloudflare speed & latency benchmark...");
        var b = await NetworkProber.RunSpeedBenchmarkAsync(proxyUrl);
        Console.WriteLine($"Download: {(b.DownloadMbps.HasValue ? $"{b.DownloadMbps:F2} Mbps" : "—")} | Upload: {(b.UploadMbps.HasValue ? $"{b.UploadMbps:F2} Mbps" : "—")} | Ping: {(b.PingMs.HasValue ? $"{b.PingMs:F0} ms" : "—")} | Jitter: {(b.JitterMs.HasValue ? $"{b.JitterMs:F1} ms" : "—")} | Loss: {b.PacketLossPct:F0}%");
        return 0;
    }
}
