using OtaredVpn.Core.Models;
using OtaredVpn.Core.Net;
using OtaredVpn.Core.Parsers;
using OtaredVpn.Service;

namespace OtaredVpn.CliTest;

/// <summary>
/// Phase 1 real-connection verification CLI for all 4 Windows engines:
///   sing-box | xray | wireguard | openvpn
/// Measures IP before, connects with a real config, verifies IP change + traffic,
/// and restores proxy/DNS/routes cleanly on disconnect.
/// </summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Length < 2)
        {
            PrintUsage();
            return 1;
        }

        var engineArg = args[0].Trim().ToLowerInvariant();
        var inputArg = args[1].Trim();
        var mode = args.Any(a => a.Equals("--tun", StringComparison.OrdinalIgnoreCase))
            ? TunnelMode.Tun
            : TunnelMode.SystemProxy;
        string? ovpnUser = GetOpt(args, "--user");
        string? ovpnPass = GetOpt(args, "--pass");
        string enginesDir = GetOpt(args, "--engines")
            ?? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "engines"));

        Console.WriteLine("==================================================");
        Console.WriteLine($" OtaredVPN Windows Phase-1 Engine Test");
        Console.WriteLine($" Engine: {engineArg} | Mode: {mode} | Elevated: {ConnectionCoordinator.IsElevated()}");
        Console.WriteLine($" EnginesDir: {enginesDir}");
        Console.WriteLine("==================================================");

        var rawText = File.Exists(inputArg) ? await File.ReadAllTextAsync(inputArg) : inputArg;

        Console.WriteLine("[1/4] Probing baseline public IP (before VPN)...");
        var beforeIp = await NetworkProber.ProbePublicIpAsync();
        Console.WriteLine($"      Before IPv4={beforeIp.Ipv4 ?? "N/A"} | Country={beforeIp.Country ?? "N/A"} | ISP={beforeIp.Isp ?? "N/A"}");

        using var coordinator = new ConnectionCoordinator(enginesDir);
        coordinator.LogEmitted += line => Console.WriteLine($"  [LOG] {line}");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        var settings = new AppSettings();
        ConnectionSnapshot snap;

        Console.WriteLine($"[2/4] Starting engine '{engineArg}'...");
        if (engineArg == "openvpn")
        {
            var parsed = OpenVpnConfParser.Parse(rawText, Path.GetFileNameWithoutExtension(inputArg));
            var profile = new OvpnProfileRecord
            {
                Name = parsed.Name,
                ConfigText = parsed.ConfigText,
                Host = parsed.Host,
                Port = parsed.Port,
                Proto = parsed.Proto,
                NeedsUserPass = parsed.NeedsUserPass
            };
            snap = await coordinator.ConnectOpenVpnAsync(profile, ovpnUser, ovpnPass, cts.Token);
        }
        else if (engineArg == "wireguard")
        {
            var cfg = WireGuardConfParser.LooksLikeConf(rawText)
                ? WireGuardConfParser.Parse(rawText, Path.GetFileNameWithoutExtension(inputArg))
                : LinkParser.ParseSingle(rawText);
            snap = await coordinator.ConnectProxyAsync(cfg, settings, EngineId.WireGuard, mode, cts.Token);
        }
        else
        {
            var sniff = ConfigSniffer.Sniff(rawText);
            ServerConfig cfg = sniff.Kind switch
            {
                SniffKind.JsonConfig => JsonAndClashParsers.ParseJson(sniff.Text).First(),
                SniffKind.ClashYaml => JsonAndClashParsers.ParseClashYaml(sniff.Text).Configs.First(),
                _ => LinkParser.ParseSingle(rawText)
            };
            var eng = engineArg == "xray" ? EngineId.Xray : EngineId.SingBox;
            snap = await coordinator.ConnectProxyAsync(cfg, settings, eng, mode, cts.Token);
        }

        if (snap.State != ConnectionState.Connected)
        {
            Console.WriteLine($"[FAIL] State={snap.State} | Category={snap.ErrorCategory} | Error={snap.ErrorMessage}");
            return 2;
        }

        Console.WriteLine("[3/4] Connected (egress verified)! Probing public IP through tunnel...");
        string? probeProxy = mode == TunnelMode.SystemProxy && snap.ActiveProxyPort > 0
            ? $"http://127.0.0.1:{snap.ActiveProxyPort}"
            : null;
        var afterIp = await NetworkProber.ProbePublicIpAsync(probeProxy);
        Console.WriteLine($"      After  IPv4={afterIp.Ipv4 ?? "N/A"} | IPv6={afterIp.Ipv6 ?? "none"} | Country={afterIp.Country ?? "N/A"} | ISP={afterIp.Isp ?? "N/A"}");
        var ipChanged = !string.IsNullOrWhiteSpace(afterIp.Ipv4) && afterIp.Ipv4 != beforeIp.Ipv4;
        Console.WriteLine($"      Verdict: {(ipChanged ? "PASS (IP changed & traffic flowed)" : "CHECK (IP unchanged or probe failed)")}");

        Console.WriteLine("Press ENTER (or Ctrl+C) to disconnect and verify clean restore...");
        var readTask = Task.Run(() => Console.ReadLine());
        while (!readTask.IsCompleted && !cts.IsCancellationRequested)
            await Task.Delay(150);

        Console.WriteLine("[4/4] Disconnecting & restoring proxy/routes...");
        var disc = await coordinator.DisconnectAsync();
        var restoredIp = await NetworkProber.ProbePublicIpAsync();
        Console.WriteLine($"      State={disc.State} | Restored IPv4={restoredIp.Ipv4 ?? "N/A"}");
        return ipChanged ? 0 : 3;
    }

    private static string? GetOpt(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
        return null;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Usage:");
        Console.WriteLine("  OtaredVpn.CliTest sing-box  \"<vless/vmess/trojan/ss/hy2 link or json file>\" [--tun]");
        Console.WriteLine("  OtaredVpn.CliTest xray      \"<vless(xhttp)/vmess/trojan link or json file>\"");
        Console.WriteLine("  OtaredVpn.CliTest wireguard \"<path-to.conf or wg:// link>\" [--tun]");
        Console.WriteLine("  OtaredVpn.CliTest openvpn   \"<path-to.ovpn>\" --tun [--user u --pass p]");
    }
}
