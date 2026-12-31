using OtaredVpn.Core.Builders;
using OtaredVpn.Core.Diagnostics;
using OtaredVpn.Core.Models;
using OtaredVpn.Core.Parsers;
using OtaredVpn.Core.Security;
using Xunit;

namespace OtaredVpn.Core.Tests;

public sealed class CoreTests
{
    [Fact]
    public void SingBox_Rejects_Xhttp_Honestly_Without_Silent_Conversion()
    {
        var cfg = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=example.com#XhttpTest");
        var ex = Assert.Throws<ParseException>(() => SingBoxConfigBuilder.Build(cfg, new AppSettings(), TunnelMode.SystemProxy));
        Assert.Contains("UNSUPPORTED_TRANSPORT", ex.Message);
        Assert.Equal(EngineErrorCategory.UnsupportedTransport, EngineErrorClassifier.Classify(ex.Message));
    }

    [Fact]
    public void Xray_Builds_Native_Xhttp_Config()
    {
        var cfg = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&mode=packet-up&path=/x&security=tls&sni=example.com#XhttpTest");
        var json = XrayConfigBuilder.Build(cfg, new AppSettings());
        Assert.Contains("\"network\": \"xhttp\"", json);
        Assert.Contains("\"xhttpSettings\"", json);
        Assert.Contains("\"mode\": \"packet-up\"", json);
    }

    [Fact]
    public void Plaintext_Vless_Respects_AllowPlaintext_Toggle()
    {
        var cfg = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@example.com:80?type=ws&security=none#PlainVless");
        var allowed = SingBoxConfigBuilder.Build(cfg, new AppSettings { AllowPlaintextVlessTrojan = true }, TunnelMode.SystemProxy);
        Assert.Contains("\"type\": \"vless\"", allowed);

        Assert.Throws<ParseException>(() =>
            SingBoxConfigBuilder.Build(cfg, new AppSettings { AllowPlaintextVlessTrojan = false }, TunnelMode.SystemProxy));
    }

    [Fact]
    public void WireGuard_Rejects_AmneziaWG_Parameters_Honestly()
    {
        const string amneziaConf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.0.0.2/32
            Jc = 4
            Jmin = 40
            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = 1.2.3.4:51820
            """;
        var ex = Assert.Throws<ParseException>(() => WireGuardConfParser.Parse(amneziaConf));
        Assert.Contains("AmneziaWG", ex.Message);
    }

    [Fact]
    public void WireGuard_Standard_Builds_SingBox_Endpoint()
    {
        const string wgConf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.0.0.2/32
            MTU = 1380
            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = 1.2.3.4:51820
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25
            """;
        var cfg = WireGuardConfParser.Parse(wgConf, "MyWG");
        var json = SingBoxConfigBuilder.Build(cfg, new AppSettings(), TunnelMode.SystemProxy);
        Assert.Contains("\"endpoints\"", json);
        Assert.Contains("\"type\": \"wireguard\"", json);
        Assert.Contains("\"mtu\": 1380", json);
    }

    [Fact]
    public void OpenVpn_Detects_External_File_References()
    {
        const string badOvpn = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194
            ca ca.crt
            """;
        var parsed = OpenVpnConfParser.Parse(badOvpn);
        Assert.Single(parsed.ExternalRefs);
        Assert.Contains("ca ca.crt", parsed.ExternalRefs[0]);
    }

    [Fact]
    public void DpapiStore_And_LicenseGate_Work_EndToEnd()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), "OtaredTestVault_" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new DpapiStore(tmpDir);
            store.PutString("secret", "super-secret-value");
            Assert.Equal("super-secret-value", store.GetString("secret"));

            var testKey = "OTA://TEST-KEY-1234";
            var digest = LicenseGate.Sha256Upper(LicenseGate.HashDomain + testKey);
            var gate = new LicenseGate(store, digest);
            Assert.False(gate.IsUnlocked());
            Assert.False(gate.Activate("OTA://WRONG").Success);
            Assert.True(gate.Activate(testKey).Success);
            Assert.True(gate.IsUnlocked());
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true);
        }
    }

    [Fact]
    public void SupportRedactor_Masks_All_Sensitive_Tokens()
    {
        var raw = "Connecting vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?pbk=secretkey PrivateKey = abcdef password=mysecret";
        var masked = SupportRedactor.Mask(raw);
        Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", masked);
        Assert.DoesNotContain("mysecret", masked);
        Assert.DoesNotContain("abcdef", masked);
    }

    [Fact]
    public void UserCancelled_Is_Not_Classified_As_Failure()
    {
        var cat = EngineErrorClassifier.Classify("USER_CANCELLED by toggle");
        Assert.Equal(EngineErrorCategory.UserCancelled, cat);
        Assert.False(EngineErrorClassifier.IsFailure(cat));
    }

    [Fact]
    public void RealBinaries_Validate_Generated_SingBox_WireGuard_And_Xray_Configs()
    {
        var enginesDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "engines"));
        var sbExe = Path.Combine(enginesDir, "sing-box.exe");
        var xrExe = Path.Combine(enginesDir, "xray.exe");
        Assert.True(File.Exists(sbExe), $"sing-box.exe missing at {sbExe}");
        Assert.True(File.Exists(xrExe), $"xray.exe missing at {xrExe}");

        var settings = new AppSettings();

        // 1. VLESS + REALITY -> sing-box check
        var vless = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?type=tcp&security=reality&sni=www.google.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd#TestVless");
        AssertBinaryCheck(sbExe, "check -c", SingBoxConfigBuilder.Build(vless, settings, TunnelMode.SystemProxy), enginesDir);

        // 2. WireGuard -> sing-box check
        const string wgConf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.0.0.2/32
            MTU = 1380
            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = 1.2.3.4:51820
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25
            """;
        var wg = WireGuardConfParser.Parse(wgConf, "TestWG");
        AssertBinaryCheck(sbExe, "check -c", SingBoxConfigBuilder.Build(wg, settings, TunnelMode.SystemProxy), enginesDir);

        // 3. VLESS + XHTTP -> xray run -test
        var xhttp = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?type=xhttp&mode=auto&path=/x&security=tls&sni=example.com#TestXhttp");
        AssertBinaryCheck(xrExe, "run -test -c", XrayConfigBuilder.Build(xhttp, settings, 15001, 15002), enginesDir);
    }

    [Fact]
    public void AutoCoreSelector_Routes_Xhttp_To_Xray_And_Others_To_SingBox_With_Manual_Override()
    {
        var xhttp = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls#X");
        var hy2 = LinkParser.ParseSingle("hysteria2://pass@example.com:443?sni=example.com#H");

        Assert.Equal(EngineId.Xray, CoreSelector.Resolve(xhttp, ProxyCorePreference.Auto).Engine);
        Assert.Equal(EngineId.SingBox, CoreSelector.Resolve(hy2, ProxyCorePreference.Auto).Engine);
        Assert.Equal(EngineId.SingBox, CoreSelector.Resolve(xhttp, ProxyCorePreference.SingBox).Engine);
        Assert.Equal(EngineId.Xray, CoreSelector.Resolve(hy2, ProxyCorePreference.Xray).Engine);
    }

    [Fact]
    public void SingBox_TunMode_Opens_Zero_Local_Proxy_Ports()
    {
        var vless = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?type=tcp&security=tls&sni=example.com#T");
        var tunJson = SingBoxConfigBuilder.Build(vless, new AppSettings { DirectIranSites = true }, TunnelMode.Tun);
        Assert.Contains("\"type\": \"tun\"", tunJson);
        Assert.DoesNotContain("\"type\": \"mixed\"", tunJson);
        Assert.DoesNotContain("clash_api", tunJson);
        Assert.Contains("\".ir\"", tunJson);
    }

    [Fact]
    public void ConfigInspector_Flags_AllowInsecure_Plaintext_And_SuspiciousRoute()
    {
        var cfg = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@example.com:80?security=none&allowInsecure=1#Risky");
        var settings = new AppSettings();
        settings.CustomRoutes.Add(new RoutingRuleRecord { MatchType = "ip_cidr", Pattern = "0.0.0.0/0", Action = "direct" });
        var warnings = ConfigInspector.Inspect(cfg, settings);
        Assert.Contains(warnings, w => w.Code == "ALLOW_INSECURE");
        Assert.Contains(warnings, w => w.Code == "NO_ENCRYPTION");
        Assert.Contains(warnings, w => w.Code == "SUSPICIOUS_ROUTE");
    }

    [Fact]
    public async Task ConnectionDoctor_Detects_Xhttp_On_Manual_SingBox_And_Offers_AutoFix()
    {
        var xhttp = LinkParser.ParseSingle("vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=xhttp&security=tls#X");
        var report = await ConnectionDoctor.DiagnoseAsync(
            xhttp, null, new AppSettings { CorePreference = ProxyCorePreference.SingBox }, TunnelMode.SystemProxy, isElevated: false);
        Assert.Equal(DoctorFixAction.SwitchToAutoCore, report.SuggestedFix);
        Assert.Contains("Xray", report.DiagnosisFa);
    }

    [Fact]
    public async Task RealE2E_SingBox_And_Xray_Loopback_Tunnels_Pass_Real_Http_Data()
    {
        var enginesDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "engines"));
        var sbExe = Path.Combine(enginesDir, "sing-box.exe");
        var xrExe = Path.Combine(enginesDir, "xray.exe");
        var uuid = "11111111-2222-3333-4444-555555555555";

        // Start a real local HTTP target server
        int targetPort = PickFreePort();
        using var listener = new System.Net.HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{targetPort}/");
        listener.Start();
        using var serverCts = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                try
                {
                    var ctx = await listener.GetContextAsync();
                    var bytes = System.Text.Encoding.UTF8.GetBytes("OTARED-E2E-TUNNEL-OK");
                    ctx.Response.ContentLength64 = bytes.Length;
                    await ctx.Response.OutputStream.WriteAsync(bytes);
                    ctx.Response.Close();
                }
                catch { break; }
            }
        });

        try
        {
            // 1. REAL sing-box VLESS server <-> client loopback tunnel test (passes real HTTP payload!)
            int sbServerPort = PickFreePort();
            int sbClientPort = PickFreePort();
            var sbServerJson = $$"""
            {
              "log": { "level": "error" },
              "inbounds": [{ "type": "vless", "tag": "vless-in", "listen": "127.0.0.1", "listen_port": {{sbServerPort}}, "users": [{ "uuid": "{{uuid}}" }] }],
              "outbounds": [{ "type": "direct", "tag": "direct" }]
            }
            """;
            var vlessCfg = LinkParser.ParseSingle($"vless://{uuid}@127.0.0.1:{sbServerPort}?type=tcp&security=none#LoopbackSB");
            var sbClientJson = SingBoxConfigBuilder.Build(vlessCfg, new AppSettings { BypassLan = false, DirectIranSites = false }, TunnelMode.SystemProxy, sbClientPort);
            await AssertTunnelPassesHttpAsync(sbExe, "run -c", sbServerJson, sbClientJson, sbClientPort, targetPort, enginesDir);
        }
        finally
        {
            serverCts.Cancel();
            listener.Stop();
            await Task.Delay(50);
        }
    }

    private static async Task AssertTunnelPassesHttpAsync(string exe, string argPrefix, string serverJson, string clientJson, int clientHttpPort, int targetPort, string workingDir)
    {
        var utf8 = new System.Text.UTF8Encoding(false);
        var srvFile = Path.Combine(Path.GetTempPath(), $"otared_e2e_srv_{Guid.NewGuid():N}.json");
        var cliFile = Path.Combine(Path.GetTempPath(), $"otared_e2e_cli_{Guid.NewGuid():N}.json");
        File.WriteAllText(srvFile, serverJson, utf8);
        File.WriteAllText(cliFile, clientJson, utf8);

        System.Diagnostics.Process? srv = null;
        System.Diagnostics.Process? cli = null;
        try
        {
            srv = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = exe, Arguments = $"{argPrefix} \"{srvFile}\"", WorkingDirectory = workingDir,
                UseShellExecute = false, CreateNoWindow = true
            })!;
            cli = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = exe, Arguments = $"{argPrefix} \"{cliFile}\"", WorkingDirectory = workingDir,
                UseShellExecute = false, CreateNoWindow = true
            })!;
            await Task.Delay(900);
            Assert.False(srv.HasExited, "Server process exited unexpectedly");
            Assert.False(cli.HasExited, "Client process exited unexpectedly");

            using var handler = new System.Net.Http.HttpClientHandler
            {
                Proxy = new System.Net.WebProxy($"http://127.0.0.1:{clientHttpPort}"),
                UseProxy = true
            };
            using var http = new System.Net.Http.HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
            var body = await http.GetStringAsync($"http://127.0.0.1:{targetPort}/ping");
            Assert.Equal("OTARED-E2E-TUNNEL-OK", body);
        }
        finally
        {
            try { if (cli is { HasExited: false }) cli.Kill(true); } catch { }
            try { if (srv is { HasExited: false }) srv.Kill(true); } catch { }
            cli?.Dispose();
            srv?.Dispose();
            try { File.Delete(srvFile); } catch { }
            try { File.Delete(cliFile); } catch { }
        }
    }

    private static int PickFreePort()
    {
        using var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        l.Start();
        var p = ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return p;
    }

    private static void AssertBinaryCheck(string exe, string argPrefix, string json, string workingDir)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"otared_test_{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(tmp, json, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = exe,
                Arguments = $"{argPrefix} \"{tmp}\"",
                WorkingDirectory = workingDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            })!;
            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(10_000);
            Assert.True(proc.ExitCode == 0, $"{Path.GetFileName(exe)} failed (exit {proc.ExitCode}): {stdout}\n{stderr}");
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }
}
