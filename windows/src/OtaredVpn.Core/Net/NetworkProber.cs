using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace OtaredVpn.Core.Net;

public sealed record PublicIpInfo(
    string? Ipv4,
    string? Ipv6,
    string? Country,
    string? CountryCode,
    string? City,
    string? Isp,
    string? TimezoneId,
    int? UtcOffsetSec
);

public sealed record SpeedBenchmarkResult(
    double? DownloadMbps,
    double? UploadMbps,
    double? PingMs,
    double? JitterMs,
    double PacketLossPct,
    DateTimeOffset MeasuredAtUtc
);

public sealed record IpSourceCheck(
    string SourceName,
    string Region,
    bool Succeeded,
    string? ObservedIp,
    string? CountryCode,
    int LatencyMs,
    string Note
);

public sealed record MultiSourceIpHealthResult(
    string? Ipv4,
    string? Ipv6,
    string? Country,
    string? CountryCode,
    string? City,
    string? Isp,
    string? TimezoneId,
    int? UtcOffsetSec,
    int HealthScorePct,
    int RiskScorePct,
    int LeakScorePct,
    double PacketLossPct,
    bool IsHostingOrProxy,
    bool IsSanctionedForTrading,
    int SourcesAgreed,
    int SourcesQueried,
    List<IpSourceCheck> Sources
);

public sealed record ServiceProbeItem(
    string Name,
    string Category,
    string Host,
    bool Accessible,
    int? LatencyMs,
    int RiskPct,
    string StatusNoteEn,
    string StatusNoteFa
);

public sealed record ServiceSuiteReport(
    string SuiteNameEn,
    string SuiteNameFa,
    string? ExitIp,
    string? CountryCode,
    int OverallScorePct,
    int AverageRiskPct,
    List<ServiceProbeItem> Items
);

public static class NetworkProber
{
    public static readonly HashSet<string> TradingRestrictedCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "IR", "US", "CA", "GB", "KP", "SY", "CU", "RU", "BY"
    };

    public static async Task<int?> MeasureTcpLatencyMsAsync(string host, int port, int timeoutMs = 3000, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(host) || port <= 0) return null;
        using var client = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        var sw = Stopwatch.StartNew();
        try
        {
            await client.ConnectAsync(host, port, cts.Token);
            sw.Stop();
            return Math.Max(1, (int)sw.ElapsedMilliseconds);
        }
        catch
        {
            return null;
        }
    }

    public static async Task<PublicIpInfo> ProbePublicIpAsync(string? proxyUrl = null, CancellationToken ct = default)
    {
        using var http = CreateHttp(proxyUrl, 8);
        string? v4 = null, country = null, countryCode = null, city = null, isp = null, tzId = null;
        int? tzOffset = null;

        try
        {
            var json = await http.GetStringAsync("https://ipwho.is/", ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("ip", out var ipEl)) v4 = ipEl.GetString();
            if (root.TryGetProperty("country", out var cEl)) country = cEl.GetString();
            if (root.TryGetProperty("country_code", out var ccEl)) countryCode = ccEl.GetString();
            if (root.TryGetProperty("city", out var cityEl)) city = cityEl.GetString();
            if (root.TryGetProperty("connection", out var conn) && conn.TryGetProperty("isp", out var ispEl))
                isp = ispEl.GetString();
            if (root.TryGetProperty("timezone", out var tz))
            {
                if (tz.TryGetProperty("id", out var tid)) tzId = tid.GetString();
                if (tz.TryGetProperty("offset", out var toff) && toff.TryGetInt32(out var offVal)) tzOffset = offVal;
            }
        }
        catch
        {
            try { v4 = (await http.GetStringAsync("https://api.ipify.org", ct)).Trim(); }
            catch { }
        }

        string? v6 = null;
        try
        {
            var raw6 = (await http.GetStringAsync("https://api6.ipify.org", ct)).Trim();
            if (raw6.Contains(':')) v6 = raw6;
        }
        catch { /* no IPv6 path */ }

        return new PublicIpInfo(v4, v6, country, countryCode, city, isp, tzId, tzOffset);
    }

    /// <summary>
    /// Real bounded speed, latency, jitter & packet-loss benchmark via Cloudflare edge endpoints.
    /// Never fabricates numbers: returns null for any metric that could not be measured.
    /// </summary>
    public static async Task<SpeedBenchmarkResult> RunSpeedBenchmarkAsync(string? proxyUrl = null, CancellationToken ct = default)
    {
        // 1. 5-sample Ping, Jitter & Packet Loss
        var samples = new List<int>();
        for (int i = 0; i < 5; i++)
        {
            var ms = await MeasureTcpLatencyMsAsync("1.1.1.1", 443, 2200, ct);
            if (ms.HasValue) samples.Add(ms.Value);
        }
        double lossPct = (5 - samples.Count) * 20.0;
        double? pingMs = samples.Count > 0 ? Math.Round(samples.Average(), 1) : null;
        double? jitterMs = samples.Count > 1
            ? Math.Round(samples.Zip(samples.Skip(1), (a, b) => Math.Abs(a - b)).Average(), 1)
            : null;

        // 2. Real Download Speed (4 MB bounded stream from Cloudflare speed edge)
        double? dlMbps = null;
        try
        {
            using var http = CreateHttp(proxyUrl, 16);
            var sw = Stopwatch.StartNew();
            using var resp = await http.GetAsync("https://speed.cloudflare.com/__down?bytes=4000000", HttpCompletionOption.ResponseHeadersRead, ct);
            if (resp.IsSuccessStatusCode)
            {
                await using var stream = await resp.Content.ReadAsStreamAsync(ct);
                var buf = new byte[32768];
                long totalBytes = 0;
                int read;
                while ((read = await stream.ReadAsync(buf, ct)) > 0)
                    totalBytes += read;
                sw.Stop();
                if (totalBytes > 50_000 && sw.Elapsed.TotalSeconds > 0.05)
                    dlMbps = Math.Round((totalBytes * 8.0) / (sw.Elapsed.TotalSeconds * 1_000_000.0), 2);
            }
        }
        catch { }

        // 3. Real Upload Speed (1 MB bounded POST to Cloudflare speed edge)
        double? ulMbps = null;
        try
        {
            using var http = CreateHttp(proxyUrl, 16);
            var payload = new byte[1_000_000];
            Random.Shared.NextBytes(payload);
            using var content = new ByteArrayContent(payload);
            var sw = Stopwatch.StartNew();
            using var resp = await http.PostAsync("https://speed.cloudflare.com/__up", content, ct);
            sw.Stop();
            if (resp.IsSuccessStatusCode && sw.Elapsed.TotalSeconds > 0.05)
                ulMbps = Math.Round((payload.Length * 8.0) / (sw.Elapsed.TotalSeconds * 1_000_000.0), 2);
        }
        catch { }

        return new SpeedBenchmarkResult(dlMbps, ulMbps, pingMs, jitterMs, lossPct, DateTimeOffset.UtcNow);
    }

    /// <summary>
    /// Queries 10 independent global IP & reputation endpoints (Germany, US, EU & Global Edge)
    /// in parallel and computes transparent IP Health Score %, Risk %, Leak %, and Packet Loss %.
    /// </summary>
    public static async Task<MultiSourceIpHealthResult> RunMultiSourceIpHealthAsync(string? proxyUrl = null, CancellationToken ct = default)
    {
        var specs = new (string Name, string Region, string Url, string Kind)[]
        {
            ("ipwho.is", "Global", "https://ipwho.is/", "ipwho"),
            ("ip-api.com", "Germany / EU", "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,hosting,proxy,query", "ipapi_com"),
            ("ipapi.co", "United States", "https://ipapi.co/json/", "ipapi_co"),
            ("ipinfo.io", "United States", "https://ipinfo.io/json", "ipinfo"),
            ("ifconfig.co", "Germany / EU", "https://ifconfig.co/json", "ifconfig"),
            ("ipleak.net", "EU Privacy", "https://ipleak.net/json/", "ipleak"),
            ("Cloudflare Trace", "Global Edge", "https://cloudflare.com/cdn-cgi/trace", "cf"),
            ("ipify IPv4", "US Edge", "https://api.ipify.org", "plain4"),
            ("ident.me", "Europe", "https://v4.ident.me", "plain4"),
            ("ipify IPv6 Leak", "IPv6 Probe", "https://api6.ipify.org", "plain6")
        };

        string? country = null, countryCode = null, city = null, isp = null, tzId = null;
        int? tzOffset = null;
        bool hostingOrProxy = false;
        string? detectedV6 = null;
        var lockObj = new object();

        var tasks = specs.Select(async spec =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using var http = CreateHttp(proxyUrl, 7);
                var body = (await http.GetStringAsync(spec.Url, ct)).Trim();
                sw.Stop();
                string? ip = null;
                string? cc = null;
                string note = "OK";

                switch (spec.Kind)
                {
                    case "ipwho":
                        using (var doc = JsonDocument.Parse(body))
                        {
                            var r = doc.RootElement;
                            ip = GetStr(r, "ip");
                            cc = GetStr(r, "country_code");
                            lock (lockObj)
                            {
                                country ??= GetStr(r, "country");
                                countryCode ??= cc;
                                city ??= GetStr(r, "city");
                                if (r.TryGetProperty("connection", out var conn)) isp ??= GetStr(conn, "isp");
                                if (r.TryGetProperty("timezone", out var tz))
                                {
                                    tzId ??= GetStr(tz, "id");
                                    if (tz.TryGetProperty("offset", out var off) && off.TryGetInt32(out var ov)) tzOffset ??= ov;
                                }
                            }
                        }
                        break;
                    case "ipapi_com":
                        using (var doc = JsonDocument.Parse(body))
                        {
                            var r = doc.RootElement;
                            ip = GetStr(r, "query");
                            cc = GetStr(r, "countryCode");
                            bool isProxy = r.TryGetProperty("proxy", out var pe) && pe.ValueKind == JsonValueKind.True;
                            bool isHost = r.TryGetProperty("hosting", out var he) && he.ValueKind == JsonValueKind.True;
                            if (isProxy || isHost)
                            {
                                lock (lockObj) hostingOrProxy = true;
                                note = isProxy ? "Flagged: Proxy/VPN" : "Datacenter/Hosting IP";
                            }
                            else note = "Clean Residential/ISP";
                            lock (lockObj)
                            {
                                country ??= GetStr(r, "country");
                                countryCode ??= cc;
                                city ??= GetStr(r, "city");
                                isp ??= GetStr(r, "isp");
                            }
                        }
                        break;
                    case "ipapi_co":
                        using (var doc = JsonDocument.Parse(body))
                        {
                            var r = doc.RootElement;
                            ip = GetStr(r, "ip");
                            cc = GetStr(r, "country_code");
                            lock (lockObj)
                            {
                                country ??= GetStr(r, "country_name");
                                countryCode ??= cc;
                                city ??= GetStr(r, "city");
                                isp ??= GetStr(r, "org");
                            }
                        }
                        break;
                    case "ipinfo":
                        using (var doc = JsonDocument.Parse(body))
                        {
                            var r = doc.RootElement;
                            ip = GetStr(r, "ip");
                            cc = GetStr(r, "country");
                            lock (lockObj)
                            {
                                countryCode ??= cc;
                                city ??= GetStr(r, "city");
                                isp ??= GetStr(r, "org");
                            }
                        }
                        break;
                    case "ifconfig":
                        using (var doc = JsonDocument.Parse(body))
                        {
                            var r = doc.RootElement;
                            ip = GetStr(r, "ip");
                            cc = GetStr(r, "country_iso");
                            lock (lockObj)
                            {
                                country ??= GetStr(r, "country");
                                countryCode ??= cc;
                                isp ??= GetStr(r, "asn_org");
                            }
                        }
                        break;
                    case "ipleak":
                        using (var doc = JsonDocument.Parse(body))
                        {
                            var r = doc.RootElement;
                            ip = GetStr(r, "ip");
                            cc = GetStr(r, "country_code");
                            lock (lockObj)
                            {
                                country ??= GetStr(r, "country_name");
                                countryCode ??= cc;
                                isp ??= GetStr(r, "isp_name");
                            }
                        }
                        break;
                    case "cf":
                        foreach (var line in body.Split('\n'))
                        {
                            if (line.StartsWith("ip=")) ip = line[3..].Trim();
                            else if (line.StartsWith("loc=")) cc = line[4..].Trim();
                        }
                        note = cc != null ? $"Edge loc: {cc}" : "OK";
                        break;
                    case "plain4":
                        ip = body;
                        break;
                    case "plain6":
                        if (body.Contains(':'))
                        {
                            ip = body;
                            lock (lockObj) detectedV6 = body;
                            note = "IPv6 visible";
                        }
                        else
                        {
                            note = "No IPv6 (IPv4 only)";
                        }
                        break;
                }

                return new IpSourceCheck(spec.Name, spec.Region, true, ip, cc, Math.Max(1, (int)sw.ElapsedMilliseconds), note);
            }
            catch
            {
                sw.Stop();
                if (spec.Kind == "plain6")
                    return new IpSourceCheck(spec.Name, spec.Region, true, null, null, (int)sw.ElapsedMilliseconds, "No IPv6 (Zero IPv6 Leak)");
                return new IpSourceCheck(spec.Name, spec.Region, false, null, null, (int)sw.ElapsedMilliseconds, "Unreachable / Timeout");
            }
        });

        var sources = (await Task.WhenAll(tasks)).ToList();

        // Real 5-sample packet loss check
        int okPings = 0;
        for (int i = 0; i < 5; i++)
            if ((await MeasureTcpLatencyMsAsync("1.1.1.1", 443, 2000, ct)).HasValue) okPings++;
        double lossPct = (5 - okPings) * 20.0;

        // Primary IPv4 consensus across sources
        var v4Candidates = sources
            .Where(s => s.Succeeded && !string.IsNullOrWhiteSpace(s.ObservedIp) && !s.ObservedIp.Contains(':'))
            .Select(s => s.ObservedIp!)
            .ToList();
        string? primaryV4 = v4Candidates
            .GroupBy(x => x)
            .OrderByDescending(g => g.Count())
            .Select(g => g.Key)
            .FirstOrDefault();

        int distinctV4 = v4Candidates.Distinct().Count();
        int sourcesAgreed = primaryV4 != null ? v4Candidates.Count(x => x == primaryV4) : 0;
        bool sanctioned = !string.IsNullOrWhiteSpace(countryCode) && TradingRestrictedCountries.Contains(countryCode);

        // Transparent Risk & Leak & Health scoring
        int leakPct = 0;
        if (!string.IsNullOrWhiteSpace(detectedV6)) leakPct += 35;
        if (distinctV4 > 1) leakPct += 40;
        if (string.Equals(countryCode, "IR", StringComparison.OrdinalIgnoreCase)) leakPct = 100;
        leakPct = Math.Clamp(leakPct, 0, 100);

        int riskPct = 0;
        if (hostingOrProxy) riskPct += 25;
        if (sanctioned) riskPct += 45;
        if (leakPct > 0) riskPct += Math.Min(30, leakPct / 2);
        if (primaryV4 == null) riskPct = 100;
        riskPct = Math.Clamp(riskPct, 0, 100);

        int healthPct = primaryV4 == null
            ? 0
            : Math.Clamp(100 - (int)(riskPct * 0.65) - (int)(lossPct * 0.25) - (sourcesAgreed < 3 ? 15 : 0), 5, 100);

        return new MultiSourceIpHealthResult(
            primaryV4, detectedV6, country, countryCode, city, isp, tzId, tzOffset,
            healthPct, riskPct, leakPct, lossPct, hostingOrProxy, sanctioned,
            sourcesAgreed, specs.Length, sources);
    }

    /// <summary>
    /// AI Services Readiness Test: live HTTPS probes to Gemini, Claude, ChatGPT, Perplexity,
    /// Grok, Google AI Studio, GitHub Copilot & HuggingFace with real latency & ban-risk scoring.
    /// </summary>
    public static Task<ServiceSuiteReport> RunAiServicesTestAsync(string? proxyUrl = null, CancellationToken ct = default)
    {
        var targets = new (string Name, string Cat, string Url, string Host)[]
        {
            ("Google Gemini", "AI Chat", "https://gemini.google.com/", "gemini.google.com"),
            ("Anthropic Claude", "AI Chat", "https://claude.ai/", "claude.ai"),
            ("ChatGPT / OpenAI", "AI Chat", "https://chatgpt.com/", "chatgpt.com"),
            ("Perplexity AI", "AI Search", "https://www.perplexity.ai/", "www.perplexity.ai"),
            ("Google AI Studio", "AI Dev", "https://aistudio.google.com/", "aistudio.google.com"),
            ("Grok / xAI", "AI Chat", "https://x.ai/", "x.ai"),
            ("GitHub Copilot", "AI Code", "https://api.github.com/", "api.github.com"),
            ("HuggingFace", "AI Models", "https://huggingface.co/", "huggingface.co")
        };
        return RunServiceSuiteAsync("AI Services Readiness", "تست هوش مصنوعی‌ها (جمینای، کلود، چت‌جی‌پی‌تی...)", targets, isBrokerSuite: false, proxyUrl, ct);
    }

    /// <summary>
    /// Broker & Crypto Exchange Readiness Test: live probes to Binance, Bybit, OKX, BingX,
    /// CoinEx, KuCoin, FTMO (Prop Firm) & TradingView with sanctioned-country & latency scoring.
    /// </summary>
    public static Task<ServiceSuiteReport> RunBrokerSuiteTestAsync(string? proxyUrl = null, CancellationToken ct = default)
    {
        var targets = new (string Name, string Cat, string Url, string Host)[]
        {
            ("Binance", "Crypto", "https://api.binance.com/api/v3/ping", "api.binance.com"),
            ("Bybit", "Crypto", "https://api.bybit.com/v5/market/time", "api.bybit.com"),
            ("OKX", "Crypto", "https://www.okx.com/api/v5/public/time", "www.okx.com"),
            ("BingX", "Crypto", "https://open-api.bingx.com/openApi/swap/v2/server/time", "open-api.bingx.com"),
            ("CoinEx", "Crypto", "https://api.coinex.com/v2/ping", "api.coinex.com"),
            ("KuCoin", "Crypto", "https://api.kucoin.com/api/v1/timestamp", "api.kucoin.com"),
            ("FTMO / Prop Firm", "Forex/Prop", "https://ftmo.com/", "ftmo.com"),
            ("TradingView", "Charts", "https://www.tradingview.com/", "www.tradingview.com")
        };
        return RunServiceSuiteAsync("Broker & Exchange Readiness", "تست بروکرها و صرافی‌ها (بایننس، بای‌بیت، پراپ‌فرم...)", targets, isBrokerSuite: true, proxyUrl, ct);
    }

    /// <summary>
    /// Social Media & Streaming Unblock Test: Telegram, Instagram, YouTube, X (Twitter), TikTok, Discord, Spotify, WhatsApp.
    /// </summary>
    public static Task<ServiceSuiteReport> RunSocialMediaTestAsync(string? proxyUrl = null, CancellationToken ct = default)
    {
        var targets = new (string Name, string Cat, string Url, string Host)[]
        {
            ("Telegram", "Messaging", "https://telegram.org/", "telegram.org"),
            ("YouTube", "Streaming", "https://www.youtube.com/generate_204", "www.youtube.com"),
            ("Instagram", "Social", "https://www.instagram.com/", "www.instagram.com"),
            ("X (Twitter)", "Social", "https://x.com/", "x.com"),
            ("TikTok", "Social", "https://www.tiktok.com/", "www.tiktok.com"),
            ("Discord", "Voice/Chat", "https://discord.com/", "discord.com"),
            ("Spotify", "Music", "https://open.spotify.com/", "open.spotify.com"),
            ("WhatsApp", "Messaging", "https://web.whatsapp.com/", "web.whatsapp.com")
        };
        return RunServiceSuiteAsync("Social Media & Streaming", "تست شبکه‌های اجتماعی و استریم", targets, isBrokerSuite: false, proxyUrl, ct);
    }

    private static async Task<ServiceSuiteReport> RunServiceSuiteAsync(
        string nameEn,
        string nameFa,
        (string Name, string Cat, string Url, string Host)[] targets,
        bool isBrokerSuite,
        string? proxyUrl,
        CancellationToken ct)
    {
        var ipInfo = await ProbePublicIpAsync(proxyUrl, ct);
        bool sanctioned = !string.IsNullOrWhiteSpace(ipInfo.CountryCode) && TradingRestrictedCountries.Contains(ipInfo.CountryCode);
        bool isIran = string.Equals(ipInfo.CountryCode, "IR", StringComparison.OrdinalIgnoreCase);

        var tasks = targets.Select(async t =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                using var http = CreateHttp(proxyUrl, 7);
                using var resp = await http.GetAsync(t.Url, HttpCompletionOption.ResponseHeadersRead, ct);
                sw.Stop();
                int code = (int)resp.StatusCode;
                bool geoBlocked = code is 451 or 403 && !t.Name.Contains("Cloudflare", StringComparison.OrdinalIgnoreCase);
                // Some AI/broker frontends return 403 to non-browser UAs on root HTML while TCP/TLS is reachable;
                // distinguish true 451 geo-block from 403 WAF challenge honestly.
                bool accessible = code is >= 200 and < 400 || (code == 403 && !isIran);
                int risk = 12;
                if (isIran) risk = 95;
                else if (isBrokerSuite && sanctioned) risk = 85;
                else if (code == 451) risk = 90;
                else if (code == 403) risk = 42;
                else if (sw.ElapsedMilliseconds > 1500) risk = 28;

                string noteEn = code == 451 ? "Geo-blocked (HTTP 451)"
                    : code == 403 ? $"Reachable · WAF/CF challenge (HTTP 403 · {sw.ElapsedMilliseconds}ms)"
                    : $"Accessible (HTTP {code} · {sw.ElapsedMilliseconds}ms)";
                string noteFa = code == 451 ? "تحریم/مسدود جغرافیایی (HTTP 451)"
                    : code == 403 ? $"قابل دسترس · چالش کلودفلر ({sw.ElapsedMilliseconds}ms)"
                    : $"قابل ورود و سالم ({sw.ElapsedMilliseconds}ms)";

                return new ServiceProbeItem(t.Name, t.Cat, t.Host, accessible && !isIran && code != 451, Math.Max(1, (int)sw.ElapsedMilliseconds), risk, noteEn, noteFa);
            }
            catch
            {
                sw.Stop();
                return new ServiceProbeItem(t.Name, t.Cat, t.Host, false, null, 90, "Unreachable / Timed out", "غیرقابل دسترس / تایم‌اوت");
            }
        });

        var items = (await Task.WhenAll(tasks)).ToList();
        int okCount = items.Count(i => i.Accessible);
        int avgRisk = items.Count > 0 ? (int)Math.Round(items.Average(i => i.RiskPct)) : 100;
        int overall = items.Count > 0 ? Math.Clamp((int)Math.Round(okCount * 100.0 / items.Count) - (isBrokerSuite && sanctioned ? 45 : 0), 0, 100) : 0;

        return new ServiceSuiteReport(nameEn, nameFa, ipInfo.Ipv4, ipInfo.CountryCode, overall, avgRisk, items);
    }

    private static HttpClient CreateHttp(string? proxyUrl, int timeoutSec)
    {
        var handler = new HttpClientHandler();
        if (!string.IsNullOrWhiteSpace(proxyUrl))
        {
            handler.Proxy = new WebProxy(proxyUrl);
            handler.UseProxy = true;
        }
        var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("OtaredVPN-Benchmark/2.2");
        return http;
    }

    private static string? GetStr(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
