using System.Net;
using System.Net.Sockets;
using System.Text;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class RemoteCases
{
    private static void Assert(bool value, string scenario)
    {
        if (!value) throw new InvalidOperationException("Remote checks: " + scenario);
    }

    public static async Task Run()
    {
        using var tunnel = new Tunnel(32000);
        foreach (string id in new[] { "12", "13", "16", "17", "18", "22" })
            Assert((await RemoteChecks.Run(id, tunnel, default)).Level == "未知", "no worker must skip " + id);
        try
        {
            await RemoteChecks.Run("18", tunnel, new CancellationToken(true));
            throw new InvalidOperationException("Ignored caller cancellation");
        }
        catch (OperationCanceledException) { }
        try
        {
            await RemoteChecks.RunStatusViaLocalProxy(10808, Environment.ProcessId, new CancellationToken(true));
            throw new InvalidOperationException("RunStatusViaLocalProxy ignored caller cancellation");
        }
        catch (OperationCanceledException) { }
        Assert((await RemoteChecks.RunStatusViaLocalProxy(0, Environment.ProcessId, default)).Level == "未知",
            "local proxy status rejects port 0");
        Assert((await RemoteChecks.RunStatusViaLocalProxy(10808, 0, default)).Level == "未知",
            "local proxy status rejects pid 0");
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            int localPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            var wrongOwner = await RemoteChecks.RunStatusViaLocalProxy(localPort, Environment.ProcessId + 1, default);
            Assert(wrongOwner.Level == "未知", "local proxy status rejects wrong owner pid");
        }
        var tls = Tunnel.TlsOptions();
        Assert(tls.RemoteCertificateValidationCallback == null && tls.CertificateChainPolicy!.DisableCertificateDownloads,
            "TLS checks or AIA policy changed");

        using var handler = new Fixture();
        using var client = new HttpClient(handler) { MaxResponseContentBufferSize = 16384 };
        var cache = new RemoteChecks.ExitDetails();
        Task<Finding> Check(string id) => RemoteChecks.Inspect(id, client, cache, default);
        var equal = await Check("12");
        Assert(equal.Level == "通过" && equal.Detail.Contains("目标站 IPv4 1.1.1.1，通用查询 IPv4 1.1.1.1"), "full exit addresses");
        handler.Trace = "ip=1.1.1.2\n";
        var mismatch = await Check("12");
        Assert(mismatch.Level == "提醒" && mismatch.Detail.Contains("目标站 IPv4 1.1.1.2，通用查询 IPv4 1.1.1.1"),
            "different addresses in the same subnet");
        handler.Trace = "ip=2606:4700:4700::1111\n";
        var mixed = await Check("12");
        Assert(mixed.Level == "未知" && mixed.Detail.Contains("IPv6 2606:4700:4700::1111") &&
            mixed.Detail.Contains("IPv4 1.1.1.1"), "mixed address families");
        handler.Ip = "2606:4700:4700::1111";
        var v6 = await Check("12");
        Assert(v6.Level == "通过" && v6.Detail.Contains(handler.Ip), "full IPv6 address");
        handler.Ip = "127.0.0.1";
        try
        {
            await Check("13");
            throw new InvalidOperationException("Private address accepted");
        }
        catch (InvalidDataException) { }
        Assert(handler.Queries == 0, "private address forwarded");
        handler.Ip = "1.1.1.1";
        var net = await Check("13");
        Assert(net.Detail.Contains("AS13335") && net.Detail.Contains("Sydney") && net.Detail.Contains("托管")
            && !net.Detail.Contains("secret") && net.Detail.Contains(handler.Ip), "IP and allowed provider fields");
        var rep = await Check("22");
        Assert(handler.Queries == 1 && rep.Level == "信息" && rep.Detail.Contains("托管 是")
            && rep.Detail.Contains("Tor 否") && rep.Detail.Contains("3 次") && rep.Detail.Contains(handler.Ip), "shared query");
        handler.Ip = "8.8.8.8";
        handler.Profile = """{"network":{},"detections":{}}""";
        Assert((await Check("22")).Level == "未知" && handler.Queries == 2, "stale profile or false negative");
        handler.Ip = "1.1.1.1";
        Assert((await Check("13")).Level == "未知" && handler.Queries == 3, "must recheck after exit change");
        handler.Ip = "9.9.9.9";
        handler.Profile = """
            {"network":{"asn":"AS9009","provider":"M247 Europe S.R.L.","type":"Hosting"},
             "location":{"city_name":"Tokyo","country_name":"Japan"},
             "detections":{"hosting":true,"proxy":false,"tor":false,"vpn":false},"attack_history":null}
            """;
        var v3Net = await Check("13");
        Assert(v3Net.Level == "信息" && v3Net.Detail.Contains("Japan") && v3Net.Detail.Contains("Tokyo")
            && v3Net.Detail.Contains("M247 Europe S.R.L.") && v3Net.Detail.Contains("AS9009") && handler.Queries == 4
            && cache.LastLocation == "日本 · 东京",
            "proxycheck v3 location fields, LastLocation and ISP with digits and dots");
        var v3Rep = await Check("22");
        Assert(handler.Queries == 4 && v3Rep.Level == "信息" && v3Rep.Detail.Contains("0 次")
            && v3Rep.Detail.Contains("托管 是") && v3Rep.Detail.Contains("VPN 否"),
            "null attack_history with valid detections reports 0");
        handler.Ip = "8.8.4.4";
        handler.Profile = """
            {"network":{"provider":"A2 Hosting, Inc.","organisation":"Host 1.2.3.4 Inc."},
             "location":{"country_name":"Host 2001:db8::1","city_name":"https://bad.example"},
             "attack_history":null}
            """;
        var labelNet = await Check("13");
        Assert(labelNet.Level == "信息" && labelNet.Detail.Contains("A2 Hosting, Inc.")
            && labelNet.Detail.Contains("地区未知") && labelNet.Detail.Contains("城市未知") && handler.Queries == 5,
            "A2 Hosting allowed while URL and IPv6 labels rejected");
        var missingDetections = await Check("22");
        Assert(handler.Queries == 5 && missingDetections.Level == "未知" && missingDetections.Detail.Contains("第三方滥用记录 未知"),
            "null attack_history without detections stays unknown");
        handler.Ip = "1.0.0.1";
        handler.Profile = """{"network":{"provider":"Host 1.2.3.4 Inc."},"detections":{}}""";
        var ipv4Rejected = await Check("13");
        Assert(ipv4Rejected.Level == "未知" && ipv4Rejected.Detail.Contains("运营商未知") && handler.Queries == 6,
            "embedded IPv4 label rejected");
        handler.Ip = "2606:4700:4700::1111";
        handler.Profile = """
            {"network":{"asn":"AS13335","provider":"Cloudflare, Inc.","type":"Hosting"},
             "location":{"city_name":"San Jose","country_name":"United States"},
             "detections":{"hosting":true,"proxy":false,"tor":false,"vpn":false},"attack_history":null}
            """;
        var v6Net = await Check("13");
        Assert(handler.Queries == 7 && v6Net.Level == "信息" && v6Net.Detail.Contains("IPv6 2606:4700:4700::1111")
            && v6Net.Detail.Contains("United States") && v6Net.Detail.Contains("San Jose")
            && v6Net.Detail.Contains("Cloudflare, Inc.") && cache.LastLocation == "美国 · 圣何塞",
            "IPv6 proxycheck v3 GET query and LastLocation");
        var v6Rep = await Check("22");
        Assert(handler.Queries == 7 && v6Rep.Level == "信息" && v6Rep.Detail.Contains("IPv6 2606:4700:4700::1111")
            && v6Rep.Detail.Contains("0 次") && v6Rep.Source.Contains("30 秒内同出口结果"),
            "IPv6 shared cached query for 13 and 22");

        Assert(LocationFormatter.Format("TW", null, null, "Hsinchu") == "台湾 · 新竹市", "TW Hsinchu");
        Assert(LocationFormatter.Format("SG", "Singapore", "Singapore", "Singapore") == "新加坡", "SG dedupe");
        Assert(LocationFormatter.Format("TW", null, "Taiwan", null) == "台湾", "TW region-only dedupe");
        Assert(LocationFormatter.Format("JP", "Japan", null, "Tokyo") == "日本 · 东京", "JP Tokyo");
        Assert(LocationFormatter.Format("US", "United States", "Idaho", "Boise") == "美国 · Boise", "US fallback city");
        Assert(LocationFormatter.Format("TW", null, null, null) == "台湾", "TW code-only");
        Assert(LocationFormatter.Format("HK", "Hong Kong", null, "Hong Kong") == "香港", "HK dedupe");

        var geoDetails = new RemoteChecks.ExitDetails();
        handler.Ip = "1.1.1.1";
        handler.Profile = """
            {"network":{"asn":"AS3462","provider":"Chunghwa Telecom","type":"Residential"},
             "location":{"country_code":"TW","country_name":"Taiwan","region_name":"Taiwan","city_name":"Hsinchu"},
             "detections":{"hosting":false,"proxy":false,"tor":false,"vpn":false},"attack_history":null}
            """;
        var loc1 = await geoDetails.ResolveLocation(IPAddress.Parse("1.1.1.1"), "TW", client, default);
        Assert(loc1 == "台湾 · 新竹市" && geoDetails.LastLocation == "台湾 · 新竹市" && handler.Queries == 8
            && geoDetails.LastIntel.HasProfile && geoDetails.LastIntel.RawGeoCountryCode == "TW"
            && geoDetails.LastIntel.NetworkType == "Residential" && geoDetails.LastIntel.AbuseCount == 0
            && geoDetails.LastIntel.Hosting == false,
            "ResolveLocation fetches and formats city + ExitIntelSnapshot");
        var loc2 = await geoDetails.ResolveLocation(IPAddress.Parse("1.1.1.1"), "TW", client, default);
        Assert(loc2 == "台湾 · 新竹市" && handler.Queries == 8
            && geoDetails.LastIntel.RawGeoCountryCode == "TW" && geoDetails.LastIntel.NetworkType == "Residential",
            "ResolveLocation caches per IP including ExitIntelSnapshot");
        var locFallback = await geoDetails.ResolveLocation(IPAddress.Parse("9.9.9.9"), "TW", client, default);
        Assert(locFallback == "台湾" && geoDetails.LastLocation == "台湾" && handler.Queries == 8
            && !geoDetails.LastIntel.HasProfile && geoDetails.LastIntel.RawGeoCountryCode == ""
            && geoDetails.LastAsn == "" && geoDetails.LastOrg == "",
            "ResolveLocation falls back to country code and resets stale intel/ASN on new-IP fetch failure");

        // Broadcast / non-native IP: RawGeoCountryCode must NOT be overwritten by fallbackCountryCode
        handler.Ip = "8.8.8.8";
        handler.Profile = """
            {"network":{"asn":"AS15169","provider":"Google LLC","type":"hosting"},
             "location":{"country_code":"US","country_name":"United States","city_name":"Mountain View"},
             "detections":{"hosting":true,"proxy":false,"vpn":true,"tor":false,"compromised":false,"scraper":true,"risk":62},
             "attack_history":{"total":2}}
            """;
        var broadcastLoc = await geoDetails.ResolveLocation(IPAddress.Parse("8.8.8.8"), "JP", client, default);
        Assert(broadcastLoc == "美国 · 山景城" && geoDetails.LastIntel.RawGeoCountryCode == "US"
            && geoDetails.LastIntel.NetworkType == "Hosting" && geoDetails.LastIntel.Hosting == true
            && geoDetails.LastIntel.Vpn == true && geoDetails.LastIntel.Scraper == true
            && geoDetails.LastIntel.RiskScore == 62 && geoDetails.LastIntel.AbuseCount == 2
            && geoDetails.LastIntel.HasProfile,
            "ResolveLocation preserves RawGeoCountryCode distinct from fallbackCountryCode and parses all intel fields");

        // Missing location in proxycheck must leave RawGeoCountryCode empty (not populated from fallbackCountryCode)
        handler.Ip = "8.8.4.4";
        handler.Profile = """
            {"network":{"asn":"AS3462","provider":"Chunghwa Telecom","type":"Business"},
             "location":{},
             "detections":{"hosting":false,"proxy":false,"vpn":false,"tor":false,"risk":150},
             "attack_history":{"ssh":3,"http":2}}
            """;
        var noLoc = await geoDetails.ResolveLocation(IPAddress.Parse("8.8.4.4"), "TW", client, default);
        Assert(noLoc == "台湾" && geoDetails.LastIntel.RawGeoCountryCode == ""
            && geoDetails.LastIntel.NetworkType == "Business" && geoDetails.LastIntel.RiskScore is null
            && geoDetails.LastIntel.AbuseCount == 5 && geoDetails.LastIntel.HasProfile,
            "Empty location leaves RawGeoCountryCode empty, rejects out-of-range risk, sums attack_history");

        // UK country_name fallback normalization in ExtractExitIntel
        using (var ukDoc = System.Text.Json.JsonDocument.Parse("""{"location":{"country_name":"United Kingdom"},"network":{"type":"Wireless"}}"""))
        {
            var ukIntel = RemoteChecks.ExtractExitIntel(ukDoc.RootElement);
            Assert(ukIntel.RawGeoCountryCode == "GB" && ukIntel.NetworkType == "Wireless" && ukIntel.HasProfile,
                "ExtractExitIntel resolves country_name United Kingdom -> GB");
        }
        foreach (var (status, expected) in new[] { (403, "拒绝"), (429, "频率"), (502, "网关"), (302, "未跟随") })
        {
            handler.Code = status;
            var result = await Check("17");
            Assert(result.Level == "提醒" && result.Detail.Contains(expected), "HTTP " + status);
        }
        handler.Code = 200;
        Assert((await Check("17")).Level == "通过", "HEAD success");
        handler.Challenge = true;
        Assert((await Check("17")).Detail.Contains("验证"), "challenge response");
        Assert((await Check("18")).Level == "提醒", "official outage");
        handler.Status = """{"status":{"indicator":"other"}}""";
        Assert((await Check("18")).Level == "未知", "unrecognized status");
        handler.Status = new string('a', 16385);
        try
        {
            await Check("18");
            throw new InvalidOperationException("Unbounded content");
        }
        catch (HttpRequestException) { }

        await RemoteChecks.ReadConnect(new MemoryStream("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray()), default);
        foreach (string invalid in new[] { "HTTP/1.1 407 Authentication Required\r\n\r\n",
                 "HTTP/1.1 200 OK\r\n\r\nextra", new string('a', 8192) })
        {
            try
            {
                await RemoteChecks.ReadConnect(new MemoryStream(Encoding.ASCII.GetBytes(invalid)), default);
                throw new InvalidOperationException("Invalid CONNECT accepted");
            }
            catch (InvalidDataException) { }
        }
    }

    // These tests must never open a socket, even if a URL changes.
    private sealed class Fixture : HttpMessageHandler
    {
        public string Ip = "1.1.1.1", Trace = "h=claude.ai\nip=1.1.1.1\n";
        public int Code = 200, Queries;
        public bool Challenge;
        public string Status = """{"page":{"updated_at":"2026-12-13T02:00:00Z"},"status":{"indicator":"major"}}""";
        public string Profile = """
            {"network":{"asn":"AS13335","provider":"https://secret.example","type":"Hosting"},
             "location":{"city":"Sydney","country":"Australia"},
             "detections":{"hosting":true,"proxy":false,"tor":false},"attack_history":{"login_attempt":1,"registration_attempt":2}}
            """;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Assert(request.Headers.Authorization == null && !request.Headers.Contains("Cookie"), "credential in request");
            string body;
            switch (request.RequestUri?.AbsoluteUri)
            {
                case "https://api.country.is/": body = "{\"ip\":\"" + Ip + "\"}"; break;
                case "https://claude.ai/cdn-cgi/trace": body = Trace; break;
                case "https://status.claude.com/api/v2/status.json": body = Status; break;
                case var uri when uri == "https://proxycheck.io/v3/" + Ip:
                    Assert(request.Method == HttpMethod.Get && request.Content == null,
                        "unexpected request to reputation service");
                    Queries++;
                    body = "{\"status\":\"ok\",\"" + Ip + "\":" + Profile + "}";
                    break;
                case "https://claude.ai/":
                    Assert(request.Method == HttpMethod.Head, "not HEAD");
                    var response = new HttpResponseMessage((HttpStatusCode)Code);
                    if (Challenge) response.Headers.Add("cf-mitigated", "challenge");
                    return Task.FromResult(response);
                default: throw new InvalidOperationException("Unexpected destination");
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }
}
