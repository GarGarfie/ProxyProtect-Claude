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
        foreach (var payload in new[]
        {
            handler.Profile,
            """{"detections":{},"attack_history":null}""",
            """{"device_estimate":{"address":2},"detections":{"anonymous":false,"confidence":100},"attack_history":null}""",
            """{"detections":{"risk":150,"proxy":"false"},"attack_history":null}"""
        })
        {
            using var blank = System.Text.Json.JsonDocument.Parse(payload);
            var intel = RemoteChecks.ExtractExitIntel(blank.RootElement);
            var rating = ExitPolicy.EvaluateSuitability(handler.Ip, "US", "", "", 200, "", intel, "", false);
            Assert(!intel.HasProfile && intel.AbuseCount is null && intel.RiskScore is null &&
                rating.Level == NodeSuitabilityLevel.Unknown, "missing or invalid detections cannot imply a clean IP");
        }
        using (var anonymous = System.Text.Json.JsonDocument.Parse("""{"detections":{"anonymous":true},"attack_history":null}"""))
        {
            var intel = RemoteChecks.ExtractExitIntel(anonymous.RootElement);
            var rating = ExitPolicy.EvaluateSuitability(handler.Ip, "US", "", "", 200, "", intel, "", false);
            Assert(intel.HasProfile && intel.AbuseCount is null && rating.Level == NodeSuitabilityLevel.Caution &&
                rating.Factors[3].Tags.Any(t => t.Tone == AssessmentTone.Risk && t.Text == "匿名网络"),
                "anonymous network warning without inventing an abuse count");
        }
        handler.Ip = "1.1.1.2";
        Assert((await Check("13")).Level == "未知" && handler.Queries == 3, "must recheck for an unseen exit IP");
        handler.Ip = "9.9.9.9";
        handler.Profile = """
            {"network":{"asn":"AS9009","provider":"M247 Europe S.R.L.","type":"Hosting"},
             "location":{"city_name":"Tokyo","country_name":"Japan"},
             "detections":{"hosting":true,"proxy":false,"tor":false,"vpn":false},"attack_history":null}
            """;
        var v3Net = await Check("13");
        Assert(v3Net.Level == "信息" && v3Net.Detail.Contains("Japan") && v3Net.Detail.Contains("Tokyo")
            && v3Net.Detail.Contains("M247 Europe S.R.L.") && v3Net.Detail.Contains("AS9009") && handler.Queries == 4
            && cache.LastLocation == "" && !cache.LastIntel.HasProfile,
            "manual v3 location and ISP labels must not choose the live exit");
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
            && v6Net.Detail.Contains("Cloudflare, Inc.") && cache.LastLocation == "",
            "IPv6 proxycheck v3 GET query must not choose the live exit");
        var v6Rep = await Check("22");
        Assert(handler.Queries == 7 && v6Rep.Level == "信息" && v6Rep.Detail.Contains("IPv6 2606:4700:4700::1111")
            && v6Rep.Detail.Contains("0 次") && v6Rep.Source.Contains("同一出口的缓存"),
            "IPv6 shared cached query for 13 and 22");

        await TestExitProfileCache();
        await TestExitIntelFields();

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

    private static async Task TestExitIntelFields()
    {
        using var handler = new Fixture();
        using var client = new HttpClient(handler);
        var details = new RemoteChecks.ExitDetails();
        handler.Profile = """
            {"network":{"asn":"AS13335","provider":"Example ISP","organisation":"Example Owner",
                        "type":"Business","range":"1.1.1.0/24","hostname":"edge-1.example.net."},
             "location":{"country_name":"United States","country_code":"US","region_name":"California",
                         "region_code":"CA","city_name":"San Jose","continent_name":"North America",
                         "timezone":"America/Los_Angeles","postal_code":"95113","currency":{"code":"USD"},
                         "latitude":37.33,"longitude":-121.89},
             "device_estimate":{"address":0,"subnet":71},
             "detections":{"risk":65,"confidence":90,"anonymous":false,"proxy":true,"times_seen":17,
                           "first_seen":"2026-01-20T09:00:00Z","last_seen":"2026-02-14T11:00:00+02:00"},
             "detection_history":{"delisted":false,"delist_datetime":"2026-02-18T00:00:00Z"},
             "operator":{"name":"Example VPN","url":"https://secret.example"},
             "attack_history":{"login_attempt":3},"last_updated":"2026-02-15T00:00:00Z"}
            """;
        await details.ResolveLocation(IPAddress.Parse(handler.Ip), "JP", client, default);
        var current = details.ForAddress(handler.Ip)!;
        var intel = current.Intel;
        Assert(current is { Asn: "AS13335", Org: "Example ISP" } && intel is
            { Provider: "Example ISP", Organisation: "Example Owner", OperatorName: "Example VPN",
              NetworkRange: "1.1.1.0/24", Hostname: "edge-1.example.net", AddressDevices: 0, SubnetDevices: 71 },
            "network owner, service operator and provider remain distinct, with zero devices preserved");
        Assert(intel is { RawGeoCountryCode: "US", Country: "United States", Region: "California",
            RegionCode: "CA", City: "San Jose", Continent: "North America", TimeZone: "America/Los_Angeles",
            PostalCode: "95113", CurrencyCode: "USD", Latitude: 37.33, Longitude: -121.89 },
            "location details come from the matching profile, independent of the fallback country");
        Assert(intel is { RiskScore: 65, Confidence: 90, Anonymous: false, AbuseCount: 3, Proxy: true,
                TimesSeen: 17, Delisted: false }
            && intel.DelistTime == new DateTimeOffset(2026, 2, 18, 0, 0, 0, TimeSpan.Zero)
            && intel.FirstSeen == new DateTimeOffset(2026, 1, 20, 9, 0, 0, TimeSpan.Zero)
            && intel.LastSeen == new DateTimeOffset(2026, 2, 14, 9, 0, 0, TimeSpan.Zero)
            && intel.LastUpdated == new DateTimeOffset(2026, 2, 15, 0, 0, 0, TimeSpan.Zero)
            && !intel.ToString().Contains("secret"), "detection timestamps and provider update time are distinct");
        await RemoteChecks.Inspect("13", client, details, default);
        await RemoteChecks.Inspect("22", client, details, default);
        Assert(handler.Queries == 1 && details.LastIntel == intel, "extra fields reuse the existing lookup");

        handler.Ip = "2606:4700:4700::1111";
        handler.Profile = """
            {"network":{"range":"2606:4700:4700::/48","organisation":"Example Owner"},
             "location":{"isocode":"gb","country":"United Kingdom","region":"England","city":"London",
                         "continent":"Europe","latitude":0,"longitude":0,"postal_code":"SW1A 1AA"},
             "risk":0,"attack_history":null}
            """;
        await details.ResolveLocation(IPAddress.Parse(handler.Ip), "JP", client, default);
        Assert(details.LastOrg == "Example Owner" && details.LastIntel is
            { RawGeoCountryCode: "GB", Country: "United Kingdom", Region: "England", City: "London",
              Continent: "Europe", PostalCode: "SW1A 1AA", NetworkRange: "2606:4700:4700::/48",
              Latitude: 0, Longitude: 0, RiskScore: 0, Anonymous: null, Confidence: null, Hostname: "",
              Provider: "", FirstSeen: null, LastUpdated: null, AddressDevices: null },
            "OpenAPI aliases, IPv6 ranges and zeros survive, no previous exit data is carried over");

        handler.Ip = "9.9.9.9";
        handler.Profile = """
            {"network":{"asn":"AS42","provider":"Valid ISP","organisation":"x@y.example",
                        "range":"8.8.8.0/24","hostname":"https://secret.example"},
             "location":{"country_code":"US","city_name":"\uD800","continent_name":"Asia\nbad",
                         "timezone":"../../secret","region_code":"XX:9","postal_code":"<123>",
                         "currency":{"code":"US2"},"latitude":91,"longitude":1e500},
             "operator":{"name":"bad\u202e.example"},
             "device_estimate":{"address":-1,"subnet":"4"},
             "detections":{"anonymous":"false","proxy":false,"risk":70,"confidence":101,
                           "first_seen":"2026-01-01","last_seen":"not a timestamp"},
             "detection_history":{"delisted":"false","delist_datetime":"not a date"},
             "attack_history":{"login_attempt":7},"last_updated":"2026-02-15T00:00:00"}
            """;
        await details.ResolveLocation(IPAddress.Parse(handler.Ip), "GB", client, default);
        Assert(details.LastAsn == "AS42" && details.LastIntel is
            { RawGeoCountryCode: "US", Provider: "Valid ISP", Organisation: "", OperatorName: "",
              Hostname: "", NetworkRange: "", City: "", Continent: "", TimeZone: "", RegionCode: "",
              CurrencyCode: "", PostalCode: "", Latitude: null, Longitude: null,
              AddressDevices: null, SubnetDevices: null, Proxy: false, Anonymous: null, Confidence: null,
              RiskScore: 70, AbuseCount: 7, FirstSeen: null, LastSeen: null, LastUpdated: null,
              TimesSeen: null, Delisted: null, DelistTime: null },
            "malformed optional fields and out-of-range subnet cannot hide valid reputation or ISP data");
    }

    private static async Task TestExitProfileCache()
    {
        using var handler = new Fixture();
        using var client = new HttpClient(handler);
        var now = DateTimeOffset.UtcNow;
        var details = new RemoteChecks.ExitDetails(() => now);
        var a = IPAddress.Parse(handler.Ip);
        var b = IPAddress.Parse("8.8.8.8");
        Task<Finding> Inspect(string id) => RemoteChecks.Inspect(id, client, details, default);

        await details.ResolveLocation(a, "AU", client, default);
        Assert(handler.Queries == 1 && details.LastAsn == "AS13335" && details.LastIntel.AbuseCount == 3,
            "first exit lookup automatically retrieves network and reputation data");
        var first = await Inspect("13");
        Assert(handler.Queries == 1 && first.Source.Contains("缓存"),
            "manual check reuses the automatic lookup for the same IP");
        var originalLocation = details.LastLocation;
        now = now.AddMinutes(4);
        var hits = await Task.WhenAll(Inspect("22"), Inspect("13"), Inspect("22"));
        Assert(handler.Queries == 1 && first.CheckedAt.HasValue && hits.All(f =>
            f.Source.Contains("缓存") && f.Stamp().CheckedAt == first.CheckedAt && f.Stamp().ExpiresAt == first.ExpiresAt),
            "same and alternate cached checks keep the original timestamps and provenance");
        handler.Ip = b.ToString();
        handler.Profile = """
            {"network":{"asn":"AS15169","provider":"Example ISP"},"location":{"country_code":"US"},
             "detections":{"scraper":true,"proxy":true,"risk":100},"attack_history":null}
            """;
        var other = await Inspect("22");
        Assert(other.Level == "信息" && other.Detail.Contains("IP 风险分 100/100") &&
            other.Detail.Contains("滥用记录 0 次") && other.Detail.Contains("爬虫标签 是") &&
            other.Detail.Contains("代理 是") && other.Detail.Contains("无法证明本机"),
            "manual reputation must separate score, IP labels, and abuse history");
        Assert(handler.Queries == 2 && other.Detail.Contains(handler.Ip) && details.LastAsn == "AS13335"
            && details.LastOrg == "" && details.LastLocation == originalLocation && details.LastIntel.AbuseCount == 3
            && details.LastIntel.RiskScore is null, "a different manual exit cannot overwrite the dashboard");
        await details.ResolveLocation(b, "US", client, default);
        Assert(handler.Queries == 2 && details.LastAsn == "AS15169" && details.LastIntel.RiskScore == 100,
            "dashboard may reuse the matching manual result without a new request");
        Assert(details.ForAddress(a.ToString()) is null && details.ForAddress(b.ToString()) is
            { Asn: "AS15169", Intel.RiskScore: 100, CheckedAt: { } at } && at == now,
            "node details snapshot must match the verified IP and the provider observation time");
        await details.ResolveLocation(a, "AU", client, default);
        Assert(handler.Queries == 2 && details.LastAsn == "AS13335" && details.LastOrg == ""
            && details.LastIntel.RiskScore is null, "returning to a prior IP restores only its own metadata");
        now = now.AddMinutes(2);
        handler.Ip = a.ToString();
        await details.ResolveLocation(a, "AU", client, default);
        Assert(handler.Queries == 2, "the periodic check never refreshes successful profiles solely due to age");
        var refreshed = await Inspect("13");
        Assert(handler.Queries == 3 && refreshed.CheckedAt == now.LocalDateTime && !refreshed.Source.Contains("缓存"),
            "an explicit check may refresh expired data");

        var freshTunnel = new RemoteChecks.ExitDetails(() => now);
        await freshTunnel.ResolveLocation(a, "AU", client, default);
        var rep = await RemoteChecks.Inspect("22", client, freshTunnel, default);
        Assert(handler.Queries == 4 && rep.Source.Contains("缓存"),
            "separate tunnel has an independent cache shared by automatic and manual requests");

        handler.Ip = b.ToString();
        handler.NetworkCode = 503;
        await freshTunnel.ResolveLocation(b, "GB", client, default);
        await freshTunnel.ResolveLocation(b, "GB", client, default);
        var unavailable = await RemoteChecks.Inspect("13", client, freshTunnel, default);
        Assert(handler.Queries == 5 && unavailable.Level == "未知" && freshTunnel.LastAsn == ""
            && freshTunnel.LastOrg == "" && !freshTunnel.LastIntel.HasProfile
            && freshTunnel.LastLocation == LocationFormatter.CountryName("GB"),
            "failure clears other-IP data and prevents immediate background and manual retries");
        now = now.AddMinutes(5);
        handler.NetworkCode = 429;
        handler.RetryAfterSeconds = 600;
        await freshTunnel.ResolveLocation(b, "GB", client, default);
        now = now.AddMinutes(6);
        handler.NetworkCode = 200;
        var c = IPAddress.Parse("1.1.1.2");
        handler.Ip = c.ToString();
        await freshTunnel.ResolveLocation(c, "FR", client, default);
        var limited = await RemoteChecks.Inspect("22", client, freshTunnel, default);
        Assert(handler.Queries == 6 && limited.Level == "未知" && !freshTunnel.LastIntel.HasProfile,
            "Retry-After is honored across exit changes and diagnostic types");
        now = now.AddMinutes(4);
        await freshTunnel.ResolveLocation(c, "FR", client, default);
        Assert(handler.Queries == 7 && freshTunnel.LastIntel.RiskScore == 100, "service recovers after cooldown");

        var incomplete = new RemoteChecks.ExitDetails(() => now);
        handler.Profile = """{"detections":{},"attack_history":null}""";
        await incomplete.ResolveLocation(c, "FR", client, default);
        now = now.AddMinutes(4);
        await incomplete.ResolveLocation(c, "FR", client, default);
        var unknown = await RemoteChecks.Inspect("22", client, incomplete, default);
        Assert(handler.Queries == 8 && unknown.Level == "未知" && unknown.Detail.Contains("第三方滥用记录 未知"),
            "an empty response does not imply zero reports or trigger repeated calls");
        now = now.AddMinutes(1);
        handler.Profile = """{"detections":{"risk":100},"attack_history":null}""";
        await incomplete.ResolveLocation(c, "FR", client, default);
        Assert(handler.Queries == 9 && incomplete.LastIntel is { RiskScore: 100, AbuseCount: 0 },
            "empty responses must not suppress valid reputation data for the lifetime of the tunnel");
    }

    // These tests must never open a socket, even if a URL changes.
    private sealed class Fixture : HttpMessageHandler
    {
        public string Ip = "1.1.1.1", Trace = "h=claude.ai\nip=1.1.1.1\n";
        public int Code = 200, Queries, NetworkCode = 200, RetryAfterSeconds;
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
                    if (NetworkCode != 200)
                    {
                        var failure = new HttpResponseMessage((HttpStatusCode)NetworkCode);
                        if (RetryAfterSeconds > 0)
                            failure.Headers.RetryAfter = new(TimeSpan.FromSeconds(RetryAfterSeconds));
                        return Task.FromResult(failure);
                    }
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
