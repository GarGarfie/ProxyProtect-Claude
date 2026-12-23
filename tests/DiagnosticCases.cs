using System.Text.Json;
using Microsoft.Data.Sqlite;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class DiagnosticCases
{
    private static void Expect(bool value, string reason)
    {
        if (!value) throw new InvalidOperationException(reason);
    }

    internal static async Task Run()
    {
        CoverageCases.Run();
        await DiagnosticPipeCases.Run();
        var all = CheckCatalog.Select("deep");
        Expect(all.Length == 25 && all.Distinct().Count() == 25 && CheckCatalog.Select("local").All(id => !CheckCatalog.Remote(id)),
            "catalog classification");
        Expect(CheckCatalog.Remote("25") && CheckCatalog.Select("tunnel").Contains("25") &&
            !CheckCatalog.Remote("26") && CheckCatalog.Select("local").Contains("26") &&
            CheckCatalog.Remote("27") && CheckCatalog.Select("tunnel").Contains("27") && CheckCatalog.Select("deep").Contains("27"),
            "check 25/26/27 catalog classification");
        Expect(CheckCatalog.Notice("local") == "" && CheckCatalog.Notice("deep").Contains("proxycheck.io") &&
            CheckCatalog.Notice("tunnel").Contains("claude.ai") && CheckCatalog.Notice("tunnel").Contains("stun.cloudflare.com") &&
            CheckCatalog.Notice("tunnel").Contains("api6.ipify.org") && CheckCatalog.Notice("tunnel").Contains("直连") &&
            CheckCatalog.Notice("deep").Contains("status.claude.com") && CheckCatalog.Notice("deep").Contains("claude.ai"), "consent scope");
        foreach (var id in all)
        {
            var notice = CheckCatalog.Notice(id);
            Expect((notice.Length > 0) == (id is "12" or "16" or "17" or "18"), $"wrong consent prompt for {id}");
            Expect(CheckCatalog.DirectProbe(id) == (id is "25" or "27"), $"direct probe disclosure for {id}");
        }
        Expect(CheckCatalog.Notice("18").Contains("status.claude.com") && CheckCatalog.Notice("12").Contains("claude.ai"),
            "official service confirmation missing");
        Expect(LocalChecks.TimezoneCheck("JP", TimeSpan.FromHours(9)).Level == "通过", "timezone match JP +9");
        Expect(LocalChecks.TimezoneCheck("US", TimeSpan.FromHours(8)).Level == "提醒", "timezone mismatch US +8");
        Expect(LocalChecks.TimezoneCheck("", TimeSpan.FromHours(8)).Level == "信息", "timezone unknown country");
        var v6DirectLeak = RemoteChecks.ClassifyIpv6DirectProbe([System.Net.IPAddress.Parse("2606:4700::1")], System.Net.IPAddress.Parse("2606:4700::1"));
        Expect(v6DirectLeak.Id == "27" && v6DirectLeak.Level == "提醒" && v6DirectLeak.Detail.Contains("2606:4700::1"),
            "Check 27 direct IPv6 egress must warn");
        var v6Blocked = RemoteChecks.ClassifyIpv6DirectProbe([System.Net.IPAddress.Parse("2606:4700::1")], null);
        Expect(v6Blocked.Id == "27" && v6Blocked.Level == "通过", "Check 27 blocked local global IPv6 should pass");
        var v6None = RemoteChecks.ClassifyIpv6DirectProbe([], null);
        Expect(v6None.Id == "27" && v6None.Level == "通过", "Check 27 no IPv6 should pass");
        Expect(RemoteChecks.GetPublicLocalIpv6Addresses().All(ip =>
            ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && GuardProtocol.PublicIp(ip)),
            "GetPublicLocalIpv6Addresses returned non-public IPv6");
        foreach (var id in all.Where(CheckCatalog.Remote))
        {
            try { await DiagnosticPipe.Query(id, false); throw new InvalidOperationException("CLI allowed outbound request"); }
            catch (ArgumentException) { }
        }
        var matching = LocalChecks.Conflicts(new(),8080,"<local>","localhost",_ => "http://127.0.0.1:8080",true,"127.0.0.1:8080","");
        var different = LocalChecks.Conflicts(new(),8080,"*.claude.ai","*.anthropic.com",_ => "http://private:password@example.com",true,"127.0.0.1:8080","");
        Expect(matching.Level == "通过" && different.Level == "提醒" && !different.Detail.Contains("private")
            && different.Detail.Contains("NO_PROXY"), "proxy conflict leaked user data");
        var explicitLocal = LocalChecks.Conflicts(new Settings { Client = "LocalProxy", ProxyEndpoint = "127.0.0.1:7890" },
            7890, "<local>", "localhost", _ => null, false, "", "");
        Expect(explicitLocal.Level == "通过", "explicit LocalProxy falsely failed with system proxy off");
        var explicitLocalBypass = LocalChecks.Conflicts(new Settings { Client = "LocalProxy", ProxyEndpoint = "127.0.0.1:7890" },
            7890, "*.claude.ai", "", _ => null, false, "", "");
        Expect(explicitLocalBypass.Level == "提醒" && explicitLocalBypass.Detail.Contains("聊天域名"),
            "explicit LocalProxy missed ProxyOverride bypass");
        var autoLocalOff = LocalChecks.Conflicts(new Settings { Client = "LocalProxy", ProxyEndpoint = "" },
            7890, "<local>", "", _ => null, false, "", "");
        Expect(autoLocalOff.Level == "提醒", "auto LocalProxy did not require system proxy");
        var vpnClean = LocalChecks.Conflicts(new Settings { Client = "VpnInterface" },
            null, "<local>", "localhost", _ => null, false, "", "");
        Expect(vpnClean.Level == "通过", "VpnInterface falsely failed with system proxy off");
        var vpnBypass = LocalChecks.Conflicts(new Settings { Client = "VpnInterface" },
            null, "", "claude.ai", _ => null, false, "", "");
        Expect(vpnBypass.Level == "提醒" && vpnBypass.Detail.Contains("NO_PROXY"),
            "VpnInterface missed NO_PROXY bypass");
        foreach (var ecoDomain in new[] { "sentry.io", "stripe.com", "challenges.cloudflare.com", "withpersona.com", "intercom.io", "statsig.anthropic.com" })
        {
            var ecoProxy = LocalChecks.Conflicts(new Settings { Client = "VpnInterface" },
                null, $"*.{ecoDomain}", "", _ => null, false, "", "");
            var ecoNoProxy = LocalChecks.Conflicts(new Settings { Client = "VpnInterface" },
                null, "", ecoDomain, _ => null, false, "", "");
            Expect(ecoProxy.Level == "提醒" && ecoNoProxy.Level == "提醒",
                $"Check 09 missed ecosystem domain bypass: {ecoDomain}");
        }
        var envPolluted = LocalChecks.Conflicts(new Settings { Client = "VpnInterface" },
            null, "<local>", "localhost", _ => null, false, "", "",
            envPollution: new EnvPollutionReport(true, ["环境变量 中存在 ANTHROPIC_API_KEY。"], "检测到污染"));
        Expect(envPolluted.Level == "提醒" && envPolluted.Detail.Contains("ANTHROPIC_API_KEY"),
            "Check 09 did not surface env pollution warning");
        var loopRoute = LocalChecks.Routes(new Settings { Client = "LocalProxy", ProxyEndpoint = "127.0.0.1:7890" },
            new ProxySnapshot
            {
                Mode = "指定端口", Node = "HTTP · 127.0.0.1:7890", Port = 7890, ApiPort = 0, Revision = "rev",
                UpstreamMode = "loopback", UpstreamProtocol = "tcp",
                Outbound = new System.Text.Json.Nodes.JsonObject { ["type"] = "http", ["server"] = "127.0.0.1", ["server_port"] = 7890 }
            },
            new ChannelView(0, 0, null, 0, null));
        Expect(loopRoute.Level == "通过" && loopRoute.Detail.Contains("127.0.0.1:7890") && loopRoute.Detail.Contains("WFP"),
            "LocalProxy route check failed");
        var vpnMissingRoute = LocalChecks.Routes(new Settings { Client = "VpnInterface" }, null, new ChannelView(0, 0, null, 0, null));
        Expect(vpnMissingRoute.Level == "未知", "VpnInterface route check without LUID should be 未知");
        var vpnSnapA = new ProxySnapshot
        {
            Mode = "VPN 网卡", Node = "VPN 网卡 · WireGuard", Port = 0, ApiPort = 0, Revision = "revA",
            UpstreamMode = "interface", UpstreamProtocol = "tcp", InterfaceLuid = 0x1001UL, AdapterName = "WireGuard",
            WorkerLocalIps = ["10.8.0.2"],
            Outbound = new System.Text.Json.Nodes.JsonObject { ["type"] = "direct", ["bind_interface"] = "WireGuard" }
        };
        var vpnSnapB = new ProxySnapshot
        {
            Mode = "VPN 网卡", Node = "VPN 网卡 · Tailscale", Port = 0, ApiPort = 0, Revision = "revB",
            UpstreamMode = "interface", UpstreamProtocol = "tcp", InterfaceLuid = 0x1002UL, AdapterName = "Tailscale",
            WorkerLocalIps = ["100.64.0.2"],
            Outbound = new System.Text.Json.Nodes.JsonObject { ["type"] = "direct", ["bind_interface"] = "Tailscale" }
        };
        string nodeA = EnvironmentStamp.Node(vpnSnapA), nodeB = EnvironmentStamp.Node(vpnSnapB);
        Expect(nodeA.Length == 64 && nodeA != nodeB, "EnvironmentStamp.Node failed for VpnInterface");
        var stamp = new EnvironmentStamp("one","server","a","mode");
        Expect(stamp.Changes(stamp) == "" && stamp.Changes(stamp with { Adapters = "b" }).Contains("网卡"),"network baseline");
        TestEnvironmentChanges(vpnSnapA, vpnSnapB);
        TestConnectionEvidence();
        var tracker = new ExitTracker();
        var state = new Dashboard(GuardState.Protected,"ok","Rule","secret label","1.1.1.1","US",DateTime.Now,true,true,true,true)
            { NodeKey = "alpha" };
        List<string> notes = [];
        void Log(string code,string text) => notes.Add(code+" "+text);
        Expect(tracker.Observe(state,Log).Alert == "" && tracker.Observe(state,Log).Alert == "" && notes.Count == 1,"duplicate IP");
        var drifted = tracker.Observe(state with { Ip = "1.1.1.2" },Log);
        Expect(drifted.Alert != "","missed same node drift");
        Expect(tracker.Observe(state with { Ip = "", Country = "" },Log).Alert == drifted.Alert && notes.Count == 2,
            "transient empty IP erased exit-drift alert");
        Expect(tracker.Observe(state with { Ip = "127.0.0.1", Country = "" },Log).Alert == drifted.Alert && notes.Count == 2,
            "transient non-public IP erased exit-drift alert");
        Expect(tracker.Observe(state with { NodeKey = "beta" },Log).Alert == "" && notes.Count == 4 &&
            notes[0].Contains("1.1.1.1") && notes[1].Contains("1.1.1.2") && notes.All(line => !line.Contains("secret")),
            "full addresses without node secrets");
        Expect(tracker.Observe(state with { NodeKey = "gamma", Ip = "", Country = "" },Log).Alert == "",
            "new node with empty IP kept stale alert");

        var temp = Directory.CreateTempSubdirectory("route-diagnostic-");
        try
        {
            var store = new Storage(temp.FullName);
            string marker = "PRIVATE_fixture_secret";
            var options = new Settings { Group=marker, ConfigPath=Path.Combine(temp.FullName,marker+".json"), RetentionDays=30 };
            store.Save(options,true);
            store.Append(GuardState.Manual,marker);
            store.Remember(stamp);
            Expect(store.Recall() == stamp,"baseline missing");
            using (var db = new SqliteConnection($"Data Source={Path.Combine(temp.FullName,"activity.db")};Pooling=False"))
            {
                db.Open();
                using var sql = db.CreateCommand();
                sql.CommandText = "UPDATE history SET ticks=$old; UPDATE baseline SET ticks=$old";
                sql.Parameters.AddWithValue("$old",DateTime.UtcNow.AddDays(-2).Ticks);
                sql.ExecuteNonQuery();
            }
            Expect(store.Read().Count == 1,"early purge");
            using (var db = new SqliteConnection($"Data Source={Path.Combine(temp.FullName,"activity.db")};Pooling=False"))
            {
                db.Open();
                using var sql = db.CreateCommand();
                sql.CommandText = "UPDATE history SET ticks=$old; UPDATE baseline SET ticks=$old";
                sql.Parameters.AddWithValue("$old",DateTime.UtcNow.AddDays(-400).Ticks);
                sql.ExecuteNonQuery();
            }
            store.Save(options with { RetentionDays = 0 },true);
            Expect(store.Read().Count == 1 && store.Recall() == stamp,"never retention purged 400-day records");
            var roStore = new Storage(temp.FullName, readOnly: true);
            Expect(roStore.Read().Count == 1 && roStore.Recall() == stamp,"read-only never retention hid 400-day records");
            store.Save(options with { RetentionDays = 1 },true);
            Expect(store.Read().Count == 0 && store.Recall() == null,"retention not applied");
            store.Append(GuardState.Blocked,marker);
            var history = new ExitTracker();
            history.Observe(state,store.Append);
            history.Observe(state with { Ip = "2606:4700:4700::1111" },store.Append);
            store.Append("出口记录","出口 1.1.*.*  US");
            var recentCountries = store.RecentExitCountries(7);
            Expect(recentCountries.Count == 3 && recentCountries.All(r => r.Country == "US"),
                "RecentExitCountries parsing failed");
            string csvPath = Path.Combine(temp.FullName,"history.csv");
            store.Export(csvPath);
            string csv = File.ReadAllText(csvPath);
            Expect(csv.Contains("1.1.1.1") && csv.Contains("2606:4700:4700::1111") &&
                csv.Contains("1.1.*.*") && !csv.Contains("secret label"), "CSV exit history and legacy rows");
            using var controller = new DesktopController(store);
            string summary = await controller.DiagnoseAsync("deep");
            var results = controller.Findings;
            Expect(results.Count == all.Length && results.All(r => r.CheckedAt.HasValue && r.ExpiresAt > r.CheckedAt),summary);
            Expect(results.Where(r => CheckCatalog.Remote(r.Id)).All(r => r.Level=="未知" && r.Detail.Contains("跳过")), "attempted network without tunnel");
            Expect(results.Single(r => r.Id == "01").Level == "通过","fault scenarios");
            Expect(results.Single(r => r.Id == "25") is { Level: "未知" } r25 && r25.Detail.Contains("跳过"), "check 25 attempted network without tunnel");
            Expect(results.Single(r => r.Id == "26").Level is "通过" or "信息" or "提醒" or "异常", "check 26 missing or unexpected level");
            Expect(results.Single(r => r.Id == "27") is { Level: "未知" } r27 && r27.Detail.Contains("跳过"), "check 27 attempted network without tunnel");
            var path = results.Single(r => r.Id == "31");
            Expect(path.Level != "通过" && path.Detail.Contains("无应用级代理通信") && path.Detail.Contains("通道失效阻断"),
                "check 31 missing from local diagnostics");
            string report = controller.Report();
            using var json = JsonDocument.Parse(report);
            var exits = json.RootElement.GetProperty("Recent").EnumerateArray()
                .Select(r => r.GetProperty("ExitIp").GetString()).ToArray();
            Expect(exits.Contains("1.1.1.1") && exits.Contains("2606:4700:4700::1111") && exits[0] == null &&
                !report.Contains("secret label"), "JSON must preserve new IPs without reconstructing old ones");
            string cli = controller.Report("local",summary);
            Expect(cli.Contains("2606:4700:4700::1111") && !cli.Contains(marker), "CLI report exit history");
            Expect(json.RootElement.GetProperty("Checks").GetArrayLength()==all.Length && !report.Contains(marker)
                && !report.Contains(temp.Name) && store.Load().Manual, "report or manual state");
            controller.InvalidateResults();
            Expect(controller.Findings.All(r => r.Stale),"data not invalidated");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale)==1,"single item refreshed other results");
            bool nextNotify = !controller.Settings.Notifications;
            Expect(await controller.SaveAsync(controller.Settings with { Notifications = nextNotify }) == "设置已保存。" &&
                controller.Findings.Count(r => !r.Stale) == 1 && store.Load().Settings.Notifications == nextNotify,
                "notifications change invalidated diagnostic results");
            Expect(await controller.SaveAsync(controller.Settings with { RetentionDays = 7 }) == "设置已保存。" &&
                controller.Findings.Count(r => !r.Stale) == 1 && store.Load().Settings.RetentionDays == 7,
                "retention change invalidated diagnostic results");
            Expect(await controller.SaveAsync(controller.Settings with { RetentionDays = 0 }) == "设置已保存。" &&
                controller.Findings.Count(r => !r.Stale) == 1 && store.Load().Settings.RetentionDays == 0,
                "never retention not saved or invalidated diagnostic results");
            Expect(await controller.SaveAsync(controller.Settings with { BlockOnExit = false }) == "设置已保存。" &&
                controller.Findings.Count(r => !r.Stale) == 1 && !store.Load().Settings.BlockOnExit,
                "BlockOnExit=false not saved or invalidated diagnostic results");
            Expect(await controller.SaveAsync(controller.Settings with { BlockOnExit = true }) == "设置已保存。" &&
                controller.Findings.Count(r => !r.Stale) == 1 && store.Load().Settings.BlockOnExit,
                "BlockOnExit=true not saved or invalidated diagnostic results");
            foreach (int badRetention in new[] { -1, 99 })
            {
                await controller.SaveAsync(controller.Settings with { RetentionDays = badRetention });
                Expect(controller.Settings.RetentionDays == 0 && store.Load().Settings.RetentionDays == 0,
                    $"invalid RetentionDays {badRetention} saved");
            }
            await controller.SaveAsync(controller.Settings with { Client = "Mihomo", ConfigPath = "" });
            Expect(controller.Findings.All(r => r.Stale),"client change did not invalidate results");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1,"refresh before tun change");
            await controller.SaveAsync(controller.Settings with { Tun = !controller.Settings.Tun });
            Expect(controller.Findings.All(r => r.Stale),"tun change did not invalidate results");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1,"refresh before group change");
            await controller.SaveAsync(controller.Settings with { Group = "Proxy" });
            Expect(controller.Findings.All(r => r.Stale),"group change did not invalidate results");
            foreach (int badPort in new[] { -1, 80, 29999, 46001, 70000 })
            {
                await controller.SaveAsync(controller.Settings with { FixedPort = badPort });
                Expect(controller.Settings.FixedPort == 0 && store.Load().Settings.FixedPort == 0,
                    $"invalid FixedPort {badPort} saved");
            }
            foreach (string badPath in new[] { @"C:\Windows\notepad.exe", "https://example.com/claude.exe", @"\\server\share\claude.exe" })
            {
                await controller.SaveAsync(controller.Settings with { ClaudeCodePaths = badPath });
                Expect(controller.Settings.ClaudeCodePaths == "" && store.Load().Settings.ClaudeCodePaths == "",
                    "invalid ClaudeCodePaths saved: " + badPath);
            }
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1,"refresh before claude code settings");
            string validExtra = Path.Combine(Path.GetPathRoot(temp.FullName)!, "Tools", "claude.exe");
            await controller.SaveAsync(controller.Settings with
            {
                FixedPort = 34567,
                ProtectClaudeCode = false,
                ClaudeCodePaths = validExtra
            });
            var savedCode = store.Load().Settings;
            Expect(controller.Findings.All(r => r.Stale) &&
                savedCode.FixedPort == 34567 && !savedCode.ProtectClaudeCode && savedCode.ClaudeCodePaths == validExtra,
                "valid Claude Code settings not saved or did not invalidate results");
            Expect(controller.ProxyEnvSnippet().Contains("http://127.0.0.1:34567") &&
                controller.ProxyEnvSnippet().Contains("HTTPS_PROXY"),
                "ProxyEnvSnippet missing fixed port");
            using (var envDoc = JsonDocument.Parse(controller.ClaudeSettingsEnvSnippet()))
            {
                var env = envDoc.RootElement.GetProperty("env");
                Expect(env.GetProperty("HTTP_PROXY").GetString() == "http://127.0.0.1:34567" &&
                    env.GetProperty("HTTPS_PROXY").GetString() == "http://127.0.0.1:34567" &&
                    env.GetProperty("NO_PROXY").GetString() == "localhost,127.0.0.1,::1",
                    "ClaudeSettingsEnvSnippet JSON invalid");
            }
            await controller.SaveAsync(controller.Settings with { FixedPort = 0, ProtectClaudeCode = true, ClaudeCodePaths = "" });
            Expect(controller.ProxyEnvSnippet() == "" && controller.ClaudeSettingsEnvSnippet() == "",
                "ProxyEnvSnippet or ClaudeSettingsEnvSnippet non-empty when offline without fixed port");
            await controller.SaveAsync(controller.Settings with { Client = "SingBox", ConfigPath = "" });
            Expect(controller.Settings.Client == "SingBox" && store.Load().Settings.Client == "SingBox",
                "SingBox client not saved");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1, "refresh before LocalProxy change");
            await controller.SaveAsync(controller.Settings with
            {
                Client = "LocalProxy", ProxyEndpoint = "127.0.0.1:7890", ProxyProtocol = "http"
            });
            Expect(controller.Findings.All(r => r.Stale) &&
                controller.Settings.Client == "LocalProxy" && controller.Settings.ProxyEndpoint == "127.0.0.1:7890",
                "LocalProxy settings not saved or did not invalidate results");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1, "refresh before ProxyProtocol change");
            await controller.SaveAsync(controller.Settings with { ProxyProtocol = "socks", ProxyEndpoint = "socks5://localhost:1080" });
            Expect(controller.Findings.All(r => r.Stale) && controller.Settings.ProxyProtocol == "socks",
                "ProxyProtocol change did not save or invalidate results");
            await controller.SaveAsync(controller.Settings with { ProxyEndpoint = "192.168.1.1:7890" });
            Expect(controller.Settings.ProxyEndpoint == "socks5://localhost:1080", "non-loopback ProxyEndpoint saved");
            await controller.SaveAsync(controller.Settings with { ProxyEndpoint = "http://user:pass@127.0.0.1:7890" });
            Expect(controller.Settings.ProxyEndpoint == "socks5://localhost:1080", "credentialed ProxyEndpoint saved");
            await controller.SaveAsync(controller.Settings with { ProxyProtocol = "ftp" });
            Expect(controller.Settings.ProxyProtocol == "socks", "invalid ProxyProtocol saved");
            await controller.SaveAsync(controller.Settings with { Client = "VpnInterface", VpnAdapter = "WireGuard" });
            Expect(controller.Settings.Client == "VpnInterface" && controller.Settings.VpnAdapter == "WireGuard",
                "VpnInterface settings not saved");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1, "refresh before VpnAdapter change");
            await controller.SaveAsync(controller.Settings with { VpnAdapter = "Tailscale" });
            Expect(controller.Findings.All(r => r.Stale) && controller.Settings.VpnAdapter == "Tailscale",
                "VpnAdapter change did not invalidate results");
            await controller.SaveAsync(controller.Settings with { VpnAdapter = "bad\nname" });
            Expect(controller.Settings.VpnAdapter == "Tailscale", "control char VpnAdapter saved");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1, "refresh before exit policy settings");
            await controller.SaveAsync(controller.Settings with
            {
                BootGuard = true,
                AutoBlockUnsafeExit = true,
                AllowedCountries = "US, JP",
                LockedExitIp = "203.0.113.0/24"
            });
            var savedPolicy = store.Load().Settings;
            Expect(controller.Findings.All(r => r.Stale) && savedPolicy.BootGuard &&
                savedPolicy.AutoBlockUnsafeExit && savedPolicy.AllowedCountries == "US, JP" &&
                savedPolicy.LockedExitIp == "203.0.113.0/24",
                "BootGuard / ExitPolicy settings not saved or did not invalidate results");
            await controller.SaveAsync(controller.Settings with { AllowedCountries = "USA, 123" });
            Expect(controller.Settings.AllowedCountries == "US, JP", "invalid AllowedCountries saved");
            await controller.SaveAsync(controller.Settings with { LockedExitIp = "203.0.113.1/33" });
            Expect(controller.Settings.LockedExitIp == "203.0.113.0/24", "invalid LockedExitIp saved");
            await controller.DiagnoseAsync("24");
            Expect(controller.Findings.Count(r => !r.Stale) == 1, "refresh before SyncDesktopProxyPolicy change");
            await controller.SaveAsync(controller.Settings with { SyncDesktopProxyPolicy = true });
            Expect(controller.Findings.All(r => r.Stale) && controller.Settings.SyncDesktopProxyPolicy &&
                store.Load().Settings.SyncDesktopProxyPolicy,
                "SyncDesktopProxyPolicy did not save or invalidate results");
            await controller.SaveAsync(controller.Settings with { SyncDesktopProxyPolicy = false });
            await controller.SaveAsync(controller.Settings with { QueryIp = false });
            Expect(controller.Settings.QueryIp && store.Load().Settings.QueryIp,
                "SaveAsync must normalize QueryIp=true");
            var ideNoPort = controller.ToggleClaudeIdeEnv(true);
            Expect(!ideNoPort.Ok && ideNoPort.Message.Contains("固定专用代理端口"),
                "ToggleClaudeIdeEnv(true) without fixed port must return clear Chinese hint");
            Expect(controller.EcosystemRulesSnippet("clash").Contains("DOMAIN-SUFFIX,claude.ai,PROXY"),
                "DesktopController.EcosystemRulesSnippet failed");
            var recentIps = store.RecentExitIps(30);
            Expect(recentIps.Count == 2 && recentIps.Any(x => x.Ip == "1.1.1.1") && recentIps.Any(x => x.Ip == "2606:4700:4700::1111"),
                "Storage.RecentExitIps parsing failed");
            controller.ClearHistory();
            Expect(controller.Logs.Count == 0 && controller.Findings.All(r => r.CheckedAt == null)
                && store.Recall() == null && store.Load().Manual,"clear touched settings or left history");
        }
        finally
        {
            foreach (var entry in temp.EnumerateFiles()) entry.Delete();
            temp.Delete();
        }

        await TestExitPolicyPreEnableAndLatchAsync();
        await TestCheck17ChallengeAndMitmAsync();
        TestProtectedBrowserPipeDetachment();
    }

    private static void TestConnectionEvidence()
    {
        var idle = new Dashboard(GuardState.Protected, "ready", "", "", "", "", DateTime.Now, true, true, true, true)
            {
                TunnelPort = 34122, TunnelPid = 321, ProtectedConnectionObserved = false,
                DesktopConnectionObserved = false, EventsSubscribed = true, BlockedDropsTotal = 15
            };
        var stopped = idle with { ClaudeRunning = false };
        var online = idle with { ProtectedConnectionObserved = true, DesktopConnectionObserved = true };
        var cliOnly = idle with { ClaudeCodeRunning = true, ProtectedConnectionObserved = true };
        var noSample = online with { ProtectedConnectionObserved = null, DesktopConnectionObserved = null };
        var blocked = online with { State = GuardState.Blocked, Issue = GuardIssue.OffTunnel, Reason = "off-tunnel" };
        Expect(ConnectionEvidence.Banner(stopped, null).Detail.Contains("未运行") &&
            ConnectionEvidence.Banner(idle, null) is ("保护已就绪", var detail) && detail.Contains("暂未观测") &&
            LocalChecks.ProtectionStatus(stopped).Level == "信息" && LocalChecks.ProtectionStatus(idle).Level == "信息",
            "inactive app, idle app and ready tunnel conflated");
        Expect(LocalChecks.ProtectionStatus(online).Level == "通过" && ConnectionEvidence.Observed(online) &&
            ConnectionEvidence.Observed(cliOnly with { ClaudeRunning = false }) &&
            !ConnectionEvidence.Observed(online with { ClaudeRunning = false }),
            "app presence or protected TCP evidence was ignored");
        Expect(!ConnectionEvidence.Observed(cliOnly) && LocalChecks.ProtectionStatus(cliOnly).Level == "信息" &&
            ConnectionEvidence.Banner(cliOnly, null) is ("保护已就绪", var cliDetail) &&
            cliDetail.Contains("Claude Desktop") && cliDetail.Contains("其他应用") &&
            !ConnectionEvidence.Observed(online with { DesktopConnectionObserved = null }) &&
            ConnectionEvidence.Banner(online with { DesktopConnectionObserved = null }, null).Detail.Contains("无法核实"),
            "CLI traffic or missing Desktop evidence confirmed Desktop");
        Expect(LocalChecks.ProtectionStatus(noSample).Level == "未知" &&
            LocalChecks.ProtectionStatus(blocked).Level == "异常" &&
            !ConnectionEvidence.Observed(blocked) &&
            !ConnectionEvidence.Observed(online with { TunnelOk = false }) &&
            !ConnectionEvidence.Observed(online with { RulesOk = false }) &&
            !ConnectionEvidence.Observed(online with { ProcessOk = false }), "stale observation survived missing evidence");

        var loop = System.Net.IPAddress.Loopback;
        var node = System.Net.IPAddress.Parse("192.0.2.13");
        var app = new TrafficMonitor.Connection(TrafficMonitor.Role.Claude, 5, loop, 45678, loop, idle.TunnelPort);
        var worker = new TrafficMonitor.Connection(TrafficMonitor.Role.Worker, 5, loop, 45679, node, 443);
        LiveStatusSnapshot Live(params TrafficMonitor.Connection[] rows) =>
            TrafficMonitor.EvaluateSnapshot(rows, 321, idle.TunnelPort, node, 443);
        var snapshot = Live(app, worker);
        var unsafeSnapshot = Live(app, app with { Remote = node, RemotePort = 443 });
        var cliSnapshot = Live(app with { Owner = TrafficMonitor.Role.ClaudeCode });
        static bool OffersPathCheck(Dashboard state, LiveStatusSnapshot? live = null)
        {
            ConnectionEvidence.Banner(state, live, out bool desktopIdle);
            return desktopIdle;
        }
        Expect(OffersPathCheck(idle) && OffersPathCheck(cliOnly) && OffersPathCheck(online, Live(worker)) &&
            OffersPathCheck(online, cliSnapshot) && !OffersPathCheck(stopped) && !OffersPathCheck(online) &&
            !OffersPathCheck(blocked, cliSnapshot) && !OffersPathCheck(noSample) &&
            !OffersPathCheck(idle, snapshot) && !OffersPathCheck(idle, unsafeSnapshot) &&
            !OffersPathCheck(idle, cliSnapshot with { Available = false }) &&
            !OffersPathCheck(idle, cliSnapshot with { WorkerPid = 322 }) &&
            !OffersPathCheck(idle, cliSnapshot with { LocalPort = 34123 }),
            "Desktop path check action requires current, safe evidence of no Desktop connection");
        Expect(snapshot is { ProtectedConnectionObserved: true, DesktopConnectionObserved: true } &&
            cliSnapshot is { ProtectedConnectionObserved: true, DesktopConnectionObserved: false } &&
            Live(worker) is { ProtectedConnectionObserved: false, DesktopConnectionObserved: false } &&
            Live(app with { State = 3 }) is { ProtectedConnectionObserved: false, DesktopConnectionObserved: false } &&
            unsafeSnapshot is { ProtectedConnectionObserved: null, DesktopConnectionObserved: null },
            "live TCP evidence must require a safe, established app stream");
        Expect(ConnectionEvidence.Banner(idle, snapshot).Title == "已观测到受保护连接" &&
            ConnectionEvidence.Banner(online, cliSnapshot).Title == "保护已就绪" &&
            ConnectionEvidence.Banner(cliOnly, snapshot).Title == "已观测到受保护连接" &&
            ConnectionEvidence.Banner(online, Live(worker)).Title == "保护已就绪" &&
            ConnectionEvidence.Banner(online, unsafeSnapshot).Title == "检测到异常连接" &&
            ConnectionEvidence.Banner(cliOnly, unsafeSnapshot).Title == "检测到异常连接" &&
            ConnectionEvidence.Banner(online, snapshot with { Available = false }).Detail.Contains("无法核实") &&
            ConnectionEvidence.Banner(online, snapshot with { WorkerPid = 322 }).Detail.Contains("无法核实") &&
            ConnectionEvidence.Banner(online, snapshot with { LocalPort = 34123 }).Detail.Contains("无法核实"),
            "live data did not supersede an earlier sample");

        var language = L10n.Current;
        try
        {
            foreach (var lang in new[] { AppLanguage.Zh, AppLanguage.En, AppLanguage.Ru })
            {
                L10n.SetLanguage(lang);
                var title = ConnectionEvidence.Banner(online, null).Title;
                Expect(title == L10n.T("已观测到受保护连接", "Protected connection observed", "Защищённое соединение"),
                    "missing observed-connection translation");
                Expect(ConnectionEvidence.Banner(online, cliSnapshot).Detail.Contains(
                    L10n.T("其他应用", "other apps", "другие приложения")) &&
                    ConnectionEvidence.Description(idle).Contains(CheckCatalog.Name("31")),
                    $"missing {lang} Desktop idle guidance");
                foreach (var id in new[] { "02", "05", "06", "07" })
                {
                    var result = LocalChecks.ExplainTraffic(new(id, "未知", "source", "evidence"), idle);
                    Expect(result.Level == "未知" && result.Detail.Contains("source") &&
                        result.Detail.Contains(L10n.T("重测", "retest", "повторите"), StringComparison.OrdinalIgnoreCase),
                        $"missing {lang} diagnostic guidance for {id}");
                }
            }
        }
        finally { L10n.SetLanguage(language); }
        Expect(LocalChecks.ExplainTraffic(new("02", "未知", "", ""), stopped).Detail.Contains("均未运行") &&
            LocalChecks.ExplainTraffic(new("06", "通过", "", ""), online with { RulesOk = false }).Level == "未知" &&
            LocalChecks.ExplainTraffic(new("02", "异常", "external", ""), online).Level == "异常" &&
            LocalChecks.ExplainTraffic(new("07", "提醒", "", ""), idle).Level == "提醒",
            "rule state or missing telemetry masked a diagnostic finding");
    }

    private static void TestEnvironmentChanges(ProxySnapshot a, ProxySnapshot b)
    {
        var options = new Settings { Client = "VpnInterface", ConfigPath = @"C:\private\profile.yaml", Group = "PRIVATE_fixture" };
        var before = EnvironmentStamp.Capture(EnvironmentStamp.Node(a), a.Mode, options, a.Node);
        var after = before with { Server = EnvironmentStamp.Node(b), NodeName = b.Node, CapturedAt = before.CapturedAt?.AddMinutes(1) };
        var saved = JsonSerializer.Serialize(before);
        Expect(!saved.Contains("PRIVATE_fixture") && !saved.Contains("profile.yaml") &&
            JsonSerializer.Deserialize<EnvironmentStamp>(saved) == before, "safe baseline round trip failed");

        var changed = LocalChecks.EnvironmentDiff(before, after, "").Stamp();
        Expect(changed.Id == "11" && changed.Level == "提醒" && changed.Detail.Contains("节点") &&
            changed.EnvironmentReport is { Rows: [var row] } report &&
            report.PreviousAt == before.CapturedAt && report.CurrentAt == after.CapturedAt &&
            row.Label == "节点" && row.Before == a.Node && row.After == b.Node &&
            !JsonSerializer.Serialize(changed).Contains("WireGuard"), "node diff lost timestamps, names, or privacy");
        var missing = LocalChecks.EnvironmentDiff(before, null, "missing");
        Expect(LocalChecks.EnvironmentDiff(null, after, "") is { Level: "未知", EnvironmentReport: null } &&
            missing is { Level: "未知", EnvironmentReport: null } && missing.Detail.Contains("missing") &&
            LocalChecks.EnvironmentDiff(before, before with { CapturedAt = after.CapturedAt }, "") is
                { Level: "通过", EnvironmentReport: null }, "missing or unchanged baseline produced a change report");

        var legacy = JsonSerializer.Deserialize<EnvironmentStamp>(
            """{"Version":"hash1","Server":"hash2","Adapters":"hash3","Mode":"Mihomo/Rule/TUN"}""")!;
        var migration = legacy.Compare(after);
        Expect(migration.PreviousAt == null && migration.Rows.Length == 4 && !JsonSerializer.Serialize(migration).Contains("hash") &&
            migration.Rows.Single(x => x.Label == "节点").Before == "未记录", "legacy hashes appeared in comparison");
        Expect(before.Compare(after with { NodeName = before.NodeName }).Rows.Single().After.Contains("连接参数"),
            "changed connection behind the same node name was not explained");
        var sensitive = EnvironmentStamp.Capture(before.Server, a.Mode, options, "https://user:pw@private.example/sub?token=test");
        Expect(sensitive.NodeName == null, "subscription URL was persisted as a node name");

        string direct = Path.Combine(GuardProtocol.WindowsAppsRoot, @"Claude_19.39161.1.0_x64__pzs8sxrjxfjjc\app\Claude.exe");
        string store = Path.Combine(GuardProtocol.WindowsAppsRoot, @"AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t\app\Claude.exe");
        string newer = store.Replace(".4.0_", ".10.0_");
        var single = before.WithDesktops([direct]);
        Expect(single.Version == Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(direct))), "single-package baselines must remain compatible");
        var dual = before.WithDesktops([direct, store]);
        Expect(dual == before.WithDesktops([store, direct]) &&
            !JsonSerializer.Serialize(dual).Contains("WindowsApps"), "desktop order or path leaked into display metadata");
        var upgrade = LocalChecks.EnvironmentDiff(dual, before.WithDesktops([direct, newer]), "");
        Expect(upgrade.EnvironmentReport is { Rows: [var update] } && update.Label == "Claude 版本" &&
            update.Before.Contains("Microsoft Store 19.39161.4.0") && update.After.Contains("Microsoft Store 19.39161.10.0") &&
            update.After.Contains("官网版 19.39161.1.0"), "Store-only update missing in dual-install comparison");
        var removed = dual.Compare(single).Rows.Single();
        Expect(removed.Before.Contains("Microsoft Store") && !removed.After.Contains("Microsoft Store") &&
            removed.After.Contains("19.39161.1.0"), "Store removal must retain direct version in comparison");

        var language = L10n.Current;
        try
        {
            L10n.SetLanguage(AppLanguage.En);
            Expect(before.Compare(after).Rows.Single().Label == "proxy node", "English environment report");
            L10n.SetLanguage(AppLanguage.Ru);
            Expect(before.Compare(after).Rows.Single().Label == "узел прокси", "Russian environment report");
        }
        finally { L10n.SetLanguage(language); }
    }

    private static async Task TestCheck17ChallengeAndMitmAsync()
    {
        var handler = new Check17FixtureHandler();
        using var client = new HttpClient(handler);
        var details = new RemoteChecks.ExitDetails();

        handler.Status = System.Net.HttpStatusCode.Forbidden;
        handler.AddChallengeHeader = true;
        var challengeFinding = await RemoteChecks.Inspect("17", client, details, default, () => "CN=WE1, O=Google Trust Services, C=US");
        Expect(challengeFinding.Level == "信息" && challengeFinding.Detail.Contains("非出口封禁") && challengeFinding.Detail.Contains("验证"),
            "Check 17 403 + cf-mitigated: challenge should be 信息 (non-ban)");

        handler.AddChallengeHeader = false;
        var banFinding = await RemoteChecks.Inspect("17", client, details, default, () => "CN=WE1, O=Google Trust Services, C=US");
        Expect(banFinding.Level == "提醒" && banFinding.Detail.Contains("拒绝"),
            "Check 17 bare 403 without challenge should be 提醒 (refusal)");

        handler.AddChallengeHeader = true;
        var mitmFinding = await RemoteChecks.Inspect("17", client, details, default, () => "CN=Charles Proxy CA");
        Expect(mitmFinding.Level == "异常" && mitmFinding.Detail.Contains("MITM") && mitmFinding.Detail.Contains("Charles"),
            "Check 17 suspicious TLS issuer should be 异常");
    }

    private sealed class Check17FixtureHandler : HttpMessageHandler
    {
        public System.Net.HttpStatusCode Status = System.Net.HttpStatusCode.OK;
        public bool AddChallengeHeader;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var resp = new HttpResponseMessage(Status);
            if (AddChallengeHeader) resp.Headers.Add("cf-mitigated", "challenge");
            return Task.FromResult(resp);
        }
    }

    private static void TestProtectedBrowserPipeDetachment()
    {
        string drive = Path.GetPathRoot(Path.GetTempPath())!;
        string profile = Path.Combine(drive, "Temp", "ppc-browser-profile");
        var psi = ProtectedBrowser.CreateStartInfo(Path.Combine(drive, "Edge", "msedge.exe"), profile, 34567, "https://claude.ai/");
        Expect(!psi.UseShellExecute && psi.RedirectStandardInput && psi.RedirectStandardOutput && psi.RedirectStandardError,
            "ProtectedBrowser must detach child stdio pipes via RedirectStandardInput/Output/Error");
    }

    private static async Task TestExitPolicyPreEnableAndLatchAsync()
    {
        // 1. Disallowed exit (TW vs AllowedCountries="US"): Enable must be called 0 times, latched across background ticks
        var guard = new LatchTestGuard();
        var env = new LatchTestEnvironment { Exit = ("203.0.113.10", "TW") };
        using var session = new Session(guard, env);
        var usOnly = new Settings { AutoBlockUnsafeExit = true, AllowedCountries = "US" };

        var t1 = await session.Step(usOnly, false, true, false, _ => { }, default);
        Expect(t1.State == GuardState.Switching && guard.EnableCalls == 0, "latch test startup");

        var t2 = await session.Step(usOnly, false, true, false, _ => { }, default);
        Expect(t2.State == GuardState.Blocked && guard.EnableCalls == 0 && env.CreateCalls == 1 &&
            t2.Reason.StartsWith("出口风控已自动熔断：", StringComparison.Ordinal) &&
            !env.LastWorker!.Healthy,
            "disallowed exit must block before Enable with exact policy-cut reason");

        for (int i = 0; i < 4; ++i)
        {
            var bg = await session.Step(usOnly, false, true, false, _ => { }, default);
            Expect(bg.State == GuardState.Blocked && bg.Reason == t2.Reason &&
                !bg.Reason.Contains("上次连接失败") && guard.EnableCalls == 0 && env.CreateCalls == 1,
                $"background tick {i + 1} overwrote policy-cut reason or flap-restarted tunnel");
        }

        // 2. Updating AllowedCountries unlatches cleanly and succeeds once allowed
        var allowTw = usOnly with { AllowedCountries = "US, TW" };
        var u1 = await session.Step(allowTw, false, true, false, _ => { }, default);
        Expect(u1.State == GuardState.Switching && guard.EnableCalls == 0, "policy change did not unlatch");
        var u2 = await session.Step(allowTw, false, true, false, _ => { }, default);
        Expect(u2.State == GuardState.Protected && guard.EnableCalls == 1 && guard.Enabled,
            "allowed policy after unlatch did not reach Protected");

        // 3. Re-latch on disallowed node, then verify node rev change unlatches cleanly
        env.Node = "B";
        env.Exit = ("203.0.113.20", "DE");
        var n1 = await session.Step(allowTw, false, true, false, _ => { }, default);
        Expect(n1.State == GuardState.Switching && !guard.Enabled, "node switch to DE did not revoke");
        var n2 = await session.Step(allowTw, false, true, false, _ => { }, default);
        Expect(n2.State == GuardState.Blocked && guard.EnableCalls == 1 &&
            n2.Reason.StartsWith("出口风控已自动熔断：", StringComparison.Ordinal),
            "disallowed node DE called Enable or lost reason");
        var n2Bg = await session.Step(allowTw, false, true, false, _ => { }, default);
        Expect(n2Bg.State == GuardState.Blocked && n2Bg.Reason == n2.Reason && env.CreateCalls == 3,
            "node DE background tick flapped");

        env.Node = "C";
        env.Exit = ("203.0.113.30", "US");
        var n3 = await session.Step(allowTw, false, true, false, _ => { }, default);
        Expect(n3.State == GuardState.Switching, "node change to C did not unlatch");
        var n4 = await session.Step(allowTw, false, true, false, _ => { }, default);
        Expect(n4.State == GuardState.Protected && guard.EnableCalls == 2,
            "allowed node C after unlatch did not reach Protected");

        // 4. Empty or throwing Lookup() with AutoBlockUnsafeExit=true fails closed with Enable count 0 and stays latched
        foreach (bool throwOnLookup in new[] { false, true })
        {
            var g2 = new LatchTestGuard();
            var e2 = new LatchTestEnvironment { Exit = ("", ""), ThrowLookup = throwOnLookup };
            using var s2 = new Session(g2, e2);
            Expect((await s2.Step(usOnly, false, true, false, _ => { }, default)).State == GuardState.Switching,
                "failed-lookup startup");
            var blocked = await s2.Step(usOnly, false, true, false, _ => { }, default);
            Expect(blocked.State == GuardState.Blocked && g2.EnableCalls == 0 && e2.CreateCalls == 1 &&
                blocked.Reason.Contains("出口风控已自动熔断") && blocked.Reason.Contains("无法核对"),
                $"failed/empty lookup (throw={throwOnLookup}) did not fail closed before Enable");
            var bg = await s2.Step(usOnly, false, true, false, _ => { }, default);
            Expect(bg.State == GuardState.Blocked && bg.Reason == blocked.Reason &&
                g2.EnableCalls == 0 && e2.CreateCalls == 1,
                $"failed/empty lookup (throw={throwOnLookup}) did not stay latched");

            // 5. Explicit manual retry (selfTest: true) unlatches and succeeds when dynamic IP becomes allowed
            e2.ThrowLookup = false;
            e2.Exit = ("203.0.113.44", "US");
            var retry1 = await s2.Step(usOnly, false, true, true, _ => { }, default);
            Expect(retry1.State == GuardState.Switching && g2.EnableCalls == 0, "manual retry did not unlatch");
            var retry2 = await s2.Step(usOnly, false, true, false, _ => { }, default);
            Expect(retry2.State == GuardState.Protected && g2.EnableCalls == 1, "manual retry did not succeed on allowed exit");
        }
    }

    private sealed class LatchTestGuard : IGuardChannel
    {
        public bool Connected { get; private set; }
        public bool Enabled { get; private set; }
        public int EnableCalls { get; private set; }
        public Task<Reply> Send(Request req, CancellationToken token)
        {
            Connected = true;
            if (req.Op == "Block") Enabled = false;
            if (req.Op == "Enable") { Enabled = true; EnableCalls++; }
            return Task.FromResult(new Reply(true, "Ready", "current", true));
        }
        public void Dispose() { Connected = Enabled = false; }
    }

    private sealed class LatchTestTunnel(Func<(string Ip, string Country)> lookup) : ITunnel
    {
        public bool Healthy { get; private set; }
        public int Pid => 321;
        public Task Start(System.Text.Json.Nodes.JsonObject config, CancellationToken token) { Healthy = true; return Task.CompletedTask; }
        public Task<ProbeResult> Probe(CancellationToken token, bool confirm = false) =>
            Task.FromResult(Healthy ? ProbeResult.Ok : ProbeResult.ListenerLost);
        public Task<(string Ip, string Country)> Lookup() => Task.FromResult(lookup());
        public void Dispose() => Healthy = false;
    }

    private sealed class LatchTestEnvironment : SessionEnvironment
    {
        public string Node = "A";
        public (string Ip, string Country) Exit = ("203.0.113.10", "US");
        public bool ThrowLookup;
        public int CreateCalls;
        public LatchTestTunnel? LastWorker;
        public override string[] CurrentDesktops() => ["current"];
        public override bool ClaudeRunning() => false;
        public override bool ClaudeCodeRunning(IEnumerable<string>? extraPaths = null) => false;
        public override IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode(IEnumerable<string>? extraPaths = null) => [];
        public override TrafficSample Sample(string path, int pid, int port, System.Net.IPAddress? address, int remotePort,
            IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
            string upstreamMode = "direct", IReadOnlyCollection<System.Net.IPAddress>? workerLocalIps = null,
            IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0)
            => new(true, false, "未观测", "未观测");
        public override Task<ProxySnapshot> Read(Settings settings, CancellationToken token) =>
            Task.FromResult(new ProxySnapshot
            {
                Node = Node, Mode = "Rule", ApiPort = 1, Port = 2, Revision = Node,
                Outbound = new System.Text.Json.Nodes.JsonObject { ["type"] = "shadowsocks", ["server"] = "1.1.1.1", ["server_port"] = 443 }
            });
        public override string Verify(Settings settings, ProxySnapshot snapshot) => "";
        public override void Route(System.Net.IPAddress address, string bind) { }
        public override ITunnel CreateTunnel(int port)
        {
            CreateCalls++;
            return LastWorker = new LatchTestTunnel(() => ThrowLookup ? throw new IOException("lookup boom") : Exit);
        }
    }
}
