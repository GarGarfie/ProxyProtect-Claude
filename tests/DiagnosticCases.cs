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
        var all = CheckCatalog.Select("deep");
        Expect(all.Length == 18 && all.Distinct().Count() == 18 && CheckCatalog.Select("local").All(id => !CheckCatalog.Remote(id)),
            "catalog classification");
        Expect(CheckCatalog.Notice("local") == "" && CheckCatalog.Notice("deep").Contains("proxycheck.io") &&
            CheckCatalog.Notice("tunnel").Contains("claude.ai"), "consent scope");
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
            string report = controller.Report();
            using var json = JsonDocument.Parse(report);
            var exits = json.RootElement.GetProperty("Recent").EnumerateArray()
                .Select(r => r.GetProperty("ExitIp").GetString()).ToArray();
            Expect(exits.Contains("1.1.1.1") && exits.Contains("2606:4700:4700::1111") && exits[0] == null &&
                !report.Contains("secret label"), "JSON must preserve new IPs without reconstructing old ones");
            string cli = controller.Report("local",summary);
            Expect(cli.Contains("2606:4700:4700::1111") && !cli.Contains(marker), "CLI report exit history");
            Expect(json.RootElement.GetProperty("Checks").GetArrayLength()==18 && !report.Contains(marker)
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
            controller.ClearHistory();
            Expect(controller.Logs.Count == 0 && controller.Findings.All(r => r.CheckedAt == null)
                && store.Recall() == null && store.Load().Manual,"clear touched settings or left history");
        }
        finally
        {
            foreach (var entry in temp.EnumerateFiles()) entry.Delete();
            temp.Delete();
        }
    }
}
