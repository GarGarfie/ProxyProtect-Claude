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
        var stamp = new EnvironmentStamp("one","server","a","mode");
        Expect(stamp.Changes(stamp) == "" && stamp.Changes(stamp with { Adapters = "b" }).Contains("网卡"),"network baseline");
        var tracker = new ExitTracker();
        var state = new Dashboard(GuardState.Protected,"ok","Rule","secret label","1.1.1.1","US",DateTime.Now,true,true,true,true)
            { NodeKey = "alpha" };
        List<string> notes = [];
        void Log(string code,string text) => notes.Add(code+" "+text);
        Expect(tracker.Observe(state,Log).Alert == "" && tracker.Observe(state,Log).Alert == "" && notes.Count == 1,"duplicate IP");
        Expect(tracker.Observe(state with { Ip = "1.1.1.2" },Log).Alert != "","missed same node drift");
        Expect(tracker.Observe(state with { NodeKey = "beta" },Log).Alert == "" && notes.Count == 4 &&
            notes[0].Contains("1.1.1.1") && notes[1].Contains("1.1.1.2") && notes.All(line => !line.Contains("secret")),
            "full addresses without node secrets");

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
