using System.Text;
using RouteProtect.Core;
using RouteProtect.Service;
using static RouteProtect.Service.WfpNative;

namespace RouteProtect.Tests;

internal static class StoreDesktopCases
{
    internal static void Run()
    {
        static void Check(bool ok, string detail)
        {
            if (!ok) throw new InvalidOperationException("Store Desktop: " + detail);
        }
        const string direct = "Claude_2.1.0.0_x64__pzs8sxrjxfjjc";
        const string store = "AnthropicPBC.Claude_50.2.0.0_x64__fnn82j28hfe8t";
        const string older = "AnthropicPBC.Claude_9.0.0.0_x64__fnn82j28hfe8t";
        const string wrong = "AnthropicPBC.Claude_50.2.0.0_x64__pzs8sxrjxfjjc";
        static string MainPath(string folder) => Path.Combine(ClaudeMsix.WindowsApps, folder, "app", "Claude.exe");
        string path = MainPath(store);
        Check(ClaudeMsix.FamilyOfImage(path, true) == GuardProtocol.StoreFamily &&
            ClaudeMsix.FamilyOfImage(MainPath(direct), true) == GuardProtocol.Family &&
            ClaudePackage.IsDesktopImage(path) && RouteProtect.Core.Session.DesktopPackageVersion(path) == "50.2.0.0", "identity");
        foreach (string bad in new[] { wrong, store.Replace("x64", "arm64"), store.Replace("50.", "99999."),
            store.Replace("50.", ""), store + "x", direct.Replace("pzs8sxrjxfjjc", "fnn82j28hfe8t") })
            Check(ClaudeMsix.FamilyOfImage(MainPath(bad), true) == null, "unexpected package " + bad);
        Check(ClaudeMsix.FamilyOfImage(path.Replace(@"\app\", @"\sub\app\"), true) == null &&
            ClaudeMsix.FamilyOfImage(path.Replace(@"\app\", @"\sub\..\app\"), true) == null, "main path");
        string helper = Path.Combine(Path.GetDirectoryName(path)!, "resources", "cowork-svc.exe");
        var scope = new TrafficMonitor.Scope(path, 0, [], []);
        Check(scope.Classify(path, 11) == TrafficMonitor.Role.Claude &&
            scope.Classify(helper, 12) == TrafficMonitor.Role.Helper &&
            scope.Classify(MainPath(direct), 13) == TrafficMonitor.Role.Helper &&
            scope.Classify(MainPath(wrong), 14) == TrafficMonitor.Role.Other, "secondary traffic");
        Check(!GuardService.EvaluateReleaseMode("signed", false, path, _ => "", _ => false).Approved,
            "signature rejection");
        const string app = """<Application Id="Desktop.Store" Executable="app\Claude.exe"/>""";
        static MemoryStream Manifest(string apps, string name = "AnthropicPBC.Claude") =>
            new(Encoding.UTF8.GetBytes($"""<Package xmlns="urn:sample"><Identity Name="{name}"/><Applications>{apps}</Applications></Package>"""));
        Check(ClaudePackage.ActivationId(path, Manifest(app)) == GuardProtocol.StoreFamily + "!Desktop.Store",
            "manifest activation");
        foreach (var bad in new[] { Manifest(app, "Claude"), Manifest(app + app), Manifest(""), Manifest(app.Replace("app\\", "other\\")) })
        {
            try { ClaudePackage.ActivationId(path, bad); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("Ambiguous activation was accepted.");
        }

        var temp = Directory.CreateTempSubdirectory("ppc-store-");
        try
        {
            string Create(string folder)
            {
                string dir = Directory.CreateDirectory(Path.Combine(temp.FullName, folder, "app")).FullName;
                string exe = Path.Combine(dir, "Claude.exe");
                File.WriteAllBytes(exe, [1]);
                return exe;
            }
            string newer = Create(store);
            Create(older);
            Create(wrong);
            string sibling = Path.Combine(temp.FullName, store, "helper.exe");
            File.WriteAllBytes(sibling, [2]);
            var files = GuardService.EnumerateMsix(temp.FullName).ToArray();
            Check(files.Length == 2 && GuardService.PreferredMsix(files) == newer, "Store numeric upgrade");
            Check(WfpGuard.DiscoverPackageHelpers(newer).SequenceEqual([sibling]), "Store package helper");
            string primary = Create(direct);
            Check(GuardService.PreferredMsix(GuardService.EnumerateMsix(temp.FullName)) == primary,
                "direct download first on coexistence");
            byte[] worker = [51], selected = ApplicationId(primary), secondary = ApplicationId(newer), child = ApplicationId(sibling);
            var sids = WfpGuard.DesktopPackageSids();
            Check(sids.Length == 2 && !sids[0].SequenceEqual(sids[1]) &&
                sids[1].SequenceEqual(PackageSid(GuardProtocol.StoreFamily)), "two Windows package SIDs");
            var before = new WfpPolicy([], sids, worker, []).Baseline();
            Check(before.Count(r => !r.Allow && r.Terms.Single().Field == PackageId) == 8, "preinstall");
            foreach (var (active, inactive) in new[] { (selected, secondary), (secondary, selected) })
            {
                var other = WfpGuard.MergeDesktopDenies(active, [inactive, child, active, inactive.ToArray()]);
                Check(other.Length == 2, "path merge");
                var policy = new WfpPolicy(active, sids, worker, other, [inactive], [inactive]);
                var persistent = policy.Baseline();
                var boot = policy.BootBaseline();
                Check(persistent.Length == 24 && persistent.Select(r => r.Key).Distinct().Count() == 24 &&
                    boot.Length == 16 && boot.All(r => r.IsBootTime && !r.Allow && r.Terms.Single().Field == AppId),
                    "boot coverage and unique denies");
                foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
                foreach (var id in new[] { sids[0], sids[1], active, inactive, child })
                    Check(persistent.Any(r => r.Layer == layer && !r.Allow && r.IsPersistent &&
                        r.Terms.Single().Bytes == id), "dual stack denies");
                var live = policy.Exceptions(34567, ["203.0.113.15"], 443, true);
                var permits = live.Where(r => r.Allow && !r.Terms.Any(t => t.Bytes == worker)).ToArray();
                Check(permits.Length == 1 && permits[0].Terms.Any(t => t.Field == AppId && t.Bytes == active) &&
                    permits[0].Terms.Any(t => t.Field == RemoteAddress && t.Number == 0x7f000001) &&
                    permits[0].Terms.Any(t => t.Field == RemotePort && t.Number == 34567), "one loopback permit");
            }
        }
        finally { temp.Delete(true); }
        Console.WriteLine("PASS Store and direct Desktop identities, selection, activation, traffic and WFP policy (offline)");
    }
}
