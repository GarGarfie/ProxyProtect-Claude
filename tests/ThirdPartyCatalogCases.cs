using RouteProtect.Core;

namespace RouteProtect.Tests;

public static class ThirdPartyCatalogCases
{
    public static void Run()
    {
        Check(ThirdPartyCatalog.Ids.SequenceEqual(["orca", "cursor", "windsurf", "hermes", "opencode", "goose"]) &&
              ThirdPartyCatalog.Ids.All(ThirdPartyCatalog.IsKnown), "known identifiers");
        foreach (string id in new[] { "", "Orca", "..", @"C:\Temp\Orca.exe", "node", "orca " })
            Check(!ThirdPartyCatalog.IsKnown(id) && ThirdPartyCatalog.DisplayName(id) == "", "unknown app");

        var temp = Directory.CreateTempSubdirectory("ppc-apps-");
        string home = Path.Combine(temp.FullName, "用户");
        string pf = Path.Combine(temp.FullName, "Program Files");
        string local = Path.Combine(home, @"AppData\Local");
        string programs = Path.Combine(local, "Programs");
        string daemons = Path.Combine(local, @"Orca\daemon-host-profiles\0123456789abcdef");
        static string Put(string root, string relative)
        {
            var path = Path.Combine(root, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, "");
            return path;
        }
        try
        {
            string active = Put(daemons, @"1.4.312\build-e018db346b1a\Orca.exe");
            string unrelated = Put(programs, @"NotOrca\Orca.exe");
            Put(daemons, @"1.4.312\build-not-a-hash\Orca.exe");
            Put(daemons, @"1.4.312\build-e018db346b1a\other\Orca.exe");
            var daemonOnly = ThirdPartyCatalog.DiscoverAt(home, [], []).Single();
            Check(daemonOnly.Id == "orca" && daemonOnly.MainPath == "" &&
                  daemonOnly.Paths.SequenceEqual([active]), "daemon-only detection and depth bounds");
            Check(ThirdPartyCatalog.DiscoverAt(Path.Combine(home, "..", "用户"), [], []).Count == 0,
                "noncanonical profile rejected");
            Check(ThirdPartyCatalog.DiscoverAt("", [], []).Count == 0, "missing owner does not scan current profile");

            string main = Put(programs, @"Orca\Orca.exe");
            string sidecar = Put(programs, @"Orca\resources\bin\orca-sidecar.exe");
            string terminal = Put(daemons, @"1.4.312\build-e018db346b1a\resources\bin\orca-terminal-host.exe");
            Put(programs, @"Orca\resources\bin\node.exe");
            Put(programs, @"Orca\powershell.exe");
            Put(home, @"AppData\Roaming\npm\node_modules\openclaw\package.json");
            Put(home, @"AppData\Roaming\npm\node_modules\@earendil-works\pi-coding-agent\package.json");
            Check(ThirdPartyCatalog.DetectNodePackages(home).SequenceEqual(["OpenClaw", "Pi"]),
                "shared Node tools are detected without treating the Node runtime as a selectable app");
            string cursor = Put(pf, @"Cursor\Cursor.exe");
            string windsurf = Put(programs, @"Windsurf\Windsurf.exe");
            var apps = ThirdPartyCatalog.DiscoverAt(home, [pf, pf], []);
            Check(apps.Select(app => app.Id).SequenceEqual(["orca", "cursor", "windsurf"]), "local and system installs");
            Check(ThirdPartyCatalog.DiscoverAt(home, [pf], [], ["cursor"]).Single().Id == "cursor",
                "service discovery only reads opted-in installs");
            Check(apps[0].MainPath == main && !apps[0].Truncated &&
                  apps[0].Paths.SequenceEqual([main, sidecar, active, terminal]), "only app-specific hosts");
            Check(apps[1].Paths.SequenceEqual([cursor]) && apps[2].Paths.SequenceEqual([windsurf]),
                "app isolation and path deduplication");

            for (int i = 0; i < 40; ++i)
                Put(daemons, $@"1.5.{i}\build-e018db346b1a\Orca.exe");
            string newest = Put(daemons, @"9.0.0\build-111111111111\Orca.exe");
            var bounded = ThirdPartyCatalog.DiscoverAt(home, [], [active, newest, unrelated])[0];
            Check(bounded.Truncated && bounded.Paths.Length == ThirdPartyCatalog.MaxPathsPerApp &&
                  bounded.Paths.Contains(active) && bounded.Paths.Contains(newest) && !bounded.Paths.Contains(unrelated),
                "active daemon prioritized within cap, process discovery cannot add paths");

            // Creating symlinks requires Developer Mode or privileges on some test hosts.
            string link = Path.Combine(programs, "Cursor");
            try { Directory.CreateSymbolicLink(link, Path.Combine(pf, "Cursor")); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { return; }
            try
            {
                Check(ThirdPartyCatalog.DiscoverAt(home, [], []).All(a => a.Id != "cursor"),
                    "redirected folder rejected");
            }
            finally { Directory.Delete(link); }
        }
        finally { temp.Delete(recursive: true); }
    }

    private static void Check(bool pass, string name)
    {
        if (!pass) throw new InvalidOperationException("Third-party app discovery: " + name);
    }
}
