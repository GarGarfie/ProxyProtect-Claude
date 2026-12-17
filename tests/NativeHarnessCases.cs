using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class NativeHarnessCases
{
    public static void Run()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-harness-");
        string home = Path.Combine(temp.FullName, "用户 CLI");
        string pf = Path.Combine(temp.FullName, "Program Files");
        string npm = Path.Combine(home, @"AppData\Roaming\npm\node_modules");
        string host = Path.ChangeExtension(typeof(NativeHarnessCases).Assembly.Location, ".exe");
        if (!File.Exists(host)) host = Environment.ProcessPath!;
        string Put(string root, string relative, bool wrapper = false)
        {
            var path = Path.Combine(root, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            if (wrapper) File.WriteAllText(path, "#!/usr/bin/env node\n// npm wrapper\n" + new string(' ', 512));
            else File.Copy(host, path); // Read a real console image. Never run the fixture.
            return path;
        }

        try
        {
            Put(home, @"AppData\Local\Programs\Goose\Goose.exe");
            Put(home, @"AppData\Local\Programs\OpenCode\OpenCode.exe");
            Put(home, @"AppData\Roaming\npm\opencode.cmd", wrapper: true);
            Put(home, @".local\bin\goose.cmd", wrapper: true);
            Put(home, @".local\bin\python.exe");
            Put(pf, @"nodejs\node.exe");
            Put(npm, @"@opencode\cli\bin\opencode.exe", wrapper: true);
            Check(ThirdPartyCatalog.DiscoverAt(home, [pf], []).Count == 0,
                "ignore desktop products, shared runtimes and script stubs");

            string goose = Put(home, @".local\bin\goose.exe");
            string hoisted = Put(npm, @"@opencode\cli-windows-x64\bin\opencode.exe");
            string legacy = Put(npm, @"opencode-ai\node_modules\opencode-windows-x64-baseline\bin\opencode.exe");
            string global = Put(pf, @"nodejs\node_modules\opencode-windows-x64\bin\opencode.exe");
            var apps = ThirdPartyCatalog.DiscoverAt(home, [pf, pf], []);
            var openCode = apps.Single(a => a.Id == "opencode");
            Check(openCode.MainPath == hoisted && openCode.Paths.SequenceEqual([hoisted, legacy, global]) &&
                  !openCode.SharedRuntime && openCode.Arguments is { Length: 0 }, "native npm CLI layouts");
            var gooseApp = apps.Single(a => a.Id == "goose");
            Check(gooseApp.MainPath == goose && gooseApp.Paths.SequenceEqual([goose]) &&
                  !gooseApp.SharedRuntime && gooseApp.Arguments is { Length: 0 }, "Goose CLI default session");
            Check(NativeHarnessDiscovery.Discover("node", home, [pf]) is null &&
                  NativeHarnessDiscovery.Discover("goose", Path.Combine(home, "..", "用户 CLI"), []) is null,
                "reject unknown products and parent traversal");

            string standalone = Put(home, @".opencode\bin\opencode.exe");
            string nested = Put(npm, @"@opencode\cli\node_modules\@opencode\cli-windows-x64\bin\opencode.exe");
            string old = Put(npm, @"opencode-ai\bin\opencode.exe");
            var native = NativeHarnessDiscovery.Discover("opencode", home, [])!;
            Check(native.MainPath == standalone && native.Paths.Contains(nested) && native.Paths.Contains(old),
                "standalone preferred, nested and legacy binaries included");
            var watches = NativeHarnessDiscovery.WatchDirectories("opencode", home, [pf]).ToArray();
            Check(watches.Contains(Path.GetDirectoryName(standalone)) && watches.Contains(Path.GetDirectoryName(nested)) &&
                  !watches.Contains(home) && !watches.Contains(npm), "watch only specific CLI bin directories");

            foreach (string root in new[] { npm, Path.Combine(home, @".bun\install\global\node_modules") })
                foreach (string package in new[] { "opencode-windows-x64", "opencode-windows-x64-baseline",
                    @"@opencode\cli-windows-x64", @"@opencode\cli-windows-x64-baseline", "opencode-ai" })
                {
                    string relative = Path.Combine(package, @"bin\opencode.exe");
                    if (!File.Exists(Path.Combine(root, relative))) Put(root, relative);
                }
            var capped = NativeHarnessDiscovery.Discover("opencode", home, [pf])!;
            Check(capped.Truncated && capped.Paths.Length == ThirdPartyCatalog.MaxPathsPerApp &&
                  capped.MainPath == standalone, "bounded executable list must report incomplete scope");
        }
        finally { temp.Delete(recursive: true); }
    }

    private static void Check(bool result, string name)
    {
        if (!result) throw new InvalidOperationException("Native CLI discovery: " + name);
    }
}
