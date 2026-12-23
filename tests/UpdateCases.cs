using System.IO.Compression;
using RouteProtect.Core;

namespace RouteProtect.Tests;

public static class UpdateCases
{
    public static void Run()
    {
        TestSemVer();
        TestTrustedUrls();
        TestBuildRoutes();
        TestParseReleases();
        TestSha256();
        TestExtractZip();
        TestServiceRoot();
        TestUpdatePaths();
        UpdateCacheCases.Run();
        TestAutoCheckPreference();
    }

    private static void TestServiceRoot()
    {
        static string Image(string root) => "\"" + root + "\\service\\ProxyProtect.Service.exe\"";
        const string legacy = @"C:\Program Files\ProxyProtect-Claude";
        const string custom = @"D:\应用 [64 位]\O'Brien 的保护工具";
        Check(GuardProtocol.TryGetServiceRoot(Image(legacy), out var oldRoot) && oldRoot == legacy,
            "legacy service registration");
        Check(GuardProtocol.TryGetServiceRoot(Image(custom), out var newRoot) && newRoot == custom,
            "preserve literal custom installation directory");
        foreach (string? bad in new string?[]
        {
            null, "", Image(legacy).Trim('"'), Image(legacy) + " --args", Image(legacy) + "\n",
            Image(legacy).Replace("Service.exe", "Service.exe.bak"), Image(legacy).Replace(@"\service\", @"\app\"),
            Image(@"\\server\share"), Image(@"\\?\D:\Apps"), Image(@"D:"), Image(@"D:relative"),
            Image(@"D:\..\Apps"), Image(@"D:\Apps\.\Tools"), Image(@"D:\Apps\\Tools"),
            Image(@"D:\Apps\NUL.txt"), Image(@"D:\LPT1\Tools"), Image(@"D:\Apps.\Tools"),
            Image(@"D:\Apps "), Image(@"D:\Apps:stream"), Image(@"D:\%USERNAME%"),
            Image(@"D:\Apps*"), Image(@"D:\Apps""bad"), Image(@"D:\O’Brien"), Image("D:\\bad\0path"),
            Image(@"D:\" + new string('a', 178))
        })
            Check(!GuardProtocol.TryGetServiceRoot(bad, out var rejected) && rejected == "",
                "reject malformed service registration " + bad);
    }

    private static void TestUpdatePaths()
    {
        const string root = @"D:\应用 [64 位]\O'Brien 的保护工具";
        const string source = @"E:\更新\D’Arcy";
        const string native = @"C:\Users\O'Brien\.local\share\claude\versions\2.1.1.exe";
        string installed = AppUpdater.BuildUpdateScript(true, 123, source, root, @"E:\包.zip", @"E:\更新.log", [native]);
        int captured = installed.IndexOf(@"$homeDir = 'D:\应用 [64 位]\O''Brien 的保护工具'", StringComparison.Ordinal);
        int compared = installed.IndexOf("Equals($rpHome, $homeDir,", StringComparison.Ordinal);
        int preflight = installed.IndexOf("Initialize-RouteProtectDestination $homeDir -AllowUpgrade", StringComparison.Ordinal);
        int thirdParty = installed.IndexOf("Assert-RouteProtectSelectedClosed", StringComparison.Ordinal);
        int reinstall = installed.IndexOf("'Install.ps1') -InstallDir $homeDir", StringComparison.Ordinal);
        int snapshot = installed.IndexOf("$upgradeState = Get-RouteProtectUpgradeState", StringComparison.Ordinal);
        Check(snapshot > preflight && snapshot < thirdParty && thirdParty < reinstall &&
            installed.Contains("-InstallDir $homeDir -UpgradeState $upgradeState") &&
            !installed.Contains("Set-Verification.ps1") && !installed.Contains("$wasTest"),
            "snapshot settings and check protected applications before staged replacement");
        Check(captured >= 0 && compared > captured && preflight > compared &&
            !installed.Contains("Uninstall.ps1") && !installed.Contains("$env:ProgramFiles"),
            "installed update preserves the original service and its directory");
        Check(installed.Contains(@"$sourceDir = 'E:\更新\D’’Arcy'") &&
            installed.Contains(@"Join-Path $homeDir 'app\ProxyProtect-Claude.exe'"),
            "quote smart apostrophes and restart from installed directory");

        string portable = AppUpdater.BuildUpdateScript(false, 123, source, root, @"E:\包.zip", @"E:\更新.log", []);
        Check(portable.Contains(@"$targetRoot = 'D:\应用 [64 位]\O''Brien 的保护工具'") &&
            portable.Contains("Copy-PortableTree $sourceDir $targetRoot $undo") && portable.Contains("Undo-PortableUpdate $undo") &&
            !portable.Contains("RunAsAdministrator") &&
            !portable.Contains("Install.ps1") && !portable.Contains("-InstallDir"),
            "portable update remains in place without elevation");
        Check(installed.Contains(@"@('C:\Users\O''Brien\.local\share\claude\versions\2.1.1.exe')") &&
            installed.Contains("Equals($candidate.MainModule.FileName, $exePath,") &&
            portable.Contains("foreach ($exePath in @())"),
            "native versions use literal full paths and allow an empty list");

        foreach (var (script, firstChange) in new[] { (installed, reinstall), (portable, portable.IndexOf("Copy-PortableTree $sourceDir", StringComparison.Ordinal)) })
        {
            int wait = script.LastIndexOf("Wait-RouteProtectExit", StringComparison.Ordinal);
            int check = script.LastIndexOf("Assert-ClaudeStopped", StringComparison.Ordinal);
            int locked = script.IndexOf("$stageLease = Open-RouteProtectStage", StringComparison.Ordinal);
            Check(locked > wait && locked < check && script.Contains("[IO.FileShare]::None") &&
                script.Contains("finally { if ($stageLease) { $stageLease.Dispose() } }") &&
                !script.Contains("Remove-Item -LiteralPath $zipPath") &&
                !script.Contains("Remove-Item -LiteralPath $sourceDir"),
                "hold exclusive stage ownership during both updates and leave cache cleanup to the client");
            Check(wait > script.IndexOf("try {", StringComparison.Ordinal) && check > wait && check < firstChange &&
                script.Contains("if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)") &&
                script.Contains("GetProcessesByName('claude').Length) { throw $busy }") &&
                !script.Contains("Stop-Process") && !script.Contains(".Kill("),
                "both runners require GUI exit and recheck Claude before changing files without killing processes");
        }
    }

    private static void TestSemVer()
    {
        Check(AppUpdater.CurrentVersion().Length > 0 && !AppUpdater.CurrentVersion().Contains('+'), "CurrentVersion clean");
        Check(AppUpdater.IsNewer("0.4.0-preview.6", "0.4.0-preview.5"), "preview.6 > preview.5");
        Check(AppUpdater.IsNewer("0.4.0-preview.10", "0.4.0-preview.2"), "numeric preview.10 > preview.2");
        Check(AppUpdater.IsNewer("0.4.0", "0.4.0-preview.5"), "stable > prerelease");
        Check(AppUpdater.IsNewer("0.5.0-preview.1", "0.4.0"), "minor bump");
        Check(AppUpdater.IsNewer("v0.4.0-preview.6", "0.4.0-preview.5"), "leading v stripped");
        Check(!AppUpdater.IsNewer("v0.4.0-preview.5+abc", "0.4.0-preview.5"), "equal with build metadata");
        Check(!AppUpdater.IsNewer("0.4.0-preview.5", "0.4.0"), "prerelease older than stable");
        Check(!AppUpdater.IsNewer("0.3.9", "0.4.0-preview.5"), "older version");
        Check(!AppUpdater.IsNewer("not-a-version", "0.4.0"), "malformed candidate");
        Check(!AppUpdater.IsNewer("0.4.0", "bad"), "malformed current");
    }

    private static void TestTrustedUrls()
    {
        Check(AppUpdater.IsTrustedDownloadUrl(
            "https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.0.1/ProxyProtect-Claude-1.0.1-win-x64.zip"),
            "trusted GitHub download");
        Check(AppUpdater.IsTrustedDownloadUrl("https://objects.githubusercontent.com/github-production-release-asset/12345"),
            "trusted objects CDN");
        Check(AppUpdater.IsTrustedDownloadUrl("https://release-assets.githubusercontent.com/github-production-release-asset/12345"),
            "trusted release-assets CDN");
        Check(AppUpdater.IsTrustedDownloadUrl("https://github-releases.githubusercontent.com/12345/asset"),
            "trusted github-releases CDN");
        foreach (var bad in new[]
        {
            "",
            "http://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/a.zip",
            "https://github.com/other/ProxyProtect-Claude/releases/download/v1.1.0/a.zip",
            "https://github.com/GarGarfie/OtherRepo/releases/download/v1.1.0/a.zip",
            "https://evil.example/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/a.zip",
            "https://user:pass@github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/a.zip",
            "https://github.com:8443/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/a.zip",
            "https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/../../evil/a.zip"
        })
        {
            Check(!AppUpdater.IsTrustedDownloadUrl(bad), "rejected untrusted download URL: " + bad);
        }

        Check(AppUpdater.IsTrustedReleasePageUrl("https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.0.1"),
            "trusted release tag URL");
        Check(!AppUpdater.IsTrustedReleasePageUrl("https://evil.example/tag/v0.4.0"), "untrusted release URL");
    }

    private static void TestBuildRoutes()
    {
        var both = AppUpdater.BuildRoutes(35000, 10808);
        Check(both.Length == 3 &&
            both[0] == new UpdateRoute("专用通道", 35000) &&
            both[1] == new UpdateRoute("本机代理", 10808) &&
            both[2] == new UpdateRoute("系统网络", null),
            "BuildRoutes with both tunnel and client proxy");

        var dedup = AppUpdater.BuildRoutes(35000, 35000);
        Check(dedup.Length == 2 &&
            dedup[0] == new UpdateRoute("专用通道", 35000) &&
            dedup[1] == new UpdateRoute("系统网络", null),
            "BuildRoutes deduplicates equal ports");

        var clientOnly = AppUpdater.BuildRoutes(null, 7890);
        Check(clientOnly.Length == 2 &&
            clientOnly[0] == new UpdateRoute("本机代理", 7890) &&
            clientOnly[1] == new UpdateRoute("系统网络", null),
            "BuildRoutes client-only");

        var invalidTunnelValidClient = AppUpdater.BuildRoutes(10808, 10808);
        Check(invalidTunnelValidClient.Length == 2 &&
            invalidTunnelValidClient[0] == new UpdateRoute("本机代理", 10808) &&
            invalidTunnelValidClient[1] == new UpdateRoute("系统网络", null),
            "BuildRoutes ignores out-of-range tunnel port without dropping client port");

        var none = AppUpdater.BuildRoutes(0, 70000);
        Check(none.Length == 1 && none[0] == new UpdateRoute("系统网络", null),
            "BuildRoutes system-only fallback");
    }

    private static void TestParseReleases()
    {
        const string newerJson = """
            [
              {
                "tag_name": "v9.9.9",
                "draft": true,
                "html_url": "https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v9.9.9",
                "assets": []
              },
              {
                "tag_name": "v1.0.1",
                "draft": false,
                "html_url": "https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.0.1",
                "assets": [
                  {
                    "name": "ProxyProtect-Claude-1.0.1-win-x64.zip",
                    "browser_download_url": "https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.0.1/ProxyProtect-Claude-1.0.1-win-x64.zip"
                  },
                  {
                    "name": "ProxyProtect-Claude-1.0.1-win-x64.zip.sha256",
                    "browser_download_url": "https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.0.1/ProxyProtect-Claude-1.0.1-win-x64.zip.sha256"
                  }
                ]
              }
            ]
            """;
        var found = AppUpdater.ParseReleasesJson(newerJson, "1.0.0");
        Check(found.HasUpdate && found.LatestVersion == "1.0.1" &&
            found.Tag == "v1.0.1" && found.ZipUrl.EndsWith(".zip") && found.Sha256Url.EndsWith(".sha256"),
            "newer release with matching zip and sha256 skipping draft");

        var same = AppUpdater.ParseReleasesJson(newerJson, "1.0.1");
        Check(!same.HasUpdate && same.LatestVersion == "1.0.1", "same version reports no update");

        const string missingShaJson = """
            [
              {
                "tag_name": "v1.0.2",
                "draft": false,
                "html_url": "https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.0.2",
                "assets": [
                  {
                    "name": "ProxyProtect-Claude-1.0.2-win-x64.zip",
                    "browser_download_url": "https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.0.2/ProxyProtect-Claude-1.0.2-win-x64.zip"
                  }
                ]
              }
            ]
            """;
        var incomplete = AppUpdater.ParseReleasesJson(missingShaJson, "1.0.0");
        Check(!incomplete.HasUpdate && incomplete.LatestVersion == "1.0.2" &&
            incomplete.ReleaseUrl == "https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.0.2",
            "missing sha256 disables auto-update while keeping ReleaseUrl");

        var empty = AppUpdater.ParseReleasesJson("[]", "1.0.0");
        Check(!empty.HasUpdate && empty.LatestVersion == "", "empty releases array");
    }

    private static void TestSha256()
    {
        const string validHash = "a7140f116b06c1143f12cbc987d55aa965927cde990fcc5f961b4c78b5034a2a";
        var (hash, file) = AppUpdater.ParseSha256File($"{validHash}  ProxyProtect-Claude-1.0.1-win-x64.zip\r\n");
        Check(hash == validHash.ToUpperInvariant() && file == "ProxyProtect-Claude-1.0.1-win-x64.zip",
            "valid sha256 file parsed");

        foreach (var bad in new[]
        {
            "",
            "abc123  file.zip",
            new string('g', 64) + "  file.zip",
            validHash,
            validHash + "   "
        })
        {
            try
            {
                AppUpdater.ParseSha256File(bad);
                throw new Exception("Accepted invalid sha256 line: " + bad);
            }
            catch (InvalidDataException) { }
        }
    }

    private static void TestExtractZip()
    {
        var temp = Directory.CreateTempSubdirectory("routeprotect-zip-");
        try
        {
            string okZip = Path.Combine(temp.FullName, "ok.zip");
            using (var archive = ZipFile.Open(okZip, ZipArchiveMode.Create))
            {
                var entry = archive.CreateEntry("pkg/hello.txt");
                using var w = new StreamWriter(entry.Open());
                w.Write("ok");
            }
            string okDest = Path.Combine(temp.FullName, "ok-out");
            AppUpdater.ExtractZipSafely(okZip, okDest);
            Check(File.ReadAllText(Path.Combine(okDest, "pkg", "hello.txt")) == "ok", "valid zip extracted");

            string badZip = Path.Combine(temp.FullName, "slip.zip");
            using (var archive = ZipFile.Open(badZip, ZipArchiveMode.Create))
            {
                var entry = archive.CreateEntry(@"..\escape.txt");
                using var w = new StreamWriter(entry.Open());
                w.Write("pwned");
            }
            string badDest = Path.Combine(temp.FullName, "slip-out");
            bool threw = false;
            try { AppUpdater.ExtractZipSafely(badZip, badDest); }
            catch (InvalidDataException) { threw = true; }
            Check(threw && !File.Exists(Path.Combine(temp.FullName, "escape.txt")),
                "Zip-Slip traversal blocked without writing outside destination");
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    private static void TestAutoCheckPreference()
    {
        Check(new Settings().AutoCheckUpdates, "AutoCheckUpdates must default to true");
        var temp = Directory.CreateTempSubdirectory("routeprotect-autoupdate-");
        try
        {
            File.WriteAllText(Path.Combine(temp.FullName, "settings.json"),
                """{"Settings":{"Client":"v2rayN","ConfigPath":"","Controller":"","Group":"","RetentionDays":7},"Manual":true}""");
            var store = new Storage(temp.FullName);
            var legacy = store.Load();
            Check(legacy.Settings.AutoCheckUpdates, "legacy settings.json without AutoCheckUpdates must default to true");

            store.Save(legacy.Settings with { AutoCheckUpdates = false }, true);
            Check(!store.Load().Settings.AutoCheckUpdates, "AutoCheckUpdates=false round-trip failed");
            store.Save(legacy.Settings with { AutoCheckUpdates = true }, true);

            using var controller = new DesktopController(store);
            controller.DiagnoseAsync("24").GetAwaiter().GetResult();
            Check(controller.Findings.Single(r => r.Id == "24") is { CheckedAt: not null, Stale: false },
                "expected fresh diagnostic before AutoCheckUpdates toggle");

            string offMsg = controller.SaveAsync(controller.Settings with { AutoCheckUpdates = false }).GetAwaiter().GetResult();
            Check(offMsg == "设置已保存。" && !controller.Settings.AutoCheckUpdates &&
                !store.Load().Settings.AutoCheckUpdates &&
                controller.Findings.Single(r => r.Id == "24") is { CheckedAt: not null, Stale: false },
                "toggling AutoCheckUpdates=false halted or invalidated diagnostic results");

            string onMsg = controller.SaveAsync(controller.Settings with { AutoCheckUpdates = true }).GetAwaiter().GetResult();
            Check(onMsg == "设置已保存。" && controller.Settings.AutoCheckUpdates &&
                store.Load().Settings.AutoCheckUpdates &&
                controller.Findings.Single(r => r.Id == "24") is { CheckedAt: not null, Stale: false },
                "toggling AutoCheckUpdates=true halted or invalidated diagnostic results");
        }
        finally
        {
            foreach (var f in temp.EnumerateFiles()) f.Delete();
            temp.Delete();
        }
    }

    private static void Check(bool ok, string scenario)
    {
        if (!ok) throw new InvalidOperationException($"Update test failed: {scenario}");
    }
}
