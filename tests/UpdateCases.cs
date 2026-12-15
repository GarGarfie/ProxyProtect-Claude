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
        TestAutoCheckPreference();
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
            "https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.6/CC-RouteProtect-0.4.0-preview.6-win-x64.zip"),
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
            "http://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.5.0/a.zip",
            "https://github.com/other/CC-RouteProtect/releases/download/v0.5.0/a.zip",
            "https://github.com/GarGarfie/OtherRepo/releases/download/v0.5.0/a.zip",
            "https://evil.example/GarGarfie/CC-RouteProtect/releases/download/v0.5.0/a.zip",
            "https://user:pass@github.com/GarGarfie/CC-RouteProtect/releases/download/v0.5.0/a.zip",
            "https://github.com:8443/GarGarfie/CC-RouteProtect/releases/download/v0.5.0/a.zip",
            "https://github.com/GarGarfie/CC-RouteProtect/releases/download/../../evil/a.zip"
        })
        {
            Check(!AppUpdater.IsTrustedDownloadUrl(bad), "rejected untrusted download URL: " + bad);
        }

        Check(AppUpdater.IsTrustedReleasePageUrl("https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.6"),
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
                "html_url": "https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v9.9.9",
                "assets": []
              },
              {
                "tag_name": "v0.4.0-preview.6",
                "draft": false,
                "html_url": "https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.6",
                "assets": [
                  {
                    "name": "CC-RouteProtect-0.4.0-preview.6-win-x64.zip",
                    "browser_download_url": "https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.6/CC-RouteProtect-0.4.0-preview.6-win-x64.zip"
                  },
                  {
                    "name": "CC-RouteProtect-0.4.0-preview.6-win-x64.zip.sha256",
                    "browser_download_url": "https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.6/CC-RouteProtect-0.4.0-preview.6-win-x64.zip.sha256"
                  }
                ]
              }
            ]
            """;
        var found = AppUpdater.ParseReleasesJson(newerJson, "0.4.0-preview.5");
        Check(found.HasUpdate && found.LatestVersion == "0.4.0-preview.6" &&
            found.Tag == "v0.4.0-preview.6" && found.ZipUrl.EndsWith(".zip") && found.Sha256Url.EndsWith(".sha256"),
            "newer release with matching zip and sha256 skipping draft");

        var same = AppUpdater.ParseReleasesJson(newerJson, "0.4.0-preview.6");
        Check(!same.HasUpdate && same.LatestVersion == "0.4.0-preview.6", "same version reports no update");

        const string missingShaJson = """
            [
              {
                "tag_name": "v0.4.0-preview.7",
                "draft": false,
                "html_url": "https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.7",
                "assets": [
                  {
                    "name": "CC-RouteProtect-0.4.0-preview.7-win-x64.zip",
                    "browser_download_url": "https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.7/CC-RouteProtect-0.4.0-preview.7-win-x64.zip"
                  }
                ]
              }
            ]
            """;
        var incomplete = AppUpdater.ParseReleasesJson(missingShaJson, "0.4.0-preview.5");
        Check(!incomplete.HasUpdate && incomplete.LatestVersion == "0.4.0-preview.7" &&
            incomplete.ReleaseUrl == "https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.7",
            "missing sha256 disables auto-update while keeping ReleaseUrl");

        var empty = AppUpdater.ParseReleasesJson("[]", "0.4.0-preview.5");
        Check(!empty.HasUpdate && empty.LatestVersion == "", "empty releases array");
    }

    private static void TestSha256()
    {
        const string validHash = "a7140f116b06c1143f12cbc987d55aa965927cde990fcc5f961b4c78b5034a2a";
        var (hash, file) = AppUpdater.ParseSha256File($"{validHash}  CC-RouteProtect-0.4.0-preview.6-win-x64.zip\r\n");
        Check(hash == validHash.ToUpperInvariant() && file == "CC-RouteProtect-0.4.0-preview.6-win-x64.zip",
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
