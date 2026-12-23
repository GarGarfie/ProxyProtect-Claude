using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class UpdateCacheCases
{
    internal static void Run()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException("Update cache: " + reason);
        }

        // Model partial downloads too. A crash can leave a ZIP without a central directory.
        static string PartialZip(string stage, string version)
        {
            string path = Path.Combine(stage, $"ProxyProtect-Claude-{version}-win-x64.zip");
            File.WriteAllBytes(path, [0x50, 0x4B, 3, 4, 0x11, 0x22]);
            return path;
        }

        static void Age(string stage)
        {
            var old = DateTime.UtcNow.AddDays(-2);
            foreach (string file in Directory.EnumerateFiles(stage, "*", SearchOption.AllDirectories))
                File.SetLastWriteTimeUtc(file, old);
            foreach (string dir in Directory.EnumerateDirectories(stage, "*", SearchOption.AllDirectories))
                Directory.SetLastWriteTimeUtc(dir, old);
            Directory.SetLastWriteTimeUtc(stage, old);
        }

        const string current = "1.3.0", previous = "1.2.1", next = "1.4.0";
        var temp = Directory.CreateTempSubdirectory("ppc-update-cache-");
        try
        {
            string root = Path.Combine(temp.FullName, "ProxyProtect-Claude", "updates");
            string app = Directory.CreateDirectory(Path.Combine(temp.FullName, "应用 [64] O'Brien", "app")).FullName;
            Directory.CreateDirectory(root);
            var empty = UpdateCache.Sweep(root, current, app);
            Check(empty.Removed == 0 && empty.Bytes == 0, "empty root");

            string log = Path.Combine(root, "last-update.log");
            File.WriteAllText(log, "keep log");
            string personal = Directory.CreateDirectory(Path.Combine(root, "my-backups")).FullName;
            string lookalike = Directory.CreateDirectory(Path.Combine(root, "1.0.0-0123abcd")).FullName;
            foreach (string dir in new[] { personal, lookalike })
            {
                File.WriteAllText(Path.Combine(dir, "notes.txt"), "keep notes");
                Age(dir);
            }

            using var active = UpdateCache.Create(root, previous);
            string downloading = PartialZip(active.DirectoryPath, previous);
            string marker = Path.Combine(active.DirectoryPath, ".ppc-stage");
            Check(File.Exists(marker), "missing stage ownership marker");
            bool locked = false;
            try { using var handle = File.Open(marker, FileMode.Open, FileAccess.Read, FileShare.None); }
            catch (IOException) { locked = true; }
            Check(locked, "active stage is not locked");
            Check(UpdateCache.Sweep(root, current, app).Removed == 0 && File.Exists(downloading),
                "active download was swept");

            using (var cancelled = UpdateCache.Create(root, previous))
            {
                string cancelledPath = cancelled.DirectoryPath;
                PartialZip(cancelledPath, previous);
                cancelled.Discard();
                Check(!Directory.Exists(cancelledPath) && File.Exists(downloading),
                    "cancellation must delete only the current attempt");
            }
            string failedPath;
            using (var failed = UpdateCache.Create(root, next))
            {
                failedPath = failed.DirectoryPath;
                PartialZip(failedPath, next);
            }
            Check(!Directory.Exists(failedPath), "unhandled preparation failure left a partial download");

            string pending;
            using (var handedOff = UpdateCache.Create(root, next))
            {
                pending = PartialZip(handedOff.DirectoryPath, next);
                handedOff.HandOff();
                handedOff.Discard();
            }
            Check(File.Exists(pending), "hand-off did not survive discard and disposal");

            string runningStage;
            using (var running = UpdateCache.Create(root, previous))
            {
                runningStage = running.DirectoryPath;
                PartialZip(runningStage, previous);
                running.HandOff();
            }
            string runningApp = Directory.CreateDirectory(Path.Combine(runningStage, "extracted",
                $"ProxyProtect-Claude-{previous}-win-x64", "app")).FullName;
            Age(runningStage);

            string abandoned;
            using (var crashed = UpdateCache.Create(root, previous))
            {
                abandoned = crashed.DirectoryPath;
                PartialZip(abandoned, previous);
                crashed.HandOff();
            }
            Age(abandoned);
            var result = UpdateCache.Sweep(root, current, runningApp);
            Check(result.Removed == 1 && result.Bytes >= 6 && !Directory.Exists(abandoned),
                "stale interrupted download not reclaimed or incorrectly counted");
            Check(Directory.Exists(runningApp) && File.Exists(pending) && File.Exists(downloading),
                "sweep touched the current app, a pending update or a live download");
            Check(UpdateCache.Sweep(root, current, runningApp).Removed == 0, "second sweep was not idempotent");
            Check(File.ReadAllText(log) == "keep log" && new[] { personal, lookalike }
                .All(dir => File.ReadAllText(Path.Combine(dir, "notes.txt")) == "keep notes"),
                "unowned files or the last update log were changed");
            CheckCompletedAndLegacy(temp.FullName, app);
            Console.WriteLine("PASS update cache ownership, cancellation, hand-off, stale downloads and active app exclusion");
        }
        finally { temp.Delete(recursive: true); }
    }

    private static void CheckCompletedAndLegacy(string parent, string app)
    {
        static void Require(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException("Staged update: " + reason);
        }
        string root = Directory.CreateDirectory(Path.Combine(parent, "中文 [abc] O'Brien", "updates")).FullName;
        string version = AppUpdater.CurrentVersion();
        int seq = 0;
        string Legacy(bool flat = false)
        {
            string stage = Path.Combine(root, $"{version}-{++seq:x8}");
            string name = $"ProxyProtect-Claude-{version}-win-x64";
            string extracted = Path.Combine(stage, "extracted");
            string package = flat ? extracted : Path.Combine(extracted, name);
            foreach (string child in new[] { "app", "service", "engine", "docs" })
                Directory.CreateDirectory(Path.Combine(package, child));
            foreach (string file in new[] { "Install.ps1", "Uninstall.ps1", "Set-Verification.ps1",
                "ProxyProtect-Claude.Common.ps1", @"engine\sing-box.exe", @"docs\Verification.md",
                @"app\createdump.exe", @"service\createdump.exe" })
                File.WriteAllText(Path.Combine(package, file), "fixture");
            // Real PE version metadata without launching an installer or reading user files.
            foreach (var file in new[] { @"app\ProxyProtect-Claude.exe", @"service\ProxyProtect.Service.exe" })
                File.Copy(typeof(AppUpdater).Assembly.Location, Path.Combine(package, file));
            File.WriteAllText(Path.Combine(stage, "Apply-Update.ps1"),
                AppUpdater.BuildUpdateScript(!flat, 123, package, app, Path.Combine(stage, name + ".zip"),
                    Path.Combine(root, "last-update.log"), []));
            return stage;
        }

        var old = Enumerable.Range(0, 6).Select(i => Legacy(i == 0)).ToArray();
        var extra = Legacy(true);
        var note = Path.Combine(extra, "extracted", "app", "notes.txt");
        File.WriteAllText(note, "user content");
        var plugin = Path.Combine(Legacy(true), "extracted", "app", "private-plugin.dll");
        File.WriteAllText(plugin, "user plugin");
        var wrong = Legacy();
        File.WriteAllText(Path.Combine(wrong, "Apply-Update.ps1"), "not an update");
        var mismatch = Legacy(true);
        File.WriteAllText(Path.Combine(mismatch, "extracted", "app", "ProxyProtect-Claude.exe"), "not a client");
        var locked = Legacy(true);
        var lockPath = Path.Combine(locked, "extracted", "app", "createdump.exe");
        using (File.Open(lockPath, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var gc = UpdateCache.Sweep(root, version, app);
            Require(gc.Removed == 6 && gc.Bytes > 0 && old.All(f => !Directory.Exists(f)), "legacy batch cleanup");
            Require(File.Exists(lockPath) && File.Exists(Path.Combine(locked, "Apply-Update.ps1")) && gc.Retry,
                "busy directory not preserved");
        }
        Require(UpdateCache.Sweep(root, version, app).Removed == 1 && !Directory.Exists(locked), "retry after unlock");
        Require(File.ReadAllText(note) == "user content" && File.ReadAllText(plugin) == "user plugin" &&
            Directory.Exists(wrong) && Directory.Exists(mismatch),
            "unknown content or invalid ownership deleted");
        using var stage = UpdateCache.Create(root, version);
        string source = Directory.CreateDirectory(Path.Combine(stage.DirectoryPath, "extracted")).FullName;
        File.WriteAllText(Path.Combine(source, "payload.dll"), "fixture");
        File.WriteAllText(Path.Combine(stage.DirectoryPath, "Apply-Update.ps1"), "fixture");
        stage.RecordPackage([(Path.Combine(source, "payload.dll"), false)]);
        stage.HandOff();
        using (File.Open(Path.Combine(stage.DirectoryPath, ".ppc-stage"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Require(UpdateCache.Sweep(root, version, app) is { Removed: 0, Retry: true } &&
                Directory.Exists(source), "runner lease not respected");
        }
        var personal = Path.Combine(source, "manual-notes.txt");
        File.WriteAllText(personal, "keep");
        Require(UpdateCache.Sweep(root, version, app).Removed == 0 && File.ReadAllText(personal) == "keep",
            "added file must exclude the whole stage");
        File.Delete(personal);
        string junction = Path.Combine(source, "redirect");
        var other = Directory.CreateDirectory(Path.Combine(parent, "outside"));
        string sentinel = Path.Combine(other.FullName, "settings.json");
        File.WriteAllText(sentinel, "do not touch");
        Require(UpgradeCases.TryCreateJunction(junction, other.FullName), "junction fixture");
        try
        {
            Require(UpdateCache.Sweep(root, version, app).Removed == 0 && File.Exists(sentinel) &&
                Directory.Exists(source), "junction was followed");
        }
        finally { Directory.Delete(junction, recursive: false); }
        Require(UpdateCache.Sweep(root, version, app).Removed == 1 && !Directory.Exists(source),
            "client startup did not reclaim the completed update");
        Require(UpdateCache.Sweep(root, version, app).Removed == 0, "unexpected repeated deletion");
        using var partial = UpdateCache.Create(root, version);
        var unexpected = Path.Combine(Directory.CreateDirectory(Path.Combine(partial.DirectoryPath, "extracted")).FullName,
            "personal-file.txt");
        File.WriteAllText(unexpected, "user content");
        partial.Discard();
        Require(File.ReadAllText(unexpected) == "user content", "aborted unsealed stage deleted unknown files");
    }

    // Optional offline integration test. Extract a supplied release only under a
    // new temporary root. Never invoke the app, update scripts, or the installer.
    internal static void TestRelease(string archive)
    {
        var temp = Directory.CreateTempSubdirectory("ppc-real-cache-");
        try
        {
            string root = Directory.CreateDirectory(Path.Combine(temp.FullName, "updates")).FullName;
            string app = Directory.CreateDirectory(Path.Combine(temp.FullName, "installed", "app")).FullName;
            string name = Path.GetFileNameWithoutExtension(archive);
            if (!name.StartsWith("ProxyProtect-Claude-") || !name.EndsWith("-win-x64"))
                throw new InvalidDataException("Expected a release archive.");
            string version = name["ProxyProtect-Claude-".Length..^"-win-x64".Length];
            if (!AppUpdater.ValidCacheVersion(version)) throw new InvalidDataException("Invalid fixture version.");
            AppUpdater.ExtractZipSafely(archive, Path.Combine(temp.FullName, "reference"));
            app = Path.Combine(temp.FullName, "reference", name, "app");
            for (int i = 0; i < 2; i++)
            {
                using var owned = i == 0 ? null : UpdateCache.Create(root, version);
                string path = owned?.DirectoryPath ?? Path.Combine(root, version + "-fedcba98");
                var extracted = Path.Combine(path, "extracted");
                AppUpdater.ExtractZipSafely(archive, extracted, owned);
                var script = AppUpdater.BuildUpdateScript(i == 0, 123, Path.Combine(extracted, name), app,
                    Path.Combine(path, name + ".zip"), Path.Combine(root, "last-update.log"), []);
                File.WriteAllText(Path.Combine(path, "Apply-Update.ps1"), script);
                owned?.HandOff();
            }
            var files = Directory.GetFiles(root, "*", SearchOption.AllDirectories);
            long size = files.Sum(f => new FileInfo(f).Length);
            var result = UpdateCache.Sweep(root, AppUpdater.CurrentVersion(), app);
            if (result.Removed != 2 || result.Bytes != size || Directory.EnumerateFileSystemEntries(root).Any())
                throw new InvalidOperationException($"Unexpected release cleanup: {result}, expected {size}");
            Console.WriteLine($"PASS two isolated release stages, {files.Length} files, {size} bytes, zero leftovers");
        }
        finally { temp.Delete(recursive: true); }
    }
}
