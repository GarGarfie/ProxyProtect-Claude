using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace RouteProtect.Core;

// Only the interactive client manages its own download cache. Never recurse
// through a user-writable tree from the elevated update runner or service.
internal static class UpdateCache
{
    private const string Marker = ".ppc-stage";
    private const string Runner = "Apply-Update.ps1";
    private const string Extracted = "extracted";
    private const string Signature = "ProxyProtect-Claude update cache v1\n";
    private static readonly TimeSpan Abandoned = TimeSpan.FromHours(24);
    private static readonly StringComparer Names = StringComparer.OrdinalIgnoreCase;

    internal static string Root
    {
        get
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(local)) throw new IOException("Local application data unavailable.");
            return Path.Combine(local, AppUpdater.RepoName, "updates");
        }
    }

    internal sealed class Stage(string root, string path, FileStream handle) : IDisposable
    {
        private FileStream? lease = handle;
        internal string DirectoryPath { get; } = path;

        // Record the validated ZIP entries before extraction. Never learn the
        // allowlist from arbitrary files that appeared in the staging folder.
        internal void RecordPackage(IEnumerable<(string Path, bool Directory)> entries)
        {
            var file = lease ?? throw new ObjectDisposedException(nameof(Stage));
            var manifest = new HashSet<string>(Names) { "D:" + Extracted };
            foreach (var (entry, directory) in entries)
            {
                string rel = Path.GetRelativePath(DirectoryPath, Path.TrimEndingDirectorySeparator(entry));
                if (!rel.StartsWith(Extracted + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException();
                manifest.Add((directory ? "D:" : "F:") + rel);
                for (var parent = Path.GetDirectoryName(rel); !string.IsNullOrEmpty(parent);
                     parent = Path.GetDirectoryName(parent))
                    if (!manifest.Add("D:" + parent)) break;
                if (manifest.Count > 8190) throw new InvalidDataException();
            }
            WriteManifest(file, manifest);
        }

        // The runner opens its own exclusive handle after the client exits.
        internal void HandOff() => Interlocked.Exchange(ref lease, null)?.Dispose();

        internal void Discard()
        {
            var file = Interlocked.Exchange(ref lease, null);
            if (file == null) return;
            file.Dispose();
            try { Collect(root, DirectoryPath, null, AppContext.BaseDirectory, out _); }
            catch (Exception) { /* Retry abandoned stages on a later startup. */ }
        }

        public void Dispose() => Discard();
    }

    internal static Stage Create(string root, string version)
    {
        if (!AppUpdater.ValidCacheVersion(version)) throw new InvalidDataException("Invalid update version.");
        root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        var parent = Directory.CreateDirectory(root);
        if (!SafeDirectory(parent)) throw new IOException("Unsafe update directory.");
        var name = version + "-" + Guid.NewGuid().ToString("N")[..8];
        var path = Path.Combine(root, name);
        if (Path.Exists(path)) throw new IOException("Update directory already exists.");
        var stage = Directory.CreateDirectory(path);
        if (!SafeDirectory(stage) || stage.EnumerateFileSystemInfos().Any())
            throw new IOException("Unexpected update directory contents.");
        var owner = OpenMarker(path, FileMode.CreateNew);
        try
        {
            owner.Write(Encoding.UTF8.GetBytes(Signature + name));
            owner.Flush();
            return new Stage(root, path, owner);
        }
        catch { owner.Dispose(); throw; }
    }

    private static FileStream OpenMarker(string stage, FileMode mode) =>
        new(Path.Combine(stage, Marker), mode, FileAccess.ReadWrite, FileShare.None);

    private const int MaxManifest = 4 * 1024 * 1024;

    private static void WriteManifest(FileStream file, IEnumerable<string> manifest)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(manifest);
        if (data.Length > MaxManifest) throw new InvalidDataException();
        file.Write(data);
        file.Flush();
    }

    private static string EntryKey(string path, FileSystemInfo entry) =>
        (entry is FileInfo ? "F:" : "D:") + Path.GetRelativePath(path, entry.FullName);

    private static bool SafeDirectory(DirectoryInfo dir)
    {
        if (!Path.IsPathFullyQualified(dir.FullName) || dir.FullName.StartsWith(@"\\", StringComparison.Ordinal))
            return false;
        for (DirectoryInfo? p = dir; p != null; p = p.Parent)
        {
            p.Refresh();
            if (!p.Exists || (p.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        }
        return true;
    }

    internal static async Task AfterStartAsync()
    {
        try
        {
            using var user = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)) return;
            // The portable runner waits for a successful launch before committing.
            // In either mode leave the startup thread and give it time to release its lock.
            await Task.Delay(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            var result = Sweep(Root, AppUpdater.CurrentVersion(), AppContext.BaseDirectory);
            if (result.Retry)
            {
                await Task.Delay(TimeSpan.FromSeconds(25)).ConfigureAwait(false);
                Sweep(Root, AppUpdater.CurrentVersion(), AppContext.BaseDirectory);
            }
        }
        catch (Exception) { /* Maintenance must never affect protection startup. */ }
    }

    internal readonly record struct Result(int Removed, long Bytes, bool Retry);

    internal static Result Sweep(string root, string currentVersion, string appDirectory)
    {
        int removed = 0;
        long bytes = 0;
        bool retry = false;
        try
        {
            if (!AppUpdater.ValidCacheVersion(currentVersion) || !Path.IsPathFullyQualified(appDirectory)) return default;
            root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            var parent = new DirectoryInfo(root);
            if (!SafeDirectory(parent)) return default;
            foreach (var dir in parent.EnumerateDirectories())
            {
                try
                {
                    if (!Collect(root, dir.FullName, currentVersion, appDirectory, out long size)) continue;
                    removed++;
                    bytes += size;
                }
                catch (Exception) { retry = true; }
            }
        }
        catch (Exception) { retry = true; }
        return new(removed, bytes, retry);
    }

    // Never follow links. Check the entire tree before removing any file.
    // Leave the marker until the payload is gone so an interrupted pass can retry.
    private static List<FileSystemInfo> InspectTree(DirectoryInfo stage)
    {
        List<FileSystemInfo> entries = [];
        void Visit(DirectoryInfo dir, int depth)
        {
            if (depth > 16) throw new InvalidDataException();
            foreach (var item in dir.EnumerateFileSystemInfos())
            {
                if (entries.Count >= 8192 || (item.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException();
                entries.Add(item);
                if (item is DirectoryInfo child) Visit(child, depth + 1);
            }
        }
        Visit(stage, 0);
        return entries;
    }

    private static bool Collect(string root, string path, string? currentVersion, string appDirectory, out long bytes)
    {
        bytes = 0;
        var stage = new DirectoryInfo(path);
        string name = stage.Name;
        if (!Names.Equals(stage.Parent?.FullName, root) || name.Length < 14 || name[^9] != '-' ||
            !name[^8..].All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') ||
            !AppUpdater.ValidCacheVersion(name[..^9]) || !SafeDirectory(stage)) return false;
        var app = Path.TrimEndingDirectorySeparator(Path.GetFullPath(appDirectory));
        if (Names.Equals(app, stage.FullName) || app.StartsWith(stage.FullName + Path.DirectorySeparatorChar,
                StringComparison.OrdinalIgnoreCase)) return false;
        string version = name[..^9];
        string package = $"{AppUpdater.RepoName}-{version}-win-x64";
        var top = stage.GetFileSystemInfos();
        if (top.Any(item => (item.Attributes & FileAttributes.ReparsePoint) != 0 ||
            (item is DirectoryInfo ? item.Name != Extracted :
                item.Name is not (Marker or Runner) && item.Name != package + ".zip"))) return false;

        bool marked = top.Any(i => i.Name == Marker);
        bool complete = top.Any(i => i.Name == Runner) && top.Any(i => i.Name == Extracted);
        bool reached = currentVersion != null && !AppUpdater.IsNewer(version, currentVersion);
        bool stale = stage.LastWriteTimeUtc <= DateTime.UtcNow - Abandoned &&
            top.All(i => i.LastWriteTimeUtc <= DateTime.UtcNow - Abandoned);

        // Before markers, stages had to contain an exact runner and versioned package.
        // Unmarked bare folders, arbitrary ZIPs and incomplete hand-offs are not trusted.
        if (marked)
        {
            if (currentVersion != null && !stale && !(complete && reached)) return false;
        }
        else if (!complete || !reached || (!stale && top.Any(i => i.Name == package + ".zip"))) return false;

        using var lease = marked ? OpenMarker(path, FileMode.Open) : null;
        HashSet<string>? manifest = null;
        if (lease != null)
        {
            var expected = Encoding.UTF8.GetBytes(Signature + name);
            if (lease.Length < expected.Length || lease.Length - expected.Length > MaxManifest) return false;
            var actual = new byte[expected.Length];
            lease.ReadExactly(actual);
            if (!actual.AsSpan().SequenceEqual(expected)) return false;
            if (lease.Position < lease.Length)
            {
                var names = JsonSerializer.Deserialize<string[]>(lease);
                if (names == null) return false;
                manifest = new HashSet<string>(names, Names);
            }
            else if (currentVersion != null && complete && !stale) return false;
        }
        var tree = InspectTree(stage);
        if (tree.Any(i => i.Attributes.HasFlag(FileAttributes.ReadOnly))) return false;
        if (!marked && !LegacyPackage(stage, version, package, tree, app)) return false;
        if (marked && tree.Any(i => !Names.Equals(Path.GetDirectoryName(i.FullName), path) &&
            (manifest == null || !manifest.Contains(EntryKey(path, i))))) return false;
        foreach (var file in tree.OfType<FileInfo>())
        {
            if (Names.Equals(file.FullName, Path.Combine(path, Marker))) continue;
            // A running updater, a portable process or a locked payload must
            // not cause partial removal of an otherwise complete package.
            using var check = File.Open(file.FullName, FileMode.Open, FileAccess.Read, FileShare.None);
            bytes += check.Length;
        }
        // Once a legacy package is verified, store its inventory before the
        // first deletion. A later retry can then recognize any remaining subset.
        using var conversion = marked ? null : OpenMarker(path, FileMode.CreateNew);
        if (conversion != null)
        {
            conversion.Write(Encoding.UTF8.GetBytes(Signature + name));
            WriteManifest(conversion, tree.Select(item => EntryKey(path, item)));
        }
        foreach (var item in tree.AsEnumerable().Reverse())
        {
            if (Names.Equals(item.FullName, Path.Combine(path, Marker))) continue;
            item.Refresh();
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0 ||
                !SafeDirectory(new DirectoryInfo(Path.GetDirectoryName(item.FullName)!))) throw new IOException();
            item.Delete(); // DirectoryInfo.Delete() is non-recursive.
        }
        if (lease != null) bytes += lease.Length;
        lease?.Dispose();
        conversion?.Dispose();
        if (!SafeDirectory(stage)) throw new IOException();
        File.Delete(Path.Combine(path, Marker));
        stage.Delete();
        return true;
    }

    private static bool LegacyPackage(DirectoryInfo stage, string version, string package, List<FileSystemInfo> tree, string app)
    {
        string extracted = Path.Combine(stage.FullName, Extracted);
        string folder = Path.Combine(extracted, package);
        if (!Directory.Exists(folder)) folder = extracted;
        else if (Directory.EnumerateFileSystemEntries(extracted).Count() != 1) return false;
        var script = new FileInfo(Path.Combine(stage.FullName, Runner));
        if (script.Length is 0 or > 131072 || !AppUpdater.HasAllRequiredFiles(folder)) return false;
        string runner = File.ReadAllText(script.FullName);
        string zip = Path.Combine(stage.FullName, package + ".zip");
        if (!runner.Contains("$sourceDir = " + AppUpdater.PsQuote(folder), StringComparison.Ordinal) ||
            !runner.Contains("$zipPath = " + AppUpdater.PsQuote(zip), StringComparison.Ordinal)) return false;
        foreach (var image in new[] { @"app\ProxyProtect-Claude.exe", @"service\ProxyProtect.Service.exe" })
        {
            var product = FileVersionInfo.GetVersionInfo(Path.Combine(folder, image)).ProductVersion;
            if (product?.Split('+')[0] != version) return false;
        }
        // A legacy package may have been repurposed by its owner.
        foreach (var item in tree)
        {
            if (Names.Equals(item.FullName, folder) || Names.Equals(item.FullName, extracted) ||
                Names.Equals(item.FullName, zip) || Names.Equals(item.FullName, script.FullName)) continue;
            if (!PackageEntry(Path.GetRelativePath(folder, item.FullName), item is DirectoryInfo, app)) return false;
        }
        return true;
    }

    private static bool PackageEntry(string relative, bool directory, string app)
    {
        string[] parts = relative.Split(Path.DirectorySeparatorChar);
        if (parts.Length == 1)
            return directory ? relative is "app" or "engine" or "service" or "docs"
                : relative is "Install.ps1" or "Uninstall.ps1" or "Set-Verification.ps1" or "ProxyProtect-Claude.Common.ps1"
                    or "README.md" or "README.en.md" or "README.ru.md" or "LICENSE" or "ThirdParty.md";
        if (parts[0] == "docs") return !directory && parts.Length == 2 &&
            parts[1] is "ThirdParty.md" or "Verification.md" or "dashboard.png" or "SystemRouting.md" or "SystemRoutePlan.md";
        if (parts[0] == "engine") return !directory && parts.Length == 2 && parts[1] is "sing-box.exe" or "LICENSE";
        if (parts[0] is not ("app" or "service")) return false;
        if (directory) return parts.Length == 2 && parts[1] is "licenses" or "zh-Hans" or "ru" or "en";
        if (relative.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
            relative.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase) ||
            relative.EndsWith(".runtimeconfig.json", StringComparison.OrdinalIgnoreCase))
        {
            // Extension alone does not distinguish a release file from a user plug-in.
            var installation = Path.GetDirectoryName(app);
            return installation != null && File.Exists(Path.Combine(installation, relative));
        }
        return relative is @"app\Verification.md" or @"app\BrowserCheck.html" ||
            relative is @"app\licenses\DotNet.LICENSE" or @"app\licenses\DotNet.NOTICES" or
                @"app\licenses\sing-box.GPL-3.0" or @"app\licenses\SQLitePCLRaw.LICENSE" or
                @"app\licenses\WindowsDesktop.LICENSE" or @"app\licenses\YamlDotNet.LICENSE" ||
            relative is @"app\ProxyProtect-Claude.exe" or @"app\ppc.exe" or @"service\ProxyProtect.Service.exe" or
                @"app\createdump.exe" or @"service\createdump.exe";
    }
}
