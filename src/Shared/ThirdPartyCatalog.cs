using System.Diagnostics;
using System.Text.RegularExpressions;

namespace RouteProtect.Core;

public sealed record ThirdPartyApp(string Id, string Name, string[] Paths, string MainPath, bool Truncated = false,
    string[]? Arguments = null, bool SharedRuntime = false);

// Only fixed installation layouts are eligible for WFP restrictions. User files never
// establish identity for service commands, and no client-supplied executable is accepted.
public static class ThirdPartyCatalog
{
    public const int MaxPathsPerApp = 10;
    public static IReadOnlyList<string> Ids { get; } = Array.AsReadOnly<string>(["orca", "cursor", "windsurf", "hermes", "opencode", "goose"]);
    public static bool IsKnown(string id) => Ids.Contains(id);
    public static bool IsHarness(string id) => id is "hermes" or "opencode" or "goose";
    public static string DisplayName(string id) => id switch
    {
        "orca" => "Orca",
        "cursor" => "Cursor",
        "windsurf" => "Windsurf",
        "hermes" => "Hermes Agent",
        "opencode" => "OpenCode CLI",
        "goose" => "Goose CLI",
        _ => ""
    };

    public static IReadOnlyList<ThirdPartyApp> Discover(string? profileDir = null, string[]? selected = null) =>
        DiscoverAt(profileDir ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            [Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
             Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)], selected: selected);

    // A JS package is evidence of an installation, not an executable identity.
    // Only the UI uses this hint; these names never enter service selections.
    public static string[] DetectNodePackages(string? profile = null)
    {
        profile ??= Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!SafePath(profile, directory: true)) return [];
        string npm = Path.Combine(profile, @"AppData\Roaming\npm\node_modules");
        bool Installed(string package) => SafePath(Path.Combine(npm, package, "package.json"));
        var names = new List<string>();
        if (Installed("openclaw")) names.Add("OpenClaw");
        if (Installed(@"@earendil-works\pi-coding-agent") || Installed(@"@mariozechner\pi-coding-agent")) names.Add("Pi");
        return names.ToArray();
    }

    // Only watch known program trees, not the user's entire profile. A new Orca
    // daemon build can appear after launch without an update to the main EXE.
    public static IEnumerable<string> WatchDirectories(string? profile, string[] selected)
    {
        if (selected.Length == 0) yield break;
        var roots = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };
        var systemRoots = roots.ToArray();
        bool validProfile = profile != null && SafePath(profile, directory: true);
        if (validProfile)
        {
            var local = Path.Combine(profile!, "AppData", "Local");
            roots.Add(Path.Combine(local, "Programs"));
            if (selected.Contains("orca"))
            {
                string orca = Path.Combine(local, "Orca");
                string daemon = Path.Combine(orca, "daemon-host-profiles");
                if (SafePath(daemon, directory: true)) yield return daemon;
                else if (SafePath(orca, directory: true)) yield return orca;
            }
        }
        foreach (string id in selected.Where(IsKnown).Distinct())
        {
            if (IsHarness(id))
            {
                if (!validProfile) continue;
                var dirs = id == "hermes" ? HermesDiscovery.WatchDirectories(profile!)
                    : NativeHarnessDiscovery.WatchDirectories(id, profile!, systemRoots);
                foreach (var dir in dirs) yield return dir;
                continue;
            }
            foreach (string root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var dir = Path.Combine(root, DisplayName(id));
                if (SafePath(dir, directory: true)) yield return dir;
            }
        }
    }

    internal static IReadOnlyList<ThirdPartyApp> DiscoverAt(string profile, string[] programRoots,
        IEnumerable<string>? runningOrca = null, string[]? selected = null)
    {
        var comparer = StringComparer.OrdinalIgnoreCase;
        var local = SafePath(profile, directory: true) ? Path.Combine(profile, @"AppData\Local") : null;
        var roots = new List<string>();
        if (local != null) roots.Add(Path.Combine(local, "Programs"));
        roots.AddRange(programRoots.Where(p => SafePath(p, directory: true)));
        var result = new List<ThirdPartyApp>();
        foreach (string id in Ids)
        {
            if (selected != null && !selected.Contains(id)) continue;
            if (IsHarness(id))
            {
                if (local is null) continue;
                var harness = id == "hermes" ? HermesDiscovery.Discover(profile)
                    : NativeHarnessDiscovery.Discover(id, profile, programRoots);
                if (harness != null) result.Add(harness);
                continue;
            }
            string name = DisplayName(id);
            string[] helpers = id switch
            {
                "orca" => [@"resources\bin\orca-sidecar.exe", @"resources\bin\orca-terminal-host.exe",
                           @"resources\bin\orca.exe"],
                "windsurf" => [@"resources\app\extensions\windsurf\bin\language_server_windows_x64.exe"],
                _ => []
            };
            bool truncated = false;
            var dirs = roots.Select(p => Path.Combine(p, name)).Distinct(comparer)
                .Where(p => SafePath(p, directory: true)).ToArray();
            var main = dirs.Select(p => Path.Combine(p, name + ".exe")).Where(p => SafePath(p)).ToArray();
            var paths = new List<string>(main);
            IEnumerable<string> Helpers(string p) =>
                helpers.Select(h => Path.Combine(p, h)).Where(h => SafePath(h));
            string? primary = main.Length > 0 ? Path.GetDirectoryName(main[0]) : null;
            if (primary != null) paths.AddRange(Helpers(primary));
            if (id == "orca" && local != null)
            {
                var daemon = Path.Combine(local, @"Orca\daemon-host-profiles");
                if (SafePath(daemon, directory: true))
                {
                    foreach (var build in OrcaBuilds(daemon, runningOrca, ref truncated))
                    {
                        string host = Path.Combine(build, "Orca.exe");
                        if (!SafePath(host)) continue;
                        paths.Add(host);
                        paths.AddRange(Helpers(build));
                    }
                }
            }
            foreach (var dir in dirs)
                if (!comparer.Equals(dir, primary)) paths.AddRange(Helpers(dir));
            if (paths.Count > 0)
                result.Add(new(id, name, paths.Take(MaxPathsPerApp).ToArray(), main.FirstOrDefault() ?? "",
                    truncated || paths.Count > MaxPathsPerApp));
        }
        return result;
    }

    // Orca keeps a copy of its network host under <profile hash>\<version>\build-<hash>.
    // Check this exact depth and bound all enumeration, even when unrelated files are present.
    private static IEnumerable<string> OrcaBuilds(string root, IEnumerable<string>? running, ref bool truncated)
    {
        int remaining = 128;
        bool incomplete = false;
        DirectoryInfo[] Children(string parent, string pattern)
        {
            try
            {
                int limit = Math.Min(32, remaining);
                var entries = new DirectoryInfo(parent).EnumerateFileSystemInfos().Take(limit + 1).ToArray();
                if (entries.Length > limit) incomplete = true;
                remaining -= Math.Min(limit, entries.Length);
                return entries.Take(limit).OfType<DirectoryInfo>()
                    .Where(d => Regex.IsMatch(d.Name, pattern, RegexOptions.CultureInvariant) &&
                                SafePath(d.FullName, directory: true))
                    .OrderByDescending(d => d.LastWriteTimeUtc).ToArray();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                incomplete = true;
                return [];
            }
        }

        const string profilePattern = @"\A[a-fA-F0-9]{16}\z";
        const string versionPattern = @"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?\z";
        const string buildPattern = @"\Abuild-[a-fA-F0-9]{12}\z";
        var builds = new List<string>();
        foreach (var profile in Children(root, profilePattern))
        foreach (var version in Children(profile.FullName, versionPattern))
        foreach (var build in Children(version.FullName, buildPattern))
            builds.Add(build.FullName);
        truncated |= incomplete;
        if (!incomplete && builds.Count < 2) return builds;
        var active = new HashSet<string>(running ?? RunningOrcaImages(), StringComparer.OrdinalIgnoreCase);
        // A running build may be beyond the enumeration limit. Apply exactly the same
        // owner, layout and file checks as for directories found on disk.
        if (incomplete)
        {
            foreach (string file in active)
            {
                if (!file.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase)) continue;
                var parts = file[(root.Length + 1)..].Split('\\');
                if (parts.Length == 4 && parts[3].Equals("Orca.exe", StringComparison.OrdinalIgnoreCase) &&
                    Regex.IsMatch(parts[0], profilePattern) && Regex.IsMatch(parts[1], versionPattern) &&
                    Regex.IsMatch(parts[2], buildPattern))
                    builds.Add(Path.Combine(root, parts[0], parts[1], parts[2]));
            }
        }
        return builds.Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(p => active.Contains(Path.Combine(p, "Orca.exe")));
    }

    private static IEnumerable<string> RunningOrcaImages()
    {
        Process[] processes;
        try { processes = Process.GetProcessesByName("Orca"); }
        catch { return []; }
        var paths = new List<string>();
        for (int i = 0; i < processes.Length; ++i)
        {
            using var process = processes[i];
            if (i < 64 && LocalPorts.ProcessImagePath(process.Id) is { } path)
                paths.Add(path);
        }
        return paths;
    }

    // Walk from the drive down before opening any directory or file under a user profile.
    // In particular, a junction under a LocalSystem scan must not cause a network lookup.
    internal static bool SafePath(string path, bool directory = false)
    {
        if (path.Length is < 4 or > 260 || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            path[2] != '\\' || path.AsSpan(3).Contains(':') || path.Any(char.IsControl)) return false;
        try
        {
            if (Path.GetFullPath(path) != path || new DriveInfo(path[..3]).DriveType != DriveType.Fixed)
                return false;
            string current = path[..3];
            foreach (var part in path[3..].Split('\\'))
            {
                if (part.Length == 0 || part[^1] is ' ' or '.') return false;
                current = Path.Combine(current, part);
                var attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0 ||
                    attrs.HasFlag(FileAttributes.Directory) != (current != path || directory)) return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }
}
