using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using RouteProtect.Core;

namespace RouteProtect.Service;

internal sealed class GuardService : ServiceBase
{
    private readonly CancellationTokenSource stop = new();
    private readonly SemaphoreSlim packageWake = new(0, 1);
    private readonly object stateSync = new();
    private readonly object codeCacheSync = new();
    private readonly object watcherSync = new();
    private readonly Dictionary<string, (long Ticks, long Length, bool Valid)> codeCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FileSystemWatcher> watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> appliedCodeDeny = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> appliedCodeAllow = new(StringComparer.OrdinalIgnoreCase);
    private Task? runner;
    private Task? packageMonitor;
    private WfpGuard? guard;
    private WfpEvents? events;
    private string app = "", owner = "", releaseMode = "";
    private string? ownerProfile;
    private string[] extraCodePaths = [];
    private string[] thirdPartySelection = [];
    private int thirdPartyScanPending;
    private ThirdPartyPlan? appliedThirdParty;
    private const string ParametersKey = @"SYSTEM\CurrentControlSet\Services\" + GuardProtocol.Service + @"\Parameters";
    private const string RulesSuspendedValue = "RulesSuspended";
    private const string BootGuardValue = "BootGuard";
    private const string ThirdPartySelectionValue = "ThirdPartyApps";
    private volatile bool approved, audit, signedMode;
    private volatile bool stale, suspended, isMsixApp, bootGuard;
    private volatile int claudeCodeAllowedCount, claudeCodeInvalidCount;
    private int desktopGeneration;
    private readonly HashSet<string> covered = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> initialVersions = new(StringComparer.OrdinalIgnoreCase);
    private static void Main(string[] args)
    {
        if (args is ["--uninstall-rules"]) { WfpGuard.Uninstall(); return; }
        if (args.Length != 0 || Environment.UserInteractive) { Environment.ExitCode = 2; return; }
        Run(new GuardService { ServiceName = GuardProtocol.Service, CanShutdown = true });
    }

    private static string Hash(string file)
    {
        using var stream = File.OpenRead(file);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static bool ReadFlag(string valueName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(ParametersKey, writable: false);
            return key?.GetValue(valueName) is int v && v == 1;
        }
        catch { return false; }
    }

    private static void WriteFlag(string valueName, bool value)
    {
        using var key = Registry.LocalMachine.CreateSubKey(ParametersKey, writable: true)
            ?? throw new InvalidOperationException("Cannot open service parameters registry key.");
        if (value)
            key.SetValue(valueName, 1, RegistryValueKind.DWord);
        else
            key.DeleteValue(valueName, throwOnMissingValue: false);
    }

    private static bool ReadSuspended() => ReadFlag(RulesSuspendedValue);
    private static void WriteSuspended(bool value) => WriteFlag(RulesSuspendedValue, value);
    private static bool ReadBootGuard() => ReadFlag(BootGuardValue);
    private static void WriteBootGuard(bool value) => WriteFlag(BootGuardValue, value);

    private static string[] ReadThirdPartySelection()
    {
        using var key = Registry.LocalMachine.OpenSubKey(ParametersKey, writable: false);
        return ThirdPartyPlan.Normalize(key?.GetValue(ThirdPartySelectionValue) as string[] ?? []);
    }

    private static void WriteThirdPartySelection(string[] selection)
    {
        using var key = Registry.LocalMachine.CreateSubKey(ParametersKey, writable: true);
        if (selection.Length == 0) key.DeleteValue(ThirdPartySelectionValue, throwOnMissingValue: false);
        else key.SetValue(ThirdPartySelectionValue, selection, RegistryValueKind.MultiString);
    }

    private static bool IsMsixClaudePath(string candidate)
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        return Path.IsPathFullyQualified(candidate) &&
            string.Equals(candidate, Path.GetFullPath(candidate), StringComparison.OrdinalIgnoreCase) &&
            candidate.StartsWith(folder + @"\Claude_", StringComparison.OrdinalIgnoreCase) &&
            candidate.EndsWith(@"__pzs8sxrjxfjjc\app\Claude.exe", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Directory.GetParent(candidate)?.Parent?.Parent?.FullName, folder, StringComparison.OrdinalIgnoreCase);
    }

    internal static (bool Approved, bool Audit, bool SignedMode) EvaluateReleaseMode(
        string mode, bool stale, string appPath,
        Func<string, string> hashFn, Func<string, bool> sigValidFn)
    {
        string trimmed = (mode ?? "").Trim();
        if (string.Equals(trimmed, "signed", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrEmpty(appPath))
                return (!stale, false, true);
            bool sigOk = false;
            if (!stale)
            {
                try { sigOk = sigValidFn(appPath); }
                catch { sigOk = false; }
            }
            return (sigOk, false, true);
        }
        if (stale || string.IsNullOrEmpty(appPath))
            return (false, false, false);
        const string verifiedPrefix = "verified:";
        const string testPrefix = "test:";
        if (trimmed.StartsWith(verifiedPrefix, StringComparison.Ordinal))
        {
            string expected = trimmed[verifiedPrefix.Length..];
            if (expected.Length == 0) return (false, false, false);
            try { return (string.Equals(hashFn(appPath), expected, StringComparison.OrdinalIgnoreCase), false, false); }
            catch { return (false, false, false); }
        }
        if (trimmed.StartsWith(testPrefix, StringComparison.Ordinal))
        {
            string expected = trimmed[testPrefix.Length..];
            if (expected.Length == 0) return (false, false, false);
            try { return (false, string.Equals(hashFn(appPath), expected, StringComparison.OrdinalIgnoreCase), false); }
            catch { return (false, false, false); }
        }
        return (false, false, false);
    }

    private static readonly object DesktopSigCacheSync = new();
    private static readonly Dictionary<string, (long Ticks, long Length, bool Valid)> DesktopSigCache = new(StringComparer.OrdinalIgnoreCase);

    private static bool VerifyDesktopSignatureCached(string path, bool msixColdChainFallback)
    {
        if (string.IsNullOrEmpty(path)) return false;
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists) return false;
        }
        catch { return false; }

        long ticks = fi.LastWriteTimeUtc.Ticks;
        long len = fi.Length;
        string key = (msixColdChainFallback ? "msix:" : "std:") + path;
        lock (DesktopSigCacheSync)
        {
            if (DesktopSigCache.TryGetValue(key, out var cached) &&
                cached.Ticks == ticks && cached.Length == len)
                return cached.Valid;
        }

        bool valid = msixColdChainFallback
            ? ClaudeCode.IsSafeLocalFile(path) && ClaudeCode.VerifyAnthropicSignature(path, allowMsixColdChainFallback: true).Valid
            : ClaudeCode.IsValidAnthropicDesktopExe(path);

        try
        {
            var after = new FileInfo(path);
            if (!after.Exists || after.LastWriteTimeUtc.Ticks != ticks || after.Length != len)
                return false;
            lock (DesktopSigCacheSync)
            {
                if (DesktopSigCache.Count >= 16) DesktopSigCache.Clear();
                DesktopSigCache[key] = (ticks, len, valid);
            }
        }
        catch { return false; }

        return valid;
    }

    private static bool IsValidSignedDesktop(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        return VerifyDesktopSignatureCached(path, IsMsixClaudePath(path));
    }

    private static bool IsValidNonMsixDesktop(string path) =>
        VerifyDesktopSignatureCached(path, msixColdChainFallback: false);

    private static Version ParseMsixVersion(string exePath)
    {
        try
        {
            string? pkgName = Directory.GetParent(exePath)?.Parent?.Name;
            if (pkgName is not null && pkgName.StartsWith("Claude_", StringComparison.OrdinalIgnoreCase))
            {
                int idx = pkgName.IndexOf("_x64__", StringComparison.OrdinalIgnoreCase);
                if (idx > "Claude_".Length && Version.TryParse(pkgName["Claude_".Length..idx], out var v))
                    return v;
            }
        }
        catch { }
        return new Version(0, 0, 0, 0);
    }

    private static Version ParseAppDirVersion(string dirName)
    {
        if (!dirName.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
            return new Version(0, 0);
        string raw = dirName[4..];
        int dash = raw.IndexOf('-');
        if (dash >= 0) raw = raw[..dash];
        return Version.TryParse(raw, out var v) ? v : new Version(0, 0);
    }

    private (string Path, bool IsMsix)? FindOfficialDesktop() => FindOfficialDesktop(ownerProfile);

    internal static (string Path, bool IsMsix)? FindOfficialDesktop(string? profile)
    {
        try
        {
            var msix = Versions()
                .OrderByDescending(ParseMsixVersion)
                .ThenByDescending(p => p, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault();
            if (msix is not null)
                return (msix, true);
        }
        catch { }

        try
        {
            if (!string.IsNullOrWhiteSpace(profile) && Directory.Exists(profile))
            {
                string local = Path.Combine(profile, "AppData", "Local");
                string squirrelRoot = Path.Combine(local, "AnthropicClaude");
                if (Directory.Exists(squirrelRoot) &&
                    (File.GetAttributes(squirrelRoot) & FileAttributes.ReparsePoint) == 0)
                {
                    var appDirs = Directory.EnumerateDirectories(squirrelRoot, "app-*")
                        .Where(d => (File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0)
                        .OrderByDescending(d => ParseAppDirVersion(Path.GetFileName(d)))
                        .ThenByDescending(d => d, StringComparer.OrdinalIgnoreCase);
                    foreach (var dir in appDirs)
                    {
                        string exe = Path.Combine(dir, "Claude.exe");
                        if (IsValidNonMsixDesktop(exe))
                            return (Path.GetFullPath(exe), false);
                    }
                }
                string programsExe = Path.Combine(local, "Programs", "Claude", "Claude.exe");
                if (IsValidNonMsixDesktop(programsExe))
                    return (Path.GetFullPath(programsExe), false);
            }

            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrWhiteSpace(pf))
            {
                string pfExe = Path.Combine(pf, "Anthropic", "Claude", "Claude.exe");
                if (IsValidNonMsixDesktop(pfExe))
                    return (Path.GetFullPath(pfExe), false);
            }
        }
        catch { }

        return null;
    }

    private static void PersistClaudePath(string path)
    {
        string target = Path.Combine(GuardProtocol.Home, "claude.path");
        File.WriteAllText(target, path, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private void SignalPackageWake()
    {
        try { packageWake.Release(); }
        catch (SemaphoreFullException) { }
        catch (ObjectDisposedException) { }
    }

    private void EnsureWatchers()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var desired = new List<(string Dir, bool IncludeSubdirs, Func<string?, string?, bool> Match)>();

        static bool ContainsClaude(string? fullPath, string? name) =>
            (fullPath is not null && fullPath.Contains("Claude", StringComparison.OrdinalIgnoreCase)) ||
            (name is not null && name.Contains("Claude", StringComparison.OrdinalIgnoreCase));

        static bool ContainsSquirrel(string? fullPath, string? name) =>
            ContainsClaude(fullPath, name) ||
            (fullPath is not null && fullPath.Contains("app-", StringComparison.OrdinalIgnoreCase)) ||
            (name is not null && name.StartsWith("app-", StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(pf))
        {
            string windowsApps = Path.Combine(pf, "WindowsApps");
            if (Directory.Exists(windowsApps))
                desired.Add((windowsApps, true, ContainsClaude));
            string pfAnthropic = Path.Combine(pf, "Anthropic");
            if (Directory.Exists(pfAnthropic))
                desired.Add((pfAnthropic, true, ContainsClaude));
            else if (Directory.Exists(pf))
                desired.Add((pf, false, (_, name) =>
                    string.Equals(name, "Anthropic", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, "WindowsApps", StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(ownerProfile))
        {
            string local = Path.Combine(ownerProfile, "AppData", "Local");
            if (Directory.Exists(local))
            {
                desired.Add((local, false, (_, name) =>
                    string.Equals(name, "AnthropicClaude", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, "Programs", StringComparison.OrdinalIgnoreCase)));
                string squirrel = Path.Combine(local, "AnthropicClaude");
                if (Directory.Exists(squirrel))
                    desired.Add((squirrel, true, ContainsSquirrel));
                string programs = Path.Combine(local, "Programs");
                if (Directory.Exists(programs))
                    desired.Add((programs, true, ContainsClaude));
            }
        }

        string[] selected;
        lock (stateSync) selected = thirdPartySelection;
        foreach (string dir in ThirdPartyCatalog.WatchDirectories(ownerProfile, selected))
        {
            desired.Add((dir, true, (_, name) =>
            {
                if (name is null || (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                    !Path.GetFileName(name).Equals("facts.json", StringComparison.OrdinalIgnoreCase) &&
                    !Path.GetFileName(name).StartsWith("build-", StringComparison.OrdinalIgnoreCase))) return false;
                Interlocked.Exchange(ref thirdPartyScanPending, 1);
                return true;
            }));
        }
        lock (watcherSync)
        {
            if (stop.IsCancellationRequested) return;
            var desiredKeys = new HashSet<string>(desired.Select(d => d.Dir), StringComparer.OrdinalIgnoreCase);
            foreach (var key in watchers.Keys.Where(k => !desiredKeys.Contains(k) || !Directory.Exists(k)).ToArray())
            {
                if (watchers.Remove(key, out var old))
                {
                    try { old.EnableRaisingEvents = false; old.Dispose(); }
                    catch { }
                }
            }
            foreach (var (dir, includeSubdirs, match) in desired)
            {
                if (watchers.ContainsKey(dir)) continue;
                try
                {
                    var fsw = new FileSystemWatcher(dir)
                    {
                        IncludeSubdirectories = includeSubdirs,
                        NotifyFilter = NotifyFilters.DirectoryName | NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                    };
                    string capturedDir = dir;
                    void OnFsEvent(object? _, FileSystemEventArgs e)
                    {
                        try
                        {
                            if (match(e.FullPath, e.Name)) SignalPackageWake();
                        }
                        catch { }
                    }
                    void OnRenamed(object? _, RenamedEventArgs e)
                    {
                        try
                        {
                            if (match(e.FullPath, e.Name) || match(e.OldFullPath, e.OldName)) SignalPackageWake();
                        }
                        catch { }
                    }
                    void OnError(object? _, ErrorEventArgs e)
                    {
                        lock (watcherSync)
                        {
                            if (watchers.Remove(capturedDir, out var broken))
                            {
                                try { broken.Dispose(); } catch { }
                            }
                        }
                        SignalPackageWake();
                    }
                    fsw.Created += OnFsEvent;
                    fsw.Changed += OnFsEvent;
                    fsw.Deleted += OnFsEvent;
                    fsw.Renamed += OnRenamed;
                    fsw.Error += OnError;
                    fsw.EnableRaisingEvents = true;
                    watchers[dir] = fsw;
                }
                catch { /* Best-effort watcher; 1s MonitorPackages poll guarantees detection. */ }
            }
        }
    }

    private void DisposeWatchers()
    {
        lock (watcherSync)
        {
            foreach (var fsw in watchers.Values)
            {
                try { fsw.EnableRaisingEvents = false; fsw.Dispose(); }
                catch { }
            }
            watchers.Clear();
        }
    }

    protected override void OnStart(string[] args)
    {
        string Read(string file) => File.ReadAllText(Path.Combine(GuardProtocol.Home, file)).Trim();
        owner = new SecurityIdentifier(Read("owner.sid")).Value;
        ownerProfile = ClaudeCode.ResolveUserProfile(owner);
        releaseMode = Read("release.mode");
        bool isSignedMode = string.Equals(releaseMode, "signed", StringComparison.OrdinalIgnoreCase);
        app = Read("claude.path");
        if (string.IsNullOrEmpty(app))
        {
            app = "";
            isMsixApp = false;
        }
        else if (IsMsixClaudePath(app))
        {
            isMsixApp = true;
            if (!File.Exists(app))
            {
                var newest = Versions()
                    .OrderByDescending(ParseMsixVersion)
                    .ThenByDescending(p => p, StringComparer.OrdinalIgnoreCase)
                    .FirstOrDefault();
                if (newest is not null)
                {
                    app = newest;
                    if (isSignedMode && IsValidSignedDesktop(newest))
                    {
                        try { PersistClaudePath(newest); } catch { }
                    }
                    else
                    {
                        stale = true;
                    }
                }
                else if (isSignedMode)
                {
                    var found = FindOfficialDesktop();
                    if (found is { Path: var fp, IsMsix: var fi } && IsValidSignedDesktop(fp))
                    {
                        app = fp;
                        isMsixApp = fi;
                        try { PersistClaudePath(fp); } catch { }
                    }
                    else
                    {
                        app = "";
                        isMsixApp = false;
                        try { PersistClaudePath(""); } catch { }
                    }
                }
                else
                {
                    app = "";
                    isMsixApp = false;
                    stale = true;
                }
            }
        }
        else if (File.Exists(app))
        {
            if (!ClaudeCode.IsValidAnthropicDesktopExe(app))
                throw new InvalidDataException("Claude package identity changed.");
            isMsixApp = false;
        }
        else if (Path.IsPathFullyQualified(app) && app.EndsWith(@"\Claude.exe", StringComparison.OrdinalIgnoreCase))
        {
            if (isSignedMode)
            {
                var found = FindOfficialDesktop();
                if (found is { Path: var fp, IsMsix: var fi } && IsValidSignedDesktop(fp))
                {
                    app = fp;
                    isMsixApp = fi;
                    try { PersistClaudePath(fp); } catch { }
                }
                else
                {
                    app = "";
                    isMsixApp = false;
                    try { PersistClaudePath(""); } catch { }
                }
            }
            else
            {
                app = "";
                isMsixApp = false;
                stale = true;
            }
        }
        else
        {
            throw new InvalidDataException("Claude package identity changed.");
        }
        var initialCode = ClaudeCode.Discover(ownerProfile, null, owner);
        List<string> denyCode = [], allowCode = [];
        foreach (var item in initialCode)
        {
            denyCode.Add(item.Path);
            if (item.SignatureValid) allowCode.Add(item.Path);
            try
            {
                var fi = new FileInfo(item.Path);
                if (fi.Exists) codeCache[item.Path] = (fi.LastWriteTimeUtc.Ticks, fi.Length, item.SignatureValid);
            }
            catch { }
        }
        appliedCodeDeny.UnionWith(denyCode);
        appliedCodeAllow.UnionWith(allowCode);
        claudeCodeAllowedCount = allowCode.Count;
        claudeCodeInvalidCount = denyCode.Count - allowCode.Count;
        events = new WfpEvents();
        string initialFamily = isMsixApp || string.IsNullOrEmpty(app) ? GuardProtocol.Family : "";
        guard = new WfpGuard(app, initialFamily, GuardProtocol.Worker, denyCode, allowCode, events);
        suspended = ReadSuspended();
        bootGuard = ReadBootGuard();
        thirdPartySelection = ReadThirdPartySelection();
        if (!string.IsNullOrEmpty(app)) initialVersions.Add(app);
        if (suspended)
        {
            WfpGuard.Uninstall();
            appliedCodeDeny.Clear();
            appliedCodeAllow.Clear();
            if (isMsixApp || string.IsNullOrEmpty(app))
                foreach (var path in Versions()) initialVersions.Add(path);
        }
        else
        {
            guard.Install();
            if (!string.IsNullOrEmpty(app)) covered.Add(app);
            if (isMsixApp || string.IsNullOrEmpty(app))
            {
                foreach (var path in Versions())
                {
                    Cover(path);
                    initialVersions.Add(path);
                }
            }
            if (bootGuard)
            {
                try { guard.SetBootGuard(true); }
                catch { bootGuard = guard.BootGuardActive; }
            }
            ApplyThirdPartyLocked(ThirdPartyPlan.Discover(thirdPartySelection, ownerProfile));
        }
        if (!suspended)
            events.SyncSubscription(guard.ProtectedAppIds());
        else
            events.Unsubscribe();
        (approved, audit, signedMode) = EvaluateReleaseMode(releaseMode, stale, app, Hash, IsValidSignedDesktop);
        if (!suspended && string.IsNullOrEmpty(app))
            TryAdoptDesktopOnDemand(allowWhenEmpty: true);
        if (Hash(GuardProtocol.Worker) != GuardProtocol.WorkerHash || (!suspended && !guard.Check()))
            throw new InvalidDataException("Protection integrity check failed.");
        EnsureWatchers();
        packageMonitor = Task.Run(MonitorPackages);
        runner = Task.Run(RunServer);
    }

    private void TryAdoptDesktopOnDemand(bool allowWhenEmpty)
    {
        string currentApp;
        bool currentSigned;
        lock (stateSync)
        {
            if (suspended) return;
            currentApp = app;
            currentSigned = signedMode;
        }
        bool empty = string.IsNullOrEmpty(currentApp);
        if (empty && !allowWhenEmpty) return;
        if (!empty && !(currentSigned && !File.Exists(currentApp))) return;

        var allMsix = Versions().ToArray();
        var found = FindOfficialDesktop();
        if (found is { Path: var foundPath, IsMsix: var foundIsMsix })
        {
            bool sigOk = IsValidSignedDesktop(foundPath);
            lock (stateSync)
            {
                if (suspended || !string.Equals(app, currentApp, StringComparison.OrdinalIgnoreCase)) return;
                if (sigOk && File.Exists(foundPath))
                {
                    guard!.AdoptDesktop(foundPath, foundIsMsix ? GuardProtocol.Family : "");
                    events?.SyncSubscription(guard.ProtectedAppIds());
                    desktopGeneration++;
                    app = foundPath;
                    isMsixApp = foundIsMsix;
                    covered.Add(foundPath);
                    initialVersions.Add(foundPath);
                    foreach (var v in allMsix)
                    {
                        if (!covered.Contains(v)) Cover(v);
                        initialVersions.Add(v);
                    }
                    if (signedMode) stale = false;
                    try { PersistClaudePath(foundPath); } catch { }
                    (approved, audit, signedMode) = EvaluateReleaseMode(releaseMode, stale, app, Hash, IsValidSignedDesktop);
                }
                else if (foundIsMsix)
                {
                    guard!.Block();
                    foreach (var v in allMsix)
                        if (!covered.Contains(v)) Cover(v);
                }
            }
        }
        else if (!empty && currentSigned && !File.Exists(currentApp))
        {
            lock (stateSync)
            {
                if (suspended || !string.Equals(app, currentApp, StringComparison.OrdinalIgnoreCase)) return;
                if (!File.Exists(app))
                {
                    guard!.Block();
                    guard.AdoptDesktop("", GuardProtocol.Family);
                    events?.SyncSubscription(guard.ProtectedAppIds());
                    desktopGeneration++;
                    app = "";
                    isMsixApp = false;
                    stale = false;
                    try { PersistClaudePath(""); } catch { }
                    (approved, audit, signedMode) = EvaluateReleaseMode(releaseMode, stale, app, Hash, IsValidSignedDesktop);
                }
            }
        }
        else if (allMsix.Length > 0)
        {
            lock (stateSync)
            {
                if (suspended) return;
                foreach (var v in allMsix)
                    if (!covered.Contains(v)) Cover(v);
            }
        }
    }

    private static IEnumerable<string> Versions()
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        if (!Directory.Exists(dir)) yield break;
        foreach (var folder in Directory.EnumerateDirectories(dir, "Claude_*_x64__pzs8sxrjxfjjc"))
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(folder),
                @"^Claude_\d+\.\d+\.\d+\.\d+_x64__pzs8sxrjxfjjc$")) continue;
            var exe = Path.Combine(folder, "app", "Claude.exe");
            if (!File.Exists(exe)) continue;
            if (new[] { folder, Path.GetDirectoryName(exe)!, exe }.Any(p =>
                File.GetAttributes(p).HasFlag(FileAttributes.ReparsePoint))) continue;
            yield return exe;
        }
    }

    private void Cover(string path)
    {
        if (string.IsNullOrEmpty(path) || covered.Contains(path)) return;
        using var other = new WfpGuard(path, IsMsixClaudePath(path) ? GuardProtocol.Family : "", GuardProtocol.Worker, events: events);
        other.Install();
        covered.Add(path);
    }

    private void SyncBootGuardLocked(bool requested)
    {
        if (suspended) return;
        if (requested == guard!.BootGuardActive && requested == bootGuard) return;
        try
        {
            guard.SetBootGuard(requested);
            WriteBootGuard(requested);
            bootGuard = requested;
        }
        catch
        {
            bootGuard = guard.BootGuardActive;
        }
    }

    private (List<string> Deny, List<string> Allow) ScanClaudeCode(string[]? extra = null)
    {
        string[] activeExtra;
        lock (codeCacheSync)
        {
            if (extra is not null)
                extraCodePaths = ClaudeCode.ParseExtraPaths(string.Join('\n', extra));
            activeExtra = extraCodePaths;
        }

        var candidates = ClaudeCode.EnumerateCandidates(ownerProfile, activeExtra, owner).Select(x => x.Path);
        List<string> deny = [], allow = [];
        foreach (var path in candidates)
        {
            FileInfo fi;
            try
            {
                fi = new FileInfo(path);
                if (!fi.Exists) continue;
            }
            catch { continue; }

            long ticks = fi.LastWriteTimeUtc.Ticks;
            long len = fi.Length;
            bool valid = false;
            bool hit = false;
            lock (codeCacheSync)
            {
                if (codeCache.TryGetValue(path, out var cached) && cached.Ticks == ticks && cached.Length == len)
                {
                    valid = cached.Valid;
                    hit = true;
                }
            }
            if (!hit)
            {
                valid = ClaudeCode.VerifyAnthropicSignature(path).Valid;
                try
                {
                    var after = new FileInfo(path);
                    if (!after.Exists || after.LastWriteTimeUtc.Ticks != ticks || after.Length != len)
                        valid = false;
                    else
                        lock (codeCacheSync) codeCache[path] = (ticks, len, valid);
                }
                catch { valid = false; }
            }
            deny.Add(path);
            if (valid) allow.Add(path);
        }
        return (deny, allow);
    }

    private void ApplyClaudeCodeLocked(List<string> deny, List<string> allow)
    {
        if (suspended) return;
        bool changed = !appliedCodeDeny.SetEquals(deny) || !appliedCodeAllow.SetEquals(allow);
        if (changed)
        {
            guard!.UpdateClaudeCode(deny, allow);
            events?.SyncSubscription(guard.ProtectedAppIds());
            appliedCodeDeny.Clear();
            appliedCodeDeny.UnionWith(deny);
            appliedCodeAllow.Clear();
            appliedCodeAllow.UnionWith(allow);
        }
        claudeCodeAllowedCount = allow.Count;
        claudeCodeInvalidCount = deny.Count - allow.Count;
    }

    private void ApplyThirdPartyLocked(ThirdPartyPlan plan)
    {
        if (suspended) return;
        plan = plan.RetainDuringUpdate(appliedThirdParty, ClaudeCode.IsSafeLocalFile);
        if (!thirdPartySelection.SequenceEqual(plan.Selection))
        {
            WriteThirdPartySelection(plan.Selection);
            thirdPartySelection = plan.Selection;
            SignalPackageWake();
        }
        if (appliedThirdParty is null ||
            !appliedThirdParty.Paths.SequenceEqual(plan.Paths, StringComparer.OrdinalIgnoreCase))
        {
            appliedThirdParty = null;
            guard!.UpdateThirdPartyApps(plan.Apps);
            events?.SyncSubscription(guard.ProtectedAppIds());
        }
        appliedThirdParty = plan;
    }

    private void RefreshThirdParty()
    {
        string[] selection;
        lock (stateSync) selection = thirdPartySelection;
        if (selection.Length == 0) return;
        var plan = ThirdPartyPlan.Discover(selection, ownerProfile);
        // A user may have deselected an app while discovery was in progress.
        lock (stateSync)
            if (ReferenceEquals(selection, thirdPartySelection)) ApplyThirdPartyLocked(plan);
    }

    private Reply WithThirdPartyScopeLocked(Reply reply)
    {
        var active = suspended ? null : appliedThirdParty;
        if (reply.Code == "Events" && active is { Paths.Length: > 0 } && !guard!.Check()) active = null;
        return reply with
        {
            ThirdPartySelection = thirdPartySelection,
            ThirdPartyApps = active?.Covered ?? [],
            ThirdPartyPaths = active?.Paths ?? []
        };
    }

    private void RefreshClaudeCode(string[]? extra = null)
    {
        var (deny, allow) = ScanClaudeCode(extra);
        lock (stateSync) ApplyClaudeCodeLocked(deny, allow);
    }

    // The package SID is a second line of defence. Full-trust executables can
    // require new path filters. No assumption of atomicity with package deployment.
    private async Task MonitorPackages()
    {
        bool firstPass = true;
        long nextCodeScan = Environment.TickCount64 + 15000;
        while (!stop.IsCancellationRequested)
        {
            if (!firstPass)
            {
                try { await packageWake.WaitAsync(10000, stop.Token); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            }
            firstPass = false;
            if (suspended) continue;
            if (Interlocked.Exchange(ref thirdPartyScanPending, 0) != 0)
            {
                try { RefreshThirdParty(); }
                catch { lock (stateSync) if (!suspended) guard!.Block(); }
            }
            try
            {
                EnsureWatchers();
                string currentApp;
                bool currentIsMsix;
                bool currentSignedMode;
                lock (stateSync)
                {
                    if (suspended) continue;
                    currentApp = app;
                    currentIsMsix = isMsixApp;
                    currentSignedMode = signedMode;
                }

                if (string.IsNullOrEmpty(currentApp))
                {
                    TryAdoptDesktopOnDemand(allowWhenEmpty: true);
                }
                else if (currentSignedMode)
                {
                    var allMsix = Versions().ToArray();
                    var found = FindOfficialDesktop();
                    bool appExists = File.Exists(currentApp);

                    if (!appExists && found is null)
                    {
                        lock (stateSync)
                        {
                            if (suspended || !string.Equals(app, currentApp, StringComparison.OrdinalIgnoreCase)) continue;
                            if (!File.Exists(app))
                            {
                                guard!.Block();
                                guard.AdoptDesktop("", GuardProtocol.Family);
                                events?.SyncSubscription(guard.ProtectedAppIds());
                                desktopGeneration++;
                                app = "";
                                isMsixApp = false;
                                stale = false;
                                try { PersistClaudePath(""); } catch { }
                                (approved, audit, signedMode) = EvaluateReleaseMode(releaseMode, stale, app, Hash, IsValidSignedDesktop);
                            }
                        }
                    }
                    else if (found is { Path: var foundPath, IsMsix: var foundIsMsix } &&
                        !string.Equals(foundPath, currentApp, StringComparison.OrdinalIgnoreCase))
                    {
                        bool sigOk = IsValidSignedDesktop(foundPath);

                        lock (stateSync)
                        {
                            if (suspended || !string.Equals(app, currentApp, StringComparison.OrdinalIgnoreCase)) continue;
                            if (isMsixApp && File.Exists(app) && !covered.Contains(app)) Cover(app);
                            foreach (var v in allMsix)
                                if (!covered.Contains(v)) Cover(v);

                            if (sigOk && File.Exists(foundPath))
                            {
                                guard!.AdoptDesktop(foundPath, foundIsMsix ? GuardProtocol.Family : "");
                                events?.SyncSubscription(guard.ProtectedAppIds());
                                desktopGeneration++;
                                app = foundPath;
                                isMsixApp = foundIsMsix;
                                covered.Add(foundPath);
                                initialVersions.Add(foundPath);
                                foreach (var v in allMsix) initialVersions.Add(v);
                                stale = false;
                                try { PersistClaudePath(foundPath); } catch { }
                                (approved, audit, signedMode) = EvaluateReleaseMode(releaseMode, stale, app, Hash, IsValidSignedDesktop);
                            }
                            else
                            {
                                guard!.Block();
                                approved = audit = false;
                            }
                        }
                    }
                    else
                    {
                        bool sigOk = appExists && IsValidSignedDesktop(currentApp);
                        lock (stateSync)
                        {
                            if (suspended || !string.Equals(app, currentApp, StringComparison.OrdinalIgnoreCase)) continue;
                            foreach (var v in allMsix)
                                if (!covered.Contains(v)) Cover(v);
                            if (!sigOk)
                            {
                                approved = audit = false;
                                guard!.Block();
                            }
                            else if (!approved && !stale)
                            {
                                (approved, audit, signedMode) = EvaluateReleaseMode(releaseMode, stale, app, Hash, IsValidSignedDesktop);
                            }
                        }
                    }
                }
                else
                {
                    if (currentIsMsix)
                    {
                        var files = Versions().ToArray();
                        bool needsAction;
                        lock (stateSync)
                        {
                            if (suspended) continue;
                            needsAction = !File.Exists(app) || files.Any(path => !covered.Contains(path));
                            if (needsAction)
                            {
                                stale = true;
                                approved = audit = false;
                                guard!.Block();
                            }
                        }
                        if (needsAction)
                        {
                            foreach (var file in files)
                            {
                                lock (stateSync)
                                {
                                    if (suspended) break;
                                    Cover(file);
                                }
                            }
                        }
                    }
                    else
                    {
                        bool missing = !File.Exists(currentApp) || !IsValidNonMsixDesktop(currentApp);
                        if (missing)
                        {
                            lock (stateSync)
                            {
                                if (suspended) continue;
                                stale = true;
                                approved = audit = false;
                                guard!.Block();
                            }
                        }
                    }
                }
            }
            catch
            {
                lock (stateSync)
                {
                    if (suspended) continue;
                    stale = true;
                    approved = audit = false;
                    guard!.Block();
                }
            }
            if (Environment.TickCount64 >= nextCodeScan)
            {
                nextCodeScan = Environment.TickCount64 + 15000;
                if (suspended) continue;
                try
                {
                    RefreshThirdParty();
                    RefreshClaudeCode();
                }
                catch
                {
                    lock (stateSync) if (!suspended) guard!.Block();
                }
            }
        }
    }

    protected override void OnStop()
    {
        stop.Cancel();
        DisposeWatchers();
        try { Task.WhenAll(runner ?? Task.CompletedTask, packageMonitor ?? Task.CompletedTask).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { }
        finally
        {
            events?.Dispose();
            guard?.Dispose();
            packageWake.Dispose();
        }
    }
    protected override void OnShutdown() => OnStop();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int pid);

    private static bool MatchesProcess(int pid, string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        try
        {
            using var p = Process.GetProcessById(pid);
            return string.Equals(p.MainModule?.FileName, path, StringComparison.OrdinalIgnoreCase) && !p.HasExited;
        }
        catch { return false; }
    }

    private async Task RunServer()
    {
        var acl = new PipeSecurity();
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(owner),
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        while (!stop.IsCancellationRequested)
        {
            bool authorized = false;
            try
            {
                using var pipe = NamedPipeServerStreamAcl.Create(GuardProtocol.Pipe, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 8192, 8192, acl);
                await pipe.WaitForConnectionAsync(stop.Token);
                if (GetNamedPipeClientProcessId(pipe.SafePipeHandle, out int pid) &&
                    MatchesProcess(pid, Path.Combine(GuardProtocol.Home, "app", "ProxyProtect-Claude.exe")))
                {
                    authorized = true;
                    await Serve(pipe);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            catch (Exception) when (!stop.IsCancellationRequested)
            {
                if (!authorized)
                {
                    try { await Task.Delay(35, stop.Token); }
                    catch (OperationCanceledException) { break; }
                }
            }
            finally
            {
                try { lock (stateSync) guard!.Block(); }
                catch (Exception ex) { Environment.FailFast("Could not revoke network access.", ex); }
            }
        }
    }

    private bool ValidatePrepare(Request q, out string normalizedHost, out int upOwner)
    {
        normalizedHost = "";
        upOwner = 0;
        if (q.LocalPort is < 30000 or > 46000 || LocalPorts.Owner(q.LocalPort) != 0) return false;
        switch (q.UpstreamMode)
        {
            case "direct":
                if (q.UpstreamProtocol is not ("tcp" or "udp") || q.UpstreamPort is < 1 or > 65535 ||
                    !IPAddress.TryParse(q.Host, out var ip) || !GuardProtocol.PublicIp(ip))
                    return false;
                normalizedHost = ip.ToString();
                return true;
            case "loopback":
                if (q.Host != "127.0.0.1" || q.UpstreamPort is < 1 or > 65535 ||
                    q.UpstreamPort == q.LocalPort || q.UpstreamProtocol != "tcp")
                    return false;
                int ownerPid = LocalPorts.Owner(q.UpstreamPort);
                if (ownerPid <= 0 || ownerPid == Environment.ProcessId ||
                    MatchesProcess(ownerPid, GuardProtocol.Worker) || MatchesProcess(ownerPid, app))
                    return false;
                normalizedHost = "127.0.0.1";
                upOwner = ownerPid;
                return true;
            case "interface":
                if (q.UpstreamProtocol != "tcp" || q.InterfaceLuid == 0 ||
                    !WfpNative.IsVirtualInterfaceUp(q.InterfaceLuid))
                    return false;
                return true;
            default:
                return false;
        }
    }

    private bool UpstreamStillValid(Request p, int upOwner) => p.UpstreamMode switch
    {
        "direct" => true,
        "loopback" => upOwner > 0 && LocalPorts.Owner(p.UpstreamPort) == upOwner &&
            !MatchesProcess(upOwner, GuardProtocol.Worker) && !MatchesProcess(upOwner, app),
        "interface" => p.InterfaceLuid != 0 && WfpNative.IsVirtualInterfaceUp(p.InterfaceLuid),
        _ => false
    };

    private async Task Serve(Stream pipe)
    {
        Request? pending = null;
        int worker = 0, upstreamOwner = 0, leaseGen = 0;
        while (!stop.IsCancellationRequested)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            deadline.CancelAfter(worker == 0 ? 12000 : 5000);
            var q = await GuardProtocol.Read<Request>(pipe, deadline.Token);
            ThirdPartyPlan? thirdPartyPlan = null;
            (List<string> Deny, List<string> Allow)? refreshedCode = null;
            if (q.Op == "Block")
            {
                bool wasSuspended;
                lock (stateSync)
                {
                    guard!.Block();
                    pending = null; worker = 0; upstreamOwner = 0;
                    wasSuspended = suspended;
                }
                if (!wasSuspended)
                {
                    try { TryAdoptDesktopOnDemand(allowWhenEmpty: true); }
                    catch { }
                }
                string[] selected = q.ThirdPartyApps is null ? thirdPartySelection : ThirdPartyPlan.Normalize(q.ThirdPartyApps);
                thirdPartyPlan = ThirdPartyPlan.Discover(selected, ownerProfile);
                refreshedCode = ScanClaudeCode(q.ExtraClaudeCodePaths);
            }
            else if (q.Op == "Prepare" && pending is null && worker == 0)
            {
                thirdPartyPlan = ThirdPartyPlan.Discover(thirdPartySelection, ownerProfile);
                refreshedCode = ScanClaudeCode(q.ExtraClaudeCodePaths);
            }
            Reply reply;
            bool adoptAfterRearm = false;
            lock (stateSync)
            {
                switch (q.Op)
                {
                    case "Events":
                        var (totalDrops, recentDrops) = events is not null ? events.Snapshot(WfpEvents.MaxIpcEvents) : (0L, []);
                        reply = new(true, "Events",
                            TotalDrops: totalDrops,
                            RecentDrops: recentDrops,
                            BootGuardActive: guard!.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    case "Release":
                        guard!.Release();
                        appliedThirdParty = null;
                        events?.Unsubscribe();
                        covered.Clear();
                        appliedCodeDeny.Clear();
                        appliedCodeAllow.Clear();
                        pending = null; worker = 0; upstreamOwner = 0;
                        suspended = true;
                        WriteSuspended(true);
                        reply = new(true, "Released",
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: false,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    case "Block":
                        guard!.Block();
                        pending = null; worker = 0; upstreamOwner = 0;
                        bool rearm = suspended;
                        bool ok = !rearm && guard.Check();
                        if (!ok)
                        {
                            try
                            {
                                if (rearm) WriteSuspended(false);
                                suspended = false;
                                guard.Install();
                                covered.Clear();
                                if (!string.IsNullOrEmpty(app)) covered.Add(app);
                                if (isMsixApp)
                                {
                                    var currentVersions = Versions().ToArray();
                                    if (!File.Exists(app) || currentVersions.Any(path => !initialVersions.Contains(path)))
                                    {
                                        if (!signedMode)
                                        {
                                            stale = true;
                                            approved = audit = false;
                                        }
                                        else
                                        {
                                            approved = false;
                                            SignalPackageWake();
                                        }
                                    }
                                    foreach (var path in currentVersions)
                                        if (!covered.Contains(path)) Cover(path);
                                }
                                else if (!string.IsNullOrEmpty(app))
                                {
                                    if (!File.Exists(app) || !IsValidNonMsixDesktop(app))
                                    {
                                        if (!signedMode)
                                        {
                                            stale = true;
                                            approved = audit = false;
                                        }
                                        else
                                        {
                                            approved = false;
                                            SignalPackageWake();
                                        }
                                    }
                                }
                                else
                                {
                                    foreach (var path in Versions())
                                        if (!covered.Contains(path)) Cover(path);
                                    SignalPackageWake();
                                }
                                ok = guard.Check();
                            }
                            catch { ok = false; }
                        }
                        if (ok) events?.SyncSubscription(guard.ProtectedAppIds());
                        else events?.Unsubscribe();
                        if (rearm && ok && (string.IsNullOrEmpty(app) || (signedMode && !File.Exists(app))))
                            adoptAfterRearm = true;
                        if (ok && refreshedCode is { } blockCode)
                        {
                            try { ApplyClaudeCodeLocked(blockCode.Deny, blockCode.Allow); }
                            catch { ok = false; }
                        }
                        if (ok) SyncBootGuardLocked(q.BootGuard);
                        if (ok) ApplyThirdPartyLocked(thirdPartyPlan!);
                        reply = new(ok, approved ? "Ready" : audit ? "Audit" : "Unverified", app, approved,
                            claudeCodeAllowedCount, claudeCodeInvalidCount,
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: guard.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    case "Prepare" when !suspended && !stale && (approved || audit) && pending is null && worker == 0 &&
                        ValidatePrepare(q, out var host, out var upOwner):
                        if (refreshedCode is { } prepCode)
                            ApplyClaudeCodeLocked(prepCode.Deny, prepCode.Allow);
                        SyncBootGuardLocked(q.BootGuard);
                        ApplyThirdPartyLocked(thirdPartyPlan!);
                        guard!.SetAccess(q.LocalPort, host.Length > 0 ? [host] : [], q.UpstreamPort, false,
                            q.ProtectClaudeCode, q.UpstreamMode, q.UpstreamProtocol, q.InterfaceLuid);
                        pending = q with { Host = host };
                        upstreamOwner = upOwner;
                        leaseGen = desktopGeneration;
                        reply = new(guard.Check(), "Prepared",
                            ClaudeCodeAllowed: claudeCodeAllowedCount, ClaudeCodeInvalid: claudeCodeInvalidCount,
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: guard.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    case "Enable" when !suspended && !stale && (approved || audit) && worker == 0 && pending is not null &&
                        leaseGen == desktopGeneration && guard!.HasActiveLease && q.WorkerPid > 0 &&
                        q.WorkerPid != upstreamOwner &&
                        LocalPorts.Owner(pending.LocalPort) == q.WorkerPid && MatchesProcess(q.WorkerPid, GuardProtocol.Worker) &&
                        UpstreamStillValid(pending, upstreamOwner):
                        guard!.SetAccess(pending.LocalPort, pending.Host.Length > 0 ? [pending.Host] : [], pending.UpstreamPort, true,
                            pending.ProtectClaudeCode, pending.UpstreamMode, pending.UpstreamProtocol, pending.InterfaceLuid);
                        worker = q.WorkerPid;
                        reply = new(guard.Check(), "Enabled",
                            ClaudeCodeAllowed: claudeCodeAllowedCount, ClaudeCodeInvalid: claudeCodeInvalidCount,
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: guard.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    case "Renew" when !suspended && !stale && (approved || audit) && worker > 0 && pending is not null &&
                        leaseGen == desktopGeneration && guard!.HasActiveLease &&
                        LocalPorts.Owner(pending.LocalPort) == worker && MatchesProcess(worker, GuardProtocol.Worker) &&
                        UpstreamStillValid(pending, upstreamOwner):
                        reply = new(guard!.Check(), "Live",
                            ClaudeCodeAllowed: claudeCodeAllowedCount, ClaudeCodeInvalid: claudeCodeInvalidCount,
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: guard.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    default: return;
                }
                if (!reply.Ok || (stale && q.Op is not ("Block" or "Release" or "Events"))) { guard!.Block(); return; }
                reply = WithThirdPartyScopeLocked(reply);
            }
            if (adoptAfterRearm)
            {
                try { TryAdoptDesktopOnDemand(allowWhenEmpty: true); }
                catch { }
                lock (stateSync)
                {
                    bool okNow = !suspended && guard!.Check();
                    if (okNow && refreshedCode is { } blockCode)
                    {
                        try { ApplyClaudeCodeLocked(blockCode.Deny, blockCode.Allow); }
                        catch { okNow = false; }
                    }
                    if (okNow) SyncBootGuardLocked(q.BootGuard);
                    reply = new(okNow, approved ? "Ready" : audit ? "Audit" : "Unverified", app, approved,
                        claudeCodeAllowedCount, claudeCodeInvalidCount,
                        TotalDrops: events?.TotalDrops ?? 0,
                        BootGuardActive: guard!.BootGuardActive,
                        EventsSubscribed: events?.Subscribed ?? false);
                    if (!reply.Ok) { guard.Block(); return; }
                    reply = WithThirdPartyScopeLocked(reply);
                }
            }
            await GuardProtocol.Write(pipe, reply, deadline.Token);
        }
    }
}
