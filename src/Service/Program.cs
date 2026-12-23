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

internal sealed partial class GuardService : ServiceBase
{
    private readonly CancellationTokenSource stop = new();
    private readonly SemaphoreSlim packageWake = new(0, 1);
    private readonly object stateSync = new();
    private readonly object codePathsSync = new();
    private readonly object watcherSync = new();
    private readonly Dictionary<string, FileSystemWatcher> watchers = new(StringComparer.OrdinalIgnoreCase);
    private CodeScope? appliedCode;
    private Task? runner;
    private Task? routeInspection;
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
    private volatile bool stale, suspended, bootGuard;
    private volatile int claudeCodeAllowedCount, claudeCodeInvalidCount;
    private int desktopGeneration;
    private string[] desktopPaths = [];
    private readonly object desktopScanSync = new();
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

    private static bool IsMsixClaudePath(string candidate) => GuardProtocol.DesktopFamilyForPath(candidate) is not null;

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
    private static readonly Dictionary<string, (long Ticks, long Length)> DesktopSigCache = new(StringComparer.OrdinalIgnoreCase);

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
                return true;
        }

        bool valid = msixColdChainFallback
            ? ClaudeCode.IsSafeLocalFile(path) && ClaudeCode.VerifyAnthropicSignature(path, allowMsixColdChainFallback: true).Valid
            : ClaudeCode.IsValidAnthropicDesktopExe(path);
        // The inner verifier limits retries on transient trust failures. A second
        // permanent negative cache here would prevent recovery until service restart.
        if (!valid) return false;

        try
        {
            var after = new FileInfo(path);
            if (!after.Exists || after.LastWriteTimeUtc.Ticks != ticks || after.Length != len)
                return false;
            lock (DesktopSigCacheSync)
            {
                if (DesktopSigCache.Count >= 16) DesktopSigCache.Clear();
                DesktopSigCache[key] = (ticks, len);
            }
        }
        catch { return false; }

        return true;
    }

    internal static bool NeedsSignedAdoption(string current, string discovered, bool stale) =>
        !string.IsNullOrEmpty(discovered) && (stale || !string.Equals(discovered, current, StringComparison.OrdinalIgnoreCase));

    private static bool IsValidSignedDesktop(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        return VerifyDesktopSignatureCached(path, IsMsixClaudePath(path));
    }

    private static bool IsValidNonMsixDesktop(string path) =>
        VerifyDesktopSignatureCached(path, msixColdChainFallback: false);

    private static Version ParseAppDirVersion(string dirName)
    {
        if (!dirName.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
            return new Version(0, 0);
        string raw = dirName[4..];
        int dash = raw.IndexOf('-');
        if (dash >= 0) raw = raw[..dash];
        return Version.TryParse(raw, out var v) ? v : new Version(0, 0);
    }

    private static string? FindClassicDesktop(string? profile)
    {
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
                            return Path.GetFullPath(exe);
                    }
                }
                string programsExe = Path.Combine(local, "Programs", "Claude", "Claude.exe");
                if (IsValidNonMsixDesktop(programsExe))
                    return Path.GetFullPath(programsExe);
            }

            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrWhiteSpace(pf))
            {
                string pfExe = Path.Combine(pf, "Anthropic", "Claude", "Claude.exe");
                if (IsValidNonMsixDesktop(pfExe))
                    return Path.GetFullPath(pfExe);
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
        signedMode = string.Equals(releaseMode, "signed", StringComparison.OrdinalIgnoreCase);
        string configured = Read("claude.path");
        if (configured.Length != 0 && !IsMsixClaudePath(configured) &&
            (!Path.IsPathFullyQualified(configured) || !configured.EndsWith(@"\Claude.exe", StringComparison.OrdinalIgnoreCase) ||
             configured.StartsWith(GuardProtocol.WindowsAppsRoot + @"\", StringComparison.OrdinalIgnoreCase) ||
             (File.Exists(configured) && !IsValidNonMsixDesktop(configured))))
            throw new InvalidDataException("Claude package identity changed.");

        var versions = Versions().ToArray();
        initialVersions.UnionWith(versions);
        var plan = DiscoverDesktopPlan(configured, versions);
        app = plan.Primary;
        stale = !plan.Valid;
        (approved, audit, signedMode) = EvaluateReleaseMode(releaseMode, stale, app, Hash, IsValidSignedDesktop);
        if (approved && signedMode && !string.Equals(configured, app, StringComparison.OrdinalIgnoreCase))
            try { PersistClaudePath(app); } catch { }
        var (denyCode, allowCode) = ScanClaudeCode();
        claudeCodeAllowedCount = allowCode.Count;
        claudeCodeInvalidCount = denyCode.Count - allowCode.Count;
        events = new WfpEvents();
        guard = new WfpGuard(app, DesktopFamily(app), GuardProtocol.Worker, denyCode, allowCode, events);
        suspended = ReadSuspended();
        bootGuard = ReadBootGuard();
        thirdPartySelection = ReadThirdPartySelection();
        if (suspended)
        {
            WfpGuard.Uninstall();
        }
        else
        {
            guard.SyncAdditionalDesktops(plan.Deny, plan.Allow);
            guard.Install();
            appliedCode = new(denyCode, allowCode);
            desktopPaths = plan.Scope;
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
        if (Hash(GuardProtocol.Worker) != GuardProtocol.WorkerHash || (!suspended && !guard.Check()))
            throw new InvalidDataException("Protection integrity check failed.");
        EnsureWatchers();
        packageMonitor = Task.Run(MonitorPackages);
        runner = Task.Run(RunServer);
        routeInspection = Task.Run(RunRouteInspection);
    }

    private static string DesktopFamily(string path) => path.Length == 0
        ? GuardProtocol.Family : GuardProtocol.DesktopFamilyForPath(path) ?? "";

    internal sealed record DesktopPlan(string Primary, string[] Deny, string[] Allow, bool Valid)
    {
        public string[] Scope => Primary.Length == 0 ? [] : [Primary, .. Allow];
    }

    // Select a single current executable per identity before checking signatures. A broken
    // update must never silently grant its predecessor a new loopback exception.
    internal static DesktopPlan PlanDesktops(string current, string[] versions, bool signed,
        Func<string, bool> verify, Func<string?> findClassic)
    {
        var latest = GuardProtocol.LatestDesktopPaths(versions);
        string primary = current;
        string? classic = findClassic();
        if (signed)
            primary = latest.FirstOrDefault() ?? classic ?? (File.Exists(current) ? current : "");
        // An older, still-installed classic client has no package SID. Keep its path
        // blocked if the user now runs a packaged client.
        var candidates = classic is null ? versions : versions.Append(classic);
        var deny = candidates.Where(p => !p.Equals(primary, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (!signed) return new(primary, deny, [], true);
        bool valid = primary.Length == 0 || verify(primary);
        var other = latest.Skip(1).ToArray();
        foreach (string path in other) valid &= verify(path);
        return new(primary, deny, valid ? other : [], valid);
    }

    private DesktopPlan DiscoverDesktopPlan(string current, string[] versions)
    {
        var plan = PlanDesktops(current, versions, signedMode, IsValidSignedDesktop, () => FindClassicDesktop(ownerProfile));
        if (signedMode) return plan;
        // A manual hash authorizes only the pinned executable, never a second package.
        bool missing = current.Length != 0 && (!File.Exists(current) ||
            (!IsMsixClaudePath(current) && !IsValidNonMsixDesktop(current)));
        bool changed = versions.Any(path => !initialVersions.Contains(path));
        return plan with { Primary = missing ? "" : current, Valid = !stale && !missing && !changed };
    }

    internal static bool PinStillValid(string mode, string path, Func<string, string> hash)
    {
        var result = EvaluateReleaseMode(mode, false, path, hash, static _ => false);
        return !result.SignedMode && (result.Approved || result.Audit);
    }

    private void RefreshDesktopScope(bool refreshHelpers = false, bool preparing = false)
    {
        // The monitor and interactive Block can overlap. Do not let a slower, older scan
        // replace newer approvals. Signature and file system I/O stay outside the lease lock.
        lock (desktopScanSync)
        {
            if (suspended) return;
            try
            {
                var plan = DiscoverDesktopPlan(app, Versions().ToArray());
                // A signed replacement can occupy the same path. Recheck manual pins before
                // a new lease and on package scans, without hashing on every blocked UI tick.
                if (!signedMode && plan.Valid && (approved || audit) && (refreshHelpers || preparing) &&
                    !PinStillValid(releaseMode, plan.Primary, Hash))
                    plan = plan with { Valid = false };
                var helpers = refreshHelpers ? WfpGuard.ScanDesktopHelpers(plan.Primary, plan.Deny) : null;
                lock (stateSync)
                {
                    if (suspended) return;
                    bool changed = !string.Equals(app, plan.Primary, StringComparison.OrdinalIgnoreCase);
                    bool rebuild = changed || (signedMode && plan.Valid && NeedsSignedAdoption(app, plan.Primary, stale));
                    if (!plan.Valid) guard!.Block();
                    if (rebuild) guard!.AdoptDesktop(plan.Primary, DesktopFamily(plan.Primary));
                    if (guard!.SyncAdditionalDesktops(plan.Deny, plan.Allow, helpers) || rebuild)
                    {
                        if (!guard.Check()) throw new InvalidOperationException("Desktop block rules unavailable.");
                        desktopGeneration++;
                        events?.SyncSubscription(guard.ProtectedAppIds());
                    }
                    app = plan.Primary;
                    desktopPaths = plan.Scope;
                    stale = !plan.Valid;
                    if (!plan.Valid) approved = audit = false;
                    else if (signedMode)
                    {
                        // The plan has just verified each current file, including the primary.
                        approved = true;
                        audit = false;
                        if (rebuild)
                            try { PersistClaudePath(app); } catch { }
                    }
                }
            }
            catch
            {
                lock (stateSync)
                {
                    if (suspended) return;
                    stale = true;
                    approved = audit = false;
                    desktopPaths = [];
                    guard!.Block();
                }
                throw;
            }
        }
    }

    private static IEnumerable<string> Versions()
    {
        var dir = GuardProtocol.WindowsAppsRoot;
        if (!Directory.Exists(dir)) yield break;
        foreach (string family in GuardProtocol.DesktopFamilies)
        {
            var parts = family.Split('_');
            foreach (var folder in Directory.EnumerateDirectories(dir, $"{parts[0]}_*_x64__{parts[1]}"))
            {
                if (GuardProtocol.DesktopFamilyForPackage(Path.GetFileName(folder), out _) != family) continue;
                var exe = Path.Combine(folder, "app", "Claude.exe");
                if (ClaudeCode.IsSafeLocalFile(exe)) yield return exe;
            }
        }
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
        lock (codePathsSync)
        {
            if (extra is not null)
                extraCodePaths = ClaudeCode.ParseExtraPaths(string.Join('\n', extra));
            activeExtra = extraCodePaths;
        }

        var candidates = ClaudeCode.EnumerateCandidates(ownerProfile, activeExtra, owner)
            .Select(x => x.Path).Where(path => !IsMsixClaudePath(path));
        // The shared verifier caches by file identity and retries transient trust failures.
        // Caching a second verdict here would keep unchanged binaries blocked after recovery.
        return ClassifyClaudeCode(candidates, static path => ClaudeCode.VerifyAnthropicSignature(path).Valid);
    }

    internal static (List<string> Deny, List<string> Allow) ClassifyClaudeCode(
        IEnumerable<string> candidates, Func<string, bool> signatureValid)
    {
        List<string> deny = [], allow = [];
        foreach (var path in candidates)
        {
            deny.Add(path);
            if (signatureValid(path)) allow.Add(path);
        }
        return (deny, allow);
    }

    internal sealed class CodeScope(IEnumerable<string> deny, IEnumerable<string> allow)
    {
        private readonly HashSet<string> denied = new(deny, StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> allowed = new(allow, StringComparer.OrdinalIgnoreCase);
        internal bool Allows(string path) => allowed.Contains(path);
        internal string[] Paths() => [.. allowed];

        internal static bool NeedsUpdate(CodeScope? applied, IEnumerable<string> deny, IEnumerable<string> allow) =>
            applied is null || !applied.denied.SetEquals(deny) || !applied.allowed.SetEquals(allow);
    }

    private void ApplyClaudeCodeLocked(List<string> deny, List<string> allow)
    {
        if (suspended) return;
        if (CodeScope.NeedsUpdate(appliedCode, deny, allow))
        {
            // An unknown scope differs from an empty scan. A failed update or rearm
            // must explicitly remove any old exceptions even if no CLI is found.
            appliedCode = null;
            guard!.UpdateClaudeCode(deny, allow);
            events?.SyncSubscription(guard.ProtectedAppIds());
            appliedCode = new(deny, allow);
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
        return reply with
        {
            DesktopPaths = suspended ? [] : desktopPaths,
            CoveredCodePaths = suspended ? [] : appliedCode?.Paths() ?? [],
            ThirdPartySelection = thirdPartySelection,
            ThirdPartyApps = active?.Covered ?? [],
            ThirdPartyPaths = active?.Paths ?? [],
            EventSubscriptionError = !reply.EventsSubscribed && !suspended ? events?.LastSubscriptionError ?? 0 : 0,
            EventGeneration = reply.EventsSubscribed && !suspended ? events?.Generation ?? 0 : 0,
            RouteTestReady = reply.Ok && !suspended && !stale && guard?.RouteTestReady == true
        };
    }

    private void RefreshClaudeCode()
    {
        // Signature checks can outlast a settings change. A background scan must
        // never restore an older custom path after Block or Prepare replaced it.
        string[] selection;
        lock (codePathsSync) selection = extraCodePaths;
        var (deny, allow) = ScanClaudeCode();
        lock (stateSync)
        {
            lock (codePathsSync)
                if (!ReferenceEquals(selection, extraCodePaths)) return;
            ApplyClaudeCodeLocked(deny, allow);
        }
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
                RefreshDesktopScope(refreshHelpers: true);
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
        try
        {
            Task.WhenAll(runner ?? Task.CompletedTask, packageMonitor ?? Task.CompletedTask,
                routeInspection ?? Task.CompletedTask).GetAwaiter().GetResult();
        }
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

    internal static string InstalledClientPath => Path.Combine(GuardProtocol.Home, "app", "ProxyProtect-Claude.exe");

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
                    MatchesProcess(pid, InstalledClientPath))
                {
                    authorized = true;
                    await Serve(pipe, pid);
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

    internal static bool AllowedLoopbackSource(string? image, string[] desktops) =>
        !string.IsNullOrWhiteSpace(image) && Path.IsPathFullyQualified(image) &&
        !image.Equals(GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase) &&
        !image.Equals(GuardProtocol.RouteTestWorker, StringComparison.OrdinalIgnoreCase) &&
        !desktops.Contains(image, StringComparer.OrdinalIgnoreCase);

    internal static bool AllowsDesktopIngress(Request q, bool signed, bool approved, bool audit, int desktopCount) =>
        q.DesktopIngressPort == 0 ||
        (signed && approved && !audit && desktopCount is 1 or 2 && q.UpstreamMode == "direct" &&
            q.InterfaceLuid == 0 && q.DesktopIngressPort == GuardProtocol.IngressPort(q.LocalPort));

    // The authenticated pipe process must own the relay itself. Never accept an
    // image path or relay PID from IPC, or switch modes on an existing lease.
    internal static bool IngressMatches(Request pending, Request request, int clientPid,
        Func<int, int> owner, Func<int, bool> installedClient) =>
        pending.DesktopIngressPort == request.DesktopIngressPort && (pending.DesktopIngressPort == 0 ||
            clientPid > 4 && owner(pending.DesktopIngressPort) == clientPid && installedClient(clientPid));

    private bool ValidatePrepare(Request q, out string normalizedHost, out int upOwner)
    {
        normalizedHost = "";
        upOwner = 0;
        if (q.LocalPort is < 30000 or > 46000 || !LocalPorts.IsFree(q.LocalPort) ||
            !AllowsDesktopIngress(q, signedMode, approved, audit, desktopPaths.Length) ||
            q.DesktopIngressPort != 0 && !LocalPorts.IsFree(q.DesktopIngressPort)) return false;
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
                    !AllowedLoopbackSource(LocalPorts.ProcessImagePath(ownerPid), desktopPaths))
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
            AllowedLoopbackSource(LocalPorts.ProcessImagePath(upOwner), desktopPaths),
        "interface" => p.InterfaceLuid != 0 && WfpNative.IsVirtualInterfaceUp(p.InterfaceLuid),
        _ => false
    };

    // Only a successful worker validation earns another five seconds. Event
    // polling shares the remaining budget, including time spent inside WFP.
    internal sealed class LeaseClock
    {
        private const int LeaseMs = 5000;
        private long? validatedAt;

        internal int RemainingMs(long now)
        {
            if (validatedAt is not long start) return 12000;
            long age = now - start;
            return age is >= 0 and < LeaseMs ? LeaseMs - (int)age : 0;
        }

        internal bool TryComplete(string operation, long now)
        {
            if (operation is "Block" or "Release")
            {
                validatedAt = null;
                return true;
            }
            if (RemainingMs(now) == 0) return false;
            if (operation == "Renew" && validatedAt is null) return false;
            if (operation is "Enable" or "Renew") validatedAt = now;
            return true;
        }
    }

    // One cursor per authenticated pipe. Enable always carries a snapshot,
    // even when empty, so a new client can distinguish older services that
    // need separate polling. Subsequent heartbeats need only send changes.
    internal sealed class LeaseEvents
    {
        private (long Total, long Generation, bool Subscribed)? sent;

        internal Reply Attach(Reply reply, WfpEvents? source)
        {
            if (!reply.Ok || reply.Code is not ("Enabled" or "Live")) return reply;
            if (reply.Code == "Live" && sent == (reply.TotalDrops, reply.EventGeneration, reply.EventsSubscribed))
                return reply;
            var (total, recent) = source?.Snapshot() ?? (0L, Array.Empty<WfpDropEvent>());
            sent = (total, reply.EventGeneration, reply.EventsSubscribed);
            return reply with { TotalDrops = total, RecentDrops = recent };
        }
    }

    private async Task Serve(Stream pipe, int clientPid)
    {
        Request? pending = null;
        int worker = 0, upstreamOwner = 0, leaseGen = 0;
        string[] ingressDesktops = [];
        var lease = new LeaseClock();
        var delivery = new LeaseEvents();
        bool IngressReady(Request p, Request q) =>
            AllowsDesktopIngress(p, signedMode, approved, audit, desktopPaths.Length) &&
            IngressMatches(p, q, clientPid, LocalPorts.Owner, static pid => MatchesProcess(pid, InstalledClientPath));

        bool Revoke()
        {
            bool wasSuspended;
            int previousWorker = worker;
            int previousPort = pending?.LocalPort ?? 0;
            int previousIngress = pending?.DesktopIngressPort ?? 0;
            string[] previousDesktops;
            CodeScope? previousCode;
            lock (stateSync)
            {
                bool active = !suspended && !stale && leaseGen == desktopGeneration && guard!.HasActiveLease;
                guard!.Block();
                previousDesktops = active ? desktopPaths : [];
                previousCode = active && pending?.ProtectClaudeCode == true ? appliedCode : null;
                pending = null; worker = 0; upstreamOwner = 0;
                wasSuspended = suspended;
            }
            // Only the revoked lease determines the endpoints. Never use Block request data here.
            if (previousWorker > 4 && previousIngress != 0)
            {
                LoopbackDrain.TryCloseIngress(previousPort, previousIngress, clientPid, ingressDesktops);
                LoopbackDrain.TryClose(previousPort, previousWorker, [], previousCode, clientPid);
            }
            else if (previousWorker > 4 && (previousDesktops.Length != 0 || previousCode != null))
                LoopbackDrain.TryClose(previousPort, previousWorker, previousDesktops, previousCode);
            ingressDesktops = [];
            return wasSuspended;
        }
        try
        {
            while (!stop.IsCancellationRequested)
                if (!await ServeRequest()) return;
        }
        finally
        {
            // Also revoke on a broken pipe, cancellation or timeout, before losing worker identity.
            if (worker > 0) Revoke();
        }

        async Task<bool> ServeRequest()
        {
            int remaining = lease.RemainingMs(Environment.TickCount64);
            if (remaining == 0) return false;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            deadline.CancelAfter(remaining);
            var q = await GuardProtocol.Read<Request>(pipe, deadline.Token);
            ThirdPartyPlan? thirdPartyPlan = null;
            (List<string> Deny, List<string> Allow)? refreshedCode = null;
            if (q.Op == "Block")
            {
                if (!Revoke())
                {
                    try { RefreshDesktopScope(); }
                    catch { }
                }
                string[] selected = q.ThirdPartyApps is null ? thirdPartySelection : ThirdPartyPlan.Normalize(q.ThirdPartyApps);
                thirdPartyPlan = ThirdPartyPlan.Discover(selected, ownerProfile);
                refreshedCode = ScanClaudeCode(q.ExtraClaudeCodePaths);
            }
            else if (q.Op == "Release" && pending?.DesktopIngressPort > 0)
            {
                Revoke();
            }
            else if (q.Op == "Prepare" && pending is null && worker == 0)
            {
                if (!signedMode) RefreshDesktopScope(preparing: true);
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
                        // A watcher may have revoked the lease between Renew and this request.
                        // Drop the pipe instead of confirming a stale status to the client.
                        if (suspended || !guard!.Check() || (worker > 0 &&
                            (stale || leaseGen != desktopGeneration || !guard.HasActiveLease)))
                        {
                            return false;
                        }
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
                        desktopPaths = [];
                        appliedCode = null;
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
                                ok = guard.Check();
                            }
                            catch { ok = false; }
                        }
                        if (ok) events?.SyncSubscription(guard.ProtectedAppIds());
                        else events?.Unsubscribe();
                        adoptAfterRearm = rearm && ok;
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
                            q.ProtectClaudeCode, q.UpstreamMode, q.UpstreamProtocol, q.InterfaceLuid, q.DesktopIngressPort);
                        // Catch a listener acquired in the gap before the WFP transaction committed.
                        if (q.DesktopIngressPort != 0 &&
                            (!LocalPorts.IsFree(q.DesktopIngressPort) || !LocalPorts.IsFree(q.LocalPort))) return false;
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
                        q.WorkerPid != upstreamOwner && IngressReady(pending, q) &&
                        LocalPorts.Owner(pending.LocalPort) == q.WorkerPid && MatchesProcess(q.WorkerPid, GuardProtocol.Worker) &&
                        UpstreamStillValid(pending, upstreamOwner):
                        guard!.SetAccess(pending.LocalPort, pending.Host.Length > 0 ? [pending.Host] : [], pending.UpstreamPort, true,
                            pending.ProtectClaudeCode, pending.UpstreamMode, pending.UpstreamProtocol, pending.InterfaceLuid,
                            pending.DesktopIngressPort);
                        if (pending.DesktopIngressPort != 0) ingressDesktops = [.. desktopPaths];
                        worker = q.WorkerPid;
                        reply = new(guard.Check(), "Enabled",
                            ClaudeCodeAllowed: claudeCodeAllowedCount, ClaudeCodeInvalid: claudeCodeInvalidCount,
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: guard.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    case "Renew" when !suspended && !stale && (approved || audit) && worker > 0 && pending is not null &&
                        leaseGen == desktopGeneration && guard!.HasActiveLease && IngressReady(pending, q) &&
                        LocalPorts.Owner(pending.LocalPort) == worker && MatchesProcess(worker, GuardProtocol.Worker) &&
                        UpstreamStillValid(pending, upstreamOwner):
                        reply = new(guard!.Check(), "Live",
                            ClaudeCodeAllowed: claudeCodeAllowedCount, ClaudeCodeInvalid: claudeCodeInvalidCount,
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: guard.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    default: return false;
                }
                if (!reply.Ok || (stale && q.Op is not ("Block" or "Release" or "Events"))) return false;
                if (q.Op is "Prepare" or "Enable" or "Renew")
                    reply = reply with { DesktopIngressPort = pending!.DesktopIngressPort };
                reply = WithThirdPartyScopeLocked(reply);
                if (q.Op is "Enable" or "Renew")
                    reply = delivery.Attach(reply, events);
            }
            if (adoptAfterRearm)
            {
                try { RefreshDesktopScope(); }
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
                    if (!reply.Ok) { guard.Block(); return false; }
                    reply = WithThirdPartyScopeLocked(reply);
                }
            }
            long checkedAt = Environment.TickCount64;
            if (!lease.TryComplete(q.Op, checkedAt)) return false;
            // Block and Release already removed access. Their acknowledgements
            // must survive an old lease expiring during cleanup. All other writes
            // remain bounded by both the request deadline and the worker lease.
            using var response = CancellationTokenSource.CreateLinkedTokenSource(
                q.Op is "Block" or "Release" ? stop.Token : deadline.Token);
            response.CancelAfter(lease.RemainingMs(checkedAt));
            await GuardProtocol.Write(pipe, reply, response.Token);
            return true;
        }
    }
}
