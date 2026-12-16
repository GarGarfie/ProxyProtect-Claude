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
    private readonly object stateSync = new();
    private readonly object codeCacheSync = new();
    private readonly Dictionary<string, (long Ticks, long Length, bool Valid)> codeCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> appliedCodeDeny = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> appliedCodeAllow = new(StringComparer.OrdinalIgnoreCase);
    private Task? runner;
    private Task? packageMonitor;
    private WfpGuard? guard;
    private WfpEvents? events;
    private string app = "", owner = "";
    private string? ownerProfile;
    private string[] extraCodePaths = [];
    private const string ParametersKey = @"SYSTEM\CurrentControlSet\Services\" + GuardProtocol.Service + @"\Parameters";
    private const string RulesSuspendedValue = "RulesSuspended";
    private const string BootGuardValue = "BootGuard";
    private volatile bool approved, audit;
    private volatile bool stale, suspended, isMsixApp, bootGuard;
    private volatile int claudeCodeAllowedCount, claudeCodeInvalidCount;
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

    private static bool IsMsixClaudePath(string candidate)
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        return Path.IsPathFullyQualified(candidate) &&
            string.Equals(candidate, Path.GetFullPath(candidate), StringComparison.OrdinalIgnoreCase) &&
            candidate.StartsWith(folder + @"\Claude_", StringComparison.OrdinalIgnoreCase) &&
            candidate.EndsWith(@"__pzs8sxrjxfjjc\app\Claude.exe", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Directory.GetParent(candidate)?.Parent?.Parent?.FullName, folder, StringComparison.OrdinalIgnoreCase);
    }

    protected override void OnStart(string[] args)
    {
        string Read(string file) => File.ReadAllText(Path.Combine(GuardProtocol.Home, file)).Trim();
        owner = new SecurityIdentifier(Read("owner.sid")).Value;
        app = Read("claude.path");
        if (IsMsixClaudePath(app))
        {
            isMsixApp = true;
            if (!File.Exists(app))
            {
                app = Versions().FirstOrDefault() ?? throw new InvalidDataException("Claude is no longer installed.");
                stale = true;
            }
        }
        else if (ClaudeCode.IsValidAnthropicDesktopExe(app))
        {
            isMsixApp = false;
        }
        else
        {
            throw new InvalidDataException("Claude package identity changed.");
        }
        ownerProfile = ClaudeCode.ResolveUserProfile(owner);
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
        guard = new WfpGuard(app, isMsixApp ? GuardProtocol.Family : "", GuardProtocol.Worker, denyCode, allowCode, events);
        suspended = ReadSuspended();
        bootGuard = ReadBootGuard();
        initialVersions.Add(app);
        if (suspended)
        {
            WfpGuard.Uninstall();
            appliedCodeDeny.Clear();
            appliedCodeAllow.Clear();
            if (isMsixApp)
                foreach (var path in Versions()) initialVersions.Add(path);
        }
        else
        {
            guard.Install();
            covered.Add(app);
            if (isMsixApp)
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
        }
        events.TryStart();
        var hash = Hash(app);
        var mode = Read("release.mode");
        approved = !stale && mode == "verified:" + hash;
        audit = !stale && mode == "test:" + hash;
        if (Hash(GuardProtocol.Worker) != GuardProtocol.WorkerHash || (!suspended && !guard.Check()))
            throw new InvalidDataException("Protection integrity check failed.");
        packageMonitor = Task.Run(MonitorPackages);
        runner = Task.Run(RunServer);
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
        if (covered.Contains(path)) return;
        using var other = new WfpGuard(path, GuardProtocol.Family, GuardProtocol.Worker, events: events);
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
            appliedCodeDeny.Clear();
            appliedCodeDeny.UnionWith(deny);
            appliedCodeAllow.Clear();
            appliedCodeAllow.UnionWith(allow);
        }
        claudeCodeAllowedCount = allow.Count;
        claudeCodeInvalidCount = deny.Count - allow.Count;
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
        int codeTicks = 0;
        while (!stop.IsCancellationRequested)
        {
            await Task.Delay(1000, stop.Token);
            if (suspended) continue;
            try
            {
                if (isMsixApp)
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
                    bool missing = !File.Exists(app) || !ClaudeCode.IsValidAnthropicDesktopExe(app);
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
            if (++codeTicks >= 3)
            {
                codeTicks = 0;
                if (suspended) continue;
                try { RefreshClaudeCode(); }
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
        try { Task.WhenAll(runner ?? Task.CompletedTask, packageMonitor ?? Task.CompletedTask).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { }
        finally
        {
            events?.Dispose();
            guard?.Dispose();
        }
    }
    protected override void OnShutdown() => OnStop();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int pid);

    private static bool MatchesProcess(int pid, string path)
    {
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
        int worker = 0, upstreamOwner = 0;
        while (!stop.IsCancellationRequested)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            deadline.CancelAfter(worker == 0 ? 10000 : 4000);
            var q = await GuardProtocol.Read<Request>(pipe, deadline.Token);
            (List<string> Deny, List<string> Allow)? refreshedCode = null;
            if (q.Op == "Block")
            {
                lock (stateSync)
                {
                    guard!.Block();
                    pending = null; worker = 0; upstreamOwner = 0;
                }
                refreshedCode = ScanClaudeCode(q.ExtraClaudeCodePaths);
            }
            else if (q.Op == "Prepare" && pending is null && worker == 0)
            {
                refreshedCode = ScanClaudeCode(q.ExtraClaudeCodePaths);
            }
            Reply reply;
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
                                covered.Add(app);
                                if (isMsixApp)
                                {
                                    var currentVersions = Versions().ToArray();
                                    if (!File.Exists(app) || currentVersions.Any(path => !initialVersions.Contains(path)))
                                    {
                                        stale = true;
                                        approved = audit = false;
                                    }
                                    foreach (var path in currentVersions) Cover(path);
                                }
                                else if (!File.Exists(app) || !ClaudeCode.IsValidAnthropicDesktopExe(app))
                                {
                                    stale = true;
                                    approved = audit = false;
                                }
                                ok = guard.Check();
                            }
                            catch { ok = false; }
                        }
                        if (ok && refreshedCode is { } blockCode)
                        {
                            try { ApplyClaudeCodeLocked(blockCode.Deny, blockCode.Allow); }
                            catch { ok = false; }
                        }
                        if (ok) SyncBootGuardLocked(q.BootGuard);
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
                        guard!.SetAccess(q.LocalPort, host.Length > 0 ? [host] : [], q.UpstreamPort, false,
                            q.ProtectClaudeCode, q.UpstreamMode, q.UpstreamProtocol, q.InterfaceLuid);
                        pending = q with { Host = host };
                        upstreamOwner = upOwner;
                        reply = new(guard.Check(), "Prepared",
                            ClaudeCodeAllowed: claudeCodeAllowedCount, ClaudeCodeInvalid: claudeCodeInvalidCount,
                            TotalDrops: events?.TotalDrops ?? 0,
                            BootGuardActive: guard.BootGuardActive,
                            EventsSubscribed: events?.Subscribed ?? false);
                        break;
                    case "Enable" when !suspended && !stale && (approved || audit) && worker == 0 && pending is not null && q.WorkerPid > 0 &&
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
            }
            await GuardProtocol.Write(pipe, reply, deadline.Token);
        }
    }
}
