using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32.SafeHandles;
using RouteProtect.Core;

namespace RouteProtect.Service;

internal sealed class GuardService : ServiceBase
{
    private readonly CancellationTokenSource stop = new();
    private Task? runner;
    private Task? packageMonitor;
    private WfpGuard? guard;
    private string app = "", owner = "";
    private volatile bool approved, audit;
    private volatile bool stale;
    private readonly HashSet<string> covered = new(StringComparer.OrdinalIgnoreCase);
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

    protected override void OnStart(string[] args)
    {
        string Read(string file) => File.ReadAllText(Path.Combine(GuardProtocol.Home, file)).Trim();
        owner = new SecurityIdentifier(Read("owner.sid")).Value;
        app = Read("claude.path");
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        if (!Path.IsPathFullyQualified(app) || !string.Equals(app, Path.GetFullPath(app), StringComparison.OrdinalIgnoreCase)
            || !app.StartsWith(folder + @"\Claude_", StringComparison.OrdinalIgnoreCase)
            || !app.EndsWith(@"__pzs8sxrjxfjjc\app\Claude.exe", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Directory.GetParent(app)?.Parent?.Parent?.FullName, folder, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Claude package identity changed.");
        if (!File.Exists(app))
        {
            app = Versions().FirstOrDefault() ?? throw new InvalidDataException("Claude is no longer installed.");
            stale = true;
        }
        guard = new WfpGuard(app, GuardProtocol.Family, GuardProtocol.Worker);
        guard.Install();
        covered.Add(app);
        foreach (var path in Versions()) Cover(path);
        var hash = Hash(app);
        var mode = Read("release.mode");
        approved = !stale && mode == "verified:" + hash;
        audit = !stale && mode == "test:" + hash;
        if (Hash(GuardProtocol.Worker) != GuardProtocol.WorkerHash || !guard.Check())
            throw new InvalidDataException("Protection integrity check failed.");
        packageMonitor = Task.Run(MonitorPackages);
        runner = Task.Run(RunServer);
    }

    private static IEnumerable<string> Versions()
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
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
        using var other = new WfpGuard(path, GuardProtocol.Family, GuardProtocol.Worker);
        other.Install();
        covered.Add(path);
    }

    // The package SID is a second line of defence. Full-trust executables can
    // require new path filters. No assumption of atomicity with package deployment.
    private async Task MonitorPackages()
    {
        while (!stop.IsCancellationRequested)
        {
            await Task.Delay(1000, stop.Token);
            try
            {
                var files = Versions().ToArray();
                if (!File.Exists(app) || files.Any(path => !covered.Contains(path)))
                {
                    stale = true;
                    approved = audit = false;
                    guard!.Block();
                    foreach (var file in files) Cover(file);
                }
            }
            catch
            {
                stale = true;
                approved = audit = false;
                guard!.Block();
            }
        }
    }

    protected override void OnStop()
    {
        stop.Cancel();
        try { Task.WhenAll(runner ?? Task.CompletedTask, packageMonitor ?? Task.CompletedTask).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { }
        finally { guard?.Dispose(); }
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
            try
            {
                using var pipe = NamedPipeServerStreamAcl.Create(GuardProtocol.Pipe, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 8192, 8192, acl);
                await pipe.WaitForConnectionAsync(stop.Token);
                if (GetNamedPipeClientProcessId(pipe.SafePipeHandle, out int pid) &&
                    MatchesProcess(pid, Path.Combine(GuardProtocol.Home, "app", "CC-RouteProtect.exe")))
                    await Serve(pipe);
            }
            catch (Exception) when (!stop.IsCancellationRequested) { await Task.Delay(35); }
            catch (OperationCanceledException) { break; }
            finally
            {
                try { guard!.Block(); }
                catch (Exception ex) { Environment.FailFast("Could not revoke network access.", ex); }
            }
        }
    }

    private async Task Serve(Stream pipe)
    {
        Request? pending = null;
        int worker = 0;
        while (!stop.IsCancellationRequested)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            deadline.CancelAfter(worker == 0 ? 10000 : 1000);
            var q = await GuardProtocol.Read<Request>(pipe, deadline.Token);
            Reply reply;
            switch (q.Op)
            {
                case "Block":
                    guard!.Block();
                    pending = null; worker = 0;
                    reply = new(guard.Check(), approved ? "Ready" : audit ? "Audit" : "Unverified", app, approved);
                    break;
                case "Prepare" when (approved || audit) && pending is null && worker == 0 &&
                    q.LocalPort is >= 30000 and <= 46000 && q.UpstreamPort is >= 1 and <= 65535 &&
                    IPAddress.TryParse(q.Host, out var ip) && GuardProtocol.PublicIp(ip) && LocalPorts.Owner(q.LocalPort) == 0:
                    guard!.SetAccess(q.LocalPort, [ip.ToString()], q.UpstreamPort, false);
                    pending = q; reply = new(guard.Check(), "Prepared");
                    break;
                case "Enable" when !stale && worker == 0 && pending is not null && q.WorkerPid > 0 &&
                    LocalPorts.Owner(pending.LocalPort) == q.WorkerPid && MatchesProcess(q.WorkerPid, GuardProtocol.Worker):
                    guard!.SetAccess(pending.LocalPort, [pending.Host], pending.UpstreamPort, true);
                    worker = q.WorkerPid; reply = new(guard.Check(), "Enabled");
                    break;
                case "Renew" when !stale && worker > 0 && pending is not null &&
                    LocalPorts.Owner(pending.LocalPort) == worker && MatchesProcess(worker, GuardProtocol.Worker):
                    reply = new(guard!.Check(), "Live");
                    break;
                default: return;
            }
            if (!reply.Ok || (stale && q.Op != "Block")) { guard!.Block(); return; }
            await GuardProtocol.Write(pipe, reply, deadline.Token);
        }
    }
}
