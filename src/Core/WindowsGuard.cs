using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

internal static class ClaudePackage
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int GetPackagesByPackageFamily(string family, ref uint count, IntPtr names, ref uint chars, IntPtr buffer);

    public static string? Current() => CurrentDesktops().FirstOrDefault();

    internal static string[] CurrentDesktops()
    {
        var paths = new List<string>();
        foreach (string family in GuardProtocol.DesktopFamilies)
        {
            var packages = RegisteredPackages(family);
            if (packages.Length == 0) continue;
            var path = ResolvePackage(family, packages, File.Exists);
            // A registered but unreadable package must not be mistaken for "no Desktop installed".
            if (path is null) throw new InvalidDataException("Unable to locate the registered Claude Desktop package.");
            paths.Add(path);
        }
        if (paths.Count == 0 && CurrentNonMsix() is { } classic) paths.Add(classic);
        return [.. paths];
    }

    internal static string? ResolvePackage(string family, IEnumerable<string> packages, Func<string, bool> exists)
    {
        var candidates = packages.Where(name => GuardProtocol.DesktopFamilyForPackage(name, out _) == family)
            .Select(name => Path.Combine(GuardProtocol.WindowsAppsRoot, name, "app", "Claude.exe"));
        return GuardProtocol.LatestDesktopPaths(candidates.Where(exists)).FirstOrDefault();
    }

    private static string[] RegisteredPackages(string family)
    {
        uint count = 0, chars = 0;
        int result = GetPackagesByPackageFamily(family, ref count, 0, ref chars, 0);
        if (result == 0 && count == 0) return [];
        if (result != 122 || count is < 1 or > 32 || chars is < 1 or > 32768)
            throw new InvalidDataException("Unable to query registered Claude packages.");
        var names = Marshal.AllocHGlobal(checked((int)count * IntPtr.Size));
        try
        {
            var buffer = Marshal.AllocHGlobal(checked((int)chars * 2));
            try
            {
                if (GetPackagesByPackageFamily(family, ref count, names, ref chars, buffer) != 0)
                    throw new InvalidDataException("Claude package registration changed during lookup.");
                var packages = new string[count];
                for (int i = 0; i < packages.Length; i++)
                    packages[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(names, i * IntPtr.Size)) ?? "";
                return packages;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { Marshal.FreeHGlobal(names); }
    }

    private static string? CurrentNonMsix()
    {
        try
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(local))
            {
                string squirrelRoot = Path.Combine(local, "AnthropicClaude");
                if (Directory.Exists(squirrelRoot) && (File.GetAttributes(squirrelRoot) & FileAttributes.ReparsePoint) == 0)
                {
                    var appDirs = Directory.EnumerateDirectories(squirrelRoot, "app-*")
                        .Where(d => (File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0)
                        .OrderByDescending(d => ParseAppDirVersion(Path.GetFileName(d)))
                        .ThenByDescending(d => d, StringComparer.OrdinalIgnoreCase);
                    foreach (var dir in appDirs)
                    {
                        string exe = Path.Combine(dir, "Claude.exe");
                        if (ClaudeCode.IsValidAnthropicDesktopExe(exe)) return Path.GetFullPath(exe);
                    }
                }
                string programsExe = Path.Combine(local, "Programs", "Claude", "Claude.exe");
                if (ClaudeCode.IsValidAnthropicDesktopExe(programsExe)) return Path.GetFullPath(programsExe);
            }
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrWhiteSpace(pf))
            {
                string pfExe = Path.Combine(pf, "Anthropic", "Claude", "Claude.exe");
                if (ClaudeCode.IsValidAnthropicDesktopExe(pfExe)) return Path.GetFullPath(pfExe);
            }
        }
        catch { }
        return null;
    }

    private static Version ParseAppDirVersion(string name) =>
        name.StartsWith("app-", StringComparison.OrdinalIgnoreCase) &&
        Version.TryParse(name[4..], out var v) ? v : new Version(0, 0);

    internal static bool IsMsixPath(string path) => GuardProtocol.DesktopPackageRoot(path) is not null;

    internal static bool IsDesktopImage(string image)
    {
        if (IsMsixPath(image)) return GuardProtocol.DesktopFamilyForPath(image) is not null;
        if (!image.EndsWith(@"\Claude.exe", StringComparison.OrdinalIgnoreCase)) return false;
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(local))
        {
            string squirrelPrefix = Path.Combine(local, "AnthropicClaude") + @"\app-";
            if (image.StartsWith(squirrelPrefix, StringComparison.OrdinalIgnoreCase))
                return true;
            if (image.Equals(Path.Combine(local, "Programs", "Claude", "Claude.exe"), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(pf) &&
            image.Equals(Path.Combine(pf, "Anthropic", "Claude", "Claude.exe"), StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    public static bool Running()
    {
        var snap = ProcessTableCache.GetSnapshot(forceIfOlderThanMinGap: true);
        if (!snap.Available)
        {
            var all = Process.GetProcessesByName("Claude");
            try
            {
                foreach (var p in all)
                {
                    string? image = TrafficMonitor.Image(p.Id);
                    if (image is null)
                    {
                        try { if (p.HasExited) continue; }
                        catch { }
                        return true; // Fail closed when a Claude-named process image cannot be inspected.
                    }
                    if (IsDesktopImage(image)) return true;
                }
                return false;
            }
            finally { foreach (var p in all) p.Dispose(); }
        }

        foreach (var row in snap.Rows)
        {
            if (!row.ExeName.Equals("Claude.exe", StringComparison.OrdinalIgnoreCase)) continue;
            string? image = TrafficMonitor.ImageWithError(row.Pid, out int err);
            if (image is null)
            {
                if (err == 87) continue; // The process already exited.
                if (err == 5) return true; // ERROR_ACCESS_DENIED: alive restricted Claude-named process -> fail closed.
                try
                {
                    using var p = Process.GetProcessById(row.Pid);
                    if (!p.HasExited) return true;
                }
                catch { }
                continue;
            }
            if (IsDesktopImage(image)) return true;
        }
        return false;
    }

    public static bool CodeRunning(IEnumerable<string>? extraPaths = null)
    {
        HashSet<string>? extra = null;
        HashSet<string>? extraNames = null;
        if (extraPaths is not null)
        {
            foreach (var ep in extraPaths)
            {
                if (string.IsNullOrWhiteSpace(ep)) continue;
                extra ??= new(StringComparer.OrdinalIgnoreCase);
                extraNames ??= new(StringComparer.OrdinalIgnoreCase);
                extra.Add(ep);
                string fn = Path.GetFileName(ep.Trim());
                if (fn.Length > 0) extraNames.Add(fn);
            }
        }

        var snap = ProcessTableCache.GetSnapshot(forceIfOlderThanMinGap: true);
        if (!snap.Available)
        {
            var all = Process.GetProcessesByName("claude");
            try
            {
                if (all.Length == 0) return false;
                foreach (var p in all)
                {
                    string? image = TrafficMonitor.Image(p.Id);
                    if (image is null || IsDesktopImage(image)) continue;
                    if (extra is not null && extra.Contains(image)) return true;
                    if (Path.GetFileName(image).Equals("claude.exe", StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            }
            finally { foreach (var p in all) p.Dispose(); }
        }

        foreach (var row in snap.Rows)
        {
            bool nameMatches = row.ExeName.Equals("claude.exe", StringComparison.OrdinalIgnoreCase) ||
                (extraNames is not null && extraNames.Contains(row.ExeName));
            if (!nameMatches) continue;
            string? image = TrafficMonitor.Image(row.Pid);
            if (image is null || IsDesktopImage(image)) continue;
            if (extra is not null && extra.Contains(image)) return true;
            if (Path.GetFileName(image).Equals("claude.exe", StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    [ComImport, Guid("2E941141-7F97-4756-BA1D-9DECDE894A3D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IActivationManager
    {
        void ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string app,
            [MarshalAs(UnmanagedType.LPWStr)] string args, int options, out uint pid);
    }

    internal static string? ActivationId(string path) =>
        GuardProtocol.DesktopFamilyForPath(path) is { } family ? family + "!Claude" : null;

    internal static string[] DesktopArguments(int port, int desktopIngressPort)
    {
        string[] common = ["--disable-quic", "--dns-prefetch-disable",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"];
        if (desktopIngressPort == 0) return common;
        if (desktopIngressPort != GuardProtocol.IngressPort(port))
            throw new InvalidOperationException("Invalid Desktop route.");
        return [$"--host-resolver-rules=MAP *:443 127.0.0.1:{desktopIngressPort}, MAP * ~NOTFOUND", .. common];
    }

    internal static string DesktopActivationArguments(string[] arguments) =>
        string.Join(" ", arguments.Select(a => a.Contains(' ') ? $"\"{a}\"" : a));

    internal static void Launch(int port, string exePath, Func<bool> current, int desktopIngressPort = 0)
    {
        var arguments = DesktopArguments(port, desktopIngressPort);
        if (desktopIngressPort != 0 && DesktopProxyPolicy.HasProxyConfiguration() != false)
            throw new InvalidOperationException("Desktop proxy policy conflict.");
        var registered = CurrentDesktops();
        string? target = string.IsNullOrWhiteSpace(exePath) ? registered.FirstOrDefault() : exePath;
        if (target is null || !registered.Contains(target, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("Claude Desktop installation changed.");
        if (ActivationId(target) is { } activationId)
        {
            var type = Type.GetTypeFromCLSID(new Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C"), true)!;
            var manager = (IActivationManager)Activator.CreateInstance(type)!;
            try
            {
                if (!current()) throw new OperationCanceledException();
                manager.ActivateApplication(activationId, DesktopActivationArguments(arguments), 0, out uint pid);
                if (pid == 0) throw new InvalidOperationException();
            }
            finally { Marshal.FinalReleaseComObject(manager); }
            return;
        }

        if (!ClaudeCode.IsValidAnthropicDesktopExe(target))
            throw new InvalidOperationException("Unverified Claude Desktop executable.");
        string proxy = $"http://127.0.0.1:{port}";
        var info = new ProcessStartInfo(target)
        {
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(target)!
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        if (desktopIngressPort == 0)
        {
            info.Environment["HTTP_PROXY"] = proxy;
            info.Environment["HTTPS_PROXY"] = proxy;
            info.Environment["http_proxy"] = proxy;
            info.Environment["https_proxy"] = proxy;
            info.Environment["NO_PROXY"] = "";
            info.Environment["no_proxy"] = "";
            foreach (var (key, val) in CliIntegration.AntiLeakEnvDefaults)
                info.Environment[key] = val;
            info.Environment.Remove("ALL_PROXY");
            info.Environment.Remove("all_proxy");
        }
        else
        {
            // Do not send a helper to an unrelated proxy inherited from the UI.
            foreach (var variable in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY" })
                info.Environment.Remove(variable);
        }
        if (!current()) throw new OperationCanceledException();
        using var proc = Process.Start(info) ?? throw new InvalidOperationException();
    }
}

internal sealed class WindowsGuard : IGuardChannel
{
    private NamedPipeClientStream? pipe;
    public bool Connected => pipe?.IsConnected == true;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafePipeHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint id);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool QueryServiceStatusEx(IntPtr handle, int info, [Out] uint[] status, int size, out int needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll")]
    static extern bool CloseServiceHandle(IntPtr handle);

    internal static bool IsServiceInstalled() => QueryInstallation() == true;

    internal static bool ServiceAbsentOrDisabled() => QueryInstallation() == false || IsServiceDisabled();

    // Failure to read the SCM is not evidence that persistent rules are absent.
    private static bool? QueryInstallation()
    {
        var manager = OpenSCManagerW(null, null, 1);
        if (manager == 0) return null;
        try
        {
            var service = OpenServiceW(manager, GuardProtocol.Service, 4);
            if (service == 0)
            {
                const int errorServiceDoesNotExist = 1060;
                return Marshal.GetLastWin32Error() == errorServiceDoesNotExist ? false : null;
            }
            try { return true; }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static bool IsServiceRunning()
    {
        var status = new uint[9];
        var manager = OpenSCManagerW(null, null, 1);
        if (manager == 0) return false;
        try
        {
            var service = OpenServiceW(manager, GuardProtocol.Service, 4);
            if (service == 0) return false;
            try { return QueryServiceStatusEx(service, 0, status, 36, out _) && status[1] == 4; }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static bool IsServiceDisabled()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                $@"SYSTEM\CurrentControlSet\Services\{GuardProtocol.Service}");
            return key?.GetValue("Start") is 4 && !IsServiceRunning();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private const int ErrorFileNotFound = 2;
    private const int ErrorPipeBusy = 231;

    internal static bool TryQueryRunningServicePid(out uint pid)
    {
        pid = 0;
        var status = new uint[9];
        var manager = OpenSCManagerW(null, null, 1);
        if (manager == 0) return false;
        try
        {
            var service = OpenServiceW(manager, GuardProtocol.Service, 4);
            if (service == 0) return false;
            try
            {
                if (!QueryServiceStatusEx(service, 0, status, 36, out _) || status[1] != 4 || status[7] == 0)
                    return false;
                pid = status[7];
                return true;
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static bool IsTransientPipeError(int win32Error) =>
        win32Error is ErrorFileNotFound or ErrorPipeBusy;

    internal static bool TryOpenVerifiedPipe(string name, uint expectedPid, out NamedPipeClientStream? stream, out int win32Error)
    {
        stream = null;
        win32Error = 0;
        // Do not request FILE_CREATE_PIPE_INSTANCE or allow server impersonation.
        var h = CreateFileW(@"\\.\pipe\" + name, 0x100003, 0, IntPtr.Zero, 3, 0x40110000, IntPtr.Zero);
        if (h.IsInvalid)
        {
            win32Error = Marshal.GetLastWin32Error();
            h.Dispose();
            return false;
        }
        if (!GetNamedPipeServerProcessId(h, out uint pid) || pid != expectedPid)
        {
            h.Dispose();
            return false;
        }
        stream = new NamedPipeClientStream(PipeDirection.InOut, true, true, h);
        return true;
    }

    internal static NamedPipeClientStream OpenVerifiedPipe(string name, uint expectedPid) =>
        TryOpenVerifiedPipe(name, expectedPid, out var stream, out _) && stream is not null
            ? stream
            : throw new IOException();

    internal static async Task<T> ConnectWithRetryAsync<T>(
        Func<(bool Running, uint Pid)> queryService,
        Func<uint, (T? Stream, int Win32Error)> openPipe,
        CancellationToken token,
        int maxWaitMs = 1500,
        int retryDelayMs = 40) where T : class
    {
        long deadline = Environment.TickCount64 + Math.Max(0, maxWaitMs);
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var (running, expectedPid) = queryService();
            if (!running || expectedPid == 0)
                throw new IOException("Guard service is not running.");
            var (stream, err) = openPipe(expectedPid);
            if (stream is not null)
                return stream;
            if (!IsTransientPipeError(err))
                throw new IOException($"Pipe open failed (Win32 {err}).");
            long remaining = deadline - Environment.TickCount64;
            if (remaining <= 0)
                throw new IOException($"Pipe open timed out (Win32 {err}).");
            await Task.Delay((int)Math.Min(retryDelayMs, remaining), token);
        }
    }

    private async Task ConnectAsync(CancellationToken token)
    {
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(token);
        connectCts.CancelAfter(1500);
        pipe = await ConnectWithRetryAsync(
            () => TryQueryRunningServicePid(out uint pid) ? (true, pid) : (false, 0u),
            expectedPid => TryOpenVerifiedPipe(GuardProtocol.Pipe, expectedPid, out var stream, out int err)
                ? (stream, 0)
                : (null, err),
            connectCts.Token,
            maxWaitMs: 1500,
            retryDelayMs: 40);
    }

    public async Task<Reply> Send(Request q, CancellationToken token)
    {
        try
        {
            if (pipe is null && q.Op is "Block" or "Release") await ConnectAsync(token);
            if (pipe is null) throw new IOException();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(q.Op == "Release" ? 4000 : q.Op is "Block" or "Prepare" ? 2500 : 1500);
            await GuardProtocol.Write(pipe, q, timeout.Token);
            var result = await GuardProtocol.Read<Reply>(pipe, timeout.Token);
            if (!result.Ok) throw new IOException();
            return result;
        }
        catch { Dispose(); throw; }
    }

    public void Dispose() => Interlocked.Exchange(ref pipe, null)?.Dispose();
}
