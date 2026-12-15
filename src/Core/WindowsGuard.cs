using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

internal static class ClaudePackage
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int GetPackagesByPackageFamily(string family, ref uint count, IntPtr names, ref uint chars, IntPtr buffer);

    public static string? Current()
    {
        var msix = CurrentMsix();
        if (msix is not null) return msix;
        return CurrentNonMsix();
    }

    private static string? CurrentMsix()
    {
        uint count = 0, chars = 0;
        if (GetPackagesByPackageFamily(GuardProtocol.Family, ref count, 0, ref chars, 0) != 122 ||
            count != 1 || chars is < 1 or > 4096) return null;
        var name = Marshal.AllocHGlobal(IntPtr.Size);
        var buffer = Marshal.AllocHGlobal(checked((int)chars * 2));
        try
        {
            if (GetPackagesByPackageFamily(GuardProtocol.Family, ref count, name, ref chars, buffer) != 0 || count != 1) return null;
            var full = Marshal.PtrToStringUni(Marshal.ReadIntPtr(name));
            if (string.IsNullOrEmpty(full)) return null;
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "WindowsApps", full, "app", "Claude.exe");
            return File.Exists(path) ? path : null;
        }
        finally { Marshal.FreeHGlobal(name); Marshal.FreeHGlobal(buffer); }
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

    internal static bool IsMsixPath(string path)
    {
        var windowsApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + @"\";
        if (!path.StartsWith(windowsApps + "Claude_", StringComparison.OrdinalIgnoreCase)) return false;
        int end = path.IndexOf('\\', windowsApps.Length);
        return end > 0 && path[..end].EndsWith("__pzs8sxrjxfjjc", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsDesktopImage(string image)
    {
        if (IsMsixPath(image)) return true;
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

    public static bool CodeRunning(IEnumerable<string>? extraPaths = null)
    {
        var all = Process.GetProcessesByName("claude");
        try
        {
            if (all.Length == 0) return false;
            HashSet<string>? extra = extraPaths is null ? null : new(extraPaths, StringComparer.OrdinalIgnoreCase);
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

    [ComImport, Guid("2E941141-7F97-4756-BA1D-9DECDE894A3D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IActivationManager
    {
        void ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string app,
            [MarshalAs(UnmanagedType.LPWStr)] string args, int options, out uint pid);
    }

    public static void Launch(int port, string? exePath = null)
    {
        string? target = string.IsNullOrWhiteSpace(exePath) ? Current() : exePath;
        if (target is null || IsMsixPath(target))
        {
            var type = Type.GetTypeFromCLSID(new Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C"), true)!;
            var manager = (IActivationManager)Activator.CreateInstance(type)!;
            try
            {
                manager.ActivateApplication(GuardProtocol.Family + "!Claude",
                    $"--proxy-server=http://127.0.0.1:{port} --disable-quic --dns-prefetch-disable --force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    0, out uint pid);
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
        info.ArgumentList.Add($"--proxy-server={proxy}");
        info.ArgumentList.Add("--disable-quic");
        info.ArgumentList.Add("--dns-prefetch-disable");
        info.ArgumentList.Add("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
        info.Environment["HTTP_PROXY"] = proxy;
        info.Environment["HTTPS_PROXY"] = proxy;
        info.Environment["http_proxy"] = proxy;
        info.Environment["https_proxy"] = proxy;
        info.Environment["NO_PROXY"] = "localhost,127.0.0.1,::1";
        info.Environment["no_proxy"] = "localhost,127.0.0.1,::1";
        info.Environment["DISABLE_TELEMETRY"] = "1";
        info.Environment["DISABLE_ERROR_REPORTING"] = "1";
        info.Environment.Remove("ALL_PROXY");
        info.Environment.Remove("all_proxy");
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

    private void Connect()
    {
        var status = new uint[9];
        var manager = OpenSCManagerW(null, null, 1);
        if (manager == 0) throw new IOException();
        try
        {
            var service = OpenServiceW(manager, GuardProtocol.Service, 4);
            if (service == 0) throw new IOException();
            try
            {
                if (!QueryServiceStatusEx(service, 0, status, 36, out _) || status[1] != 4) throw new IOException();
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
        pipe = OpenVerifiedPipe(GuardProtocol.Pipe, status[7]);
    }

    internal static NamedPipeClientStream OpenVerifiedPipe(string name, uint expectedPid)
    {
        // Do not request FILE_CREATE_PIPE_INSTANCE or allow server impersonation.
        var h = CreateFileW(@"\\.\pipe\" + name, 0x100003, 0, IntPtr.Zero, 3, 0x40110000, IntPtr.Zero);
        if (h.IsInvalid || !GetNamedPipeServerProcessId(h, out uint pid) || pid != expectedPid)
        { h.Dispose(); throw new IOException(); }
        return new NamedPipeClientStream(PipeDirection.InOut, true, true, h);
    }

    public async Task<Reply> Send(Request q, CancellationToken token)
    {
        try
        {
            if (pipe is null && q.Op is "Block" or "Release") Connect();
            if (pipe is null) throw new IOException();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(q.Op is "Block" or "Prepare" or "Release" ? 2500 : 750);
            await GuardProtocol.Write(pipe, q, timeout.Token);
            var result = await GuardProtocol.Read<Reply>(pipe, timeout.Token);
            if (!result.Ok) throw new IOException();
            return result;
        }
        catch { Dispose(); throw; }
    }

    public void Dispose() => Interlocked.Exchange(ref pipe, null)?.Dispose();
}
