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

    private static bool IsDesktopImage(string image)
    {
        var windowsApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + @"\";
        if (!image.StartsWith(windowsApps + "Claude_", StringComparison.OrdinalIgnoreCase)) return false;
        int end = image.IndexOf('\\', windowsApps.Length);
        return end > 0 && image[..end].EndsWith("__pzs8sxrjxfjjc", StringComparison.OrdinalIgnoreCase);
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

    public static void Launch(int port)
    {
        var type = Type.GetTypeFromCLSID(new Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C"), true)!;
        var manager = (IActivationManager)Activator.CreateInstance(type)!;
        try
        {
            manager.ActivateApplication(GuardProtocol.Family + "!Claude",
                $"--proxy-server=http://127.0.0.1:{port} --disable-quic --dns-prefetch-disable", 0, out uint pid);
            if (pid == 0) throw new InvalidOperationException();
        }
        finally { Marshal.FinalReleaseComObject(manager); }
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
