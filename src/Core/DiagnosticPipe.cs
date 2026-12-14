using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

// Separate read-only diagnostic channel. It cannot start Claude, set preferences,
// clear records, request WFP access, or attach to the guard service.
public static class DiagnosticPipe
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle handle, out int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out int pid);

    private static string Name()
    {
        using var user = WindowsIdentity.GetCurrent();
        using var self = Process.GetCurrentProcess();
        return $"CCRouteProtect.Diagnose.v1.{user.User!.Value}.{self.SessionId}";
    }

    private static bool Peer(int pid,string expected)
    {
        using var p = Process.GetProcessById(pid);
        string path = Path.Combine(AppContext.BaseDirectory,expected);
        return string.Equals(p.MainModule?.FileName,path,StringComparison.OrdinalIgnoreCase) && !p.HasExited;
    }

    internal static async Task Serve(DesktopController controller,CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                using var server = new NamedPipeServerStream(Name(),PipeDirection.InOut,1,PipeTransmissionMode.Byte,
                    PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance | PipeOptions.Asynchronous);
                await server.WaitForConnectionAsync(stop);
                if (!GetNamedPipeClientProcessId(server.SafePipeHandle,out int pid) || !Peer(pid,"ccrp.exe")) continue;
                using var timer = CancellationTokenSource.CreateLinkedTokenSource(stop);
                timer.CancelAfter(1500);
                var request = await GuardProtocol.Read<string>(server,timer.Token);
                if (CheckCatalog.Select(request).Length == 0) continue;
                timer.CancelAfter(40000);
                var outcome = await controller.DiagnoseAsync(request);
                var bytes = Encoding.UTF8.GetBytes(controller.Report(request,outcome));
                if (bytes.Length > 128*1024) continue;
                await server.WriteAsync(BitConverter.GetBytes(bytes.Length),timer.Token);
                await server.WriteAsync(bytes,timer.Token);
            }
            catch (Exception) when (!stop.IsCancellationRequested) { await Task.Delay(500); }
            catch (Exception) when (stop.IsCancellationRequested) { return; }
        }
    }

    public static async Task<string> Query(string selector, bool allowNetwork)
    {
        var ids = CheckCatalog.Select(selector);
        if (ids.Length == 0 || !allowNetwork && ids.Any(CheckCatalog.Remote)) throw new ArgumentException();
        using var pipe = new NamedPipeClientStream(".",Name(),PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,TokenImpersonationLevel.Identification);
        using var timer = new CancellationTokenSource(45000);
        try { await pipe.ConnectAsync(600,timer.Token); }
        catch (TimeoutException)
        {
            // Standalone local mode never starts a session or touches an active lease.
            using var standalone = new DesktopController(new Storage(readOnly: true));
            var summary = await standalone.DiagnoseAsync(selector);
            return standalone.Report(selector, "独立模式，未连接同目录的桌面端。未运行外部请求。" + summary);
        }
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out int pid) || !Peer(pid,"CC-RouteProtect.exe"))
            throw new IOException();
        await GuardProtocol.Write(pipe,selector,timer.Token);
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header,timer.Token);
        var len = BitConverter.ToInt32(header);
        if (len is <= 0 or > 128*1024) throw new InvalidDataException();
        var data = new byte[len];
        await pipe.ReadExactlyAsync(data,timer.Token);
        return new UTF8Encoding(false,true).GetString(data);
    }
}
