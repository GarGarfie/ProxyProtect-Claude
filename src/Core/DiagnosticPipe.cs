using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

public sealed record ChannelInfo(bool Ready, string State, int Port, string Reason,
    bool ProtectClaudeCode = true, string ExtraPaths = "");

// Separate read-only diagnostic channel. It cannot start Claude, set preferences,
// clear records, request WFP access, or attach to the guard service.
public static class DiagnosticPipe
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle handle, out int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle process, out uint exitCode);

    private static string Name()
    {
        using var user = WindowsIdentity.GetCurrent();
        using var self = Process.GetCurrentProcess();
        return $"ProxyProtect-Claude.Diag.v1.{user.User!.Value}.{self.SessionId}";
    }

    private static bool Peer(int pid, string expected)
    {
        if (pid <= 4) return false;
        using var handle = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle.IsInvalid) return false;
        string path = Path.Combine(AppContext.BaseDirectory, expected);
        return string.Equals(TrafficMonitor.Image(pid), path, StringComparison.OrdinalIgnoreCase) &&
            GetExitCodeProcess(handle, out uint code) && code == 259; // STILL_ACTIVE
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
                if (!GetNamedPipeClientProcessId(server.SafePipeHandle,out int pid) || !Peer(pid,"ppc.exe")) continue;
                using var timer = CancellationTokenSource.CreateLinkedTokenSource(stop);
                timer.CancelAfter(1500);
                var request = await GuardProtocol.Read<string>(server,timer.Token);
                byte[] bytes;
                if (request == "__channel")
                {
                    bytes = JsonSerializer.SerializeToUtf8Bytes(controller.ChannelStatus());
                }
                else
                {
                    if (CheckCatalog.Select(request).Length == 0) continue;
                    timer.CancelAfter(40000);
                    var outcome = await controller.DiagnoseAsync(request);
                    bytes = Encoding.UTF8.GetBytes(controller.Report(request,outcome));
                }
                if (bytes.Length > 128*1024) continue;
                await server.WriteAsync(BitConverter.GetBytes(bytes.Length),timer.Token);
                await server.WriteAsync(bytes,timer.Token);
            }
            catch (Exception) when (!stop.IsCancellationRequested)
            {
                try { await Task.Delay(500, stop); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
            }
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
            return standalone.Report(selector, L10n.T(
                "独立模式，未连接同目录的桌面端。未运行外部请求。",
                "Standalone mode (desktop app in this folder not connected; no online checks run). ",
                "Автономный режим (приложение в этой папке не запущено; онлайн-проверки не выполнялись). ") + summary);
        }
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out int pid) || !Peer(pid,"ProxyProtect-Claude.exe"))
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

    public static string SavedExtraClaudeCodePaths()
    {
        try { return new Storage(readOnly: true).Load().Settings.ClaudeCodePaths; }
        catch { return ""; }
    }

    public static Settings SavedSettings()
    {
        try { return new Storage(readOnly: true).Load().Settings; }
        catch { return new Settings(); }
    }

    public static string? CurrentDesktopPath()
    {
        try { return ClaudePackage.Current(); }
        catch { return null; }
    }

    public static async Task<ChannelInfo> QueryChannelAsync(int timeoutMs = 3000)
    {
        try
        {
            int bounded = Math.Clamp(timeoutMs, 150, 10000);
            int connectMs = Math.Min(bounded, 600);
            using var pipe = new NamedPipeClientStream(".", Name(), PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Identification);
            using var timer = new CancellationTokenSource(bounded);
            try { await pipe.ConnectAsync(connectMs, timer.Token); }
            catch (TimeoutException)
            {
                return new(false, "Offline", 0, L10n.T("同目录的 ProxyProtect-Claude 桌面端未运行。", "ProxyProtect-Claude desktop app in this folder is not running.", "Настольное приложение ProxyProtect-Claude из этой папки не запущено."));
            }
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out int pid) || !Peer(pid, "ProxyProtect-Claude.exe"))
                return new(false, "Offline", 0, L10n.T("同目录的 ProxyProtect-Claude 桌面端未运行或程序路径不匹配。", "ProxyProtect-Claude desktop app is not running or path mismatch.", "Настольное приложение ProxyProtect-Claude не запущено или путь не совпадает."));
            await GuardProtocol.Write(pipe, "__channel", timer.Token);
            var header = new byte[4];
            await pipe.ReadExactlyAsync(header, timer.Token);
            var len = BitConverter.ToInt32(header);
            if (len is <= 0 or > 128 * 1024) throw new InvalidDataException();
            var data = new byte[len];
            await pipe.ReadExactlyAsync(data, timer.Token);
            return JsonSerializer.Deserialize<ChannelInfo>(data) ?? new(false, "Unknown", 0, L10n.T("无法解析桌面端通道状态。", "Unable to parse desktop tunnel status.", "Не удалось разобрать статус туннеля."));
        }
        catch
        {
            return new(false, "Offline", 0, L10n.T("无法连接同目录的 ProxyProtect-Claude 桌面端。", "Unable to connect to ProxyProtect-Claude desktop app.", "Не удалось подключиться к ProxyProtect-Claude."));
        }
    }
}
