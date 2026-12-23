using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

public sealed record ChannelInfo(bool Ready, string State, int Port, string Reason,
    bool ProtectClaudeCode = true, string ExtraPaths = "", string? ChannelId = null,
    string[]? CoveredCodePaths = null, bool RouteTestReady = false);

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

    internal enum Endpoint { Diagnostics, Channel, SystemRoute }
    private const string ChannelRequest = "__channel";
    private const string SystemRouteRequest = "__system_route";
    private const int MaxReply = 128 * 1024;

    internal static string Name(Endpoint endpoint)
    {
        using var user = WindowsIdentity.GetCurrent();
        using var self = Process.GetCurrentProcess();
        // The desktop client and ppc.exe share the installed Core.dll. Never mix
        // two builds, even when an upgrade reuses the same directory and port.
        // Same-version routing fixes can also replace only Shared.dll.
        string shared = endpoint == Endpoint.SystemRoute ? $".{typeof(GuardProtocol).Module.ModuleVersionId:N}" : "";
        return $"ProxyProtect-Claude.{endpoint}.v2{shared}.{user.User!.Value}.{self.SessionId}.{typeof(DiagnosticPipe).Module.ModuleVersionId:N}";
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

    internal static bool Accepts(Endpoint endpoint, string request) => endpoint switch
    {
        Endpoint.Channel => request == ChannelRequest,
        Endpoint.SystemRoute => request == SystemRouteRequest,
        Endpoint.Diagnostics => !string.IsNullOrEmpty(request) && CheckCatalog.Select(request).Length != 0,
        _ => false
    };

    internal static NamedPipeServerStream Listen(string name) =>
        new(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.CurrentUserOnly | PipeOptions.FirstPipeInstance | PipeOptions.Asynchronous);

    // A diagnostic may run for 32 seconds. A hook has only 450 ms to learn
    // whether a verified channel is ready and must never queue behind it.
    internal static Task Serve(DesktopController controller, CancellationToken stop) =>
        Task.WhenAll(ServeEndpoint(controller, Endpoint.Channel, stop),
                     ServeEndpoint(controller, Endpoint.Diagnostics, stop),
                     ServeEndpoint(controller, Endpoint.SystemRoute, stop));

    private static async Task ServeEndpoint(DesktopController controller, Endpoint endpoint, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            bool connected = false;
            try
            {
                using var server = Listen(Name(endpoint));
                await server.WaitForConnectionAsync(stop);
                connected = true;
                if (!GetNamedPipeClientProcessId(server.SafePipeHandle,out int pid) || !Peer(pid,"ppc.exe")) continue;
                using var timer = CancellationTokenSource.CreateLinkedTokenSource(stop);
                timer.CancelAfter(1500);
                var request = await GuardProtocol.Read<string>(server,timer.Token);
                if (!Accepts(endpoint, request)) continue;
                byte[] bytes;
                if (endpoint == Endpoint.Channel)
                {
                    bytes = JsonSerializer.SerializeToUtf8Bytes(controller.ChannelStatus());
                }
                else if (endpoint == Endpoint.SystemRoute)
                {
                    // Only the desktop instance can correlate a node with its live lease.
                    // The request takes no arguments. Keep the address and lease ID here.
                    timer.CancelAfter(17000);
                    var settings = controller.Settings;
                    var before = controller.Current;
                    var report = await controller.InspectSystemRouteAsync(settings, timer.Token);
                    if (!Peer(pid, "ppc.exe") || settings != controller.Settings ||
                        !RouteStillCurrent(report, before, controller.Current, controller.ChannelStatus())) continue;
                    bytes = JsonSerializer.SerializeToUtf8Bytes(report);
                }
                else
                {
                    timer.CancelAfter(40000);
                    var outcome = await controller.DiagnoseAsync(request);
                    bytes = Encoding.UTF8.GetBytes(controller.Report(request,outcome));
                }
                if (bytes.Length > MaxReply) continue;
                await server.WriteAsync(BitConverter.GetBytes(bytes.Length),timer.Token);
                await server.WriteAsync(bytes,timer.Token);
            }
            catch (Exception) when (!stop.IsCancellationRequested)
            {
                // A caller closing its connection must not delay the next hook.
                if (connected) continue;
                try { await Task.Delay(500, stop); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
            }
            catch (Exception) when (stop.IsCancellationRequested) { return; }
        }
    }

    internal static bool RouteStillCurrent(ManagedRouteReport report, Dashboard before, Dashboard after, ChannelInfo channel) =>
        before.SameSystemRouteAs(after) && (report.AddressSource != "current_lease" ||
            report.PlanValidated && report.SyntaxAccepted && report.NodeCheck == "validated" &&
            ConnectionEvidence.Ready(before) && ConnectionEvidence.Ready(after) &&
            channel.Ready && channel.State == nameof(GuardState.Protected) &&
            !string.IsNullOrEmpty(channel.ChannelId) && channel.ChannelId == after.ChannelId &&
            channel.Port is >= 30000 and <= 46000 && channel.Port == after.TunnelPort && after.TunnelPid > 4);

    private static async Task<byte[]> ReadReplyAsync(Stream pipe, CancellationToken token)
    {
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header, token);
        int len = BitConverter.ToInt32(header);
        if (len is <= 0 or > MaxReply) throw new InvalidDataException();
        var data = new byte[len];
        await pipe.ReadExactlyAsync(data, token);
        return data;
    }

    public static async Task<ManagedRouteReport> QuerySystemRouteAsync(CancellationToken token)
    {
        var report = await TryQuerySystemRouteAsync(Name(Endpoint.SystemRoute),
            pid => Peer(pid, "ProxyProtect-Claude.exe"), token);
        // Standalone checks have no existing-lease callback. Never carry forward
        // an address, a previous response or an unverified peer's success.
        return report ?? await ManagedRouteCheck.RunAsync(SavedSettings(), token);
    }

    internal static async Task<ManagedRouteReport?> TryQuerySystemRouteAsync(string name, Func<int, bool> peer,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        try
        {
            using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Identification);
            using var timer = CancellationTokenSource.CreateLinkedTokenSource(token);
            timer.CancelAfter(18000);
            await pipe.ConnectAsync(600, timer.Token);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out int pid) || !peer(pid)) return null;
            var requested = DateTimeOffset.UtcNow;
            await GuardProtocol.Write(pipe, SystemRouteRequest, timer.Token);
            var data = await ReadReplyAsync(pipe, timer.Token);
            using var doc = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 8, AllowDuplicateProperties = false });
            if (!doc.RootElement.TryGetProperty(nameof(ManagedRouteReport.CheckedAt), out var stamp) ||
                !stamp.TryGetDateTimeOffset(out var time) || time < requested || time > DateTimeOffset.UtcNow)
                return null;
            var report = JsonSerializer.Deserialize<ManagedRouteReport>(data);
            timer.Token.ThrowIfCancellationRequested();
            if (report == null || string.IsNullOrWhiteSpace(report.Summary) || report.Details == null ||
                report.PlanValidated != (report.NodeCheck == "validated") ||
                report.AddressSource == "current_lease" && !report.PlanValidated ||
                report.PlanValidated && (!report.SyntaxAccepted || report.AddressSource is not ("configured_ip" or "current_lease")) ||
                !peer(pid)) return null;
            return report;
        }
        catch
        {
            token.ThrowIfCancellationRequested();
            return null;
        }
    }

    internal static string[] StandaloneChecks(string selector)
    {
        var local = CheckCatalog.Select("local");
        var selected = CheckCatalog.Select(selector).Intersect(local).ToArray();
        // Keep a full local scan batched. A partial scan must not trigger extra checks.
        return selected.Length > 0 && selected.SequenceEqual(local) ? ["local"] : selected;
    }

    public static async Task<string> Query(string selector, bool allowNetwork)
    {
        var ids = CheckCatalog.Select(selector);
        if (ids.Length == 0 || !allowNetwork && ids.Any(CheckCatalog.Remote)) throw new ArgumentException();
        using var pipe = new NamedPipeClientStream(".",Name(Endpoint.Diagnostics),PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,TokenImpersonationLevel.Identification);
        using var timer = new CancellationTokenSource(45000);
        try { await pipe.ConnectAsync(600,timer.Token); }
        catch (TimeoutException)
        {
            // Never pass a remote selector to standalone diagnostics. Even without
            // a lease, check 18 can otherwise use the proxy client's local listener.
            using var standalone = new DesktopController(new Storage(readOnly: true));
            var checks = StandaloneChecks(selector);
            var summary = new List<string>
            {
                L10n.T("独立模式，未连接同目录的同版本桌面端。仅执行本机检查。",
                    "Standalone mode. No connection to the matching desktop build in this folder. Local checks only.",
                    "Автономный режим. Нет связи с той же сборкой приложения в этой папке. Только локальные проверки.")
            };
            if (ids.Any(CheckCatalog.Remote))
                summary.Add(L10n.T("已跳过联网检测，请启动桌面端后重试。",
                    "Online checks skipped. Start the desktop app and retry.",
                    "Онлайн-проверки пропущены. Запустите приложение и повторите попытку."));
            foreach (string check in checks)
            {
                string result = await standalone.DiagnoseAsync(check);
                summary.Add(checks.Length > 1 ? $"{check} · {result}" : result);
            }
            return standalone.Report(selector, string.Join(" ", summary));
        }
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out int pid) || !Peer(pid,"ProxyProtect-Claude.exe"))
            throw new IOException();
        await GuardProtocol.Write(pipe,selector,timer.Token);
        var data = await ReadReplyAsync(pipe, timer.Token);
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

    internal static ChannelInfo DecodeChannel(ReadOnlySpan<byte> data)
    {
        var info = JsonSerializer.Deserialize<ChannelInfo>(data);
        if (info is null || info.Ready && (string.IsNullOrWhiteSpace(info.ChannelId) ||
            info.Port is < 30000 or > 46000 || info.State is not (nameof(GuardState.Protected) or nameof(GuardState.Audit))))
            return new(false, "Unknown", 0, L10n.T("无法核实桌面端通道状态。", "Unable to verify the desktop tunnel status.", "Не удалось проверить статус туннеля."));
        return info;
    }

    public static async Task<ChannelInfo> QueryChannelAsync(int timeoutMs = 3000)
    {
        try
        {
            int bounded = Math.Clamp(timeoutMs, 150, 10000);
            int connectMs = Math.Min(bounded, 600);
            using var pipe = new NamedPipeClientStream(".", Name(Endpoint.Channel), PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Identification);
            using var timer = new CancellationTokenSource(bounded);
            try { await pipe.ConnectAsync(connectMs, timer.Token); }
            catch (TimeoutException)
            {
                return new(false, "Offline", 0, L10n.T("未能及时连接同目录的同版本桌面端。", "The matching desktop build in this folder did not respond in time.", "Нет своевременного ответа от той же сборки приложения в этой папке."));
            }
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out int pid) || !Peer(pid, "ProxyProtect-Claude.exe"))
                return new(false, "Offline", 0, L10n.T("同目录的 ProxyProtect-Claude 桌面端未运行或程序路径不匹配。", "ProxyProtect-Claude desktop app is not running or path mismatch.", "Настольное приложение ProxyProtect-Claude не запущено или путь не совпадает."));
            await GuardProtocol.Write(pipe, ChannelRequest, timer.Token);
            var data = await ReadReplyAsync(pipe, timer.Token);
            return DecodeChannel(data);
        }
        catch
        {
            return new(false, "Offline", 0, L10n.T("无法连接同目录的 ProxyProtect-Claude 桌面端。", "Unable to connect to ProxyProtect-Claude desktop app.", "Не удалось подключиться к ProxyProtect-Claude."));
        }
    }
}
