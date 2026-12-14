using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace RouteProtect.Core;

// Only one serialized controller owns a lease. A revision is valid for one process,
// one route and one uninterrupted client connection.
internal sealed class Selection
{
    public string? Current { get; private set; }
    public bool Observe(string revision)
    {
        bool stable = Current == revision;
        Current = revision;
        return stable;
    }
    public void Reset() => Current = null;
    public static GuardState Inactive(bool confirmed, bool manual, bool verifying) =>
        !confirmed ? GuardState.Unknown : manual ? GuardState.Manual : verifying ? GuardState.Switching : GuardState.Blocked;
}

internal interface IGuardChannel : IDisposable
{
    bool Connected { get; }
    Task<Reply> Send(Request request, CancellationToken token);
}

internal interface ITunnel : IDisposable
{
    bool Healthy { get; }
    int Pid { get; }
    Task Start(JsonObject config, CancellationToken token);
    Task<bool> Probe(CancellationToken token);
    Task<(string Ip, string Country)> Lookup();
}

internal class SessionEnvironment
{
    public virtual string? CurrentPackage() => ClaudePackage.Current();
    public virtual Task<ProxySnapshot> Read(Settings settings, CancellationToken token) => ProxyAdapter.ReadAsync(settings, token);
    public virtual string Verify(Settings settings, ProxySnapshot snapshot) => NetworkChecks.Verify(settings, snapshot);
    public virtual void Route(IPAddress address, string bind) => NetworkChecks.VerifyRoute(address, bind);
    public virtual ITunnel CreateTunnel(int port) => new Tunnel(port);
    public virtual TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort)
        => TrafficMonitor.Capture(path, pid, port, address, remotePort);
}

internal sealed record ChannelView(int Pid, int Port, IPAddress? Address, int RemotePort, Tunnel? Tunnel);

internal sealed class Session(IGuardChannel guard, SessionEnvironment environment) : IDisposable
{
    public Session() : this(new WindowsGuard(), new SessionEnvironment()) { }
    private readonly Selection selection = new();
    private ITunnel? tunnel;
    private readonly int port = RandomNumberGenerator.GetInt32(30000, 46001);
    private Reply? baseline;
    private Task<(string Ip, string Country)>? location;
    private Task<bool>? probe;
    private long nextProbe, nextAttempt;
    private IPAddress? upstream;
    private int upstreamPort, previousPid;
    private string connection = "未观测";
    private (string Ip,string Country) lastExit = ("","");
    internal ChannelView View() => enabled
        ? new(tunnel!.Pid, port, upstream, upstreamPort, tunnel as Tunnel)
        : new(previousPid, port, null, 0, null);
    private bool enabled;

    public bool Live => enabled && guard.Connected && tunnel?.Healthy == true;
    private bool IdentityOk => baseline is { Ok: true } &&
        string.Equals(environment.CurrentPackage(), baseline.ClaudePath, StringComparison.OrdinalIgnoreCase);

    private void Close()
    {
        enabled = false;
        if (tunnel != null && tunnel.Pid != 0) previousPid = tunnel.Pid;
        tunnel?.Dispose();
        tunnel = null;
        connection = "未观测";
        lastExit = ("","");
        upstream = null;
        location = null;
        probe = null;
        selection.Reset();
    }

    private async Task<bool> Deny()
    {
        try
        {
            baseline = await guard.Send(new("Block"), CancellationToken.None);
            if (IdentityOk) return true;
        }
        catch { baseline = null; }
        finally { Close(); }
        return false;
    }

    public static Dashboard Unknown(string reason) => new(GuardState.Unknown, reason, "", "", "", "",
        DateTime.Now, false, false, false, ClaudePackage.Running());

    private Dashboard Status(GuardState state, string reason, ProxySnapshot? candidate = null)
    {
        if (location is { IsCompletedSuccessfully: true }) lastExit = location.Result;
        var display = lastExit;
        return new(state, reason, candidate?.Mode ?? "", candidate?.Node ?? "", display.Item1, display.Item2,
            DateTime.Now, state != GuardState.Unknown, Live, baseline?.Approved == true && state != GuardState.Unknown,
            ClaudePackage.Running())
        {
            Connection = connection,
            NodeKey = candidate is null ? "" : EnvironmentStamp.Node(candidate),
            RouteKey = candidate?.Revision ?? ""
        };
    }

    private void VerifyConnections(bool closing)
    {
        var observed = environment.Sample(baseline!.ClaudePath, closing ? previousPid : tunnel!.Pid,
            port, closing ? null : upstream, closing ? 0 : upstreamPort);
        connection = observed.Summary;
        if (!observed.Available) throw new AdapterError("当前无法核实进程连接，暂停放行。");
        if (observed.Unsafe)
            throw new AdapterError(observed.Summary + (closing ? "等待清理后复查。" : "已请求阻断。"));
        if (closing) previousPid = 0;
    }

    public async Task<Dashboard> Halt(string reason, bool manual = false)
    {
        var confirmed = await Deny();
        return Status(Selection.Inactive(confirmed, manual, false),
            confirmed ? reason : "无法确认阻断。请检查保护服务、安装位置和 Claude 版本。");
    }

    public async Task<Dashboard> Step(Settings settings, bool manual, bool configured, bool selfTest,
        Action<Dashboard> update, CancellationToken token)
    {
        try
        {
            if (manual) return await Halt("已手动阻断 Claude 联网。点击「恢复联网」后重新检测。", true);
            if (!enabled && !guard.Connected) await Deny();
            if (guard.Connected && !IdentityOk)
            {
                await Deny();
                return Unknown("Claude 版本或安装路径已变化，请退出 Claude 并重新验证安装。");
            }
            if (!configured && !selfTest)
                return guard.Connected ? await Halt("请在代理管理中选择本机运行配置并保存。")
                    : Unknown("尚未连接保护服务。请先配置代理，安装前可点击「立即自检」。");
            var snap = await environment.Read(settings, token);
            var bind = environment.Verify(settings, snap);
            token.ThrowIfCancellationRequested();
            if (!guard.Connected || !IdentityOk)
            {
                if (enabled || guard.Connected) await Deny();
                return Status(GuardState.Unknown, "已识别本机代理。请检查 Claude 版本，并使用开始菜单中的已安装版本。", snap);
            }
            if (baseline!.Code == "Unverified")
            {
                await Deny();
                return Status(guard.Connected && IdentityOk ? GuardState.Blocked : GuardState.Unknown,
                    "当前 Claude 版本尚未通过抓包验证。请参考安装包中的验证指南。", snap);
            }
            var rev = snap.Revision + "|" + bind;
            if (!selection.Observe(rev))
            {
                if (!await Deny()) return Unknown("无法确认旧连接已阻断。");
                selection.Observe(rev);
                return Status(GuardState.Switching, "正在确认代理状态和节点选择。", snap);
            }

            if (!enabled)
            {
                if (!selfTest && Environment.TickCount64 < nextAttempt)
                    return Status(GuardState.Blocked, "上次连接失败，稍后自动重试。", snap);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(8000);
                var ct = timeout.Token;
                VerifyConnections(true);
                update(Status(GuardState.Switching, "正在验证专用通道。", snap));
                upstream = await Tunnel.Resolve(snap, ct);
                environment.Route(upstream, bind);
                upstreamPort = snap.Outbound["server_port"]!.GetValue<int>();
                await guard.Send(new("Prepare", port, upstream.ToString(), upstreamPort), ct);
                tunnel = environment.CreateTunnel(port);
                await tunnel.Start(Tunnel.Configuration(snap, upstream, port, bind), ct);
                if (!await tunnel.Probe(ct)) throw new AdapterError("专用通道未通过 HTTPS 连通性检测。");
                var latest = await environment.Read(settings, ct);
                if (latest.Revision != snap.Revision || environment.Verify(settings, latest) != bind || !IdentityOk)
                    throw new AdapterError("检测期间节点或应用发生变化，正在重新确认。");
                environment.Route(upstream, bind);
                VerifyConnections(false);
                await guard.Send(new("Enable", WorkerPid: tunnel.Pid), ct);
                enabled = true;
                nextProbe = Environment.TickCount64 + 30000;
                if (settings.QueryIp) location = tunnel.Lookup();
            }
            else
            {
                if (!Live || upstream is null) throw new AdapterError("专用代理已退出或端口归属异常。");
                environment.Route(upstream, bind);
                VerifyConnections(false);
                if (probe?.IsCompleted == true)
                {
                    if (!await probe) throw new AdapterError("专用通道连通性检测失败。");
                    probe = null;
                }
                if (probe is null && (selfTest || Environment.TickCount64 >= nextProbe))
                {
                    probe = tunnel!.Probe(CancellationToken.None);
                    nextProbe = Environment.TickCount64 + 30000;
                    if (settings.QueryIp && location?.IsCompleted != false) location = tunnel.Lookup();
                }
                await guard.Send(new("Renew"), token);
            }

            return baseline.Approved
                ? Status(GuardState.Protected, "当前节点、专用通道与系统规则已通过检查。", snap)
                : Status(GuardState.Audit, "隔离测试中，实际流量路径尚未通过抓包验证。", snap);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            guard.Dispose();
            Close();
            throw;
        }
        catch (Exception ex)
        {
            if (tunnel is not null) nextAttempt = Environment.TickCount64 + 5000;
            var message = ex is AdapterError ? ex.Message : "连接检测失败，请检查代理、网络与保护服务。";
            var confirmed = await Deny();
            return Status(confirmed ? GuardState.Blocked : GuardState.Unknown, message +
                (!confirmed ? " 未确认系统阻断。" : ""));
        }
    }

    public string Launch()
    {
        if (!Live || !IdentityOk) return "当前通道或应用版本未通过验证。";
        if (ClaudePackage.Running()) return "Claude 已运行。请先完全退出，再从受保护入口启动。";
        ClaudePackage.Launch(port);
        return "已向 Windows 发送启动请求。";
    }

    public void Dispose()
    {
        guard.Dispose();
        Close();
    }
}
