using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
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
    bool Exited => false;
    string LastAsn => "";
    string LastOrg => "";
    ExitMetadata? ExitFor(string ip) => new(LastAsn, LastOrg, "", new(), null);
    NodeRatings RatingsFor(string ip) => NodeRatings.Empty;
    string LastTlsIssuer => "";
    string MitmWarning => "";
    int LastClaudeStatusCode => 0;
    Task Start(JsonObject config, CancellationToken token);
    Task<ProbeResult> Probe(CancellationToken token, bool confirm = false);
    Task<(string Ip, string Country)> Lookup();
}

internal class SessionEnvironment
{
    public virtual string? CurrentPackage() => ClaudePackage.Current();
    public virtual bool ClaudeRunning() => ClaudePackage.Running();
    public virtual bool ClaudeCodeRunning(IEnumerable<string>? extraPaths = null) => ClaudePackage.CodeRunning(extraPaths);
    public virtual bool ServiceRunning() => WindowsGuard.IsServiceRunning();
    public virtual IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode(IEnumerable<string>? extraPaths = null) =>
        ClaudeCode.Discover(null, extraPaths);
    public virtual Task<ProxySnapshot> Read(Settings settings, CancellationToken token) => ProxyAdapter.ReadAsync(settings, token);
    public virtual string Verify(Settings settings, ProxySnapshot snapshot) => NetworkChecks.Verify(settings, snapshot);
    public virtual void Route(IPAddress address, string bind) => NetworkChecks.VerifyRoute(address, bind);
    public virtual ITunnel CreateTunnel(int port) => new Tunnel(port);
    public virtual TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null)
        => TrafficMonitor.Capture(path, pid, port, address, remotePort, allowedClaudeCode, blockedClaudeCode,
            upstreamMode, workerLocalIps, allowEmptyClaudePath: true);
}

internal sealed record ChannelView(int Pid, int Port, IPAddress? Address, int RemotePort, Tunnel? Tunnel,
    string UpstreamMode = "direct", string UpstreamProtocol = "tcp", string AdapterName = "", IPAddress[]? WorkerLocalIps = null);

internal sealed class Session : IDisposable
{
    private readonly IGuardChannel guard;
    private readonly SessionEnvironment environment;
    private readonly Func<int, (bool Applied, bool Conflict, string Detail)> applyDesktopPolicy;
    private readonly Action restoreDesktopPolicy;
    private readonly Func<long> clock;
    internal CancellationToken ShutdownToken { private get; set; }

    public Session() : this(new WindowsGuard(), new SessionEnvironment()) { }
    internal Session(IGuardChannel guard, SessionEnvironment environment,
        Func<int, (bool Applied, bool Conflict, string Detail)>? applyDesktopPolicy = null,
        Action? restoreDesktopPolicy = null,
        Func<long>? clock = null)
    {
        this.guard = guard;
        this.environment = environment;
        this.applyDesktopPolicy = applyDesktopPolicy ?? DesktopProxyPolicy.Apply;
        this.restoreDesktopPolicy = restoreDesktopPolicy ?? (() => _ = DesktopProxyPolicy.Restore());
        this.clock = clock ?? (() => Environment.TickCount64);
    }
    private readonly Selection selection = new();
    private ITunnel? tunnel;
    private int port = PickPort();
    // Claude retains this port in its launch arguments across a temporary block.
    // Dashboard.TunnelPort is deliberately zero when the listener is not live.
    internal int DesktopLaunchPort => Volatile.Read(ref port);
    private bool repickPort;
    private Reply? baseline;
    private Task<(string Ip, string Country)>? location;
    private Task<ProbeResult>? probe;
    private Task<IReadOnlyList<ClaudeCodeBinary>>? codeScanTask;
    private string? codeScanKey, codeScanTaskKey;
    private IReadOnlyList<ClaudeCodeBinary> discoveredCode = [];
    private string[] lastExtraPaths = [];
    private string? lastThirdPartySelection;
    private long nextProbe, nextAttempt, nextCodeScan, nextIdentityCheck;
    private IPAddress? upstream;
    private int upstreamPort, previousPid;
    private string upstreamMode = "direct", upstreamProtocol = "tcp", adapterName = "";
    private ulong interfaceLuid;
    private IPAddress[] workerLocalIps = [];
    private string connection = "";
    private (string Ip,string Country) lastExit = ("","");
    private bool exitLookupFailed;
    private bool lastBootGuard, bootGuardActive, eventsSubscribed;
    private long totalDrops, lastFetchedDrops = -1;
    private WfpDropEvent[] recentDrops = [];
    private const int MaxAutoRetryFailures = 3;
    private string? policyLatchedRev, policyLatchedKey, policyLatchedReason;
    private string? lastFailedRev, lastFailureReason;
    private GuardIssue lastFailureIssue;
    private int consecutiveFailures;
    private int networkChangedPending;
    private string? networkChangedReason;
    private DateTimeOffset? lastStepUtc;
    private long lastStepUnbiasedMs;
    private int desktopPolicyAttemptedPort;
    private bool desktopPolicyApplied, desktopPolicyActive;
    private ProbeResult previousProbe;
    private sealed class PolicyViolationError(string message) : Exception(message);
    internal ChannelView View() => enabled
        ? new(tunnel!.Pid, port, upstream, upstreamPort, tunnel as Tunnel,
            upstreamMode, upstreamProtocol, adapterName, workerLocalIps)
        : new(previousPid, port, null, 0, null);
    private bool enabled;

    public bool Live => enabled && guard.Connected && tunnel?.Healthy == true;
    internal bool Connected => guard.Connected;
    internal bool HasNewDrops => guard.Connected && totalDrops != lastFetchedDrops;
    internal (long Total, WfpDropEvent[] Recent, bool Subscribed, bool BootGuard) EventsSnapshot() =>
        (totalDrops, recentDrops, eventsSubscribed, bootGuardActive);
    internal int LastClaudeStatus() => tunnel?.LastClaudeStatusCode ?? 0;
    private bool IdentityOk => baseline is { Ok: true } &&
        string.Equals(environment.CurrentPackage() ?? "", baseline.ClaudePath, StringComparison.OrdinalIgnoreCase);

    internal static bool CanBind(int candidate)
    {
        if (candidate is < 30000 or > 46000 || LocalPorts.Owner(candidate) != 0) return false;
        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, candidate) { ExclusiveAddressUse = true };
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    internal static int PickPort(int avoid = 0, Func<int, bool>? available = null)
    {
        available ??= CanBind;
        int fallback = avoid is >= 30000 and <= 46000 ? avoid : RandomNumberGenerator.GetInt32(30000, 46001);
        for (int i = 0; i < 16; ++i)
        {
            int candidate = RandomNumberGenerator.GetInt32(30000, 46001);
            if (candidate == avoid) continue;
            fallback = candidate;
            if (available(candidate)) return candidate;
        }
        return fallback;
    }

    internal void NotifyNetworkChanged(string reason)
    {
        Volatile.Write(ref networkChangedReason, string.IsNullOrWhiteSpace(reason) ? L10n.T("网络或电源状态变化", "Network or power state changed", "Изменилось состояние сети или питания") : reason);
        Interlocked.Exchange(ref networkChangedPending, 1);
        Volatile.Write(ref nextProbe, 0);
    }

    private void SyncDesktopPolicy(bool shouldApply)
    {
        if (shouldApply && enabled && port is >= 30000 and <= 46000)
        {
            if (desktopPolicyAttemptedPort == port) return;
            desktopPolicyAttemptedPort = port;
            try
            {
                var (applied, _, _) = applyDesktopPolicy(port);
                if (applied)
                {
                    desktopPolicyApplied = true;
                    desktopPolicyActive = true;
                }
                else
                {
                    desktopPolicyActive = false;
                }
            }
            catch { desktopPolicyActive = false; }
        }
        else
        {
            desktopPolicyAttemptedPort = 0;
            RestoreDesktopPolicyIfApplied();
        }
    }

    private void RestoreDesktopPolicyIfApplied()
    {
        desktopPolicyAttemptedPort = 0;
        if (!desktopPolicyApplied && !desktopPolicyActive) return;
        desktopPolicyApplied = false;
        desktopPolicyActive = false;
        try { restoreDesktopPolicy(); }
        catch { }
    }

    private void Close()
    {
        enabled = false;
        RestoreDesktopPolicyIfApplied();
        var closingTunnel = tunnel;
        int closedPid = closingTunnel?.Pid ?? 0;
        closingTunnel?.Dispose();
        tunnel = null;
        if (closingTunnel is not null)
            previousPid = !closingTunnel.Exited && closedPid > 4 ? closedPid : 0;
        connection = "";
        lastExit = ("","");
        exitLookupFailed = false;
        upstream = null;
        upstreamPort = 0;
        upstreamMode = "direct";
        upstreamProtocol = "tcp";
        interfaceLuid = 0;
        adapterName = "";
        workerLocalIps = [];
        location = null;
        probe = null;
        previousProbe = ProbeResult.Ok;
        selection.Reset();
    }

    private async Task<bool> Deny(string[]? extraPaths = null, bool? bootGuard = null)
    {
        RestoreDesktopPolicyIfApplied();
        try
        {
            // An initial Block can re-arm a service suspended by the last Release.
            // Only a refresh on an already protected pipe may be interrupted by
            // terminal shutdown. Ordinary check cancellation must still block.
            var refreshToken = guard.Connected && baseline is { Ok: true }
                ? ShutdownToken : CancellationToken.None;
            baseline = await guard.Send(new("Block", ExtraClaudeCodePaths: extraPaths,
                BootGuard: bootGuard ?? lastBootGuard,
                ThirdPartyApps: ThirdPartyProtection.Parse(lastThirdPartySelection)), refreshToken);
            SyncReplyMeta(baseline);
            if (IdentityOk) return true;
        }
        catch (OperationCanceledException) when (ShutdownToken.IsCancellationRequested)
        {
            baseline = null;
            throw;
        }
        catch { baseline = null; }
        finally { Close(); }
        return false;
    }

    internal async Task<(long Total, WfpDropEvent[] Recent, bool Subscribed, bool BootGuard)> QueryEventsAsync(CancellationToken ct)
    {
        if (!guard.Connected) return EventsSnapshot();
        try
        {
            var reply = await guard.Send(new("Events"), ct);
            if (reply.Ok)
            {
                // Events can revoke an earlier coverage report during a blocked
                // retry interval. Their CLI counts are intentionally absent.
                if (baseline is not null)
                    baseline = baseline with
                    {
                        ThirdPartyApps = reply.ThirdPartyApps, ThirdPartyPaths = reply.ThirdPartyPaths,
                        ThirdPartySelection = reply.ThirdPartySelection
                    };
                totalDrops = reply.TotalDrops;
                recentDrops = reply.RecentDrops ?? [];
                bootGuardActive = reply.BootGuardActive;
                eventsSubscribed = reply.EventsSubscribed;
                lastFetchedDrops = reply.TotalDrops;
            }
        }
        catch
        {
            if (baseline is not null) baseline = baseline with { ThirdPartyApps = [], ThirdPartyPaths = [] };
        }
        return EventsSnapshot();
    }

    internal Dashboard WithCurrentAppScope(Dashboard state) => state with
    {
        ThirdPartySelection = baseline?.ThirdPartySelection,
        ThirdPartyApps = guard.Connected ? baseline?.ThirdPartyApps : null,
        ThirdPartyPaths = guard.Connected ? baseline?.ThirdPartyPaths : null
    };

    public static Dashboard Unknown(string reason) => new(GuardState.Unknown, reason, "", "", "", "",
        DateTime.Now, false, false, false, ClaudePackage.Running())
    {
        ClaudeCodeRunning = ClaudePackage.CodeRunning()
    };

    internal static string DesktopPackageVersion(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "";
        var folder = Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(path)));
        return folder?.Split('_') is ["Claude" or "AnthropicPBC.Claude", var version, ..] && Version.TryParse(version, out var parsed)
            ? parsed.ToString() : "";
    }

    private Dashboard Status(GuardState state, string reason, ProxySnapshot? candidate = null, GuardIssue issue = GuardIssue.None)
    {
        var display = exitLookupFailed ? (Ip: "", Country: "") : lastExit;
        var metadata = Live && display.Ip.Length != 0 ? tunnel?.ExitFor(display.Ip) : null;
        string loc = metadata?.Location is { Length: > 0 } resolved
            ? resolved
            : (display.Item2.Length == 2 ? LocationFormatter.CountryName(display.Item2) : "");
        int allowedCode = baseline is { Ok: true } ? baseline.ClaudeCodeAllowed : discoveredCode.Count(b => b.SignatureValid);
        int invalidCode = baseline is { Ok: true } ? baseline.ClaudeCodeInvalid : discoveredCode.Count(b => !b.SignatureValid);
        string asn = metadata?.Asn ?? "", org = metadata?.Org ?? "";
        string asnTier = Live && (asn.Length > 0 || org.Length > 0) ? ExitPolicy.ClassifyAsn(asn, org) : "";
        int asnNum = Live ? ParseAsnNumber(asn) : 0;
        string asnOrg = Live ? org : "";
        string mitmWarning = Live ? (tunnel?.MitmWarning ?? "") : "";
        string http403Alert = Live && tunnel?.LastClaudeStatusCode == 403
            ? L10n.T(
                "警告：claude.ai 返回 HTTP 403，当前出口 IP 可能已被 Anthropic/Cloudflare 限制访问，建议尽快更换节点。",
                "Warning: claude.ai returned HTTP 403. Current exit IP may be blocked by Anthropic/Cloudflare — switch nodes promptly.",
                "Предупреждение: claude.ai вернул HTTP 403. Текущий IP выхода может быть заблокирован Anthropic/Cloudflare — смените узел.")
            : "";
        return new(state, reason, candidate?.Mode ?? "", candidate?.Node ?? "", display.Item1, display.Item2,
            DateTime.Now, state != GuardState.Unknown, Live, baseline?.Approved == true && state != GuardState.Unknown,
            environment.ClaudeRunning())
        {
            Issue = issue,
            LastKnownExit = exitLookupFailed ? lastExit : null,
            Connection = string.IsNullOrEmpty(connection) ? L10n.T("未观测", "Not observed", "Не наблюдалось") : connection,
            Alert = http403Alert,
            Location = Live ? loc : "",
            TunnelPort = Live ? port : 0,
            ClaudeInstalled = baseline is { Ok: true }
                ? !string.IsNullOrEmpty(baseline.ClaudePath)
                : !string.IsNullOrEmpty(environment.CurrentPackage()),
            ClaudeCodeRunning = issue == GuardIssue.AppVerification
                ? RecoveryCodeRunning() : environment.ClaudeCodeRunning(lastExtraPaths),
            ClaudeCodeAllowed = allowedCode,
            ClaudeCodeInvalid = invalidCode,
            ThirdPartySelection = baseline?.ThirdPartySelection,
            ThirdPartyApps = baseline?.ThirdPartyApps,
            ThirdPartyPaths = baseline?.ThirdPartyPaths,
            BlockedDropsTotal = totalDrops,
            BootGuardActive = bootGuardActive,
            EventsSubscribed = eventsSubscribed,
            AsnTier = asnTier,
            Asn = asnNum,
            AsnOrg = asnOrg,
            ExitIntel = metadata?.Intel ?? new(),
            ReputationCheckedAt = metadata?.CheckedAt,
            Ratings = metadata != null && state is (GuardState.Protected or GuardState.Audit)
                ? tunnel!.RatingsFor(display.Ip) : NodeRatings.Empty,
            DesktopPolicyActive = Live && desktopPolicyActive,
            MitmWarning = mitmWarning,
            NodeKey = candidate is null ? "" : EnvironmentStamp.Node(candidate),
            RouteKey = candidate?.Revision ?? ""
        };
    }

    private static int ParseAsnNumber(string? asn)
    {
        if (string.IsNullOrWhiteSpace(asn)) return 0;
        ReadOnlySpan<char> span = asn.AsSpan().Trim();
        if (span.StartsWith("AS", StringComparison.OrdinalIgnoreCase))
            span = span[2..].TrimStart();
        return int.TryParse(span, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int num) && num > 0
            ? num : 0;
    }

    // Native Code installations may run a versioned executable instead of claude.exe.
    private bool RecoveryCodeRunning() => environment.ClaudeCodeRunning(
        lastExtraPaths.Concat(discoveredCode.Select(c => c.Path)));

    private void RefreshCodeCache(Settings settings, string[] extraPaths)
    {
        if (codeScanTask is { IsCompleted: true } finished)
        {
            if (finished.IsCompletedSuccessfully && codeScanTaskKey == settings.ClaudeCodePaths)
            {
                discoveredCode = finished.Result;
                codeScanKey = codeScanTaskKey;
                nextCodeScan = Environment.TickCount64 + 30000;
            }
            codeScanTask = null;
        }
        bool due = codeScanKey != settings.ClaudeCodePaths || Environment.TickCount64 >= nextCodeScan;
        if (!due) return;
        if (!enabled)
        {
            discoveredCode = environment.DiscoverClaudeCode(extraPaths);
            codeScanKey = settings.ClaudeCodePaths;
            nextCodeScan = Environment.TickCount64 + 30000;
        }
        else if (codeScanTask is null)
        {
            codeScanTaskKey = settings.ClaudeCodePaths;
            var captured = extraPaths;
            codeScanTask = Task.Run(() => environment.DiscoverClaudeCode(captured));
        }
    }

    private void SyncReplyMeta(Reply reply)
    {
        if (baseline is not null)
            baseline = baseline with
            {
                ClaudeCodeAllowed = reply.ClaudeCodeAllowed, ClaudeCodeInvalid = reply.ClaudeCodeInvalid,
                ThirdPartySelection = reply.ThirdPartySelection,
                ThirdPartyApps = reply.ThirdPartyApps,
                ThirdPartyPaths = reply.ThirdPartyPaths
            };
        totalDrops = reply.TotalDrops;
        bootGuardActive = reply.BootGuardActive;
        eventsSubscribed = reply.EventsSubscribed;
        if (reply.RecentDrops is not null)
        {
            recentDrops = reply.RecentDrops;
            lastFetchedDrops = reply.TotalDrops;
        }
    }

    private static string PolicyKey(Settings s) =>
        $"{(s.AutoBlockUnsafeExit ? 1 : 0)}|{s.AllowedCountries.Trim()}|{s.LockedExitIp.Trim()}";

    private void ClearFailureBackoff()
    {
        lastFailedRev = null;
        lastFailureReason = null;
        lastFailureIssue = GuardIssue.None;
        consecutiveFailures = 0;
        nextAttempt = 0;
    }

    private void ClearPolicyLatch()
    {
        policyLatchedRev = null;
        policyLatchedKey = null;
        policyLatchedReason = null;
        ClearFailureBackoff();
    }

    private void CheckExitPolicy(Settings settings)
    {
        // Consume each completed lookup once. A pending probe may keep the last
        // verified result, but an unsuccessful refresh must invalidate it.
        if (location is { IsCompleted: true } completed)
        {
            location = null;
            _ = completed.Exception;
            exitLookupFailed = !completed.IsCompletedSuccessfully ||
                !IPAddress.TryParse(completed.Result.Ip, out var ip) ||
                !Tunnel.AcceptExitCountry(null, ip, completed.Result.Country);
            if (!exitLookupFailed) lastExit = completed.Result;
        }
        if (!settings.AutoBlockUnsafeExit) return;
        if (tunnel?.LastClaudeStatusCode == 403)
            throw new PolicyViolationError(L10n.T(
                "出口风控已自动熔断：claude.ai 返回 HTTP 403，当前出口 IP 可能已被官方限制。",
                "Exit risk breaker triggered: claude.ai returned HTTP 403; current exit IP may be restricted.",
                "Сработала автоблокировка выхода: claude.ai вернул HTTP 403; текущий IP может быть ограничен."));
        if (exitLookupFailed || lastExit.Ip.Length == 0)
            throw new PolicyViolationError(L10n.T("出口风控已自动熔断：无法核对当前出口地区或 IP。", "Exit risk breaker triggered: unable to verify current exit country or IP.", "Сработала автоблокировка выхода: не удалось определить регион или IP выхода."));
        var metadata = tunnel?.ExitFor(lastExit.Ip);
        var verdict = ExitPolicy.Evaluate(lastExit.Ip, lastExit.Country,
            metadata?.Asn ?? "", metadata?.Org ?? "",
            settings.AllowedCountries, settings.LockedExitIp, []);
        if (verdict.Violation)
            throw new PolicyViolationError(L10n.T("出口风控已自动熔断：", "Exit risk breaker triggered: ", "Сработала автоблокировка выхода: ") + verdict.Reason);
    }

    private static string ProbeDetail(ProbeResult result) => result switch
    {
        ProbeResult.Timeout => L10n.T("请求超时", "request timed out", "время ожидания истекло"),
        ProbeResult.Transport => L10n.T("连接失败或中断", "connection failed or was interrupted", "сбой или обрыв соединения"),
        ProbeResult.Tls => L10n.T("TLS 验证失败", "TLS verification failed", "ошибка проверки TLS"),
        ProbeResult.ProxyAuthentication => L10n.T("代理要求身份验证", "proxy authentication required", "прокси требует авторизации"),
        ProbeResult.ListenerLost => L10n.T("专用代理已退出或端口归属变化", "proxy stopped or port owner changed", "прокси остановлен или порт сменил владельца"),
        _ => L10n.T("未获得有效响应", "no valid response", "нет корректного ответа")
    };

    private TrafficSample ReadConnections(bool closing, Settings settings)
    {
        IEnumerable<string> allowedCode = settings.ProtectClaudeCode
            ? discoveredCode.Where(b => b.SignatureValid).Select(b => b.Path)
            : [];
        IEnumerable<string> blockedCode = settings.ProtectClaudeCode
            ? discoveredCode.Where(b => !b.SignatureValid).Select(b => b.Path)
            : discoveredCode.Select(b => b.Path);
        var observed = environment.Sample(baseline!.ClaudePath, closing ? previousPid : tunnel!.Pid,
            port, closing ? null : upstream, closing ? 0 : upstreamPort, allowedCode, blockedCode,
            closing ? "direct" : upstreamMode, closing ? null : workerLocalIps);
        connection = observed.Summary;
        if (!observed.Available) throw new AdapterError(L10n.T("当前无法核实进程连接，暂停放行。", "Unable to verify process connections; traffic paused.", "Не удалось проверить соединения процессов; доступ приостановлен."));
        return observed;
    }

    private void VerifyActiveConnections(Settings settings)
    {
        var observed = ReadConnections(false, settings);
        if (observed.Unsafe)
            throw new AdapterError(observed.Summary + L10n.T("已请求阻断。", " Block requested.", " Запрошена блокировка."), GuardIssue.OffTunnel);
    }

    public async Task<Dashboard> Halt(string reason, bool manual = false)
    {
        if (manual) ClearPolicyLatch();
        else ClearFailureBackoff();
        var confirmed = await Deny();
        return Status(Selection.Inactive(confirmed, manual, false),
            confirmed ? reason : L10n.T(
                "无法确认阻断。请检查保护服务、安装位置和 Claude 版本。",
                "Unable to confirm block state. Check the guard service, install path, and Claude version.",
                "Не удалось подтвердить блокировку. Проверьте службу защиты, путь установки и версию Claude."));
    }

    internal async Task<ExitReleaseResult> ReleaseAsync(CancellationToken token)
    {
        ClearPolicyLatch();
        Close();
        if (!guard.Connected && !environment.ServiceRunning())
        {
            guard.Dispose();
            baseline = null;
            return new(true, true, L10n.T("未检测到运行中的保护服务。", "No running guard service detected.", "Запущенная служба защиты не обнаружена."));
        }
        try
        {
            bool wasConnected = guard.Connected;
            Reply reply;
            try
            {
                reply = await guard.Send(new("Release"), token);
            }
            catch (Exception) when (wasConnected && !token.IsCancellationRequested && environment.ServiceRunning())
            {
                // If an existing pipe closed right before Release was sent, retry once on a fresh connection.
                guard.Dispose();
                reply = await guard.Send(new("Release"), token);
            }
            guard.Dispose();
            baseline = null;
            return reply.Ok
                ? new(true, false, L10n.T("已自动解除本机持久阻断规则。", "Persistent local block rules released automatically.", "Постоянные локальные правила блокировки сняты."))
                : new(false, false, L10n.T("未能自动解除系统阻断规则。", "Failed to automatically release system block rules.", "Не удалось автоматически снять системные правила блокировки."));
        }
        catch
        {
            guard.Dispose();
            baseline = null;
            return new(false, false, L10n.T("未能自动解除系统阻断规则。", "Failed to automatically release system block rules.", "Не удалось автоматически снять системные правила блокировки."));
        }
    }

    public async Task<Dashboard> Step(Settings settings, bool manual, bool configured, bool selfTest,
        Action<Dashboard> update, CancellationToken token)
    {
        string[] extraPaths = [];
        string? currentRev = null, currentPolicyKey = null;
        ProxySnapshot? currentSnap = null;
        try
        {
            extraPaths = ClaudeCode.ParseExtraPaths(settings.ClaudeCodePaths);
            lastExtraPaths = extraPaths;
            lastBootGuard = settings.BootGuard;
            bool appsChanged = settings.ThirdPartyApps != lastThirdPartySelection;
            lastThirdPartySelection = settings.ThirdPartyApps;
            var nowUtc = DateTimeOffset.UtcNow;
            long nowUnbiasedMs = NetworkEvents.UnbiasedTimestampMs();
            if (lastStepUtc is { } prevUtc &&
                NetworkEvents.DetectWallClockJump(prevUtc, nowUtc, lastStepUnbiasedMs, nowUnbiasedMs))
            {
                NotifyNetworkChanged(L10n.T("系统休眠或唤醒后时间跳变", "System clock jumped after sleep/wake", "Скачок системного времени после сна/пробуждения"));
            }
            lastStepUtc = nowUtc;
            lastStepUnbiasedMs = nowUnbiasedMs;
            bool netChanged = Interlocked.Exchange(ref networkChangedPending, 0) == 1;
            if (!enabled && settings.FixedPort is >= 30000 and <= 46000 && port != settings.FixedPort)
                port = settings.FixedPort;
            if (manual) return await Halt(L10n.T(
                "已手动阻断 Claude 联网。点击「恢复联网」后重新检测。",
                "Claude network access is manually blocked. Click 'Resume' to re-check.",
                "Доступ Claude к сети заблокирован вручную. Нажмите «Возобновить» для проверки."), true);
            if (appsChanged || (!enabled && !guard.Connected)) await Deny(extraPaths, settings.BootGuard);
            if (guard.Connected && !IdentityOk)
            {
                long nowTick = clock();
                if (enabled || selfTest || netChanged || nowTick >= nextIdentityCheck)
                {
                    ClearPolicyLatch();
                    await Deny(extraPaths, settings.BootGuard);
                }
                if (!IdentityOk)
                {
                    if (nowTick >= nextIdentityCheck)
                        nextIdentityCheck = nowTick + 5000;
                    if (baseline is not { Ok: true })
                        return Unknown(L10n.T("未收到保护服务的有效响应，请检查服务状态。",
                            "No valid response from the guard service. Check its status.",
                            "Служба защиты не ответила. Проверьте её состояние."));
                    var path = environment.CurrentPackage();
                    RefreshCodeCache(settings, extraPaths);
                    return new Dashboard(GuardState.Unknown, L10n.T(
                        "当前 Claude 与保护服务记录的安装路径不一致。请先暂停使用，等待重新核验。",
                        "The installed Claude path differs from the service record. Wait for verification before using Claude.",
                        "Путь к Claude не совпадает с записью службы. Дождитесь проверки, прежде чем использовать Claude."),
                        "", "", "", "", DateTime.Now, false, false, false, environment.ClaudeRunning())
                    {
                        Issue = GuardIssue.AppUpdate,
                        InstalledDesktopVersion = DesktopPackageVersion(path),
                        ServiceDesktopVersion = DesktopPackageVersion(baseline.ClaudePath),
                        ClaudeInstalled = !string.IsNullOrEmpty(path),
                        ClaudeCodeRunning = RecoveryCodeRunning()
                    };
                }
                nextIdentityCheck = 0;
            }
            else if (IdentityOk)
            {
                nextIdentityCheck = 0;
            }
            if (!configured && !selfTest)
                return guard.Connected ? await Halt(L10n.T(
                    "请在代理管理中选择本机运行配置并保存。",
                    "Select your local proxy configuration in Proxy Management and save.",
                    "Выберите локальный прокси в разделе «Прокси» и сохраните настройки."))
                    : Unknown(L10n.T(
                        "尚未连接保护服务。请先配置代理，安装前可点击「立即自检」。",
                        "Guard service not connected. Configure your proxy first or run Quick Check.",
                        "Служба защиты не подключена. Настройте прокси или нажмите «Проверка»."));
            if (settings.FixedPort != 0 && settings.FixedPort is < 30000 or > 46000)
                throw new AdapterError(L10n.T(
                    "固定专用代理端口必须在 30000 到 46000 之间。",
                    "Fixed dedicated proxy port must be between 30000 and 46000.",
                    "Фиксированный порт выделенного прокси должен быть в диапазоне 30000–46000."));
            var snap = await environment.Read(settings, token);
            currentSnap = snap;
            var bind = environment.Verify(settings, snap);
            token.ThrowIfCancellationRequested();
            if (!guard.Connected || !IdentityOk)
            {
                if (enabled || guard.Connected) await Deny(extraPaths, settings.BootGuard);
                if (!guard.Connected || !IdentityOk)
                    return Status(GuardState.Unknown, L10n.T(
                        "已识别本机代理。请检查 Claude 版本，并使用开始菜单中的已安装版本。",
                        "Local proxy detected. Check Claude installation and launch from the Start Menu.",
                        "Локальный прокси распознан. Проверьте установку Claude и запускайте из меню «Пуск»."), snap);
            }
            if (baseline!.Code == "Unverified")
            {
                await Deny(extraPaths, settings.BootGuard);
                RefreshCodeCache(settings, extraPaths);
                return Status(guard.Connected && IdentityOk ? GuardState.Blocked : GuardState.Unknown,
                    L10n.T(
                        "保护服务未能核验 Claude Desktop。请确认已安装 Anthropic 官方版本，并检查后台保护服务。",
                        "The guard service could not verify Claude Desktop. Check that you installed the official Anthropic build and that the service is running.",
                        "Службе защиты не удалось проверить Claude Desktop. Убедитесь, что установлена официальная версия Anthropic и служба запущена."), snap, GuardIssue.AppVerification);
            }
            var rev = snap.Revision + "|" + bind;
            var policyKey = PolicyKey(settings);
            currentRev = rev;
            currentPolicyKey = policyKey;
            if (selfTest || netChanged || (lastFailedRev is not null && lastFailedRev != rev))
                ClearFailureBackoff();
            if (policyLatchedReason is not null)
            {
                if (selfTest || netChanged || policyLatchedRev != rev || policyLatchedKey != policyKey)
                {
                    ClearPolicyLatch();
                }
                else
                {
                    if (enabled) await Deny(extraPaths, settings.BootGuard);
                    return Status(GuardState.Blocked, policyLatchedReason, snap, GuardIssue.ExitPolicy);
                }
            }
            if (!selection.Observe(rev))
            {
                ClearFailureBackoff();
                if (!await Deny(extraPaths, settings.BootGuard)) return Unknown(L10n.T("无法确认旧连接已阻断。", "Unable to confirm previous connections were blocked.", "Не удалось подтвердить блокировку старых соединений."));
                selection.Observe(rev);
                return Status(GuardState.Switching, L10n.T("正在确认代理状态和节点选择。", "Confirming proxy state and active node.", "Проверка состояния прокси и выбранного узла."), snap);
            }

            RefreshCodeCache(settings, extraPaths);

            if (!enabled)
            {
                if (!selfTest && !netChanged && clock() < nextAttempt)
                    return Status(GuardState.Blocked,
                        lastFailureReason ?? L10n.T("上次连接失败，稍后自动重试。", "Previous connection failed; retrying automatically shortly.", "Предыдущая попытка не удалась; повтор автоматически."),
                        snap, lastFailureIssue);
                // The guard is already blocking. Waiting for old sockets to drain is
                // a local observation, not a failed attempt to create a new tunnel.
                var closing = ReadConnections(true, settings);
                if (closing.Unsafe)
                {
                    lastFailedRev = rev;
                    lastFailureIssue = GuardIssue.PendingConnections;
                    lastFailureReason = closing.Summary + L10n.T(
                        "等待旧连接关闭，将自动复查。",
                        " Waiting for old connections to close. Rechecking automatically.",
                        " Ожидание закрытия старых соединений. Проверка повторится автоматически.");
                    nextAttempt = clock() + 1000;
                    return Status(GuardState.Blocked, lastFailureReason, snap, lastFailureIssue);
                }
                previousPid = 0;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(10000);
                var ct = timeout.Token;
                if (selfTest || lastFailedRev != rev)
                    update(Status(GuardState.Switching, L10n.T("正在验证专用通道。", "Verifying dedicated tunnel.", "Проверка выделенного туннеля."), snap));
                upstreamMode = snap.UpstreamMode;
                upstreamProtocol = snap.UpstreamProtocol;
                interfaceLuid = 0;
                adapterName = "";
                workerLocalIps = [];
                string prepareHost = "";
                switch (upstreamMode)
                {
                    case "direct":
                        upstream = await Tunnel.ResolveUpstream(snap, ct)
                            ?? throw new AdapterError(L10n.T("节点地址未解析为公共地址，请检查 DNS 或 TUN 设置。", "Node host did not resolve to a public IP; check DNS or TUN settings.", "Адрес узла не разрешился в публичный IP; проверьте DNS или TUN."));
                        environment.Route(upstream, bind);
                        upstreamPort = snap.Outbound["server_port"]!.GetValue<int>();
                        prepareHost = upstream.ToString();
                        break;
                    case "loopback":
                        upstream = IPAddress.Loopback;
                        upstreamPort = snap.Port;
                        if (upstreamPort is < 1 or > 65535)
                            throw new AdapterError(L10n.T("本机上游代理端口无效。", "Local upstream proxy port is invalid.", "Неверный порт локального прокси."));
                        prepareHost = "127.0.0.1";
                        break;
                    case "interface":
                        upstream = null;
                        upstreamPort = 0;
                        interfaceLuid = snap.InterfaceLuid;
                        adapterName = snap.AdapterName;
                        workerLocalIps = snap.WorkerLocalIps
                            .Select(s => IPAddress.TryParse(s, out var ip) ? ip : null)
                            .OfType<IPAddress>()
                            .ToArray();
                        if (interfaceLuid == 0 || workerLocalIps.Length == 0)
                            throw new AdapterError(L10n.T("所选 VPN 虚拟网卡缺少有效的接口标识或 IP 地址。", "Selected VPN virtual adapter lacks a valid interface ID or IP address.", "У выбранного VPN-адаптера отсутствует корректный идентификатор или IP-адрес."));
                        break;
                    default:
                        throw new AdapterError(L10n.T("不支持的上游代理模式。", "Unsupported upstream proxy mode.", "Неподдерживаемый режим прокси."));
                }
                if (settings.FixedPort is >= 30000 and <= 46000)
                {
                    if (upstreamMode == "loopback" && settings.FixedPort == upstreamPort)
                        throw new AdapterError(L10n.T("固定专用代理端口不能与上级本地代理端口相同。", "Fixed dedicated proxy port cannot match the upstream local proxy port.", "Фиксированный порт не может совпадать с портом локального прокси."));
                    port = settings.FixedPort;
                    if (!CanBind(port))
                        throw new AdapterError(L10n.T(
                            $"固定专用代理端口 {port} 已被占用或被系统保留，请更换端口。",
                            $"Fixed dedicated proxy port {port} is in use or reserved by Windows. Choose another port.",
                            $"Фиксированный порт {port} занят или зарезервирован системой. Выберите другой порт."));
                }
                else
                {
                    if (upstreamMode == "loopback" && port == upstreamPort)
                    {
                        port = PickPort(upstreamPort);
                        if (port == upstreamPort)
                            throw new AdapterError(L10n.T("无法分配与上级代理不同的专用端口，请手动指定固定端口。", "Cannot allocate a dedicated port distinct from the upstream proxy; set a fixed port manually.", "Не удалось подобрать свободный порт, отличный от локального прокси; задайте порт вручную."));
                    }
                    else if (!environment.ClaudeRunning() && !environment.ClaudeCodeRunning(extraPaths) &&
                        (repickPort || !CanBind(port)))
                    {
                        port = upstreamMode == "loopback"
                            ? PickPort(port, c => c != upstreamPort && CanBind(c))
                            : PickPort(port);
                    }
                }
                repickPort = true;
                SyncReplyMeta(await guard.Send(new("Prepare", port, prepareHost, upstreamPort,
                    ProtectClaudeCode: settings.ProtectClaudeCode, ExtraClaudeCodePaths: extraPaths,
                    UpstreamMode: upstreamMode, UpstreamProtocol: upstreamProtocol, InterfaceLuid: interfaceLuid,
                    BootGuard: settings.BootGuard), ct));
                tunnel = environment.CreateTunnel(port);
                await tunnel.Start(Tunnel.Configuration(snap, upstream, port, bind), ct);
                repickPort = false;
                var startupProbe = await tunnel.Probe(ct);
                if (startupProbe != ProbeResult.Ok)
                    throw new AdapterError(L10n.T(
                        $"专用通道未通过 HTTPS 连通性检测。{ProbeDetail(startupProbe)}。",
                        $"Dedicated tunnel failed the HTTPS check ({ProbeDetail(startupProbe)}).",
                        $"Туннель не прошёл проверку HTTPS ({ProbeDetail(startupProbe)})."), GuardIssue.HttpsProbe);
                if (settings.AutoBlockUnsafeExit && tunnel.LastClaudeStatusCode == 403)
                    throw new PolicyViolationError(L10n.T("出口风控已自动熔断：claude.ai 返回 HTTP 403，当前出口 IP 可能已被官方限制。", "Exit risk breaker triggered: claude.ai returned HTTP 403; current exit IP may be restricted.", "Сработала автоблокировка выхода: claude.ai вернул HTTP 403; текущий IP может быть ограничен."));
                if (settings.AutoBlockUnsafeExit)
                {
                    (string Ip, string Country) exit;
                    try
                    {
                        location = tunnel.Lookup();
                        exit = await location.WaitAsync(ct);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                    catch { exit = ("", ""); }
                    if (tunnel.LastClaudeStatusCode == 403)
                        throw new PolicyViolationError(L10n.T("出口风控已自动熔断：claude.ai 返回 HTTP 403，当前出口 IP 可能已被官方限制。", "Exit risk breaker triggered: claude.ai returned HTTP 403; current exit IP may be restricted.", "Сработала автоблокировка выхода: claude.ai вернул HTTP 403; текущий IP может быть ограничен."));
                    if (exit.Ip.Length == 0 || exit.Country.Length != 2)
                        throw new PolicyViolationError(L10n.T("出口风控已自动熔断：无法核对当前出口地区或 IP。", "Exit risk breaker triggered: unable to verify current exit country or IP.", "Сработала автоблокировка выхода: не удалось определить регион или IP выхода."));
                    CheckExitPolicy(settings);
                }
                var latest = await environment.Read(settings, ct);
                if (latest.Revision != snap.Revision || environment.Verify(settings, latest) != bind || !IdentityOk)
                    throw new AdapterError(L10n.T("检测期间节点或应用发生变化，正在重新确认。", "Node or application state changed during verification; rechecking.", "Узел или состояние приложения изменились во время проверки; перепроверка."));
                if (upstreamMode == "direct") environment.Route(upstream!, bind);
                VerifyActiveConnections(settings);
                SyncReplyMeta(await guard.Send(new("Enable", WorkerPid: tunnel.Pid), ct));
                enabled = true;
                ClearFailureBackoff();
                previousProbe = ProbeResult.Ok;
                Volatile.Write(ref nextProbe, clock() + 30000);
                SyncDesktopPolicy(settings.SyncDesktopProxyPolicy);
                if (!settings.AutoBlockUnsafeExit)
                {
                    location = tunnel.Lookup();
                    CheckExitPolicy(settings);
                }
            }
            else
            {
                if (netChanged && (settings.AutoBlockUnsafeExit || upstreamMode is "loopback" or "interface"))
                {
                    ClearPolicyLatch();
                    string changeReason = Volatile.Read(ref networkChangedReason) ?? L10n.T("网络或电源状态变化", "Network or power state changed", "Изменилось состояние сети или питания");
                    if (!await Deny(extraPaths, settings.BootGuard))
                        return Unknown(L10n.T("网络变化后无法确认旧连接已阻断。", "Unable to confirm previous connections were blocked after network change.", "Не удалось подтвердить блокировку старых соединений после смены сети."));
                    selection.Observe(rev);
                    return Status(GuardState.Switching, L10n.T(
                        $"{changeReason}，正在重新核验专用通道与出口。",
                        $"{changeReason}; re-verifying dedicated tunnel and exit.",
                        $"{changeReason}; повторная проверка туннеля и выхода."), snap);
                }
                bool upstreamValid = upstreamMode switch
                {
                    "direct" => upstream is not null,
                    "loopback" => upstreamPort is >= 1 and <= 65535 && upstreamPort != port,
                    "interface" => interfaceLuid != 0 && workerLocalIps.Length > 0,
                    _ => false
                };
                if (!Live || !upstreamValid) throw new AdapterError(L10n.T("专用代理已退出或端口归属异常。", "Dedicated proxy exited or port ownership changed.", "Выделенный прокси завершился или сменился владелец порта."));
                if (upstreamMode == "direct") environment.Route(upstream!, bind);
                VerifyActiveConnections(settings);
                CheckExitPolicy(settings);
                // An address change on a retained tunnel must not discard a pending
                // result or erase a failure before the confirmation probe.
                if (probe?.IsCompleted == true)
                {
                    var result = await probe;
                    probe = null;
                    if (result == ProbeResult.Ok)
                    {
                        previousProbe = ProbeResult.Ok;
                        CheckExitPolicy(settings);
                    }
                    else if (previousProbe != ProbeResult.Ok)
                    {
                        throw new AdapterError(L10n.T(
                            $"专用通道连通性检测失败。首次{ProbeDetail(previousProbe)}，复查{ProbeDetail(result)}。",
                            $"Dedicated tunnel HTTPS checks failed ({ProbeDetail(previousProbe)}, then {ProbeDetail(result)}).",
                            $"Сбой проверок HTTPS через туннель ({ProbeDetail(previousProbe)}, затем {ProbeDetail(result)})."), GuardIssue.HttpsProbe);
                    }
                    else
                    {
                        previousProbe = result;
                        Volatile.Write(ref nextProbe, clock() + 5000);
                    }
                }
                if (probe is null && (netChanged || selfTest || clock() >= Volatile.Read(ref nextProbe)))
                {
                    bool confirm = previousProbe is ProbeResult.Timeout or ProbeResult.Transport;
                    probe = tunnel!.Probe(CancellationToken.None, confirm);
                    Volatile.Write(ref nextProbe, clock() + 30000);
                    if (netChanged || (previousProbe == ProbeResult.Ok && location is null))
                        location = tunnel.Lookup();
                }
                CheckExitPolicy(settings);
                SyncDesktopPolicy(settings.SyncDesktopProxyPolicy);
                SyncReplyMeta(await guard.Send(new("Renew"), token));
            }

            return baseline.Approved
                ? Status(GuardState.Protected, L10n.T("当前节点、专用通道与系统规则已通过检查。", "Active node, dedicated tunnel, and WFP rules verified.", "Узел, выделенный туннель и правила WFP проверены."), snap)
                : Status(GuardState.Audit, L10n.T("保护服务处于隔离测试模式，完整保护尚未确认。", "The service is in isolated test mode. Full protection is unconfirmed.", "Служба в режиме изолированного тестирования. Полная защита не подтверждена."), snap);
        }
        // Shutdown may wake the Block reply before it cancels the linked step token.
        // Do not interpret that ordering as a fault and start a second Block.
        catch (OperationCanceledException) when (token.IsCancellationRequested || ShutdownToken.IsCancellationRequested)
        {
            guard.Dispose();
            Close();
            throw;
        }
        catch (PolicyViolationError ex)
        {
            policyLatchedRev = currentRev;
            policyLatchedKey = currentPolicyKey;
            policyLatchedReason = ex.Message;
            var confirmed = await Deny(extraPaths, settings.BootGuard);
            return Status(confirmed ? GuardState.Blocked : GuardState.Unknown, ex.Message +
                (!confirmed ? L10n.T(" 未确认系统阻断。", " System block unconfirmed.", " Системная блокировка не подтверждена.") : ""), currentSnap, GuardIssue.ExitPolicy);
        }
        catch (Exception ex)
        {
            var issue = ex is AdapterError error ? error.Issue : GuardIssue.None;
            var baseMessage = ex is AdapterError ? ex.Message : L10n.T("连接检测失败，请检查代理、网络与保护服务。", "Connection check failed. Check your proxy, network, and guard service.", "Ошибка проверки подключения. Проверьте прокси, сеть и службу защиты.");
            var confirmed = await Deny(extraPaths, settings.BootGuard);
            string message = baseMessage;
            if (confirmed && currentRev is not null)
            {
                consecutiveFailures = Math.Min(consecutiveFailures + 1, MaxAutoRetryFailures);
                nextAttempt = consecutiveFailures switch
                {
                    1 => clock() + 5000L,
                    2 => clock() + 15000L,
                    _ => long.MaxValue
                };
                if (consecutiveFailures >= MaxAutoRetryFailures)
                {
                    message += L10n.T(
                        "（已暂停自动重试。网络变化后会自动重连，也可在「网络检测」中点击「刷新保护状态」。）",
                        " (Auto-retry paused. A network change will trigger a retry. You can also choose Refresh State in Diagnostics.)",
                        " (Автоповтор приостановлен до изменения сети. Для повтора нажмите «Обновить статус» в разделе «Диагностика».)");
                }
                selection.Observe(currentRev);
                lastFailedRev = currentRev;
                lastFailureReason = message;
                lastFailureIssue = issue;
            }
            else
            {
                nextAttempt = clock() + 5000L;
            }
            return Status(confirmed ? GuardState.Blocked : GuardState.Unknown, message +
                (!confirmed ? L10n.T(" 未确认系统阻断。", " System block unconfirmed.", " Системная блокировка не подтверждена.") : ""), currentSnap, issue);
        }
    }

    public string Launch()
    {
        if (!Live || !IdentityOk) return L10n.T("当前通道或应用版本未通过验证。", "Current tunnel or Claude installation is not verified.", "Текущий туннель или установка Claude не прошли проверку.");
        if (string.IsNullOrEmpty(baseline?.ClaudePath)) return L10n.T(
            "尚未检测到已安装的 Claude Desktop。预保护已生效，安装官方 Claude Desktop 后将自动接管。",
            "Claude Desktop is not installed yet. Pre-protection is active and will automatically adopt official Claude Desktop once installed.",
            "Claude Desktop ещё не установлен. Предзащита активна и автоматически подключит официальный Claude Desktop после установки.");
        if (environment.ClaudeRunning()) return L10n.T("Claude 已运行。请先完全退出，再从受保护入口启动。", "Claude is already running. Quit it completely and launch from here.", "Claude уже запущен. Полностью закройте его и запустите отсюда.");
        ClaudePackage.Launch(port, baseline!.ClaudePath);
        return L10n.T("已向 Windows 发送启动请求。", "Launch request sent to Windows.", "Запрос на запуск отправлен в Windows.");
    }

    public string LaunchCodeTerminal(Settings settings)
    {
        if (!Live || !IdentityOk) return L10n.T("当前通道或应用版本未通过验证。", "Current tunnel or Claude installation is not verified.", "Текущий туннель или установка Claude не прошли проверку.");
        if (!settings.ProtectClaudeCode) return L10n.T("尚未启用 Claude Code / CLI 保护。请在设置中开启后再启动。", "Claude Code / CLI protection is disabled. Enable it in Settings first.", "Защита Claude Code / CLI отключена. Включите её в Настройках.");
        var extra = ClaudeCode.ParseExtraPaths(settings.ClaudeCodePaths);
        var primary = ClaudeCode.SelectPrimary(environment.DiscoverClaudeCode(extra));
        if (primary is null) return L10n.T("未找到通过 Anthropic 官方签名的 claude.exe。请检查安装或自定义路径。", "No officially Anthropic-signed claude.exe found. Check your installation or custom paths.", "Не найден claude.exe с официальной подписью Anthropic. Проверьте установку или пользовательские пути.");
        string proxy = $"http://127.0.0.1:{port}";
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = false,
            WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };
        foreach (var arg in new[] { "-NoLogo", "-NoExit", "-Command", "& $env:PPC_CLAUDE_EXE" })
            info.ArgumentList.Add(arg);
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
        info.Environment["PPC_CLAUDE_EXE"] = primary.Path;
        using var process = Process.Start(info) ?? throw new InvalidOperationException();
        return L10n.T("已在新终端窗口中通过专用通道启动 Claude Code。", "Launched Claude Code through the dedicated tunnel in a new terminal.", "Claude Code запущен через выделенный туннель в новом окне терминала.");
    }

    public void Dispose()
    {
        guard.Dispose();
        Close();
    }
}
