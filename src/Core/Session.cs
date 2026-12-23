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
    public virtual void LaunchDesktop(int port, string path, Func<bool> current) => ClaudePackage.Launch(port, path, current);
    public virtual void LaunchRoutedDesktop(int port, int ingressPort, string path, Func<bool> current) =>
        ClaudePackage.Launch(port, path, current, ingressPort);
    public virtual bool DesktopPolicyClear() => DesktopProxyPolicy.HasProxyConfiguration() == false;
    public virtual Task<bool> ProbeIngress(int port, ITunnel worker, CancellationToken token) =>
        IngressDns.ProbeAsync(port, () => worker.Healthy, token);
    public virtual void LaunchTerminal(ProcessStartInfo info)
    {
        using var process = Process.Start(info) ?? throw new InvalidOperationException();
    }
    public virtual string[] CurrentDesktops() => ClaudePackage.CurrentDesktops();
    public virtual bool ClaudeRunning() => ClaudePackage.Running();
    public virtual bool ClaudeCodeRunning(IEnumerable<string>? extraPaths = null) => ClaudePackage.CodeRunning(extraPaths);
    public virtual bool ServiceRunning() => WindowsGuard.IsServiceRunning();
    public virtual bool ServiceAbsentOrDisabled() => WindowsGuard.ServiceAbsentOrDisabled();
    public virtual IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode(IEnumerable<string>? extraPaths = null) =>
        ClaudeCode.Discover(null, extraPaths);
    public virtual Task<ProxySnapshot> Read(Settings settings, CancellationToken token) => ProxyAdapter.ReadAsync(settings, token);
    public virtual string Verify(Settings settings, ProxySnapshot snapshot) => NetworkChecks.Verify(settings, snapshot);
    public virtual void Route(IPAddress address, string bind) => NetworkChecks.VerifyRoute(address, bind);
    public virtual ITunnel CreateTunnel(int port) => new Tunnel(port);
    public virtual TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0)
        => TrafficMonitor.Capture(path, pid, port, address, remotePort, allowedClaudeCode, blockedClaudeCode,
            upstreamMode, workerLocalIps, allowEmptyClaudePath: true, desktopPaths: desktopPaths, desktopIngressPort: desktopIngressPort);
}

internal sealed record ChannelView(int Pid, int Port, IPAddress? Address, int RemotePort, Tunnel? Tunnel,
    string UpstreamMode = "direct", string UpstreamProtocol = "tcp", string AdapterName = "", IPAddress[]? WorkerLocalIps = null,
    string[]? DesktopPaths = null, PathBlock? LastPathBlock = null, int DesktopIngressPort = 0);

internal sealed class Session : IDisposable
{
    private readonly IGuardChannel guard;
    private readonly SessionEnvironment environment;
    private readonly Func<int, (bool Applied, bool Conflict, string Detail)> applyDesktopPolicy;
    private readonly Func<int, bool> matchesDesktopPolicy;
    private readonly Action restoreDesktopPolicy;
    private readonly Func<long> clock;
    internal CancellationToken ShutdownToken { private get; set; }

    public Session() : this(new WindowsGuard(), new SessionEnvironment()) { }
    internal Session(IGuardChannel guard, SessionEnvironment environment,
        Func<int, (bool Applied, bool Conflict, string Detail)>? applyDesktopPolicy = null,
        Action? restoreDesktopPolicy = null,
        Func<long>? clock = null, Func<int, bool>? matchesDesktopPolicy = null)
    {
        this.guard = guard;
        this.environment = environment;
        this.applyDesktopPolicy = applyDesktopPolicy ?? DesktopProxyPolicy.Apply;
        this.matchesDesktopPolicy = matchesDesktopPolicy ?? DesktopProxyPolicy.MatchesCurrentPort;
        this.restoreDesktopPolicy = restoreDesktopPolicy ?? (() => _ = DesktopProxyPolicy.Restore());
        this.clock = clock ?? (() => Environment.TickCount64);
    }
    private readonly Selection selection = new();
    private ITunnel? tunnel;
    private int port = PickPort();
    // Claude retains this port in its launch arguments across a temporary block.
    // Dashboard.TunnelPort is deliberately zero when the listener is not live.
    internal int DesktopLaunchPort => Volatile.Read(ref port);
    private DesktopIngressRelay? ingress;
    private int desktopIngressPort;
    internal int DesktopIngressPort => Volatile.Read(ref desktopIngressPort);
    internal bool DesktopRunning => environment.ClaudeRunning();
    private bool repickPort;
    private Reply? baseline;
    private Task<(string Ip, string Country)>? location;
    private Task<(ProbeResult Result, long Milliseconds)>? probe;
    private long previousProbeMs, lastGuardRequest, lastGuardReceipt;
    private bool eventsOnHeartbeat;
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
    private bool? protectedConnectionObserved;
    private bool? desktopConnectionObserved;
    private DesktopPolicyObservation? policyObservation;
    private (string Ip,string Country) lastExit = ("","");
    private bool exitLookupFailed;
    private bool lastBootGuard, bootGuardActive, eventsSubscribed;
    private uint eventSubscriptionError;
    private long eventGeneration;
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
    private bool desktopPolicyApplied, desktopPolicyActive, desktopPolicyWriteSuspended;
    private ProbeResult previousProbe;
    private sealed class PolicyViolationError(string message) : Exception(message);
    private PathBlock? lastPathBlock;
    internal ChannelView View() => enabled && tunnel is { } current
        ? new(current.Pid, port, upstream, upstreamPort, current as Tunnel,
            upstreamMode, upstreamProtocol, adapterName, workerLocalIps, baseline?.DesktopPaths, lastPathBlock, DesktopIngressPort)
        : new(previousPid, port, null, 0, null, LastPathBlock: lastPathBlock);
    private volatile bool enabled;
    private volatile string? activeChannelId;
    internal string? ChannelId => Volatile.Read(ref networkChangedPending) == 0 ? activeChannelId : null;
    internal string[]? CoveredCodePaths => baseline?.CoveredCodePaths;
    private long routeTestUntil;
    internal bool RouteTestReady => guard.Connected && baseline is { Ok: true, RouteTestReady: true } &&
        Environment.TickCount64 < Interlocked.Read(ref routeTestUntil);

    public bool Live => enabled && guard.Connected && tunnel?.Healthy == true &&
        (DesktopIngressPort == 0 || ingress?.Healthy == true);
    internal static bool IsLaunchLeaseFresh(long sent, long now) => sent >= 0 && now >= sent && now - sent < 4000;
    internal bool LaunchLeaseFresh => Live &&
        IsLaunchLeaseFresh(Interlocked.Read(ref lastGuardRequest), Environment.TickCount64);
    internal bool Connected => guard.Connected;
    // Older services omit the initial Enable snapshot. Keep polling them as
    // before, and never suppress explicit or blocked-state evidence requests.
    internal bool ShouldQueryEvents(bool explicitCheck, bool periodicDue) =>
        guard.Connected && (explicitCheck || totalDrops != lastFetchedDrops ||
            periodicDue && (!enabled || !eventsOnHeartbeat));
    internal (long Total, WfpDropEvent[] Recent, bool Subscribed, bool BootGuard) EventsSnapshot() =>
        (totalDrops, recentDrops, eventsSubscribed, bootGuardActive);
    internal int LastClaudeStatus() => tunnel?.LastClaudeStatusCode ?? 0;
    private string[] matchedDesktops = [];
    private bool IdentityOk
    {
        get
        {
            matchedDesktops = [];
            if (baseline is not { Ok: true }) return false;
            var paths = environment.CurrentDesktops();
            if (!DesktopScopeMatches(paths, baseline)) return false;
            matchedDesktops = paths;
            return true;
        }
    }

    internal static bool DesktopScopeMatches(string[] installed, Reply service)
    {
        if (!service.Ok) return false;
        if (installed.Length == 0) return string.IsNullOrEmpty(service.ClaudePath);
        // Older services know only the original family. Never infer Store coverage from a global Ready.
        if (service.DesktopPaths is null)
            return installed.Length == 1 && GuardProtocol.DesktopFamilyForPath(installed[0]) != GuardProtocol.StoreFamily &&
                string.Equals(installed[0], service.ClaudePath, StringComparison.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(service.ClaudePath) ||
            !service.DesktopPaths.Contains(service.ClaudePath, StringComparer.OrdinalIgnoreCase)) return false;
        return installed.All(path => service.DesktopPaths.Contains(path, StringComparer.OrdinalIgnoreCase));
    }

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
        Volatile.Read(ref ingress)?.Dispose();
        Volatile.Write(ref nextProbe, 0);
    }

    private void SyncDesktopPolicy(bool shouldApply)
    {
        if (!shouldApply || !enabled || port is < 30000 or > 46000)
        {
            RestoreDesktopPolicyIfApplied();
            if (!shouldApply) desktopPolicyWriteSuspended = false;
            return;
        }

        // Only write on entry. A renewal must observe external changes without
        // fighting them, including when the owner marker itself disappears.
        if (desktopPolicyAttemptedPort != port && !desktopPolicyWriteSuspended)
        {
            desktopPolicyAttemptedPort = port;
            try { desktopPolicyApplied = applyDesktopPolicy(port).Applied; }
            catch { desktopPolicyApplied = false; }
        }
        bool wasActive = desktopPolicyActive;
        desktopPolicyActive = desktopPolicyApplied && desktopPolicyAttemptedPort == port && PolicyStillOwned();
        if (!desktopPolicyActive || !wasActive) policyObservation = null;
        desktopPolicyWriteSuspended = !desktopPolicyActive;
    }

    private bool PolicyStillOwned()
    {
        try { return matchesDesktopPolicy(desktopPolicyAttemptedPort); }
        catch { return false; }
    }

    private void RestoreDesktopPolicyIfApplied()
    {
        if (desktopPolicyApplied)
        {
            // Do not take over an external replacement on automatic reconnect.
            // Restore itself rechecks ownership and preserves external values.
            desktopPolicyWriteSuspended = !PolicyStillOwned();
            try { restoreDesktopPolicy(); }
            catch { desktopPolicyWriteSuspended = true; }
        }
        desktopPolicyAttemptedPort = 0;
        desktopPolicyApplied = false;
        desktopPolicyActive = false;
        policyObservation = null;
    }

    private void Close()
    {
        lastPathBlock = null;
        eventsOnHeartbeat = false;
        activeChannelId = null;
        enabled = false;
        Interlocked.Exchange(ref ingress, null)?.Dispose();
        Volatile.Write(ref desktopIngressPort, 0);
        RestoreDesktopPolicyIfApplied();
        var closingTunnel = tunnel;
        int closedPid = closingTunnel?.Pid ?? 0;
        closingTunnel?.Dispose();
        tunnel = null;
        if (closingTunnel is not null)
            previousPid = !closingTunnel.Exited && closedPid > 4 ? closedPid : 0;
        connection = "";
        protectedConnectionObserved = null;
        desktopConnectionObserved = null;
        policyObservation = null;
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

    private async Task<bool> Deny(string[] extraPaths, bool bootGuard, bool continuingBlock = false)
    {
        var prior = continuingBlock && !enabled && guard.Connected ? lastPathBlock : null;
        PathBlock? retained = null;
        activeChannelId = null;
        Volatile.Read(ref ingress)?.Dispose();
        RestoreDesktopPolicyIfApplied();
        try
        {
            // An initial Block can re-arm a service suspended by the last Release.
            // Only a refresh on an already protected pipe may be interrupted by
            // terminal shutdown. Ordinary check cancellation must still block.
            var refreshToken = guard.Connected && baseline is { Ok: true }
                ? ShutdownToken : CancellationToken.None;
            baseline = await guard.Send(new("Block", ExtraClaudeCodePaths: extraPaths,
                BootGuard: bootGuard,
                ThirdPartyApps: ThirdPartyProtection.Parse(lastThirdPartySelection)), refreshToken);
            SyncReplyMeta(baseline);
            if (IdentityOk)
            {
                if (prior is { Recovered: false } && baseline.Approved &&
                    prior.DesktopPaths.SequenceEqual(matchedDesktops, StringComparer.OrdinalIgnoreCase))
                    retained = prior.Observe(totalDrops, [], eventsSubscribed, DateTimeOffset.UtcNow, eventGeneration);
                return true;
            }
        }
        catch (OperationCanceledException) when (ShutdownToken.IsCancellationRequested)
        {
            baseline = null;
            throw;
        }
        catch { baseline = null; }
        finally
        {
            Close();
            lastPathBlock = retained;
        }
        return false;
    }

    internal async Task<(long Total, WfpDropEvent[] Recent, bool Subscribed, bool BootGuard)> QueryEventsAsync(CancellationToken ct)
    {
        if (!guard.Connected) return EventsSnapshot();
        try
        {
            var reply = await guard.Send(new("Events"), ct);
            if (!reply.Ok) throw new IOException("Guard event query failed.");
            VerifyReplyScope(reply);
            // Events omit CLI counts, but can revoke coverage since the previous step.
            if (baseline is not null)
                baseline = baseline with
                {
                    ThirdPartyApps = reply.ThirdPartyApps, ThirdPartyPaths = reply.ThirdPartyPaths,
                    ThirdPartySelection = reply.ThirdPartySelection,
                    CoveredCodePaths = reply.CoveredCodePaths, RouteTestReady = reply.RouteTestReady
                };
            totalDrops = reply.TotalDrops;
            recentDrops = reply.RecentDrops ?? [];
            bootGuardActive = reply.BootGuardActive;
            eventsSubscribed = reply.EventsSubscribed;
            eventSubscriptionError = reply.EventSubscriptionError;
            eventGeneration = reply.EventGeneration;
            lastFetchedDrops = reply.TotalDrops;
            if (lastPathBlock is { Recovered: false } block)
                lastPathBlock = block.Observe(totalDrops, recentDrops, eventsSubscribed, DateTimeOffset.UtcNow, eventGeneration);
        }
        catch
        {
            // Losing this pipe also loses the service lease. Never publish the previous
            // Protected result or keep its dedicated worker alive after that happens.
            Dispose();
            baseline = null;
            eventsSubscribed = bootGuardActive = false;
            eventSubscriptionError = 0;
            eventGeneration = 0;
        }
        return EventsSnapshot();
    }

    internal Dashboard WithCurrentAppScope(Dashboard state) => !guard.Connected
        ? Unknown(L10n.T("保护服务连接已中断，正在重新核验。", "Guard connection lost. Rechecking protection.",
            "Соединение со службой потеряно. Защита проверяется повторно."))
        : state with
    {
        ThirdPartySelection = baseline?.ThirdPartySelection,
        ThirdPartyApps = baseline?.ThirdPartyApps,
        EventSubscriptionError = eventSubscriptionError,
        ThirdPartyPaths = baseline?.ThirdPartyPaths
    };

    public static Dashboard Unknown(string reason) => new(GuardState.Unknown, reason, "", "", "", "",
        DateTime.Now, false, false, false, ClaudePackage.Running())
    {
        ClaudeCodeRunning = ClaudePackage.CodeRunning()
    };

    internal static string DesktopPackageVersion(string? path)
    {
        return GuardProtocol.DesktopFamilyForPackage(Path.GetFileName(GuardProtocol.DesktopPackageRoot(path)),
            out var version) is null ? "" : version.ToString();
    }

    private Dashboard Status(GuardState state, string reason, ProxySnapshot? candidate = null, GuardIssue issue = GuardIssue.None)
    {
        bool desktopInstalled;
        try
        {
            desktopInstalled = baseline is { Ok: true }
                ? !string.IsNullOrEmpty(baseline.ClaudePath) : environment.CurrentDesktops().Length > 0;
        }
        catch (InvalidDataException)
        {
            return Unknown(L10n.T("无法读取 Claude 的安装信息。请等待应用更新完成后重新自检。",
                "Cannot read the Claude installation. Run the self-check after the update finishes.",
                "Не удалось прочитать данные установки Claude. Повторите проверку после обновления."))
                with { Issue = GuardIssue.AppVerification };
        }
        // One verified observation per dashboard snapshot. Live checks both listener tables.
        bool live = Live;
        var display = exitLookupFailed ? (Ip: "", Country: "") : lastExit;
        var metadata = live && display.Ip.Length != 0 ? tunnel?.ExitFor(display.Ip) : null;
        string loc = metadata?.Location is { Length: > 0 } resolved
            ? resolved
            : (display.Item2.Length == 2 ? LocationFormatter.CountryName(display.Item2) : "");
        int allowedCode = baseline is { Ok: true } ? baseline.ClaudeCodeAllowed : discoveredCode.Count(b => b.SignatureValid);
        int invalidCode = baseline is { Ok: true } ? baseline.ClaudeCodeInvalid : discoveredCode.Count(b => !b.SignatureValid);
        string asn = metadata?.Asn ?? "", org = metadata?.Org ?? "";
        string asnTier = live && (asn.Length > 0 || org.Length > 0) ? ExitPolicy.ClassifyAsn(asn, org) : "";
        int asnNum = live ? ParseAsnNumber(asn) : 0;
        string asnOrg = live ? org : "";
        string mitmWarning = live ? (tunnel?.MitmWarning ?? "") : "";
        string http403Alert = live && tunnel?.LastClaudeStatusCode == 403
            ? L10n.T(
                "警告：claude.ai 返回 HTTP 403，当前出口 IP 可能已被 Anthropic/Cloudflare 限制访问，建议尽快更换节点。",
                "Warning: claude.ai returned HTTP 403. Current exit IP may be blocked by Anthropic/Cloudflare — switch nodes promptly.",
                "Предупреждение: claude.ai вернул HTTP 403. Текущий IP выхода может быть заблокирован Anthropic/Cloudflare — смените узел.")
            : "";
        return new(state, reason, candidate?.Mode ?? "", candidate?.Node ?? "", display.Item1, display.Item2,
            DateTime.Now, state != GuardState.Unknown, live, baseline?.Approved == true && state != GuardState.Unknown,
            environment.ClaudeRunning())
        {
            Issue = issue,
            ChannelId = activeChannelId,
            TunnelPid = live ? tunnel!.Pid : 0,
            LastKnownExit = exitLookupFailed ? lastExit : null,
            Connection = string.IsNullOrEmpty(connection) ? L10n.T("未观测", "Not observed", "Не наблюдалось") : connection,
            ProtectedConnectionObserved = live ? protectedConnectionObserved : null,
            DesktopConnectionObserved = live ? desktopConnectionObserved : null,
            Alert = http403Alert,
            Location = live ? loc : "",
            TunnelPort = live ? port : 0,
            DesktopIngressPort = live ? DesktopIngressPort : 0,
            DesktopIngressActivity = live && state == GuardState.Protected && baseline?.Approved == true
                ? ingress?.Snapshot(ChannelId) : null,
            ClaudeInstalled = desktopInstalled,
            StoreDesktopVerified = state != GuardState.Unknown && baseline?.Approved == true &&
                matchedDesktops.Any(p => GuardProtocol.DesktopFamilyForPath(p) == GuardProtocol.StoreFamily),
            DirectDesktopVerified = state != GuardState.Unknown && baseline?.Approved == true &&
                matchedDesktops.Any(p => GuardProtocol.DesktopFamilyForPath(p) == GuardProtocol.Family),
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
            EventSubscriptionError = guard.Connected ? eventSubscriptionError : 0,
            AsnTier = asnTier,
            Asn = asnNum,
            AsnOrg = asnOrg,
            ExitIntel = metadata?.Intel ?? new(),
            ReputationCheckedAt = metadata?.CheckedAt,
            Ratings = metadata != null && state is (GuardState.Protected or GuardState.Audit)
                ? tunnel!.RatingsFor(display.Ip) : NodeRatings.Empty,
            DesktopPolicyActive = live && desktopPolicyActive && state == GuardState.Protected &&
                baseline?.Approved == true && ChannelId != null,
            PolicyObservation = live && desktopPolicyActive && state == GuardState.Protected &&
                baseline?.Approved == true && ChannelId != null ? policyObservation : null,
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

    private void VerifyReplyScope(Reply reply)
    {
        if (baseline?.DesktopPaths is { } expected &&
            (reply.DesktopPaths is null || !expected.SequenceEqual(reply.DesktopPaths, StringComparer.OrdinalIgnoreCase)))
            throw new InvalidDataException("Claude Desktop coverage changed during the session.");
    }

    internal static Reply ConfirmIngress(Reply reply, int requested)
    {
        if (!reply.Ok || reply.DesktopIngressPort != requested)
            throw new AdapterError(L10n.T("保护服务未确认 Desktop 专用入口。请同步更新客户端和服务。",
                "Desktop route not confirmed. Update both the client and guard service.",
                "Служба не подтвердила маршрут Desktop. Обновите клиент и службу вместе."));
        return reply;
    }

    private void SyncReplyMeta(Reply reply)
    {
        VerifyReplyScope(reply);
        Interlocked.Exchange(ref routeTestUntil, reply is { Ok: true, RouteTestReady: true }
            ? Environment.TickCount64 + 5000 : 0);
        if (baseline is not null)
            baseline = baseline with
            {
                ClaudeCodeAllowed = reply.ClaudeCodeAllowed, ClaudeCodeInvalid = reply.ClaudeCodeInvalid,
                CoveredCodePaths = reply.CoveredCodePaths, RouteTestReady = reply.RouteTestReady,
                ThirdPartySelection = reply.ThirdPartySelection,
                ThirdPartyApps = reply.ThirdPartyApps,
                ThirdPartyPaths = reply.ThirdPartyPaths
            };
        totalDrops = reply.TotalDrops;
        bootGuardActive = reply.BootGuardActive;
        eventsSubscribed = reply.EventsSubscribed;
        eventSubscriptionError = reply.EventSubscriptionError;
        eventGeneration = reply.EventGeneration;
        if (reply.RecentDrops is not null)
        {
            recentDrops = reply.RecentDrops;
            lastFetchedDrops = reply.TotalDrops;
        }
    }

    // The request timestamp remains the conservative bound for ingress.
    // Receipt time is diagnostic only and cannot extend a lease.
    private void AcceptHeartbeat(Reply reply, int requested, long sent, DateTimeOffset? beforeEnable = null)
    {
        long received = Environment.TickCount64;
        SyncReplyMeta(ConfirmIngress(reply, requested));
        if (beforeEnable.HasValue)
        {
            eventsOnHeartbeat = reply.RecentDrops != null;
            // A denial can arrive between the final Events poll and Enable.
            // Exclude later events, which could belong to a newly active app.
            if (eventsOnHeartbeat && lastPathBlock is { Recovered: false } block)
                lastPathBlock = block.Observe(totalDrops, recentDrops, eventsSubscribed, beforeEnable.Value, eventGeneration);
        }
        lastGuardReceipt = received;
        Interlocked.Exchange(ref lastGuardRequest, sent);
    }

    internal static string RenewalTiming(long sent, long received, long start, long now)
    {
        long gap = start - sent, previous = received - sent, elapsed = start - received, wait = now - start;
        return L10n.T(
            $" 两次请求间隔 {gap} ms，上次回执耗时 {previous} ms，收到回执后经过 {elapsed} ms，本次等待 {wait} ms。",
            $" Requests were {gap} ms apart. Previous reply took {previous} ms. Time since receipt {elapsed} ms. Current wait {wait} ms.",
            $" Интервал между запросами {gap} мс. Предыдущий ответ получен за {previous} мс. С момента получения прошло {elapsed} мс. Текущее ожидание {wait} мс.");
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
        ProbeResult.IngressDns => L10n.T("专用 DNS 或解析后的 TLS 连接失败", "dedicated DNS or subsequent TLS failed", "сбой выделенного DNS или последующего TLS"),
        ProbeResult.Transport => L10n.T("连接失败或中断", "connection failed or was interrupted", "сбой или обрыв соединения"),
        ProbeResult.Tls => L10n.T("TLS 验证失败", "TLS verification failed", "ошибка проверки TLS"),
        ProbeResult.ProxyAuthentication => L10n.T("代理要求身份验证", "proxy authentication required", "прокси требует авторизации"),
        ProbeResult.ListenerLost => L10n.T("专用代理已退出或端口归属变化", "proxy stopped or port owner changed", "прокси остановлен или порт сменил владельца"),
        _ => L10n.T("未获得有效响应", "no valid response", "нет корректного ответа")
    };

    private async Task<(ProbeResult, long)> TimedProbe(ITunnel worker, CancellationToken token, bool confirm = false,
        int ingressWorkerPort = 0)
    {
        var timer = Stopwatch.StartNew();
        var check = ingressWorkerPort == 0 ? null : environment.ProbeIngress(ingressWorkerPort, worker, token);
        var result = await worker.Probe(token, confirm);
        if (check != null && !await check && result == ProbeResult.Ok) result = ProbeResult.IngressDns;
        return (result, timer.ElapsedMilliseconds);
    }

    private TrafficSample ReadConnections(bool closing, Settings settings)
    {
        IEnumerable<string> allowedCode = settings.ProtectClaudeCode
            ? discoveredCode.Where(b => b.SignatureValid).Select(b => b.Path)
            : [];
        IEnumerable<string> blockedCode = settings.ProtectClaudeCode
            ? discoveredCode.Where(b => !b.SignatureValid).Select(b => b.Path)
            : discoveredCode.Select(b => b.Path);
        long sampledAt = Environment.TickCount64;
        var observed = environment.Sample(baseline!.ClaudePath, closing ? previousPid : tunnel!.Pid,
            port, closing ? null : upstream, closing ? 0 : upstreamPort, allowedCode, blockedCode,
            closing ? "direct" : upstreamMode, closing ? null : workerLocalIps, baseline.DesktopPaths,
            closing ? 0 : DesktopIngressPort);
        connection = observed.Summary;
        bool usable = !closing && observed.Available && !observed.Unsafe;
        protectedConnectionObserved = usable ? observed.Observed : null;
        desktopConnectionObserved = usable ? observed.DesktopTunnelTcp > 0 : null;
        // Observed may also mean CLI or a helper. A policy match is specific to
        // the approved Desktop scope on the current HTTP lease, never to those roles.
        policyObservation = usable && settings.SyncDesktopProxyPolicy && !settings.DesktopIngress &&
            desktopPolicyActive && ChannelId is { } channel &&
            observed.DesktopOtherLoopbackTcp == 0 && observed.DesktopExternalTcp == 0
            ? new(channel, port, [.. matchedDesktops], observed.DesktopTunnelTcp, sampledAt) : null;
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
        var confirmed = await Deny(lastExtraPaths, lastBootGuard);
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
            if (!environment.ServiceAbsentOrDisabled())
                return new(false, true, L10n.T(
                    "无法连接已安装的保护服务，持久阻断规则可能仍在。请重新启动保护服务后重试。",
                    "The installed service is unavailable. Persistent blocks may remain. Restart the service and retry.",
                    "Установленная служба недоступна. Правила блокировки могут остаться. Перезапустите службу и повторите попытку."));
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
        bool channelFailed = false, checkingUpstream = false;
        try
        {
            extraPaths = ClaudeCode.ParseExtraPaths(settings.ClaudeCodePaths);
            lastExtraPaths = extraPaths;
            lastBootGuard = settings.BootGuard;
            if (!settings.SyncDesktopProxyPolicy) desktopPolicyWriteSuspended = false;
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
            if (netChanged) lastPathBlock = null;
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
                    var installed = environment.CurrentDesktops();
                    var path = installed.FirstOrDefault(p =>
                        !(baseline.DesktopPaths ?? [baseline.ClaudePath]).Contains(p, StringComparer.OrdinalIgnoreCase))
                        ?? installed.FirstOrDefault();
                    var family = GuardProtocol.DesktopFamilyForPath(path);
                    string? servicePath = family is null ? baseline.ClaudePath :
                        (baseline.DesktopPaths ?? [baseline.ClaudePath]).FirstOrDefault(p =>
                            GuardProtocol.DesktopFamilyForPath(p) == family);
                    var pending = baseline.Approved ? PendingDesktopUpdate.Detect(path, servicePath) : null;
                    RefreshCodeCache(settings, extraPaths);
                    return new Dashboard(GuardState.Unknown, pending is not null ? L10n.T(
                        "保护服务已识别新版 Claude，Windows 仍在使用旧版。完成更新并通过核验前，专用通道保持关闭。",
                        "The service found a newer Claude package. Windows still uses the old one. The tunnel stays closed until the update is verified.",
                        "Служба обнаружила новую версию Claude, но Windows всё ещё использует старую. Туннель закрыт до проверки обновления.") : L10n.T(
                        "当前 Claude 与保护服务记录的安装路径不一致。请先暂停使用，等待重新核验。",
                        "The installed Claude path differs from the service record. Wait for verification before using Claude.",
                        "Путь к Claude не совпадает с записью службы. Дождитесь проверки, прежде чем использовать Claude."),
                        "", "", "", "", DateTime.Now, false, false, false, environment.ClaudeRunning())
                    {
                        Issue = GuardIssue.AppUpdate,
                        PendingUpdate = pending,
                        InstalledDesktopVersion = DesktopPackageVersion(path),
                        ServiceDesktopVersion = DesktopPackageVersion(servicePath),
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
            checkingUpstream = true;
            var snap = await environment.Read(settings, token);
            currentSnap = snap;
            var bind = environment.Verify(settings, snap);
            checkingUpstream = false;
            token.ThrowIfCancellationRequested();
            if (!guard.Connected || !IdentityOk)
            {
                if (enabled || guard.Connected) await Deny(extraPaths, settings.BootGuard);
                if (!guard.Connected || baseline is not { Ok: true })
                    return Status(GuardState.Unknown, L10n.T(
                        "无法确认保护服务状态。请在「设置」中检查后台保护服务是否已安装并正在运行。",
                        "Unable to confirm guard service status. In Settings, check that the guard service is installed and running.",
                        "Не удалось проверить состояние службы защиты. В настройках убедитесь, что служба установлена и запущена."), snap);
                if (!IdentityOk)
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
            if (settings.DesktopIngress && (settings.Client != "v2rayN" || snap.UpstreamMode != "direct" ||
                baseline?.Approved != true || matchedDesktops.Length == 0 || settings.SyncDesktopProxyPolicy ||
                !environment.DesktopPolicyClear()))
                throw new AdapterError(L10n.T(
                    "专用入口需要已核验的 Claude Desktop 和 v2rayN 独立节点，且不能同时设置 Desktop 代理策略。",
                    "The dedicated route requires verified Claude Desktop, a dedicated v2rayN node and no Desktop proxy policy.",
                    "Нужны проверенный Claude Desktop, отдельный узел v2rayN и отсутствие политики прокси Desktop."));
            var rev = snap.Revision + "|" + bind + (settings.DesktopIngress ? "|desktop-ingress" : "");
            if (lastPathBlock != null && lastPathBlock.Revision != rev) lastPathBlock = null;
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
                if (!await Deny(extraPaths, settings.BootGuard, continuingBlock: true)) return Unknown(L10n.T("无法确认旧连接已阻断。", "Unable to confirm previous connections were blocked.", "Не удалось подтвердить блокировку старых соединений."));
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
                    nextAttempt = clock() + 500;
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
                if (settings.DesktopIngress && !LocalPorts.IsFree(GuardProtocol.IngressPort(port)) &&
                    settings.FixedPort == 0 && !environment.ClaudeRunning() && !environment.ClaudeCodeRunning(extraPaths))
                    port = PickPort(port, p => CanBind(p) && LocalPorts.IsFree(GuardProtocol.IngressPort(p)));
                int requested = settings.DesktopIngress ? GuardProtocol.IngressPort(port) : 0;
                if (settings.DesktopIngress && (requested == 0 || !LocalPorts.IsFree(requested)))
                    throw new AdapterError(L10n.T("Desktop 专用入口端口被占用，请更换固定端口或退出 Claude 后重试。",
                        "Desktop route port is in use. Change the fixed port or quit Claude and retry.",
                        "Порт маршрута Desktop занят. Измените порт или закройте Claude и повторите попытку."));
                repickPort = true;
                SyncReplyMeta(ConfirmIngress(await guard.Send(new("Prepare", port, prepareHost, upstreamPort,
                    ProtectClaudeCode: settings.ProtectClaudeCode, ExtraClaudeCodePaths: extraPaths,
                    UpstreamMode: upstreamMode, UpstreamProtocol: upstreamProtocol, InterfaceLuid: interfaceLuid,
                    BootGuard: settings.BootGuard, DesktopIngressPort: requested), ct), requested));
                tunnel = environment.CreateTunnel(port);
                await tunnel.Start(Tunnel.Configuration(snap, upstream, port, bind), ct);
                repickPort = false;
                var (startupProbe, startupMs) = await TimedProbe(tunnel, ct, ingressWorkerPort: requested == 0 ? 0 : port);
                if (startupProbe != ProbeResult.Ok)
                    throw new AdapterError(L10n.T(
                        $"专用通道未通过 HTTPS 连通性检测。{ProbeDetail(startupProbe)}（{startupMs} ms）。",
                        $"Dedicated tunnel failed the HTTPS check ({ProbeDetail(startupProbe)}, {startupMs} ms).",
                        $"Туннель не прошёл проверку HTTPS ({ProbeDetail(startupProbe)}, {startupMs} мс)."), GuardIssue.HttpsProbe);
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
                if (requested != 0)
                {
                    var worker = tunnel;
                    Volatile.Write(ref desktopIngressPort, requested);
                    ingress = new DesktopIngressRelay(requested, port, [.. matchedDesktops],
                        () => enabled && guard.Connected && !ShutdownToken.IsCancellationRequested &&
                              ReferenceEquals(worker, Volatile.Read(ref tunnel)) && worker.Healthy &&
                              Volatile.Read(ref networkChangedPending) == 0 &&
                              IsLaunchLeaseFresh(Interlocked.Read(ref lastGuardRequest), Environment.TickCount64));
                }
                var beforeEnable = DateTimeOffset.UtcNow;
                long enablingAt = Environment.TickCount64;
                AcceptHeartbeat(await guard.Send(new("Enable", WorkerPid: tunnel.Pid,
                    DesktopIngressPort: requested), ct), requested, enablingAt, beforeEnable);
                enabled = true;
                ingress?.Activate();
                if (lastPathBlock is { } priorBlock) lastPathBlock = priorBlock with { Recovered = true };
                activeChannelId = Guid.NewGuid().ToString("N");
                ClearFailureBackoff();
                previousProbe = ProbeResult.Ok;
                Volatile.Write(ref nextProbe, clock() + 30000);
                SyncDesktopPolicy(settings.SyncDesktopProxyPolicy && !settings.DesktopIngress);
                if (!settings.AutoBlockUnsafeExit)
                {
                    location = tunnel.Lookup();
                    CheckExitPolicy(settings);
                }
            }
            else
            {
                if (netChanged && (settings.DesktopIngress || settings.AutoBlockUnsafeExit || upstreamMode is "loopback" or "interface"))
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
                // A lost service lease, a manual pause or a selector change is not a tunnel failure.
                if (!Live || !upstreamValid)
                {
                    channelFailed = enabled && guard.Connected && tunnel != null && upstreamValid;
                    throw new AdapterError(L10n.T("专用代理已退出或端口归属异常。", "Dedicated proxy exited or port ownership changed.", "Выделенный прокси завершился или сменился владелец порта."));
                }
                if (upstreamMode == "direct") environment.Route(upstream!, bind);
                VerifyActiveConnections(settings);
                CheckExitPolicy(settings);
                // An address change on a retained tunnel must not discard a pending
                // result or erase a failure before the confirmation probe.
                if (probe?.IsCompleted == true)
                {
                    var (result, elapsedMs) = await probe;
                    probe = null;
                    if (settings.DesktopIngress && result != ProbeResult.Ok)
                        throw new AdapterError(ProbeDetail(result), GuardIssue.HttpsProbe);
                    if (result == ProbeResult.Ok)
                    {
                        previousProbe = ProbeResult.Ok;
                        CheckExitPolicy(settings);
                    }
                    else if (previousProbe != ProbeResult.Ok)
                    {
                        static bool TransportFailure(ProbeResult r) =>
                            r is ProbeResult.ListenerLost or ProbeResult.Timeout or ProbeResult.Transport;
                        channelFailed = TransportFailure(previousProbe) && TransportFailure(result);
                        throw new AdapterError(L10n.T(
                            $"专用通道连通性检测失败。首次{ProbeDetail(previousProbe)}（{previousProbeMs} ms），复查{ProbeDetail(result)}（{elapsedMs} ms）。",
                            $"Dedicated tunnel HTTPS checks failed ({ProbeDetail(previousProbe)}, {previousProbeMs} ms, then {ProbeDetail(result)}, {elapsedMs} ms).",
                            $"Сбой проверок HTTPS через туннель ({ProbeDetail(previousProbe)}, {previousProbeMs} мс, затем {ProbeDetail(result)}, {elapsedMs} мс)."), GuardIssue.HttpsProbe);
                    }
                    else
                    {
                        previousProbe = result;
                        previousProbeMs = elapsedMs;
                        Volatile.Write(ref nextProbe, clock() + 5000);
                    }
                }
                if (probe is null && (netChanged || selfTest || clock() >= Volatile.Read(ref nextProbe)))
                {
                    bool confirm = previousProbe is ProbeResult.Timeout or ProbeResult.Transport;
                    var probeTunnel = tunnel ?? throw new InvalidOperationException("Missing active tunnel");
                    probe = TimedProbe(probeTunnel, CancellationToken.None, confirm, settings.DesktopIngress ? port : 0);
                    Volatile.Write(ref nextProbe, clock() + 30000);
                    if (netChanged || (previousProbe == ProbeResult.Ok && location is null))
                        location = probeTunnel.Lookup();
                }
                CheckExitPolicy(settings);
                SyncDesktopPolicy(settings.SyncDesktopProxyPolicy && !settings.DesktopIngress);
                long previousStart = Interlocked.Read(ref lastGuardRequest), previousReceipt = lastGuardReceipt;
                long renewalStart = Environment.TickCount64;
                string Timing() => RenewalTiming(previousStart, previousReceipt, renewalStart, Environment.TickCount64);
                try
                {
                    int requested = DesktopIngressPort;
                    AcceptHeartbeat(await guard.Send(new("Renew", DesktopIngressPort: requested), token), requested, renewalStart);
                    if (requested != 0 && !Live) throw new IOException("Desktop route closed.");
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested && !ShutdownToken.IsCancellationRequested)
                {
                    throw new AdapterError(L10n.T("保护服务续约超时，正在阻断并重新核验。",
                        "Guard renewal timed out. Blocking and rechecking.",
                        "Время ожидания продления защиты истекло. Блокировка и повторная проверка.") + Timing());
                }
                catch (IOException)
                {
                    throw new AdapterError(L10n.T("保护服务续约时连接中断，正在阻断并重新核验。",
                        "Guard connection lost during renewal. Blocking and rechecking.",
                        "Связь со службой прервана при продлении защиты. Блокировка и повторная проверка.") + Timing());
                }
            }

            if (settings.DesktopIngress && (DesktopIngressPort == 0 || !Live || !guard.Connected))
                throw new AdapterError(ProbeDetail(ProbeResult.ListenerLost));
            if (settings.DesktopIngress)
                return Status(GuardState.Protected, L10n.T(
                    "Desktop 专用入口已就绪。请从此处启动 Claude，仅支持 TLS 443。",
                    "Desktop route ready. Launch Claude here. TLS on port 443 only.",
                    "Маршрут Desktop готов. Запустите Claude отсюда. Только TLS на порту 443."), snap);
            return baseline.Approved
                ? Status(GuardState.Protected, L10n.T("当前节点、专用通道与系统规则已通过检查。", "Active node, dedicated tunnel, and WFP rules verified.", "Узел, выделенный туннель и правила WFP проверены."), snap)
                : Status(GuardState.Audit, L10n.T("保护服务处于隔离测试模式，完整保护尚未确认。", "The service is in isolated test mode. Full protection is unconfirmed.", "Служба в режиме изолированного тестирования. Полная защита не подтверждена."), snap);
        }
        // Shutdown may wake the Block reply before it cancels the linked step token.
        // Do not interpret that ordering as a fault and start a second Block.
        catch (OperationCanceledException) when (token.IsCancellationRequested || ShutdownToken.IsCancellationRequested)
        {
            // A cancelled adapter read can leave the pipe intact. Revoke the current lease
            // while the service can still verify both ends of the old tunnel.
            if (enabled && guard.Connected && !ShutdownToken.IsCancellationRequested)
                await Deny(extraPaths, settings.BootGuard);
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
            // Losing the adapter/controller can precede a worker failure. Record that
            // distinction and never treat it as a transport failure or a successful test.
            var priorRevision = selection.Current;
            var priorScope = (channelFailed || checkingUpstream) && ChannelId != null &&
                guard.Connected && baseline?.Approved == true ? matchedDesktops : [];
            var confirmed = await Deny(extraPaths, settings.BootGuard,
                continuingBlock: checkingUpstream || currentRev != null);
            if (confirmed && baseline?.Approved == true && priorScope.Length > 0 &&
                priorScope.SequenceEqual(matchedDesktops, StringComparer.OrdinalIgnoreCase))
                lastPathBlock = new(DateTimeOffset.UtcNow, totalDrops, eventsSubscribed, matchedDesktops,
                    UpstreamUnverified: checkingUpstream, Revision: priorRevision, EventGeneration: eventGeneration);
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

    public string PrepareLaunch(Func<bool> canLaunch, out Action? launch)
    {
        launch = null;
        if (!LaunchLeaseFresh || !IdentityOk) return L10n.T("当前通道或应用版本未通过验证。", "Current tunnel or Claude installation is not verified.", "Текущий туннель или установка Claude не прошли проверку.");
        if (string.IsNullOrEmpty(baseline?.ClaudePath)) return L10n.T(
            "尚未检测到已安装的 Claude Desktop。预保护已生效，安装官方 Claude Desktop 后将自动接管。",
            "Claude Desktop is not installed yet. Pre-protection is active and will automatically adopt official Claude Desktop once installed.",
            "Claude Desktop ещё не установлен. Предзащита активна и автоматически подключит официальный Claude Desktop после установки.");
        if (environment.ClaudeRunning()) return L10n.T("Claude 已运行。请先完全退出，再从受保护入口启动。", "Claude is already running. Quit it completely and launch from here.", "Claude уже запущен. Полностью закройте его и запустите отсюда.");
        var installed = environment.CurrentDesktops();
        if (installed.Length == 0 || !DesktopScopeMatches(installed, baseline!))
            return L10n.T("Claude 安装已变化，请重新自检。", "Claude installation changed. Run the self-check again.",
                "Установка Claude изменилась. Повторите самопроверку.");
        // Activation may outlast the guard lease. Retain only the verified tunnel and executable
        // from this check, and recheck the lease after Windows package resolution.
        var verified = tunnel;
        int launchPort = port;
        int routePort = DesktopIngressPort;
        var verifiedId = ChannelId;
        bool Current() => verifiedId != null && verifiedId == ChannelId && canLaunch() &&
            ReferenceEquals(verified, Volatile.Read(ref tunnel)) && DesktopIngressPort == routePort && LaunchLeaseFresh;
        if (!Current()) return L10n.T("保护授权已变化，请等待重新核验后启动。",
            "Protection authorization changed. Wait for verification before launching.",
            "Состояние защиты изменилось. Дождитесь проверки перед запуском.");
        launch = () =>
        {
            if (!Current()) throw new OperationCanceledException();
            if (routePort != 0) environment.LaunchRoutedDesktop(launchPort, routePort, installed[0], Current);
            else environment.LaunchDesktop(launchPort, installed[0], Current);
            if (!Current()) throw new OperationCanceledException();
        };
        // MSIX activation cannot supply the unpackaged launcher's HTTP_PROXY environment.
        // A missing or changed policy can leave the app offline under the existing WFP rules.
        if (routePort == 0 && ClaudePackage.ActivationId(installed[0]) != null)
        {
            var policy = DesktopProxyPolicy.Inspect();
            if (policy.ExternalConflict || !string.Equals(policy.CurrentUrl, $"http://127.0.0.1:{launchPort}", StringComparison.OrdinalIgnoreCase))
                return L10n.T(
                    "已请求启动。未确认 Desktop 代理策略指向专用端口，如无法联网，请在设置中检查「同步官方 Claude Desktop 代理策略」。",
                    "Launch requested. The Desktop proxy policy could not be matched to the dedicated port. If offline, check Desktop proxy policy sync in Settings.",
                    "Запуск запрошен. Не удалось подтвердить порт в политике прокси Desktop. Если нет сети, проверьте синхронизацию политики в настройках.");
        }
        return L10n.T("已向 Windows 发送启动请求。", "Launch request sent to Windows.", "Запрос на запуск отправлен в Windows.");
    }

    public string LaunchCodeTerminal(ChannelInfo initial, Func<ChannelInfo> status)
    {
        var extra = ClaudeCode.ParseExtraPaths(initial.ExtraPaths);
        var primary = ClaudeCode.SelectPrimary(environment.DiscoverClaudeCode(extra));
        if (primary is null) return L10n.T("未找到通过 Anthropic 官方签名的 claude.exe。请检查安装或自定义路径。", "No officially Anthropic-signed claude.exe found. Check your installation or custom paths.", "Не найден claude.exe с официальной подписью Anthropic. Проверьте установку или пользовательские пути.");
        string proxy = $"http://127.0.0.1:{initial.Port}";
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = false,
            WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NoExit", "-Command", "& $env:PPC_CLAUDE_EXE" })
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
        if (!CliIntegration.CanLaunchCode(initial, status(), primary.Path))
            return L10n.T("通道已变化，或保护服务尚未接管此路径。请重新自检后再启动 Claude Code。",
                "The tunnel changed or the guard has not covered this path. Run a self-check before launching Claude Code.",
                "Туннель изменился или служба не защищает этот путь. Повторите проверку перед запуском Claude Code.");
        environment.LaunchTerminal(info);
        return L10n.T("已在新终端窗口中通过专用通道启动 Claude Code。", "Launched Claude Code through the dedicated tunnel in a new terminal.", "Claude Code запущен через выделенный туннель в новом окне терминала.");
    }

    public void Dispose()
    {
        guard.Dispose();
        Close();
    }
}
