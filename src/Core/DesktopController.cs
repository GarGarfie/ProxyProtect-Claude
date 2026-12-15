using System.Diagnostics;

namespace RouteProtect.Core;

public sealed partial class DesktopController : IDisposable
{
    private readonly Storage store;
    private readonly Session session = new();
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly SemaphoreSlim wake = new(0, 1);
    private readonly CancellationTokenSource stop = new();
    private readonly object sync = new();
    private readonly object liveCodeSync = new();
    private readonly object hygieneSync = new();
    private readonly object auditCacheSync = new();
    private string? liveCodeKey;
    private long liveCodeExpires, hygieneExpires, nextEventsFetch;
    private long childAlertsExpires, coworkExpires, envPollutionExpires, desktopPolicyExpires, exitHistoryExpires;
    private int liveCodeRefreshing, hygieneRefreshing, childAlertsRefreshing, coworkRefreshing, envPollutionRefreshing, desktopPolicyRefreshing, exitHistoryRefreshing;
    private bool coworkCachedTun;
    private int hygienePort = -1;
    private HygieneReport hygieneCache = new(false, true, 0, 0, "未检测到运行中的 Claude Desktop 进程。");
    private ChildConnectionAlert[] childAlertsCache = [];
    private CoworkVmStatus coworkCache = new(false, false, false, false, "未检测到 Cowork 虚拟机服务或虚拟机镜像目录。");
    private EnvPollutionReport envPollutionCache = new(false, [], "未检测到环境变量污染、第三方中转或受保护域名 NO_PROXY 绕过。");
    private DesktopPolicyStatus desktopPolicyCache = new(false, "", false, false, "未启用 Claude Desktop 注册表出口策略。");
    private IReadOnlyList<ClaudeCodeBinary> liveCodeCache = [];
    private IReadOnlyList<(DateTime Time, string Country)> recentExitCountriesCache = [];
    private IReadOnlyList<(DateTime Time, string Ip)> recentExitIpsCache = [];
    private Task? exitHistoryTask;
    private NetworkEvents? networkEvents;
    private CancellationTokenSource? checking;
    private Task? loop;
    private volatile bool manual;
    private bool configured;

    public Settings Settings { get; private set; }
    public Dashboard Current { get; private set; } = Session.Unknown("等待检查保护服务。");
    public IReadOnlyList<LogEntry> Logs => store.Read();
    public event Action<Dashboard>? Changed;
    public DesktopController() : this(new Storage()) { }
    internal DesktopController(Storage storage)
    {
        store = storage;
        var saved = store.Load();
        Settings = saved.Settings;
        manual = saved.Manual;
        configured = store.Configured;
    }

    public void Start()
    {
        if (loop != null) return;
        networkEvents = new NetworkEvents();
        networkEvents.Changed += OnNetworkChanged;
        loop = Task.Run(Watch);
        _ = Task.Run(() => DiagnosticPipe.Serve(this, stop.Token));
    }

    private void OnNetworkChanged(string reason)
    {
        InvalidateResults();
        session.NotifyNetworkChanged(reason);
        if (!session.Live || Settings.AutoBlockUnsafeExit || Settings.Client is "LocalProxy" or "VpnInterface")
            Interrupt();
        try { wake.Release(); } catch (SemaphoreFullException) { }
    }

    private void StopNetworkEvents()
    {
        var ev = Interlocked.Exchange(ref networkEvents, null);
        if (ev is null) return;
        ev.Changed -= OnNetworkChanged;
        ev.Dispose();
    }

    private void Interrupt()
    {
        lock (sync) checking?.Cancel();
    }

    private void Publish(Dashboard value)
    {
        bool log = Current.State != value.State || Current.Reason != value.Reason;
        if (Current.State != value.State || Current.RouteKey != value.RouteKey)
            InvalidateResults();
        value = Track(value);
        Current = value;
        if (log)
        {
            try { store.Append(value.State, value.Reason); }
            catch { /* Local logging must not prevent revocation or renewal. */ }
        }
        Changed?.Invoke(value);
    }

    private async Task Watch()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                long start = Environment.TickCount64;
                await gate.WaitAsync(stop.Token);
                try { await Check(false); }
                finally { gate.Release(); }
                int interval = session.Live || configured || Current.RulesOk ? 500 : 3000;
                await wake.WaitAsync((int)Math.Clamp(start + interval - Environment.TickCount64, 40, interval), stop.Token);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch
        {
            session.Dispose();
            Publish(Session.Unknown("后台检查已停止。请退出并重新启动保护工具。"));
        }
    }

    private async Task<string> Check(bool explicitCheck)
    {
        using var active = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        lock (sync) checking = active;
        try
        {
            var state = await session.Step(Settings, manual, configured, explicitCheck, Publish, active.Token);
            if (session.Connected && (explicitCheck || session.HasNewDrops || Environment.TickCount64 >= nextEventsFetch))
            {
                var ev = await session.QueryEventsAsync(active.Token);
                nextEventsFetch = Environment.TickCount64 + 2500;
                state = state with
                {
                    BlockedDropsTotal = ev.Total,
                    BootGuardActive = ev.BootGuard,
                    EventsSubscribed = ev.Subscribed
                };
            }
            active.Token.ThrowIfCancellationRequested();
            Publish(state);
            return state.Reason;
        }
        catch (OperationCanceledException) { return "检测已中止。"; }
        catch
        {
            session.Dispose();
            Publish(Session.Unknown("无法确认保护状态，请检查本机服务。"));
            return Current.Reason;
        }
        finally { lock (sync) checking = null; }
    }

    private Task<string> Serialized(Func<Task<string>> operation) => Task.Run(async () =>
    {
        await gate.WaitAsync(stop.Token);
        try { return await operation(); }
        finally { gate.Release(); }
    });

    public Task<string> CheckAsync() => Serialized(() => Check(true));
    public Task<string> BlockAsync()
    {
        manual = true;
        Interrupt();
        return Serialized(async () =>
        {
            manual = true;
            var state = await session.Halt("已手动阻断 Claude 联网。点击「恢复联网」后重新检测。", true);
            Publish(state);
            try { store.Save(Settings, true); }
            catch { return "无法保存手动阻断偏好，请保持保护工具运行。"; }
            return state.Reason;
        });
    }

    public Task<string> ResumeAsync() => Serialized(async () =>
    {
        store.Save(Settings, false);
        manual = false;
        configured = true;
        return await Check(true);
    });

    private static bool ProxyChanged(Settings a, Settings b) =>
        a.Client != b.Client || a.Tun != b.Tun || a.ConfigPath != b.ConfigPath ||
        a.Controller != b.Controller || a.Group != b.Group ||
        a.ProtectClaudeCode != b.ProtectClaudeCode || a.FixedPort != b.FixedPort ||
        a.ClaudeCodePaths != b.ClaudeCodePaths ||
        a.ProxyEndpoint != b.ProxyEndpoint || a.ProxyProtocol != b.ProxyProtocol ||
        a.VpnAdapter != b.VpnAdapter ||
        a.BootGuard != b.BootGuard || a.AutoBlockUnsafeExit != b.AutoBlockUnsafeExit ||
        a.AllowedCountries != b.AllowedCountries || a.LockedExitIp != b.LockedExitIp ||
        a.SyncDesktopProxyPolicy != b.SyncDesktopProxyPolicy;

    private static bool PreferenceChanged(Settings a, Settings b) =>
        a.AutoStart != b.AutoStart || a.Notifications != b.Notifications ||
        a.AutoCheckUpdates != b.AutoCheckUpdates ||
        a.RetentionDays != b.RetentionDays ||
        a.BlockOnExit != b.BlockOnExit;

    public Task<string> SaveAsync(Settings options)
    {
        options = options with { QueryIp = true };
        bool configClient = options.Client is "v2rayN" or "Mihomo" or "SingBox";
        if (options.RetentionDays is not (0 or 1 or 7 or 30) ||
            options.Client is not ("v2rayN" or "Mihomo" or "SingBox" or "LocalProxy" or "VpnInterface") ||
            options.ProxyProtocol is not ("http" or "socks") ||
            options.Controller.Length > 80 || options.Group.Length > 256 ||
            (options.Controller.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(
                options.Controller, @"\A(?:http://)?(?:127\.0\.0\.1|localhost):[0-9]{1,5}\z", System.Text.RegularExpressions.RegexOptions.IgnoreCase)) ||
            (configClient && options.ConfigPath.Length != 0 && (!Path.IsPathFullyQualified(options.ConfigPath) ||
                !char.IsAsciiLetter(options.ConfigPath[0]) || options.ConfigPath[1] != ':' || options.ConfigPath[2..].Contains(':') ||
                Path.GetExtension(options.ConfigPath).ToLowerInvariant() is not (".json" or ".yaml" or ".yml"))))
            return Task.FromResult("请检查代理类型、控制接口和策略组。不要输入凭据。");
        if (options.Client == "LocalProxy" && !string.IsNullOrWhiteSpace(options.ProxyEndpoint))
        {
            if (options.ProxyEndpoint.Length > 128)
                return Task.FromResult("本机代理地址过长，请检查输入。");
            try { _ = NetworkChecks.ParseLoopbackProxyEndpoint(options.ProxyEndpoint, options.ProxyProtocol); }
            catch (AdapterError e) { return Task.FromResult(e.Message); }
        }
        if (options.Client == "VpnInterface" && (options.VpnAdapter.Length > 128 || options.VpnAdapter.Any(char.IsControl)))
            return Task.FromResult("请检查 VPN 虚拟网卡名称。");
        if (options.FixedPort is not (0 or (>= 30000 and <= 46000)))
            return Task.FromResult("固定专用代理端口需留空或填写 30000 到 46000 之间的数字。");
        if (!ClaudeCode.ValidExtraPathsText(options.ClaudeCodePaths))
            return Task.FromResult("请检查自定义 claude.exe 路径（仅支持本机固定磁盘上以 claude.exe 结尾的路径）。");
        if (!ExitPolicy.ValidAllowedCountries(options.AllowedCountries))
            return Task.FromResult("允许的出口国家/地区格式无效，请使用逗号分隔的两位国家代码（如 US, JP, SG）。");
        if (!ExitPolicy.ValidLockedExitIp(options.LockedExitIp))
            return Task.FromResult("锁定出口 IP/CIDR 格式无效（示例：203.0.113.10 或 203.0.113.0/24）。");
        if (ProxyChanged(options, Settings)) Interrupt();
        return Serialized(async () =>
        {
            bool proxyChanged = ProxyChanged(options, Settings);
            bool prefChanged = PreferenceChanged(options, Settings);
            if (proxyChanged)
            {
                InvalidateResults();
                lock (auditCacheSync) { coworkExpires = 0; desktopPolicyExpires = 0; }
                Publish(await session.Halt("正在应用设置。", manual));
            }
            int prevFixedPort = Settings.FixedPort;
            if (options.AutoStart != Settings.AutoStart) Storage.SetAutoStart(options.AutoStart);
            if (options.RetentionDays != Settings.RetentionDays) InvalidateExitHistoryCache();
            store.Save(options, manual);
            Settings = options;
            if (options.FixedPort is >= 30000 and <= 46000 && options.FixedPort != prevFixedPort)
            {
                try { _ = McpProxyManager.SyncManagedPort(options.FixedPort); }
                catch { }
            }
            if (proxyChanged || (!configured && !prefChanged))
            {
                configured = true;
                await Check(true);
                return "设置已保存。" + Current.Reason;
            }
            return "设置已保存。";
        });
    }

    public Task<string> LaunchAsync()
    {
        var expected = Current.State;
        if (expected is not (GuardState.Protected or GuardState.Audit)) return Task.FromResult("网络保护尚未就绪。");
        return Serialized(async () =>
        {
            await Check(true);
            if (Current.State != expected || manual || !session.Live) return "状态已变化，请重新检查。";
            try { return session.Launch(); }
            catch { return "Windows 无法启动 Claude，请检查应用安装和版本。"; }
        });
    }

    public IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode()
    {
        string paths = Settings.ClaudeCodePaths;
        var fresh = ClaudeCode.Discover(null, ClaudeCode.ParseExtraPaths(paths));
        lock (liveCodeSync)
        {
            liveCodeCache = fresh;
            liveCodeKey = paths;
            liveCodeExpires = Environment.TickCount64 + 15000;
        }
        return fresh;
    }

    private IReadOnlyList<ClaudeCodeBinary> CachedClaudeCode(string extraPaths)
    {
        IReadOnlyList<ClaudeCodeBinary> snapshot;
        bool stale;
        lock (liveCodeSync)
        {
            snapshot = liveCodeCache;
            stale = liveCodeKey != extraPaths || Environment.TickCount64 >= liveCodeExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref liveCodeRefreshing, 1, 0) == 0)
        {
            string captured = extraPaths;
            _ = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    var fresh = ClaudeCode.Discover(null, ClaudeCode.ParseExtraPaths(captured));
                    lock (liveCodeSync)
                    {
                        liveCodeCache = fresh;
                        liveCodeKey = captured;
                        liveCodeExpires = Environment.TickCount64 + 15000;
                    }
                }
                catch { }
                finally { Volatile.Write(ref liveCodeRefreshing, 0); }
            });
        }
        return snapshot;
    }

    public LiveStatusSnapshot LiveStatus()
    {
        ChannelView view;
        try { view = session.View(); }
        catch { view = new(0, 0, null, 0, null); }
        var options = Settings;
        string path = "";
        try { path = ClaudePackage.Current() ?? ""; }
        catch { }
        IReadOnlyList<ClaudeCodeBinary> discovered = [];
        try { discovered = CachedClaudeCode(options.ClaudeCodePaths); }
        catch { }
        IEnumerable<string> allowed = options.ProtectClaudeCode
            ? discovered.Where(b => b.SignatureValid).Select(b => b.Path)
            : [];
        IEnumerable<string> blocked = options.ProtectClaudeCode
            ? discovered.Where(b => !b.SignatureValid).Select(b => b.Path)
            : discovered.Select(b => b.Path);
        var baseSnap = TrafficMonitor.Snapshot(path, view.Pid, view.Port, view.Address, view.RemotePort, allowed, blocked,
            view.UpstreamMode, view.WorkerLocalIps, view.AdapterName);
        var ev = session.EventsSnapshot();
        var hygiene = CachedHygiene(view.Port);
        var childAlerts = CachedChildAlerts(discovered.Select(b => b.Path));
        var cowork = CachedCoworkVm(options.Tun);
        var envPollution = CachedEnvPollution();
        var desktopPolicy = CachedDesktopPolicy();
        string ipStabilitySummary = "";
        try
        {
            var (_, recentIps) = CachedExitHistory();
            ipStabilitySummary = ExitPolicy.EvaluateIpStability(Current.Ip, recentIps).Summary;
        }
        catch { }
        return baseSnap with
        {
            TotalDrops = ev.Total,
            RecentDrops = ev.Recent,
            EventsSubscribed = ev.Subscribed,
            BootGuardActive = ev.BootGuard,
            OrphanCount = hygiene.OrphanCount,
            HygieneSummary = hygiene.Summary,
            ChildAlerts = childAlerts,
            CoworkVmRunning = cowork.ServiceRunning,
            CoworkVmDetail = cowork.Summary,
            DesktopPolicyActive = desktopPolicy.Active,
            DesktopPolicyDetail = desktopPolicy.Detail,
            EnvPollutionSummary = envPollution.Summary,
            IpStabilitySummary = ipStabilitySummary
        };
    }

    private void InvalidateExitHistoryCache()
    {
        lock (auditCacheSync) exitHistoryExpires = 0;
    }

    private (IReadOnlyList<(DateTime Time, string Country)> Countries, IReadOnlyList<(DateTime Time, string Ip)> Ips) CachedExitHistory()
    {
        IReadOnlyList<(DateTime Time, string Country)> countries;
        IReadOnlyList<(DateTime Time, string Ip)> ips;
        bool stale;
        lock (auditCacheSync)
        {
            countries = recentExitCountriesCache;
            ips = recentExitIpsCache;
            stale = Environment.TickCount64 >= exitHistoryExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref exitHistoryRefreshing, 1, 0) == 0)
        {
            var task = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    var freshCountries = store.RecentExitCountries(7);
                    var freshIps = store.RecentExitIps(30);
                    lock (auditCacheSync)
                    {
                        recentExitCountriesCache = freshCountries;
                        recentExitIpsCache = freshIps;
                        exitHistoryExpires = Environment.TickCount64 + 30000;
                    }
                }
                catch { }
                finally { Volatile.Write(ref exitHistoryRefreshing, 0); }
            });
            Volatile.Write(ref exitHistoryTask, task);
        }
        return (countries, ips);
    }

    private ChildConnectionAlert[] CachedChildAlerts(IEnumerable<string>? codePaths)
    {
        ChildConnectionAlert[] snapshot;
        bool stale;
        lock (auditCacheSync)
        {
            snapshot = childAlertsCache;
            stale = Environment.TickCount64 >= childAlertsExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref childAlertsRefreshing, 1, 0) == 0)
        {
            string[] capturedCode = codePaths?.ToArray() ?? [];
            _ = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    var fresh = ProcessHygiene.AuditChildNetwork(ClaudePackage.Current(), capturedCode);
                    lock (auditCacheSync)
                    {
                        childAlertsCache = fresh;
                        childAlertsExpires = Environment.TickCount64 + 5000;
                    }
                }
                catch { }
                finally { Volatile.Write(ref childAlertsRefreshing, 0); }
            });
        }
        return snapshot;
    }

    private CoworkVmStatus CachedCoworkVm(bool hostUsesTun)
    {
        CoworkVmStatus snapshot;
        bool stale;
        lock (auditCacheSync)
        {
            snapshot = coworkCache;
            stale = coworkCachedTun != hostUsesTun || Environment.TickCount64 >= coworkExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref coworkRefreshing, 1, 0) == 0)
        {
            bool capturedTun = hostUsesTun;
            _ = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    var fresh = ProcessHygiene.InspectCoworkVm(capturedTun);
                    lock (auditCacheSync)
                    {
                        coworkCache = fresh;
                        coworkCachedTun = capturedTun;
                        coworkExpires = Environment.TickCount64 + 15000;
                    }
                }
                catch { }
                finally { Volatile.Write(ref coworkRefreshing, 0); }
            });
        }
        return snapshot;
    }

    private EnvPollutionReport CachedEnvPollution()
    {
        EnvPollutionReport snapshot;
        bool stale;
        lock (auditCacheSync)
        {
            snapshot = envPollutionCache;
            stale = Environment.TickCount64 >= envPollutionExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref envPollutionRefreshing, 1, 0) == 0)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    var fresh = CliIntegration.AuditClaudeEnvPollution();
                    lock (auditCacheSync)
                    {
                        envPollutionCache = fresh;
                        envPollutionExpires = Environment.TickCount64 + 15000;
                    }
                }
                catch { }
                finally { Volatile.Write(ref envPollutionRefreshing, 0); }
            });
        }
        return snapshot;
    }

    private DesktopPolicyStatus CachedDesktopPolicy()
    {
        DesktopPolicyStatus snapshot;
        bool stale;
        lock (auditCacheSync)
        {
            snapshot = desktopPolicyCache;
            stale = Environment.TickCount64 >= desktopPolicyExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref desktopPolicyRefreshing, 1, 0) == 0)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    var fresh = DesktopProxyPolicy.Inspect();
                    lock (auditCacheSync)
                    {
                        desktopPolicyCache = fresh;
                        desktopPolicyExpires = Environment.TickCount64 + 15000;
                    }
                }
                catch { }
                finally { Volatile.Write(ref desktopPolicyRefreshing, 0); }
            });
        }
        return snapshot;
    }

    private HygieneReport CachedHygiene(int expectedPort)
    {
        HygieneReport snapshot;
        bool stale;
        lock (hygieneSync)
        {
            snapshot = hygieneCache;
            stale = hygienePort != expectedPort || Environment.TickCount64 >= hygieneExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref hygieneRefreshing, 1, 0) == 0)
        {
            int capturedPort = expectedPort;
            _ = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    var fresh = ProcessHygiene.AuditDesktop(ClaudePackage.Current(), capturedPort);
                    lock (hygieneSync)
                    {
                        hygieneCache = fresh;
                        hygienePort = capturedPort;
                        hygieneExpires = Environment.TickCount64 + 5000;
                    }
                }
                catch { }
                finally { Volatile.Write(ref hygieneRefreshing, 0); }
            });
        }
        return snapshot;
    }

    public HygieneReport AuditDesktopHygiene()
    {
        var fresh = ProcessHygiene.AuditDesktop(ClaudePackage.Current(), Current.TunnelPort);
        lock (hygieneSync)
        {
            hygieneCache = fresh;
            hygienePort = Current.TunnelPort;
            hygieneExpires = Environment.TickCount64 + 5000;
        }
        return fresh;
    }

    public (int Cleaned, int Failed, string Message) CleanOrphanClaudeProcesses()
    {
        var result = ProcessHygiene.CleanOrphans(ClaudePackage.Current());
        lock (hygieneSync) hygieneExpires = 0;
        return result;
    }

    public Task<string> LaunchProtectedBrowserAsync()
    {
        var expected = Current.State;
        if (expected is not (GuardState.Protected or GuardState.Audit))
            return Task.FromResult("网络保护尚未就绪。");
        return Serialized(async () =>
        {
            await Check(true);
            if (Current.State != expected || manual || !session.Live)
                return "状态已变化，请重新检查。";
            var (_, message) = ProtectedBrowser.Launch(Current.TunnelPort);
            return message;
        });
    }

    public IntegrationStatus GetCliIntegrationStatus() => CliIntegration.GetStatus(Settings.Tun);

    private static string ResolveCliPath() =>
        Path.Combine(AppContext.BaseDirectory, "ppc.exe");

    public (bool Ok, string Message) TogglePowerShellIntegration(bool install) =>
        install ? CliIntegration.InstallPowerShellWrapper(ResolveCliPath())
            : CliIntegration.UninstallPowerShellWrapper();

    public (bool Ok, string Message) ToggleClaudeHookIntegration(bool install)
    {
        int? fixedPort = Settings.FixedPort is >= 30000 and <= 46000 ? Settings.FixedPort : null;
        return install ? CliIntegration.InstallClaudeHook(ResolveCliPath(), fixedPort)
            : CliIntegration.UninstallClaudeHook();
    }

    public string Wsl2ProxySnippet()
    {
        int p = Current.TunnelOk && Current.TunnelPort is >= 30000 and <= 46000 ? Current.TunnelPort
            : Settings.FixedPort is >= 30000 and <= 46000 ? Settings.FixedPort : 0;
        return p == 0 ? "" : CliIntegration.Wsl2ProxySnippet(p);
    }

    public DesktopCleanupReport InspectDesktopCleanup() => DesktopCleanup.Inspect();

    public DesktopCleanupReport RunDesktopCleanup(string rootPath) => DesktopCleanup.Apply(rootPath);

    public (bool Ok, string Message) ToggleClaudeIdeEnv(bool enable)
    {
        if (!enable)
        {
            var removed = CliIntegration.UninstallClaudeIdeEnv();
            lock (auditCacheSync) envPollutionExpires = 0;
            return removed;
        }
        int fixedPort = Settings.FixedPort;
        if (fixedPort is < 30000 or > 46000)
            return (false, "同步 IDE 环境变量前请先在设置中配置固定专用代理端口（30000-46000）并保存。");
        var installed = CliIntegration.InstallClaudeIdeEnv(fixedPort);
        lock (auditCacheSync) envPollutionExpires = 0;
        return installed;
    }

    public string EcosystemRulesSnippet(string format) => CliIntegration.EcosystemProxyRulesSnippet(format);

    public EnvPollutionReport AuditClaudeEnv()
    {
        var fresh = CliIntegration.AuditClaudeEnvPollution();
        lock (auditCacheSync)
        {
            envPollutionCache = fresh;
            envPollutionExpires = Environment.TickCount64 + 15000;
        }
        return fresh;
    }

    public DesktopPolicyStatus InspectDesktopPolicy()
    {
        var fresh = DesktopProxyPolicy.Inspect();
        lock (auditCacheSync)
        {
            desktopPolicyCache = fresh;
            desktopPolicyExpires = Environment.TickCount64 + 15000;
        }
        return fresh;
    }

    public IReadOnlyList<McpServerEntry> DiscoverMcpServers() => McpProxyManager.Discover();

    public async Task<McpProxyActionResult> ToggleMcpServerProxyAsync(string configPath, string serverName, bool enable)
    {
        if (!enable)
            return await Task.Run(() => McpProxyManager.SetServerProxy(configPath, serverName, false, 0));

        int? assignedPort = null;
        int port;
        if (Settings.FixedPort is >= 30000 and <= 46000)
        {
            port = Settings.FixedPort;
        }
        else
        {
            port = Current.TunnelPort is >= 30000 and <= 46000 ? Current.TunnelPort : 34567;
            assignedPort = port;
            string saveMsg = await SaveAsync(Settings with { FixedPort = port, QueryIp = true });
            if (Settings.FixedPort != port)
                return new McpProxyActionResult(false, string.IsNullOrWhiteSpace(saveMsg) ? "无法自动锁定固定专用代理端口。" : saveMsg);
        }

        var result = await Task.Run(() => McpProxyManager.SetServerProxy(configPath, serverName, true, port));
        if (!result.Ok) return result;
        string msg = assignedPort.HasValue
            ? $"{result.Message}（已自动固定专用端口为 {assignedPort.Value}）"
            : result.Message;
        return result with { Message = msg, AssignedFixedPort = assignedPort };
    }

    public McpProxyActionResult RestoreAllMcpProxies() => McpProxyManager.RestoreAll();

    public Task<string> LaunchClaudeCodeAsync()
    {
        var expected = Current.State;
        if (expected is not (GuardState.Protected or GuardState.Audit)) return Task.FromResult("网络保护尚未就绪。");
        if (!Settings.ProtectClaudeCode) return Task.FromResult("尚未启用 Claude Code / CLI 保护。请在设置中开启后再启动。");
        return Serialized(async () =>
        {
            await Check(true);
            if (Current.State != expected || manual || !session.Live) return "状态已变化，请重新检查。";
            if (!Settings.ProtectClaudeCode) return "尚未启用 Claude Code / CLI 保护。请在设置中开启后再启动。";
            try { return session.LaunchCodeTerminal(Settings); }
            catch { return "Windows 无法启动 Claude Code 终端，请检查安装和权限。"; }
        });
    }

    public string ProxyEnvSnippet()
    {
        int p = Current.TunnelOk && Current.TunnelPort is >= 30000 and <= 46000 ? Current.TunnelPort
            : Settings.FixedPort is >= 30000 and <= 46000 ? Settings.FixedPort : 0;
        return p == 0 ? ""
            : $"$env:HTTP_PROXY=\"http://127.0.0.1:{p}\"; $env:HTTPS_PROXY=\"http://127.0.0.1:{p}\"; $env:NO_PROXY=\"localhost,127.0.0.1,::1\"; Remove-Item Env:ALL_PROXY -ErrorAction SilentlyContinue";
    }

    public string ClaudeSettingsEnvSnippet()
    {
        int p = Current.TunnelOk && Current.TunnelPort is >= 30000 and <= 46000 ? Current.TunnelPort
            : Settings.FixedPort is >= 30000 and <= 46000 ? Settings.FixedPort : 0;
        if (p == 0) return "";
        string proxy = $"http://127.0.0.1:{p}";
        return $$"""
            {
              "env": {
                "HTTP_PROXY": "{{proxy}}",
                "HTTPS_PROXY": "{{proxy}}",
                "NO_PROXY": "localhost,127.0.0.1,::1"
              }
            }
            """;
    }

    internal ChannelInfo ChannelStatus()
    {
        var state = Current;
        var view = session.View();
        bool live = session.Live;
        bool ready = live && state.RulesOk && state.State is GuardState.Protected or GuardState.Audit;
        return new ChannelInfo(ready, state.State.ToString(), live ? view.Port : 0, state.Reason,
            Settings.ProtectClaudeCode, Settings.ClaudeCodePaths);
    }

    public async Task<string> InstallAsync()
    {
        if (ClaudePackage.Running()) return "请先完全退出 Claude，再安装保护服务。";
        var file = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Install.ps1"));
        if (!File.Exists(file)) return "请从完整安装包运行安装程序。已安装的服务可在 Windows 服务中检查。";
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(file)!
        };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file }) info.ArgumentList.Add(arg);
        try
        {
            using var task = Process.Start(info)!;
            await task.WaitForExitAsync();
            return task.ExitCode == 0
                ? "已安装。请从托盘退出本窗口，再从开始菜单启动已安装版本。"
                : "安装未完成，请查看安装说明并检查服务状态。";
        }
        catch { return "安装未执行或已取消。"; }
    }

    public string DetectConfig(string client) => ProxyAdapter.FindConfig(client);
    public IReadOnlyList<VirtualAdapterInfo> ListVirtualAdapters() => NetworkChecks.ListVirtualAdapters();
    public (string Protocol, string Endpoint, int Port, string ProcessName)? DetectLocalProxy() =>
        NetworkChecks.DetectLocalProxy() is { } found
            ? (found.Protocol, found.Endpoint, found.Port, found.ProcessName)
            : null;
    public void Export(string path) => store.Export(path);

    private static async Task<(int Port, int Owner)?> TryClientProxyAsync(Settings options, CancellationToken token)
    {
        if (options.Client == "VpnInterface") return null;
        try
        {
            using var probe = CancellationTokenSource.CreateLinkedTokenSource(token);
            probe.CancelAfter(1200);
            var snap = await ProxyAdapter.ReadAsync(options, probe.Token);
            if (snap.Port is < 1 or > 65535) return null;
            int owner = LocalPorts.Owner(snap.Port);
            if (owner <= 0) return null;
            if (options.Client == "LocalProxy")
            {
                if (!string.Equals(snap.Outbound["type"]?.ToString(), "http", StringComparison.OrdinalIgnoreCase) ||
                    snap.UpstreamOwnerPid <= 0 || owner != snap.UpstreamOwnerPid)
                    return null;
                return (snap.Port, owner);
            }
            if (options.Client == "v2rayN" && snap.ApiPort == 0)
            {
                if (!LocalPorts.IsCore(snap.Port, options.Client) ||
                    (snap.UpstreamOwnerPid > 0 && owner != snap.UpstreamOwnerPid))
                    return null;
                return (snap.Port, owner);
            }
            if (owner != LocalPorts.Owner(snap.ApiPort) || !LocalPorts.IsCore(snap.Port, options.Client))
                return null;
            return (snap.Port, owner);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch { return null; }
    }

    public async Task<UpdateCheckResult> CheckUpdateAsync(CancellationToken token = default)
    {
        int? tunnelPort = session.Live && Current.TunnelPort is >= 30000 and <= 46000 ? Current.TunnelPort : null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, token);
        var localProxy = await TryClientProxyAsync(Settings, linked.Token);
        return await AppUpdater.CheckAsync(tunnelPort, localProxy?.Port, linked.Token);
    }

    public async Task<PreparedUpdate> PrepareUpdateAsync(UpdateCheckResult update, Action<string>? progress = null,
        CancellationToken token = default)
    {
        if (ClaudePackage.Running() || ClaudePackage.CodeRunning(ClaudeCode.ParseExtraPaths(Settings.ClaudeCodePaths)))
            throw new InvalidOperationException("更新前请先完全退出 Claude Desktop 与 Claude Code。");
        int? tunnelPort = session.Live && Current.TunnelPort is >= 30000 and <= 46000 ? Current.TunnelPort : null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, token);
        var localProxy = await TryClientProxyAsync(Settings, linked.Token);
        return await AppUpdater.DownloadAndPrepareAsync(update, tunnelPort, localProxy?.Port, progress, linked.Token);
    }

    public void LaunchUpdate(PreparedUpdate prepared) => AppUpdater.LaunchPrepared(prepared);

    public void OpenReleasePage(string url)
    {
        if (!AppUpdater.IsTrustedReleasePageUrl(url)) throw new ArgumentException("不受信任的发行页地址。", nameof(url));
        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }

    public async Task<ExitReleaseResult> ReleaseOnExitAsync(CancellationToken token = default)
    {
        Interrupt();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, token);
        timeout.CancelAfter(TimeSpan.FromSeconds(4));
        bool acquired = false;
        try
        {
            await gate.WaitAsync(timeout.Token);
            acquired = true;
            var result = await session.ReleaseAsync(timeout.Token);
            if (result.Ok)
            {
                StopNetworkEvents();
                stop.Cancel();
                session.Dispose();
            }
            return result;
        }
        catch
        {
            return new(false, false, "未能自动解除系统阻断规则。");
        }
        finally
        {
            if (acquired) gate.Release();
        }
    }

    public void Dispose()
    {
        if (stop.IsCancellationRequested) return;
        StopNetworkEvents();
        stop.Cancel();
        Interrupt();
        if (gate.Wait(TimeSpan.FromSeconds(2)))
        {
            try { session.Dispose(); }
            finally { gate.Release(); }
        }
        else session.Dispose();
        try { Volatile.Read(ref exitHistoryTask)?.Wait(500); } catch { }
    }
}
