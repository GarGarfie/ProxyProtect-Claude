using System.Diagnostics;

namespace RouteProtect.Core;

public sealed partial class DesktopController : IDisposable
{
    private readonly Storage store;
    private readonly Session session;
    private readonly Func<int, HygieneReport> auditDesktop;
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
    private int releasing;
    private bool coworkCachedTun;
    private int hygienePort = -1;
    private HygieneReport hygieneCache = new(false, true, 0, 0, "");
    private ChildConnectionAlert[] childAlertsCache = [];
    private CoworkVmStatus? coworkCache;
    private EnvPollutionReport envPollutionCache = new(false, [], "");
    private DesktopPolicyStatus desktopPolicyCache = new(false, "", false, false, "");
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
    public Dashboard Current { get; private set; }
    public IReadOnlyList<LogEntry> Logs => store.Read();
    public event Action<Dashboard>? Changed;
    public DesktopController() : this(new Storage(), autoDetectOnFirstRun: true, syncLanguageOnInit: true) { }
    internal DesktopController(Storage storage, bool autoDetectOnFirstRun = false, bool syncLanguageOnInit = false,
        Session? session = null, Func<int, HygieneReport>? auditDesktop = null)
    {
        store = storage;
        this.session = session ?? new Session();
        this.session.ShutdownToken = stop.Token;
        this.auditDesktop = auditDesktop ?? (port => ProcessHygiene.AuditDesktop(ClaudePackage.Current(), port));
        var saved = store.Load();
        Settings = saved.Settings;
        manual = saved.Manual;
        configured = store.Configured;
        if (syncLanguageOnInit || !string.IsNullOrEmpty(Settings.Language))
            L10n.SetLanguage(Settings.Language);
        if (!configured && autoDetectOnFirstRun)
        {
            try
            {
                if (ProxyAutoDetector.DetectBest() is { } detected)
                {
                    Settings = Settings with
                    {
                        Client = detected.Client,
                        ConfigPath = detected.ConfigPath,
                        VpnAdapter = detected.VpnAdapter,
                        ProxyEndpoint = detected.ProxyEndpoint,
                        ProxyProtocol = detected.ProxyProtocol == "socks" ? "socks" : "http"
                    };
                }
            }
            catch { }
        }
        ResetLocalizedCacheDefaults();
        Current = Session.Unknown(L10n.T("等待检查保护服务。", "Waiting to check guard service.", "Ожидание проверки службы защиты."));
    }

    public DetectedProxyClient? AutoDetectProxyClient() => ProxyAutoDetector.DetectBest();

    public void ApplyLanguage(string? language)
    {
        L10n.SetLanguage(language);
        RefreshLocalizedCaches();
    }

    private void ResetLocalizedCacheDefaults()
    {
        lock (hygieneSync)
        {
            if (hygieneExpires == 0)
                hygieneCache = new(false, true, 0, 0, L10n.T("未检测到运行中的 Claude Desktop 进程。", "No running Claude Desktop processes detected.", "Запущенных процессов Claude Desktop не обнаружено."));
        }
        lock (auditCacheSync)
        {
            if (coworkExpires == 0) coworkCache = null;
            if (envPollutionExpires == 0)
                envPollutionCache = new(false, [], L10n.T("未检测到环境变量污染、第三方中转或受保护域名 NO_PROXY 绕过。", "No env pollution, third-party relay, or NO_PROXY bypass detected.", "Загрязнение среды, сторонние прокси-релеи и обходы NO_PROXY не обнаружены."));
            if (desktopPolicyExpires == 0)
                desktopPolicyCache = new(false, "", false, false, L10n.T("未启用 Claude Desktop 注册表出口策略。", "Claude Desktop registry egress policy is not enabled.", "Политика реестра Claude Desktop не включена."));
        }
    }

    private void RefreshLocalizedCaches()
    {
        lock (liveCodeSync) liveCodeExpires = 0;
        lock (hygieneSync) hygieneExpires = 0;
        lock (auditCacheSync)
        {
            childAlertsExpires = 0;
            coworkExpires = 0;
            envPollutionExpires = 0;
            desktopPolicyExpires = 0;
        }
        ResetLocalizedCacheDefaults();
        Wake();
    }

    private void Wake()
    {
        try { wake.Release(); } catch (SemaphoreFullException) { }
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
        if (Volatile.Read(ref releasing) == 0 &&
            (!session.Live || Settings.AutoBlockUnsafeExit || Settings.Client is "LocalProxy" or "VpnInterface"))
            Interrupt();
        Wake();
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
        value = Track(value) with { NetworkGeneration = Volatile.Read(ref generation) };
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
                if (Volatile.Read(ref releasing) != 0)
                {
                    await wake.WaitAsync(100, stop.Token);
                    continue;
                }
                long start = Environment.TickCount64;
                await gate.WaitAsync(stop.Token);
                bool skipped = false;
                try
                {
                    if (Volatile.Read(ref releasing) != 0)
                        skipped = true;
                    else
                        await Check(false);
                }
                finally { gate.Release(); }
                if (skipped)
                {
                    await wake.WaitAsync(100, stop.Token);
                    continue;
                }
                int interval = session.Live || configured || Current.RulesOk ? 500 : 3000;
                await wake.WaitAsync((int)Math.Clamp(start + interval - Environment.TickCount64, 40, interval), stop.Token);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch
        {
            session.Dispose();
            Publish(Session.Unknown(L10n.T("后台检查已停止。请退出并重新启动保护工具。", "Background monitor stopped. Quit and relaunch ProxyProtect-Claude.", "Фоновый мониторинг остановлен. Перезапустите ProxyProtect-Claude.")));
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
                state = session.WithCurrentAppScope(state) with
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
        catch (OperationCanceledException) { return L10n.T("检测已中止。", "Check cancelled.", "Проверка отменена."); }
        catch
        {
            session.Dispose();
            Publish(Session.Unknown(L10n.T("无法确认保护状态，请检查本机服务。", "Unable to confirm protection status; check the local guard service.", "Не удалось подтвердить статус защиты; проверьте локальную службу.")));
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
            var state = await session.Halt(L10n.T("已手动阻断 Claude 联网。点击「恢复联网」后重新检测。", "Claude network access is manually blocked. Click 'Resume' to re-check.", "Доступ Claude к сети заблокирован вручную. Нажмите «Возобновить» для проверки."), true);
            Publish(state);
            try { store.Save(Settings, true); }
            catch { return L10n.T("无法保存手动阻断偏好，请保持保护工具运行。", "Failed to save manual block preference; keep ProxyProtect running.", "Не удалось сохранить состояние ручной блокировки; не закрывайте приложение."); }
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
        a.ClaudeCodePaths != b.ClaudeCodePaths || a.ThirdPartyApps != b.ThirdPartyApps ||
        a.ProxyEndpoint != b.ProxyEndpoint || a.ProxyProtocol != b.ProxyProtocol ||
        a.VpnAdapter != b.VpnAdapter ||
        a.BootGuard != b.BootGuard || a.AutoBlockUnsafeExit != b.AutoBlockUnsafeExit ||
        a.AllowedCountries != b.AllowedCountries || a.LockedExitIp != b.LockedExitIp ||
        a.SyncDesktopProxyPolicy != b.SyncDesktopProxyPolicy;

    private static bool PreferenceChanged(Settings a, Settings b) =>
        a.AutoStart != b.AutoStart || a.Notifications != b.Notifications ||
        a.AutoCheckUpdates != b.AutoCheckUpdates ||
        a.RetentionDays != b.RetentionDays ||
        a.BlockOnExit != b.BlockOnExit ||
        !string.Equals(L10n.NormalizeSetting(a.Language), L10n.NormalizeSetting(b.Language), StringComparison.Ordinal);

    public Task<string> SaveAsync(Settings options)
    {
        options = options with { QueryIp = true, Language = L10n.NormalizeSetting(options.Language) };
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
            return Task.FromResult(L10n.T("请检查代理类型、控制接口和策略组。不要输入凭据。", "Check proxy client, controller URL, and selector group. Do not enter credentials.", "Проверьте тип прокси, адрес контроллера и группу узлов. Не вводите учётные данные."));
        if (options.Client == "LocalProxy" && !string.IsNullOrWhiteSpace(options.ProxyEndpoint))
        {
            if (options.ProxyEndpoint.Length > 128)
                return Task.FromResult(L10n.T("本机代理地址过长，请检查输入。", "Local proxy address is too long; check your input.", "Адрес локального прокси слишком длинный."));
            try { _ = NetworkChecks.ParseLoopbackProxyEndpoint(options.ProxyEndpoint, options.ProxyProtocol); }
            catch (AdapterError e) { return Task.FromResult(e.Message); }
        }
        if (options.Client == "VpnInterface" && (options.VpnAdapter.Length > 128 || options.VpnAdapter.Any(char.IsControl)))
            return Task.FromResult(L10n.T("请检查 VPN 虚拟网卡名称。", "Check VPN virtual adapter name.", "Проверьте имя виртуального VPN-адаптера."));
        if (options.FixedPort is not (0 or (>= 30000 and <= 46000)))
            return Task.FromResult(L10n.T("固定专用代理端口需留空或填写 30000 到 46000 之间的数字。", "Fixed dedicated proxy port must be empty or between 30000 and 46000.", "Фиксированный порт прокси должен быть пустым или в диапазоне 30000–46000."));
        if (!ClaudeCode.ValidExtraPathsText(options.ClaudeCodePaths))
            return Task.FromResult(L10n.T("请检查自定义 claude.exe 路径（仅支持本机固定磁盘上以 claude.exe 结尾的路径）。", "Check custom claude.exe paths (must be local fixed-drive paths ending in claude.exe).", "Проверьте пути к claude.exe (только локальные диски, окончание claude.exe)."));
        if (!ExitPolicy.ValidAllowedCountries(options.AllowedCountries))
            return Task.FromResult(L10n.T("允许的出口国家/地区格式无效，请使用逗号分隔的两位国家代码（如 US, JP, SG）。", "Invalid allowed exit countries format. Use comma-separated 2-letter codes (e.g. US, JP, SG).", "Неверный формат списка стран. Используйте двухбуквенные коды через запятую (напр., US, JP, SG)."));
        if (!ExitPolicy.ValidLockedExitIp(options.LockedExitIp))
            return Task.FromResult(L10n.T("锁定出口 IP/CIDR 格式无效（示例：203.0.113.10 或 203.0.113.0/24）。", "Invalid locked exit IP/CIDR format (e.g. 203.0.113.10 or 203.0.113.0/24).", "Неверный формат IP/CIDR выхода (например, 203.0.113.10 или 203.0.113.0/24)."));
        if (ProxyChanged(options, Settings)) Interrupt();
        return Serialized(async () =>
        {
            bool proxyChanged = ProxyChanged(options, Settings);
            bool prefChanged = PreferenceChanged(options, Settings);
            bool langChanged = !string.Equals(L10n.NormalizeSetting(options.Language), L10n.NormalizeSetting(Settings.Language), StringComparison.Ordinal);
            if (langChanged)
                ApplyLanguage(options.Language);
            if (proxyChanged)
            {
                InvalidateResults();
                lock (auditCacheSync) { coworkExpires = 0; desktopPolicyExpires = 0; }
                Publish(await session.Halt(L10n.T("正在应用设置。", "Applying settings.", "Применение настроек."), manual));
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
                return L10n.T("设置已保存。", "Settings saved. ", "Настройки сохранены. ") + Current.Reason;
            }
            return L10n.T("设置已保存。", "Settings saved.", "Настройки сохранены.");
        });
    }

    public Task<string> LaunchThirdPartyAsync(string id, string? workspace = null) => Serialized(async () =>
    {
        await Check(true);
        if (manual || !session.Live || !ThirdPartyProtection.Selected(Settings, Current).Contains(id))
            return ThirdPartyProtection.NotReady();
        return ThirdPartyProtection.Launch(id, Current, workspace);
    });

    public Task<string> LaunchAsync()
    {
        var expected = Current.State;
        if (expected is not (GuardState.Protected or GuardState.Audit)) return Task.FromResult(L10n.T("网络保护尚未就绪。", "Network protection is not ready yet.", "Сетевая защита ещё не готова."));
        return Serialized(async () =>
        {
            await Check(true);
            if (Current.State != expected || manual || !session.Live) return L10n.T("状态已变化，请重新检查。", "Protection state changed; please recheck.", "Состояние защиты изменилось; повторите проверку.");
            try { return session.Launch(); }
            catch { return L10n.T("Windows 无法启动 Claude，请检查应用安装和版本。", "Windows could not launch Claude. Verify installation and version.", "Windows не удалось запустить Claude. Проверьте установку и версию."); }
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
            view.UpstreamMode, view.WorkerLocalIps, view.AdapterName,
            allowEmptyClaudePath: Current.RulesOk || view.Pid > 0);
        var ev = session.EventsSnapshot();
        var hygiene = CachedHygiene();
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
            Cowork = cowork,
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

    private CoworkVmStatus? CachedCoworkVm(bool hostUsesTun)
    {
        CoworkVmStatus? snapshot;
        bool stale;
        lock (auditCacheSync)
        {
            snapshot = coworkCachedTun == hostUsesTun ? coworkCache : null;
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

    private HygieneReport CachedHygiene()
    {
        int expectedPort = session.DesktopLaunchPort;
        HygieneReport snapshot;
        bool stale;
        lock (hygieneSync)
        {
            bool samePort = hygienePort == expectedPort;
            snapshot = samePort ? hygieneCache : new(false, false, 0, 0, "");
            stale = !samePort || Environment.TickCount64 >= hygieneExpires;
        }
        if (stale && !stop.IsCancellationRequested && Interlocked.CompareExchange(ref hygieneRefreshing, 1, 0) == 0)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    if (stop.IsCancellationRequested) return;
                    RefreshHygiene(expectedPort);
                }
                catch { }
                finally { Volatile.Write(ref hygieneRefreshing, 0); }
            });
        }
        return snapshot;
    }

    public HygieneReport AuditDesktopHygiene() => RefreshHygiene(session.DesktopLaunchPort);

    public void RefreshClaudeProcesses()
    {
        // Closing processes is not a request to retry a blocked exit or reset
        // the network failure cooldown. Let the normal monitor refresh the UI.
        ProcessTableCache.Invalidate();
        try { AuditDesktopHygiene(); }
        finally { Wake(); }
    }

    private HygieneReport RefreshHygiene(int expectedPort)
    {
        var fresh = auditDesktop(expectedPort);
        lock (hygieneSync)
        {
            if (session.DesktopLaunchPort != expectedPort) return fresh;
            hygieneCache = fresh;
            hygienePort = expectedPort;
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
            return Task.FromResult(L10n.T("网络保护尚未就绪。", "Network protection is not ready yet.", "Сетевая защита ещё не готова."));
        return Serialized(async () =>
        {
            await Check(true);
            if (Current.State != expected || manual || !session.Live)
                return L10n.T("状态已变化，请重新检查。", "Protection state changed; please recheck.", "Состояние защиты изменилось; повторите проверку.");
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
            return (false, L10n.T("同步 IDE 环境变量前请先在设置中配置固定专用代理端口（30000-46000）并保存。", "Configure and save a fixed dedicated proxy port (30000-46000) in Settings before syncing IDE env vars.", "Задайте и сохраните фиксированный порт прокси (30000–46000) в Настройках перед синхронизацией IDE."));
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
                return new McpProxyActionResult(false, string.IsNullOrWhiteSpace(saveMsg)
                    ? L10n.T("无法自动锁定固定专用代理端口。", "Failed to automatically lock a fixed dedicated proxy port.", "Не удалось автоматически зафиксировать порт выделенного прокси.")
                    : saveMsg);
        }

        var result = await Task.Run(() => McpProxyManager.SetServerProxy(configPath, serverName, true, port));
        if (!result.Ok) return result;
        string msg = assignedPort.HasValue
            ? L10n.T(
                $"{result.Message}（已自动固定专用端口为 {assignedPort.Value}）",
                $"{result.Message} (Auto-locked fixed port {assignedPort.Value})",
                $"{result.Message} (Порт автоматически зафиксирован: {assignedPort.Value})")
            : result.Message;
        return result with { Message = msg, AssignedFixedPort = assignedPort };
    }

    public McpProxyActionResult RestoreAllMcpProxies() => McpProxyManager.RestoreAll();

    public Task<string> LaunchClaudeCodeAsync()
    {
        var expected = Current.State;
        if (expected is not (GuardState.Protected or GuardState.Audit)) return Task.FromResult(L10n.T("网络保护尚未就绪。", "Network protection is not ready yet.", "Сетевая защита ещё не готова."));
        if (!Settings.ProtectClaudeCode) return Task.FromResult(L10n.T("尚未启用 Claude Code / CLI 保护。请在设置中开启后再启动。", "Claude Code / CLI protection is disabled. Enable it in Settings first.", "Защита Claude Code / CLI отключена. Включите её в Настройках."));
        return Serialized(async () =>
        {
            await Check(true);
            if (Current.State != expected || manual || !session.Live) return L10n.T("状态已变化，请重新检查。", "Protection state changed; please recheck.", "Состояние защиты изменилось; повторите проверку.");
            if (!Settings.ProtectClaudeCode) return L10n.T("尚未启用 Claude Code / CLI 保护。请在设置中开启后再启动。", "Claude Code / CLI protection is disabled. Enable it in Settings first.", "Защита Claude Code / CLI отключена. Включите её в Настройках.");
            try { return session.LaunchCodeTerminal(Settings); }
            catch { return L10n.T("Windows 无法启动 Claude Code 终端，请检查安装和权限。", "Windows could not launch the Claude Code terminal. Check installation and permissions.", "Windows не удалось запустить терминал Claude Code. Проверьте установку и права."); }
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
        if (ClaudePackage.Running()) return L10n.T("请先完全退出 Claude，再安装保护服务。", "Quit Claude completely before installing the guard service.", "Полностью закройте Claude перед установкой службы защиты.");
        var file = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Install.ps1"));
        if (!File.Exists(file)) return L10n.T("请从完整安装包运行安装程序。已安装的服务可在 Windows 服务中检查。", "Run the installer from the full release package. Installed services can be checked in Windows Services.", "Запустите установщик из полного пакета релиза. Установленную службу можно проверить в Службах Windows.");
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
                ? L10n.T("已安装。请从托盘退出本窗口，再从开始菜单启动已安装版本。", "Installed. Exit this window from the tray and launch the installed app from the Start Menu.", "Установлено. Закройте это окно через трей и запустите установленную версию из меню «Пуск».")
                : L10n.T("安装未完成，请查看安装说明并检查服务状态。", "Installation did not complete. Check the setup guide and Windows Service status.", "Установка не завершена. Проверьте руководство и статус службы Windows.");
        }
        catch { return L10n.T("安装未执行或已取消。", "Installation was not run or was cancelled.", "Установка не выполнена или отменена."); }
    }

    internal static string? FindSetupUninstaller(string? programDataDir = null)
    {
        try
        {
            string root = string.IsNullOrWhiteSpace(programDataDir)
                ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
                : programDataDir;
            if (string.IsNullOrWhiteSpace(root)) return null;
            string candidate = Path.GetFullPath(Path.Combine(root, "ProxyProtect-Claude", "Setup", "unins000.exe"));
            return ClaudeCode.IsSafeLocalFile(candidate) ? candidate : null;
        }
        catch { return null; }
    }

    public bool HasSetupUninstaller() => FindSetupUninstaller() is not null;

    public bool HasInstalledGuardService() =>
        WindowsGuard.IsServiceInstalled() ||
        HasSetupUninstaller() ||
        ClaudeCode.IsSafeLocalFile(Path.Combine(GuardProtocol.Home, "Uninstall.ps1"));

    internal static string BuildUninstallEncodedCommand(int callerPid, string uninstallScriptPath, string enginePath,
        string okTitle, string okBody, string errTitle, bool validateFixedHome = true)
    {
        if (callerPid <= 0)
            throw new ArgumentOutOfRangeException(nameof(callerPid), "Caller PID must be positive.");
        if (string.IsNullOrWhiteSpace(uninstallScriptPath) || !Path.IsPathFullyQualified(uninstallScriptPath))
            throw new ArgumentException("Uninstall script path must be fully qualified.", nameof(uninstallScriptPath));
        string fullScript = Path.GetFullPath(uninstallScriptPath);
        if (validateFixedHome)
        {
            string expectedScript = Path.GetFullPath(Path.Combine(GuardProtocol.Home, "Uninstall.ps1"));
            if (!string.Equals(fullScript, expectedScript, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Untrusted uninstall script path.", nameof(uninstallScriptPath));
        }
        else if (!fullScript.EndsWith(@"\Uninstall.ps1", StringComparison.OrdinalIgnoreCase) || !ClaudeCode.IsSafeLocalFile(fullScript))
        {
            throw new ArgumentException("Untrusted uninstall script path.", nameof(uninstallScriptPath));
        }

        if (string.IsNullOrWhiteSpace(enginePath) || !Path.IsPathFullyQualified(enginePath))
            throw new ArgumentException("Engine path must be fully qualified.", nameof(enginePath));
        string fullEngine = Path.GetFullPath(enginePath);
        if (validateFixedHome)
        {
            string expectedEngine = Path.GetFullPath(GuardProtocol.Worker);
            if (!string.Equals(fullEngine, expectedEngine, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Untrusted engine path.", nameof(enginePath));
        }

        static string PsSingleQuoted(string value)
        {
            string cleaned = (value ?? "")
                .Replace("\0", "")
                .Replace('\u2018', '\'')
                .Replace('\u2019', '\'')
                .Replace('\u201A', '\'')
                .Replace('\u201B', '\'');
            return "'" + cleaned.Replace("'", "''") + "'";
        }

        string script = string.Join("\n",
        [
            "$ErrorActionPreference = 'Stop'",
            "Set-Location -LiteralPath $env:SystemRoot",
            "try {",
            $"    Wait-Process -Id {callerPid} -Timeout 10 -ErrorAction SilentlyContinue",
            $"    $enginePath = {PsSingleQuoted(fullEngine)}",
            "    $deadline = [DateTime]::UtcNow.AddSeconds(5)",
            "    while ([DateTime]::UtcNow -lt $deadline) {",
            "        $workers = @(Get-CimInstance Win32_Process -Filter \"Name = 'sing-box.exe'\" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $enginePath })",
            "        if ($workers.Count -eq 0) { break }",
            "        Start-Sleep -Milliseconds 150",
            "    }",
            $"    & {PsSingleQuoted(fullScript)}",
            "    Add-Type -AssemblyName System.Windows.Forms",
            $"    [System.Windows.Forms.MessageBox]::Show({PsSingleQuoted(okBody)}, {PsSingleQuoted(okTitle)}, [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null",
            "} catch {",
            "    $msg = $_.Exception.Message",
            "    if ([string]::IsNullOrWhiteSpace($msg)) { $msg = [string]$_ }",
            "    try {",
            "        Add-Type -AssemblyName System.Windows.Forms",
            $"        [System.Windows.Forms.MessageBox]::Show($msg, {PsSingleQuoted(errTitle)}, [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null",
            "    } catch {}",
            "    exit 1",
            "}"
        ]);
        return Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
    }

    public (bool Started, string Message) StartUninstallService()
    {
        if (ClaudePackage.Running())
            return (false, L10n.T(
                "请先完全退出 Claude Desktop，再卸载保护服务。",
                "Quit Claude Desktop completely before uninstalling the guard service.",
                "Полностью закройте Claude Desktop перед удалением службы защиты."));

        string? setupUninstaller = FindSetupUninstaller();
        if (setupUninstaller is not null)
        {
            var info = new ProcessStartInfo(setupUninstaller)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Environment.SystemDirectory
            };
            try
            {
                using var proc = Process.Start(info);
                if (proc is null)
                    return (false, L10n.T("卸载未执行或已取消。", "Uninstallation was not run or was cancelled.", "Удаление не выполнено или отменено."));
                return (true, L10n.T(
                    "已启动卸载程序，当前窗口将自动关闭。",
                    "Uninstaller launched; this window will close automatically.",
                    "Установщик удаления запущен; окно закроется автоматически."));
            }
            catch
            {
                return (false, L10n.T("卸载未执行或已取消。", "Uninstallation was not run or was cancelled.", "Удаление не выполнено или отменено."));
            }
        }

        string uninstallScript = Path.GetFullPath(Path.Combine(GuardProtocol.Home, "Uninstall.ps1"));
        if (ClaudeCode.IsSafeLocalFile(uninstallScript))
        {
            try
            {
                string encoded = BuildUninstallEncodedCommand(
                    Environment.ProcessId,
                    uninstallScript,
                    GuardProtocol.Worker,
                    L10n.T("卸载完成", "Uninstall Complete", "Удаление завершено"),
                    L10n.T(
                        "保护服务与系统阻断规则已卸载。您的个人设置与历史记录仍保留在本地数据目录中。",
                        "The guard service and system WFP blocking rules have been uninstalled. Your local settings and history remain preserved.",
                        "Служба защиты и системные правила WFP удалены. Локальные настройки и история сохранены."),
                    L10n.T("卸载失败", "Uninstall Failed", "Ошибка удаления"));
                var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden,
                    WorkingDirectory = Environment.SystemDirectory
                };
                foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded })
                    info.ArgumentList.Add(arg);
                using var proc = Process.Start(info);
                if (proc is null)
                    return (false, L10n.T("卸载未执行或已取消。", "Uninstallation was not run or was cancelled.", "Удаление не выполнено или отменено."));
                return (true, L10n.T(
                    "已启动卸载程序，当前窗口将自动关闭。",
                    "Uninstaller launched; this window will close automatically.",
                    "Установщик удаления запущен; окно закроется автоматически."));
            }
            catch
            {
                return (false, L10n.T("卸载未执行或已取消。", "Uninstallation was not run or was cancelled.", "Удаление не выполнено или отменено."));
            }
        }

        return (false, L10n.T(
            "当前未检测到可卸载的保护服务安装目录。",
            "No installed guard service directory found to uninstall.",
            "Каталог установленной службы защиты для удаления не найден."));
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

    public Task<PreparedUpdate> PrepareUpdateAsync(UpdateCheckResult update, Action<string>? progress = null,
        CancellationToken token = default) =>
        PrepareUpdateAsync(update, progress is null ? null : (Action<UpdateProgress>)(p => progress(p.Status)), token);

    public async Task<PreparedUpdate> PrepareUpdateAsync(UpdateCheckResult update, Action<UpdateProgress>? progress,
        CancellationToken token = default)
    {
        // Staging never changes the installed application. Only interrupt Claude
        // after the download, SHA-256 check and package validation all succeed.
        int? tunnelPort = session.Live && Current.TunnelPort is >= 30000 and <= 46000 ? Current.TunnelPort : null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, token);
        var localProxy = await TryClientProxyAsync(Settings, linked.Token);
        return await AppUpdater.DownloadAndPrepareAsync(update, tunnelPort, localProxy?.Port, progress, linked.Token);
    }

    public void LaunchUpdate(PreparedUpdate prepared)
    {
        ProcessTableCache.Invalidate();
        if (ClaudePackage.Running() || ClaudePackage.CodeRunning(ClaudeCode.ParseExtraPaths(Settings.ClaudeCodePaths)))
            throw new InvalidOperationException(L10n.T("检测到 Claude 再次运行，安装已暂停。请关闭可能自动启动 Claude 的工具，再点击更新。",
                "Claude started again. Close any tools that restart Claude, then retry the update.",
                "Claude снова запущен. Закройте программы, запускающие Claude, и повторите обновление."));
        AppUpdater.LaunchPrepared(prepared);
    }

    public void OpenReleasePage(string url)
    {
        if (!AppUpdater.IsTrustedReleasePageUrl(url)) throw new ArgumentException(L10n.T("不受信任的发行页地址。", "Untrusted release page URL.", "Недоверенный адрес страницы релиза."), nameof(url));
        Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    }

    public async Task<ExitReleaseResult> ReleaseOnExitAsync(CancellationToken token = default)
    {
        if (Interlocked.CompareExchange(ref releasing, 1, 0) != 0)
            return new(false, false, L10n.T("正在解除系统阻断规则，请稍候。", "Releasing system block rules, please wait.", "Снятие системных правил блокировки уже выполняется."));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, token);
        timeout.CancelAfter(TimeSpan.FromSeconds(6));
        bool acquired = false;
        try
        {
            using (var drain = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token))
            {
                drain.CancelAfter(800);
                try
                {
                    await gate.WaitAsync(drain.Token);
                    acquired = true;
                }
                catch (OperationCanceledException) when (!timeout.Token.IsCancellationRequested)
                {
                    // Slow in-flight check exceeded graceful drain window; fall back to Interrupt().
                }
            }
            if (!acquired)
            {
                Interrupt();
                await gate.WaitAsync(timeout.Token);
                acquired = true;
            }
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
            return new(false, false, L10n.T("未能自动解除系统阻断规则。", "Failed to automatically release system block rules.", "Не удалось автоматически снять системные правила блокировки."));
        }
        finally
        {
            if (acquired) gate.Release();
            if (!stop.IsCancellationRequested)
            {
                Volatile.Write(ref releasing, 0);
                Wake();
            }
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
