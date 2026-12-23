using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed record ManagedRouteReport(string Summary, string[] Details, bool PlanValidated)
{
    public bool SyntaxAccepted { get; init; }
    public string AddressSource { get; init; } = "none";
    public string NodeCheck { get; init; } = "not_checked";
    public string WindowsProfile { get; init; } = "not_checked";
    public string RuleSource { get; init; } = "none";
    public string UserRules { get; init; } = "not_checked";
    public string DeviceRules { get; init; } = "not_checked";
    public bool CurrentBaselineVerified { get; init; }
    public int ExpectedAppFilters { get; init; }
    public int CandidateProfiles { get; init; }
    public int? ConflictingProfiles { get; init; }
    public int ExactProfiles { get; init; }
    public string DesktopTraffic { get; init; } = "not_checked";
    public string DirectDesktopTraffic { get; init; } = "not_checked";
    public string StoreDesktopTraffic { get; init; } = "not_checked";
    public int IPv4Tcp443 { get; init; }
    public int IPv6Tcp443 { get; init; }
    public string IPv4Source { get; init; } = "not_observed";
    public string IPv6Source { get; init; } = "not_observed";
    public DateTimeOffset CheckedAt { get; init; } = DateTimeOffset.UtcNow;
    public string NativeVpnConnection { get; init; } = "not_checked";
    public string NativeVpnInterface { get; init; } = "not_checked";
    public bool ExactAppFiltersVerified => WindowsRouteProvider.HasUniqueFilters(RuleSource, WindowsProfile,
        UserRules, DeviceRules, CandidateProfiles, ExactProfiles, ExpectedAppFilters, ConflictingProfiles);
    // Configured IPs and cached addresses are not observations of the current lease.
    public bool CurrentChannelEndpointVerified =>
        AddressSource == "current_lease" && PlanValidated && SyntaxAccepted && NodeCheck == "validated";

    // A preflight reports missing evidence. Only a service-owned live session
    // could authorize an exception. A profile match cannot create a session.
    public string[] MissingEvidence =>
    [
        .. PlanValidated ? Array.Empty<string>() : new[] { "node_plan" },
        .. WindowsProfile == "candidate" ? Array.Empty<string>() : new[] { "app_profile" },
        .. ExactAppFiltersVerified ? Array.Empty<string>() : new[] { "exact_app_filters" },
        .. ExactAppFiltersVerified && NativeVpnConnection == "connected" ? Array.Empty<string>() : new[] { "active_vpn_connection" },
        .. ExactAppFiltersVerified && NativeVpnConnection == "connected" && NativeVpnInterface is "ipv4" or "ipv6" or "dual_stack"
            ? Array.Empty<string>() : new[] { "vpn_interface" },
        .. CurrentBaselineVerified ? Array.Empty<string>() : new[] { "current_wfp_baseline" },
        "provider_identity", "live_app_route", "dns_isolation", "loss_and_recovery"
    ];
    public bool CanActivate => MissingEvidence.Length == 0;
}

public static class ManagedRouteCheck
{
    internal static (ulong V4, ulong V6) NativeTargets(ProviderObservation? observation)
    {
        // RAS is only an observation. Never turn a profile name, a login LUID
        // or evidence for a single address family into an interface permit.
        if (observation is not { Code: "candidate", Result: { NativeVpnConnection: "connected",
            NativeVpnInterfaceLuid: > 0 } result } || result.ConnectionGeneration == Guid.Empty ||
            !WindowsRouteProvider.HasUniqueFilters(observation.Source, result.Code, result.UserStatus,
                result.DeviceStatus, result.Candidates, result.ExactProfiles, result.ExpectedFilters, result.ConflictingProfiles))
            return default;
        return result.NativeVpnInterface switch
        {
            "ipv4" => (result.NativeVpnInterfaceLuid, 0),
            "ipv6" => (0, result.NativeVpnInterfaceLuid),
            "dual_stack" => (result.NativeVpnInterfaceLuid, result.NativeVpnInterfaceLuid),
            _ => default
        };
    }

    public static Task<ManagedRouteReport> RunAsync(Settings settings, CancellationToken token) =>
        Inspect(settings, ClaudePackage.CurrentDesktops, ReadNode, CheckPlan, token, provider: WindowsRouteProvider.InspectAsync);

    internal static Task<ManagedRouteReport> InspectCurrent(Settings settings, Func<ProxySnapshot, IPAddress?> existing,
        CancellationToken token, Func<ChannelInfo> status) =>
        Inspect(settings, ClaudePackage.CurrentDesktops, ReadNode, (plan, ct) => CheckPlanAsync(plan, ct, status),
            token, existing: existing, provider: WindowsRouteProvider.InspectAsync);

    private static async Task<ProxySnapshot> ReadNode(Settings settings, CancellationToken token)
    {
        var snapshot = await ProxyAdapter.ReadAsync(settings, token);
        int owner = NetworkChecks.VerifyNodeOwner(settings, snapshot);
        if (owner <= 4 || snapshot.UpstreamOwnerPid != owner)
            throw new InvalidDataException("Node owner changed.");
        return snapshot;
    }

    private static Task<bool> CheckPlan(JsonObject plan, CancellationToken token) => CheckPlanAsync(plan, token, null);

    private static async Task<bool> CheckPlanAsync(JsonObject plan, CancellationToken token, Func<ChannelInfo>? status)
    {
        string? path = await ResolveTestWorkerAsync(token, status);
        if (path == null) throw new TestWorkerUnavailableException();
        return await CheckEngine(path, plan, token);
    }

    private sealed class TestWorkerUnavailableException : Exception;

    internal static async Task<string?> ResolveTestWorkerAsync(CancellationToken token, Func<ChannelInfo>? status = null)
    {
        token.ThrowIfCancellationRequested();
        string path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "engine", "sing-box.exe"));
        if (File.Exists(path) && !path.Equals(GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase))
            return ClaudeCode.IsSafeLocalFile(path) ? path : null;

        // Use the client's last verified reply. A second connection to the service
        // would compete with the real protection lease. Older services default to false.
        var channel = status != null ? status() : await DiagnosticPipe.QueryChannelAsync(1500).WaitAsync(token);
        string worker = GuardProtocol.RouteTestWorker;
        return channel.RouteTestReady && File.Exists(worker) && ClaudeCode.IsSafeLocalFile(worker) ? worker : null;
    }

    // Cache entries are candidates for syntax checks only, never routing authorization.
    private static IPAddress? CachedCandidate(string host) =>
        ThirdPartyMonitor.ReadCachedAddresses([host]).OrderBy(ip => ip.AddressFamily)
            .ThenBy(ip => ip.ToString(), StringComparer.Ordinal).FirstOrDefault();

    internal static async Task<ManagedRouteReport> Inspect(Settings settings, Func<string[]> desktops,
        Func<Settings, CancellationToken, Task<ProxySnapshot>> read,
        Func<JsonObject, CancellationToken, Task<bool>> check, CancellationToken token,
        Func<string, IPAddress?>? cached = null, Func<ProxySnapshot, IPAddress?>? existing = null,
        Func<string[], CancellationToken, Task<ProviderObservation>>? provider = null)
    {
        token.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(16));
        var ct = deadline.Token;
        string summary = L10n.T("原生 VPNv2 选路尚未启用", "Native VPNv2 routing is inactive", "Системная маршрутизация VPNv2 не активна");
        string[] paths = [];
        bool SameDesktopScope()
        {
            try { return paths.SequenceEqual(desktops(), StringComparer.OrdinalIgnoreCase); }
            catch { return false; }
        }

        ManagedRouteReport StaleReport()
        {
            token.ThrowIfCancellationRequested();
            // Discard the entire snapshot, including translated success messages.
            return new(summary, [L10n.T("Claude Desktop 安装路径已变化或无法核实，请重新检查。",
                "Claude Desktop installation paths changed or could not be verified. Retry the check.",
                "Пути установки Claude Desktop изменились или недоступны для проверки. Повторите проверку.")], false)
                { WindowsProfile = "stale", NodeCheck = "changed" };
        }

        var details = new List<string>();
        string stage = "desktop_unavailable", source = "none", profile = "not_checked";
        bool validated = false;
        bool syntaxAccepted = false;
        ProviderObservation? providerSample = null;
        RouteEgressObservation? traffic = null;
        string directTraffic = "not_checked", storeTraffic = "not_checked";
        try
        {
            paths = [.. desktops()];
            if (paths.Length != 0 && provider != null)
            {
                try
                {
                    var observation = await provider(paths, ct);
                    if (observation.Code == "stale" || !SameDesktopScope()) return StaleReport();
                    providerSample = observation;
                    profile = observation.Code;
                    details.Add(observation.Detail);
                    DescribeRouteEvidence(observation, details);
                    if (observation.Source != "none")
                    {
                        var targets = NativeTargets(observation);
                        if (settings.Client == "VpnInterface")
                        {
                            // Preserve the explicitly selected adapter for this mode.
                            targets = default;
                            if (!string.IsNullOrWhiteSpace(settings.VpnAdapter))
                                try
                                {
                                    var selected = NetworkChecks.ResolveVirtualAdapter(settings.VpnAdapter).Luid;
                                    targets = (selected, selected);
                                }
                                catch { /* Leave both targets unverified. */ }
                        }
                        traffic = RouteEgress.Observe(paths, targets.V4, expectedV6Luid: targets.V6);
                        details.Add(traffic.Detail);
                        var samples = ObserveChannels(paths, image => paths.Length == 1
                            ? traffic : RouteEgress.Observe(paths, targets.V4, image, targets.V6));
                        if (!SameDesktopScope()) return StaleReport();
                        directTraffic = samples.Direct.Code;
                        storeTraffic = samples.Store.Code;
                        details.Add(L10n.T("官网版 · ", "Direct · ", "С сайта · ") + samples.Direct.Detail);
                        details.Add(L10n.T("商店版 · ", "Store · ", "Магазин · ") + samples.Store.Detail);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch
                {
                    profile = "unavailable";
                    details.Add(L10n.T("无法读取 Windows 应用路由策略。", "Windows per-app routing policy unavailable.",
                        "Не удалось прочитать политики маршрутизации приложений Windows."));
                }
                ObserveEnvironment(settings, paths, details);
            }
            if (paths.Length == 0)
                details.Add(L10n.T("未找到 Claude Desktop，请在安装后重新检查。",
                    "Claude Desktop not found. Retry after installation.",
                    "Claude Desktop не найден. Повторите проверку после установки."));
            else if (settings.Client != "v2rayN")
            {
                stage = "unsupported_client";
                details.Add(L10n.T("当前原型仅检查 v2rayN 的独立节点。其他接入方式继续使用现有模式。",
                    "The prototype checks individual v2rayN nodes only. Other clients keep their current mode.",
                    "Прототип проверяет отдельные узлы v2rayN. Для остальных клиентов сохраняется текущий режим."));
            }
            else
            {
                details.Add(L10n.T($"识别到 {paths.Length} 个 Claude Desktop 安装路径。",
                    $"Found {paths.Length} Claude Desktop installation path(s).",
                    $"Найдено путей установки Claude Desktop: {paths.Length}."));
                stage = "node_unavailable";
                var first = await read(settings, ct);
                var outbound = first.Outbound.DeepClone();
                string host = first.Outbound["server"]?.ToString() ?? "";
                var lookup = cached ?? CachedCandidate;
                bool literal = IPAddress.TryParse(host, out var address);
                var current = literal ? null : existing?.Invoke(first);
                if (!literal && Uri.CheckHostName(host) == UriHostNameType.Dns) address = current ?? lookup(host);
                source = literal ? "configured_ip" : current != null ? "current_lease" : address != null ? "cache" : "syntax_only";
                if (literal)
                    details.Add(L10n.T("使用节点配置中的固定 IP，尚未验证实际通信。",
                        "Using the configured node IP. Live traffic is unverified.",
                        "Используется IP из настроек узла. Передача данных не проверена."));
                if (address == null)
                    details.Add(L10n.T("缺少节点 IP，仅用保留地址检查配置格式，未发起 DNS 查询。",
                        "Node IP unavailable. A reserved address is used for syntax checks only. No DNS lookup.",
                        "IP узла недоступен. Формат проверяется с зарезервированным адресом без запроса DNS."));
                else if (!literal && current == null)
                    details.Add(L10n.T("使用本机缓存地址检查配置，实际出口仍需验证。",
                        "Using a cached address for the configuration check only. Actual egress is unverified.",
                        "Адрес узла из кэша используется для проверки конфигурации. Фактический выход не проверен."));
                stage = "invalid_plan";
                var plan = address == null ? ManagedRoutePlan.SyntaxOnly(first, paths) : ManagedRoutePlan.Create(first, address, paths);
                stage = "engine_rejected";
                if (!await check(plan, ct))
                    details.Add(L10n.T("内核未通过完整性或通道配置检查。请核对安装文件与节点设置。",
                        "Engine integrity or plan validation failed. Check the installation and node settings.",
                        "Не пройдена проверка ядра или конфигурации туннеля. Проверьте файлы и настройки узла."));
                else
                {
                    stage = "changed";
                    var last = await read(settings, ct);
                    ct.ThrowIfCancellationRequested();
                    syntaxAccepted = !string.IsNullOrWhiteSpace(first.Revision) && first.Revision == last.Revision &&
                        first.UpstreamOwnerPid > 4 && first.UpstreamOwnerPid == last.UpstreamOwnerPid &&
                        first.UpstreamMode == last.UpstreamMode && first.UpstreamProtocol == last.UpstreamProtocol &&
                        first.Mode == last.Mode && first.Node == last.Node && first.Port == last.Port &&
                        JsonNode.DeepEquals(outbound, last.Outbound) &&
                        (literal || (current != null ? current.Equals(existing!(last)) : Equals(address, lookup(host))));
                    validated = syntaxAccepted && (literal || current != null);
                    if (syntaxAccepted) stage = validated ? "validated" : "syntax_only";
                    details.Add(syntaxAccepted
                        ? L10n.T("内核已接受 TUN 配置格式。未创建网卡或发送测试流量。",
                            "The engine accepted the TUN configuration. No interface created or traffic sent through it.",
                            "Ядро приняло конфигурацию TUN. Интерфейс не создавался, трафик не отправлялся.")
                        : L10n.T("检查期间节点或应用发生变化，请重测。",
                            "The node or app changed during inspection. Retry.",
                            "Во время проверки изменился узел или приложение. Повторите проверку."));
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (TestWorkerUnavailableException)
        {
            stage = "test_worker_unavailable";
            details.Add(L10n.T("独立测试内核尚未就绪。请同时更新并运行客户端和保护服务，或使用便携包检查。",
                "Test engine unavailable. Update and run both the desktop client and service, or check with the portable package.",
                "Тестовое ядро недоступно. Обновите и запустите клиент и службу или используйте переносной пакет."));
        }
        catch (Exception)
        {
            if (ct.IsCancellationRequested) stage = "timeout";
            // Never include adapter errors, raw command lines, addresses or credentials.
            details.Add(stage switch
            {
                "timeout" => L10n.T("检查超时，请稍后重测。", "Check timed out. Retry.", "Время проверки истекло. Повторите попытку."),
                "desktop_unavailable" => L10n.T("无法核对 Claude Desktop 安装路径。", "Cannot verify the Claude Desktop installation.", "Не удалось проверить установку Claude Desktop."),
                "invalid_plan" => L10n.T("节点地址或协议不符合独立通道要求。", "Node address or protocol unsupported for a standalone tunnel.", "Адрес или протокол узла не подходит для отдельного туннеля."),
                "engine_rejected" => L10n.T("无法启动已校验的内核，请核对安装文件。", "Cannot start a verified engine. Check installation files.", "Не удалось запустить проверенное ядро. Проверьте установку."),
                "changed" => L10n.T("无法再次确认节点或应用，请重测。", "Could not reconfirm the node or application. Retry.", "Не удалось повторно проверить узел или приложение. Повторите попытку."),
                _ => L10n.T("未能核验独立节点。请确认 v2rayN 正在运行，且已选择受支持的非直连节点。",
                    "Unable to verify a dedicated node. Check that v2rayN is running and a supported non-DIRECT node is selected.",
                    "Не удалось проверить узел. Убедитесь, что v2rayN запущен и выбран поддерживаемый узел, а не DIRECT.")
            });
        }
        token.ThrowIfCancellationRequested();
        // The engine and second node read may outlive the Desktop version we
        // inspected. Recheck even if the engine rejected the plan or a read failed.
        if (paths.Length != 0 && !SameDesktopScope()) return StaleReport();
        if (provider != null && NativeTargets(providerSample) != default)
        {
            // A reconnect while inspecting the node invalidates prior source matches.
            bool same = false;
            try
            {
                var latest = await provider(paths, ct);
                same = !ct.IsCancellationRequested && latest is { Source: "service", Code: "candidate" } &&
                    latest.Result == providerSample!.Result && SameDesktopScope();
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch { /* Never return observations for a former interface. */ }
            if (!same)
                return new(summary, [L10n.T("检查期间 VPN 或应用身份变化，或复核失败。请重测。",
                    "VPN or app identity changed, or revalidation failed. Retry.",
                    "VPN или приложение изменились, либо проверка не удалась. Повторите попытку.")], false)
                    { WindowsProfile = "stale", NodeCheck = "changed" };
        }
        token.ThrowIfCancellationRequested();
        details.Add(L10n.T("本次仅核对规则和连接。尚未切换系统选路，应用专属 DNS 和断线阻断仍需验证。",
            "Rules and connections only. Routing is unchanged. Per-app DNS and outage blocking remain unverified.",
            "Проверены только правила и подключения. Маршруты не изменены. DNS приложений и блокировку при сбое ещё нужно проверить."));
        var result = providerSample?.Result;
        var report = new ManagedRouteReport(summary, details.ToArray(), validated)
        {
            SyntaxAccepted = syntaxAccepted, AddressSource = source, WindowsProfile = profile, NodeCheck = stage,
            RuleSource = providerSample?.Source ?? "none",
            NativeVpnConnection = providerSample?.Source == "service" ? result?.NativeVpnConnection ?? "not_checked" : "not_checked",
            NativeVpnInterface = providerSample?.Source == "service" && result != null
                ? result.NativeVpnInterface is "ipv4" or "ipv6" or "dual_stack" && NativeTargets(providerSample) == default
                    ? "unverified" : result.NativeVpnInterface
                : "not_checked",
            UserRules = result?.UserStatus ?? "not_checked", DeviceRules = result?.DeviceStatus ?? "not_checked",
            CurrentBaselineVerified = providerSample?.Source == "service" && result?.BaselineVerified == true,
            ExpectedAppFilters = result?.ExpectedFilters ?? 0, CandidateProfiles = result?.Candidates ?? 0,
            ExactProfiles = result?.ExactProfiles ?? 0, ConflictingProfiles = result?.ConflictingProfiles,
            DirectDesktopTraffic = directTraffic, StoreDesktopTraffic = storeTraffic,
            DesktopTraffic = traffic?.Code ?? "not_checked", IPv4Tcp443 = traffic?.IPv4Count ?? 0,
            IPv6Tcp443 = traffic?.IPv6Count ?? 0, IPv4Source = traffic?.IPv4Source ?? "not_observed",
            IPv6Source = traffic?.IPv6Source ?? "not_observed"
        };
        return report with { Summary = WindowsRouteProvider.Summary(report) };
    }

    internal static (RouteEgressObservation Direct, RouteEgressObservation Store) ObserveChannels(
        string[] paths, Func<string, RouteEgressObservation> observe)
    {
        RouteEgressObservation Read(bool store)
        {
            var channel = paths.Where(path => ClaudePackage.IsDesktopImage(path) &&
                (GuardProtocol.DesktopFamilyForPath(path) == GuardProtocol.StoreFamily) == store).ToArray();
            return channel.Length switch
            {
                0 => new("not_installed", L10n.T("未检测到此安装渠道。", "No installation detected.", "Установка не обнаружена.")),
                1 => observe(channel[0]),
                _ => new("unverified", L10n.T("多个版本，无法区分。", "Multiple versions. Inconclusive.", "Найдено несколько версий."))
            };
        }
        return (Read(false), Read(true));
    }

    private static void DescribeRouteEvidence(ProviderObservation observation, List<string> details)
    {
        if (observation.Source == "caller")
        {
            details.Add(L10n.T("本次仅检查当前账户可见的规则。请确认配套保护服务正在运行，再从安装目录启动客户端检查设备规则。",
                "Only rules visible to this account were checked. Make sure the matching protection service is running, then start the client from the installation folder to check device rules.",
                "Проверены только правила, доступные текущей учётной записи. Убедитесь, что служба защиты той же версии работает, и запустите клиент из папки установки для проверки правил устройства."));
            return;
        }
        if (observation.Source != "service" || observation.Result is not { } result) return;
        string user = WindowsRouteProvider.PartitionStatus(result.UserStatus);
        string device = WindowsRouteProvider.PartitionStatus(result.DeviceStatus);
        details.Add(L10n.T($"保护服务读取 VPNv2 · 当前用户 {user} · 设备 {device}",
            $"Service VPNv2 query · User {user} · Device {device}",
            $"Проверка VPNv2 службой · Пользователь {user} · Устройство {device}"));
        if (WindowsRouteProvider.ConnectionDetail(result.NativeVpnConnection) is { } connection)
            details.Add(connection);
        if (result.NativeVpnConnection == "connected")
        {
            string? family = result.NativeVpnInterface switch
            {
                "ipv4" => "IPv4", "ipv6" => "IPv6", "dual_stack" => "IPv4 + IPv6", _ => null
            };
            details.Add(family != null && NativeTargets(observation) != default
                ? L10n.T($"已根据 VPN 协商的本机地址定位活动接口（{family}）。尚未证明实际流量经过该接口。",
                    $"VPN addresses matched an active interface ({family}). Actual egress remains unverified.",
                    $"Адреса VPN соответствуют активному интерфейсу ({family}). Выход трафика не подтверждён.")
                : L10n.T("无法唯一确认当前 VPN 的活动接口，未使用连接名称推断路由。",
                    "Cannot uniquely identify the active VPN interface. No route inferred from the name.",
                    "Не удалось однозначно определить активный интерфейс VPN. Имя не подтверждает маршрут."));
        }
        details.Add(result.BaselineVerified
            ? L10n.T("当前保护模式的 WFP 规则已回读核对。", "Current-mode WFP rules verified by readback.",
                "Правила WFP текущего режима подтверждены повторным чтением.")
            : L10n.T("未能回读确认当前 WFP 规则。", "Current WFP rules could not be confirmed.",
                "Не удалось подтвердить текущие правила WFP."));
        if (result.ExpectedFilters > 0)
            details.Add(L10n.T($"已在内存生成 {result.ExpectedFilters} 条主程序出站 TCP 443 规则，未写入系统。",
                $"Prepared {result.ExpectedFilters} outbound TCP 443 main app filter(s) in memory. No system changes.",
                $"В памяти подготовлено правил исходящего TCP 443 для главного процесса: {result.ExpectedFilters}. Система не изменена."));
    }

    private static void ObserveEnvironment(Settings settings, string[] paths, List<string> details)
    {
        var evidence = ProcessHygiene.InspectDesktopProxy(paths);
        details.Add(NetworkPathCheck.DescribeProxy(evidence));
        try
        {
            using var policy = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings");
            var root = policy?.GetValue("ProxySettingsPerUser") is 0 ? Registry.LocalMachine : Registry.CurrentUser;
            using var proxy = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (proxy?.GetValue("ProxyEnable") is 1 || proxy?.GetValue("AutoConfigURL") is string { Length: > 0 })
                details.Add(L10n.T("Windows 已设置代理或 PAC，可能影响连接。",
                    "Windows proxy or PAC settings may affect connections.",
                    "Настройки прокси или PAC Windows могут влиять на соединения."));
            if (evidence == DesktopProxyEvidence.NotRunning && DesktopProxyPolicy.HasProxyConfiguration() != false)
                details.Add(L10n.T("无法排除 Claude 代理策略的影响。", "A Claude proxy policy may affect connections.",
                    "Возможно влияние политики прокси Claude."));
        }
        catch { details.Add(L10n.T("无法读取代理策略。", "Proxy policy unavailable.", "Политика прокси недоступна.")); }
        try
        {
            if (settings.Tun || NetworkChecks.ListVirtualAdapters().Any(a => a.IsDefaultRoute))
                details.Add(L10n.T("已选择外部 TUN 或默认路径经过虚拟网卡，需核对路由冲突。",
                    "External TUN selected or virtual default route observed. Check for conflicts.",
                    "Выбран внешний TUN или виртуальный маршрут по умолчанию. Проверьте конфликты."));
        }
        catch { details.Add(L10n.T("无法核对虚拟网卡。", "Adapter status unavailable.", "Состояние адаптеров недоступно.")); }
    }

    internal static async Task<bool> CheckEngine(string path, JsonObject plan, CancellationToken token)
    {
        // No shell or config file. Hold the verified binary until the child exits.
        using var binary = File.OpenRead(path);
        if (Convert.ToHexString(await SHA256.HashDataAsync(binary, token)) != GuardProtocol.WorkerHash) return false;
        var info = new ProcessStartInfo(path, "check -c stdin")
        {
            WorkingDirectory = Path.GetDirectoryName(path)!,
            CreateNoWindow = true, UseShellExecute = false, RedirectStandardInput = true,
            StandardInputEncoding = new UTF8Encoding(false), RedirectStandardError = true, RedirectStandardOutput = true
        };
        using var child = Process.Start(info) ?? throw new InvalidOperationException();
        try
        {
            using var job = WorkerJob.Attach(child);
            var error = child.StandardError.BaseStream.CopyToAsync(Stream.Null, token);
            var output = child.StandardOutput.BaseStream.CopyToAsync(Stream.Null, token);
            await child.StandardInput.WriteAsync(plan.ToJsonString().AsMemory(), token);
            child.StandardInput.Close();
            await Task.WhenAll(error, output, child.WaitForExitAsync(token));
            return child.ExitCode == 0;
        }
        finally
        {
            if (!child.HasExited)
            {
                try { child.Kill(); } catch (InvalidOperationException) { }
            }
        }
    }
}
