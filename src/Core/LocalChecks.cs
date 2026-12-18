using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using Microsoft.Win32;

namespace RouteProtect.Core;

internal static class LocalChecks
{
    internal static Finding Conflicts(Settings options, int? port, string? exceptions, string? noProxy,
        Func<string,string?> variable, bool proxyEnabled, string? server, string? pac, Func<int, bool>? sameCore = null,
        EnvPollutionReport? envPollution = null)
    {
        List<string> problems = [];
        bool noSysProxyRequired = options.Client == "VpnInterface" ||
            (options.Client == "LocalProxy" && !string.IsNullOrWhiteSpace(options.ProxyEndpoint));
        if (!noSysProxyRequired && !options.Tun && port is > 0)
        {
            try { NetworkChecks.VerifyProxy(proxyEnabled, server, pac, port.Value, sameCore); }
            catch (AdapterError e) { problems.Add(e.Message); }
        }
        else if (!noSysProxyRequired && options.Tun && (proxyEnabled || !string.IsNullOrWhiteSpace(pac)))
            problems.Add(L10n.T("TUN 与系统代理同时启用，请核对是否重复代理。", "TUN and Windows System Proxy are both enabled; check for double-proxying.", "TUN и системный прокси включены одновременно; проверьте двойное проксирование."));
        foreach (string name in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY" })
        {
            string? raw = variable(name)?.Trim();
            if (string.IsNullOrEmpty(raw)) continue;
            if (!Uri.TryCreate(raw.Contains("://") ? raw : "http://" + raw, UriKind.Absolute, out var uri)
                || uri.Scheme != "http" || !(uri.Host is "localhost" or "127.0.0.1") || uri.Port != port ||
                (!noSysProxyRequired && options.Tun))
                problems.Add(L10n.T(
                    $"{name} 与选定代理不一致或无法核对。",
                    $"{name} does not match the selected proxy or cannot be verified.",
                    $"{name} не соответствует выбранному прокси или не поддаётся проверке."));
        }
        static bool Bypasses(string? input) =>
            (input ?? "").Split([',',';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Any(part =>
            {
                string domain = part.ToLowerInvariant().Split(':')[0].Trim().TrimStart('*','.');
                return domain == "" && part.Contains('*') || domain.Length != 0 &&
                    ExitPolicy.EcosystemDomains
                    .Any(host => host == domain || host.EndsWith("." + domain) || domain.EndsWith("." + host));
            });
        if (Bypasses(exceptions)) problems.Add(L10n.T("系统代理例外可能包含聊天域名或生态风控域名。", "System proxy bypass list may include Claude or ecosystem risk domains.", "Исключения системного прокси могут включать домены Claude или экосистемы."));
        if (Bypasses(noProxy)) problems.Add(L10n.T("NO_PROXY 可能包含聊天域名或生态风控域名。", "NO_PROXY may include Claude or ecosystem risk domains.", "NO_PROXY может включать домены Claude или экосистемы."));
        if (envPollution is { HasWarnings: true })
        {
            foreach (var warning in envPollution.Findings)
                if (!problems.Contains(warning)) problems.Add(warning);
        }
        string srcSysEnv = L10n.T("系统代理与环境变量", "System Proxy & Env Vars", "Системный прокси и переменные среды");
        string srcEnv = L10n.T("环境变量", "Environment Variables", "Переменные среды");
        string sep = L10n.Current == AppLanguage.Zh ? "" : " ";
        return problems.Count > 0 ? new("09", "提醒", string.Join(sep, problems), srcSysEnv)
            : options.Client == "VpnInterface" ? new("09", "通过", L10n.T("VPN 虚拟网卡模式不依赖系统代理，未发现聊天域名例外或代理变量冲突。", "VPN interface mode does not rely on System Proxy; no Claude bypass or env variable conflicts detected.", "Режим VPN-адаптера не зависит от системного прокси; конфликтов переменных или исключений не найдено."), srcSysEnv)
            : port is null or <= 0 ? new("09", "未知", L10n.T("未识别代理端口，只核对了本机例外列表。", "Proxy port not identified; checked local bypass lists only.", "Порт прокси не определён; проверены только локальные исключения."), srcEnv)
            : new("09", "通过", L10n.T("未发现常见的代理变量或聊天域名例外冲突。", "No common proxy variable or Claude bypass conflicts detected.", "Конфликтов переменных прокси и исключений доменов Claude не обнаружено."), srcSysEnv);
    }

    private static Finding ProxyCheck(Settings settings, ProxySnapshot? snapshot)
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        int owner = snapshot switch
        {
            null => 0,
            { ApiPort: > 0 } => LocalPorts.Owner(snapshot.ApiPort),
            { UpstreamOwnerPid: > 0 } => snapshot.UpstreamOwnerPid,
            { Port: > 0 } => LocalPorts.Owner(snapshot.Port),
            _ => 0
        };
        Func<int, bool>? sameCore = owner > 0 ? p => LocalPorts.Owner(p) == owner : null;
        var envPollution = CliIntegration.AuditClaudeEnvPollution();
        return Conflicts(settings, snapshot is { Port: > 0 } ? snapshot.Port : null, key?.GetValue("ProxyOverride") as string,
            Environment.GetEnvironmentVariable("NO_PROXY"), Environment.GetEnvironmentVariable,
            key?.GetValue("ProxyEnable") is 1, key?.GetValue("ProxyServer") as string, key?.GetValue("AutoConfigURL") as string,
            sameCore, envPollution);
    }

    internal static Finding Routes(Settings settings, ProxySnapshot? snapshot, ChannelView view)
    {
        string source = L10n.T("Windows 路由表", "Windows Route Table", "Таблица маршрутизации Windows");
        string mode = snapshot?.UpstreamMode ?? (view.Tunnel != null ? view.UpstreamMode : settings.Client switch
        {
            "LocalProxy" => "loopback",
            "VpnInterface" => "interface",
            _ => "direct"
        });
        if (mode == "loopback")
        {
            int upPort = snapshot is { Port: > 0 } ? snapshot.Port : view.RemotePort;
            if (upPort is < 1 or > 65535)
                return new("10", "未知", L10n.T("尚未识别上级本地代理端口。", "Upstream local proxy port not yet identified.", "Порт локального прокси ещё не определён."), source);
            return new("10", "通过", L10n.T(
                $"使用通用本地代理 127.0.0.1:{upPort}，由上级代理负责外网路由，WFP 已禁止 Claude 与专用通道直连外网。",
                $"Using generic local proxy 127.0.0.1:{upPort}. WFP blocks Claude and the dedicated worker from direct internet access.",
                $"Используется локальный прокси 127.0.0.1:{upPort}. WFP блокирует прямой выход Claude и выделенного воркера в интернет."), source);
        }
        if (mode == "interface")
        {
            ulong luid = snapshot?.InterfaceLuid ?? 0;
            string adapter = !string.IsNullOrWhiteSpace(snapshot?.AdapterName) ? snapshot!.AdapterName : view.AdapterName;
            if (luid == 0)
                return new("10", "未知", L10n.T("尚未识别活动 VPN 虚拟网卡。", "No active VPN virtual adapter identified.", "Активный виртуальный VPN-адаптер не определён."), source);
            NetworkChecks.VerifyVirtualInterface(luid, adapter);
            return new("10", "通过", L10n.T(
                $"专用通道已通过 WFP 网卡级规则锁定至 VPN 虚拟网卡 {adapter}，物理网卡直连已禁止。",
                $"Dedicated tunnel is locked via WFP interface rules to VPN adapter {adapter}; physical NIC bypass is blocked.",
                $"Выделенный туннель привязан правилами WFP к VPN-адаптеру {adapter}; прямой выход через физический интерфейс заблокирован."), source);
        }
        static int Best(string address) => NetworkChecks.BestInterface(IPAddress.Parse(address));
        int first = Best("23.0.0.1"), second = Best("151.101.0.1");
        string summary = L10n.T(
            $"默认路由接口 #{first}" + (first != second ? $"、#{second}" : "") + "。",
            $"Default route interface #{first}" + (first != second ? $", #{second}" : "") + ". ",
            $"Интерфейс маршрута по умолчанию #{first}" + (first != second ? $", #{second}" : "") + ". ");
        // Use the validated host or the live peer only. A local check never resolves a name.
        string? host = snapshot?.Outbound["server"]?.ToString();
        if (view.Address is { } peer) summary += L10n.T($"专用通道节点 {peer}。", $"Tunnel peer {peer}. ", $"Узел туннеля {peer}. ");
        else if (!string.IsNullOrEmpty(host)) summary += L10n.T($"配置的节点地址 {host}。", $"Configured node host {host}. ", $"Адрес узла {host}. ");
        string binding = "";
        if (settings.Tun)
        {
            if (snapshot == null) return new("10", "未知", summary + L10n.T("请先检查代理客户端的 TUN 配置。", "Check your proxy client's TUN configuration first.", "Сначала проверьте настройки TUN в прокси-клиенте."), source);
            binding = NetworkChecks.TunUplink(snapshot.TunName);
            var nic = NetworkInterface.GetAllNetworkInterfaces().Single(n => n.Name == binding);
            int idx = nic.GetIPProperties().GetIPv4Properties().Index;
            summary += L10n.T($"TUN 已接管，物理上行 #{idx}。", $"TUN active; physical uplink #{idx}. ", $"TUN активен; физический аплинк #{idx}. ");
        }
        else if (!NetworkChecks.IsHardware(first) || !NetworkChecks.IsHardware(second))
            return new("10", "提醒", summary + L10n.T("存在虚拟出口，请核对其他 VPN 或 TUN 是否同时开启。", "Virtual default route detected; verify whether another VPN or TUN is running.", "Обнаружен виртуальный маршрут; проверьте, не активны ли другие VPN/TUN."), source);
        if (view.Address is { } address) NetworkChecks.VerifyRoute(address, binding);
        else if (IPAddress.TryParse(host, out var numeric))
            NetworkChecks.VerifyRoute(numeric, binding);
        else return new("10", "信息", summary + L10n.T("未获取节点 IP，本机快检不主动解析域名。", "Node IP not resolved yet; local quick check does not send DNS queries.", "IP узла ещё не получен; локальная проверка не выполняет DNS-запросы."), source);
        return new("10", "通过", summary + L10n.T("节点的物理出口路由可用。", "Physical uplink route to node is reachable.", "Физический маршрут до узла доступен."), source);
    }

    internal static Finding Compatibility(Settings settings, ProxySnapshot? snapshot, string failure, string path,
        Dashboard state, IReadOnlyList<ClaudeCodeBinary> codeBinaries)
    {
        List<string> facts = [], problems = [];
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 18362) || !Environment.Is64BitProcess)
            problems.Add(L10n.T("请使用 Windows 10（1903+）或 Windows 11 x64。", "Windows 10 (1903+) or Windows 11 x64 is required.", "Требуется Windows 10 (1903+) или Windows 11 x64."));
        if (path == "")
        {
            if (state.RulesOk && state.ProcessOk)
                facts.Add(L10n.T(
                    "尚未安装 Claude Desktop（预保护已生效，安装官方版本后将自动接管）。",
                    "Claude Desktop is not installed yet (pre-protection active; official installs will be adopted automatically).",
                    "Claude Desktop ещё не установлен (предзащита активна; официальная установка будет подключена автоматически)."));
            else
                problems.Add(L10n.T("未识别受支持的 Claude 软件包。", "No supported Claude Desktop package detected.", "Поддерживаемый пакет Claude Desktop не обнаружен."));
        }
        if (snapshot == null) problems.Add(failure);
        else
        {
            string protoTag = snapshot.UpstreamProtocol == "udp"
                ? $"{snapshot.Outbound["type"]} (UDP)"
                : $"{snapshot.Outbound["type"]}";
            facts.Add(L10n.T(
                $"{settings.Client}，{snapshot.Mode} 模式，{protoTag}。",
                $"{settings.Client}, {snapshot.Mode} mode, {protoTag}.",
                $"{settings.Client}, режим {snapshot.Mode}, {protoTag}."));
            try { NetworkChecks.Verify(settings,snapshot); }
            catch (AdapterError e) { problems.Add(e.Message); }
        }
        if (!state.RulesOk)
        {
            using var current = WindowsIdentity.GetCurrent();
            var elevated = new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator);
            facts.Add(File.Exists(GuardProtocol.Worker)
                ? L10n.T("尚未确认服务，请检查安装及版本。", "Guard service not confirmed yet; verify installation and version.", "Служба защиты ещё не подтверждена; проверьте установку и версию.")
                : elevated
                    ? L10n.T("未安装保护服务。", "Guard service is not installed.", "Служба защиты не установлена.")
                    : L10n.T("未安装保护服务，安装时需要管理员授权。", "Guard service is not installed (administrator elevation required).", "Служба защиты не установлена (требуются права администратора)."));
            if (ClaudePackage.Running()) facts.Add(L10n.T("安装前请退出 Claude。", "Quit Claude before installing.", "Закройте Claude перед установкой."));
        }
        else if (!state.ProcessOk)
            facts.Add(L10n.T("保护服务尚未确认应用身份。", "The service has not verified the app yet.", "Служба ещё не подтвердила подлинность приложения."));
        else if (path != "")
            facts.Add(L10n.T("保护服务已核验 Claude Desktop。", "The service verified Claude Desktop.", "Служба проверила Claude Desktop."));
        int validCode = codeBinaries.Count(b => b.SignatureValid);
        int invalidCode = codeBinaries.Count - validCode;
        if (validCode > 0 || invalidCode > 0)
            facts.Add(L10n.T(
                $"Claude Code：已验签 {validCode} 个" + (invalidCode > 0 ? $"，{invalidCode} 个签名无效已阻断" : "") + "。",
                $"Claude Code: {validCode} signed" + (invalidCode > 0 ? $", {invalidCode} invalid signature(s) blocked" : "") + ".",
                $"Claude Code: проверено {validCode}" + (invalidCode > 0 ? $", заблокировано с неверной подписью: {invalidCode}" : "") + "."));
        string sep = L10n.Current == AppLanguage.Zh ? "" : " ";
        return new("08", problems.Count != 0 ? "异常" : !state.ProcessOk ? "提醒" : "通过",
            string.Join(sep, problems.Concat(facts)),
            L10n.T("应用包、权限与本机控制器", "App Package, Permissions & Local Controller", "Пакет приложения, права и локальный контроллер"));
    }

    internal static Finding EnvironmentDiff(EnvironmentStamp? previous, EnvironmentStamp? current, string unavailable)
    {
        string source = L10n.T("本机连接记录", "Local connection history", "Локальный журнал подключений");
        if (previous == null || current == null)
            return new("11", "未知", previous == null
                ? L10n.T("尚无受保护连接的环境记录。", "No environment has been recorded for a protected connection yet.", "Данные о среде защищённого подключения пока отсутствуют.")
                : unavailable, source);

        var report = previous.Compare(current);
        if (report.Rows.Length == 0)
            return new("11", "通过", L10n.T("与上次验证通过的环境一致。", "Matches the previously verified environment baseline.", "Совпадает с последним проверенным снимком среды."), source);

        string changes = EnvironmentStamp.ChangeLabels(report);
        return new("11", "提醒", L10n.T(
            $"{changes}有变化，建议重测保护状态与通道。",
            $"{changes} changed. Recheck protection and the tunnel.",
            $"Изменилось: {changes}. Проверьте защиту и туннель ещё раз."), source)
        {
            EnvironmentReport = report
        };
    }

    internal static async Task<List<Finding>> Inspect(string[] ids, Settings settings, Dashboard state, ChannelView view,
        EnvironmentStamp? previous, CancellationToken token)
    {
        var results = new List<Finding>();
        string path = ClaudePackage.Current() ?? "";
        IReadOnlyList<ClaudeCodeBinary> codeBinaries = ids.Any(id => id is "02" or "03" or "05" or "06" or "07" or "08" or "26")
            ? ClaudeCode.Discover(null, ClaudeCode.ParseExtraPaths(settings.ClaudeCodePaths))
            : [];
        string[] allowedCode = settings.ProtectClaudeCode
            ? codeBinaries.Where(b => b.SignatureValid).Select(b => b.Path).ToArray()
            : [];
        string[] blockedCode = settings.ProtectClaudeCode
            ? codeBinaries.Where(b => !b.SignatureValid).Select(b => b.Path).ToArray()
            : codeBinaries.Select(b => b.Path).ToArray();
        ProxySnapshot? snapshot = null;
        string unavailable = L10n.T("请检查代理客户端、运行配置和策略组。", "Check your proxy client, config file, and selector group.", "Проверьте прокси-клиент, файл конфигурации и группу узлов.");
        if (ids.Any(id => id is "05" or "08" or "09" or "10" or "11"))
        {
            try { snapshot = await ProxyAdapter.ReadAsync(settings, token); }
            catch (AdapterError e) { unavailable = e.Message; }
            catch (Exception) when (!token.IsCancellationRequested) { }
        }
        IReadOnlyList<Finding>? traffic = null;
        foreach (var id in ids.Where(id => !CheckCatalog.Remote(id)))
        {
            token.ThrowIfCancellationRequested();
            Finding finding;
            try
            {
                switch (id)
                {
                    case "01": finding = await IsolationCheck.Run(token); break;
                    case "02": case "05": case "06": case "07":
                        bool? nodeRequiresDns = snapshot switch
                        {
                            null => null,
                            { UpstreamMode: "loopback" } => false,
                            { UpstreamMode: "interface" } => null,
                            _ => !IPAddress.TryParse(snapshot.Outbound["server"]?.ToString(), out _)
                        };
                        string auditMode = view.Tunnel != null ? view.UpstreamMode : snapshot?.UpstreamMode ?? view.UpstreamMode;
                        bool allowWorkerUdp = view.UpstreamProtocol == "udp" || snapshot?.UpstreamProtocol == "udp";
                        traffic ??= TrafficMonitor.Inspect(path, view.Pid, view.Port, view.Address, view.RemotePort,
                            nodeRequiresDns, allowedCode, blockedCode,
                            auditMode, view.WorkerLocalIps, view.AdapterName, allowWorkerUdp,
                            allowEmptyClaudePath: state.RulesOk);
                        finding = traffic.Single(item => item.Id == id);
                        if (id is "02" or "07" && state.EventsSubscribed)
                            finding = finding with
                            {
                                Detail = finding.Detail + L10n.T(
                                    $" 内核 WFP 实时事件流已订阅，累计拦截 {state.BlockedDropsTotal} 次。",
                                    $" Kernel WFP live event stream active; {state.BlockedDropsTotal} drop(s) recorded.",
                                    $" Поток событий ядра WFP активен; зафиксировано блокировок: {state.BlockedDropsTotal}.")
                            };
                        if (id == "06") finding = finding with {
                            Detail = (state.RulesOk
                                ? L10n.T("服务已确认双栈规则。", "Dual-stack WFP rules confirmed. ", "Правила WFP для IPv4/IPv6 подтверждены. ")
                                : L10n.T("系统规则尚未确认。", "System WFP rules not yet confirmed. ", "Системные правила WFP ещё не подтверждены. ")) + finding.Detail,
                            Level = !state.RulesOk && finding.Level == "通过" ? "未知" : finding.Level
                        };
                        break;
                    case "03":
                        var sample = TrafficMonitor.Capture(path, view.Pid, view.Port, view.Address, view.RemotePort,
                            allowedCode, blockedCode, view.UpstreamMode, view.WorkerLocalIps, view.AdapterName,
                            allowEmptyClaudePath: state.RulesOk);
                        finding = new(id, !sample.Available ? "未知" : sample.Unsafe ? "异常" : "通过",
                            !sample.Available ? L10n.T("无法读取当前进程连接。", "Unable to read current process connections.", "Не удалось прочитать соединения процессов.")
                            : sample.Unsafe ? sample.Summary + L10n.T("请退出 Claude 后复查。", " Quit Claude and recheck.", " Закройте Claude и проверьте снова.")
                            : L10n.T("当前快照未发现残留或未授权的 TCP 连接。", "No stale or unauthorized TCP connections found in current snapshot.", "Остаточных или несанкционированных TCP-соединений не обнаружено."),
                            L10n.T("进程 TCP 表", "Process TCP Table", "Таблица TCP процессов"));
                        break;
                    case "04":
                        finding = new(id, state.State == GuardState.Protected ? "通过" : state.RulesOk ? "提醒" : "未知",
                            L10n.T(
                                $"版本{(state.ProcessOk ? "已核验" : "未确认")}，规则{(state.RulesOk ? "已确认" : "未确认")}，通道{(state.TunnelOk ? "可用" : "未就绪")}。{state.Connection}",
                                $"Build {(state.ProcessOk ? "verified" : "unverified")}, rules {(state.RulesOk ? "confirmed" : "unconfirmed")}, tunnel {(state.TunnelOk ? "ready" : "not ready")}. {state.Connection}",
                                $"Версия {(state.ProcessOk ? "подтверждена" : "не подтверждена")}, правила {(state.RulesOk ? "активны" : "не подтверждены")}, туннель {(state.TunnelOk ? "готов" : "не готов")}. {state.Connection}"),
                            L10n.T("本机保护服务", "Local Guard Service", "Локальная служба защиты"));
                        break;
                    case "08": finding = Compatibility(settings,snapshot,unavailable,path,state,codeBinaries); break;
                    case "09": finding = ProxyCheck(settings,snapshot); break;
                    case "10": finding = Routes(settings,snapshot,view); break;
                    case "11":
                        var current = previous == null || snapshot == null ? null
                            : EnvironmentStamp.Capture(EnvironmentStamp.Node(snapshot), snapshot.Mode, settings, snapshot.Node);
                        finding = EnvironmentDiff(previous, current, unavailable);
                        break;
                    case "24":
                        finding = TimezoneCheck(state.Country, TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow));
                        break;
                    case "26":
                        var hygiene = ProcessHygiene.AuditDesktop(path, view.Port);
                        var childAlerts = ProcessHygiene.AuditChildNetwork(path, codeBinaries.Select(b => b.Path));
                        var cowork = ProcessHygiene.InspectCoworkVm(settings.Tun);
                        var policy = DesktopProxyPolicy.Inspect();
                        var wsl = CliIntegration.InspectWsl2(settings.Tun);
                        int highRiskChildren = childAlerts.Count(a => a.HighRisk);
                        bool hasError = (hygiene.AnyRunning && !hygiene.AllProtected) || cowork.State == CoworkState.External;
                        bool hasWarn = highRiskChildren > 0 || hygiene.OrphanCount > 0 || cowork.RiskWarning || policy.ExternalConflict || wsl.ProxyWarning;
                        bool hasInfo = (childAlerts.Length > 0 && highRiskChildren == 0) || cowork.State == CoworkState.Unknown;
                        string hLevel = hasError ? "异常" : hasWarn ? "提醒" : hasInfo ? "信息" : "通过";
                        string childSummary = childAlerts.Length == 0
                            ? L10n.T("未发现 Claude 子进程或 MCP 工具直连外部 TCP。", "No Claude child or MCP direct external TCP connections detected.", "Прямых внешних TCP-соединений дочерних процессов Claude и MCP не обнаружено.")
                            : highRiskChildren > 0
                                ? L10n.T(
                                    $"检测到 {highRiskChildren} 条高危 Claude 子进程外网 TCP 连接（总计 {childAlerts.Length} 条，示例：{childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}，{childAlerts[0].RiskReason}）。",
                                    $"Detected {highRiskChildren} high-risk Claude child external TCP connection(s) ({childAlerts.Length} total; e.g. {childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}: {childAlerts[0].RiskReason}).",
                                    $"Обнаружено опасных внешних TCP-соединений дочерних процессов: {highRiskChildren} (всего {childAlerts.Length}; напр., {childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}: {childAlerts[0].RiskReason}).")
                                : L10n.T(
                                    $"检测到 {childAlerts.Length} 条第三方 MCP/子进程外网 TCP 连接（示例：{childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}；第三方服务外连一般不影响 Anthropic 封号）。",
                                    $"Detected {childAlerts.Length} third-party MCP/child external TCP connection(s) (e.g. {childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}; third-party outbound usually does not affect Anthropic bans).",
                                    $"Обнаружено внешних TCP-соединений сторонних MCP: {childAlerts.Length} (напр., {childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}; обычно не влияет на риск блокировки Anthropic).");
                        finding = new(id, hLevel,
                            $"{hygiene.Summary} {childSummary} Cowork · {cowork.Label} · {cowork.Summary} {policy.Detail} {wsl.Detail}",
                            L10n.T("进程参数、子进程连接、Cowork VM、注册表策略与 WSL2", "Launch Flags, Child TCP, Cowork VM, Policy & WSL2", "Флаги, дочерние TCP, Cowork VM, политики и WSL2"));
                        break;
                    default: throw new ArgumentException();
                }
            }
            catch (AdapterError e) { finding = new(id, "提醒", e.Message, L10n.T("本机检查", "Local Check", "Локальная проверка")); }
            catch (Exception) when (!token.IsCancellationRequested) { finding = new(id, "未知", L10n.T("未获取本机证据，请检查权限后重试。", "Unable to collect local evidence; check permissions and retry.", "Не удалось собрать локальные данные; проверьте права и повторите."), L10n.T("本机检查", "Local Check", "Локальная проверка")); }
            results.Add(finding.Stamp());
        }
        return results;
    }

    internal static Finding TimezoneCheck(string? countryCode, TimeSpan localUtcOffset)
    {
        string baseInfo = L10n.T(
            $"时区 {TimeZoneInfo.Local.Id}，界面语言 {CultureInfo.CurrentUICulture.Name}，区域格式 {CultureInfo.CurrentCulture.Name}。",
            $"Timezone {TimeZoneInfo.Local.Id}, UI language {CultureInfo.CurrentUICulture.Name}, regional format {CultureInfo.CurrentCulture.Name}. ",
            $"Часовой пояс {TimeZoneInfo.Local.Id}, язык интерфейса {CultureInfo.CurrentUICulture.Name}, регион {CultureInfo.CurrentCulture.Name}. ");
        var (checkedTz, aligned, detail) = ExitPolicy.CheckTimezoneMatch(countryCode, localUtcOffset);
        string level = !checkedTz ? "信息" : aligned ? "通过" : "提醒";
        return new("24", level, (baseInfo + detail).TrimEnd(), L10n.T("Windows 只读与出口时区核对", "Windows Locale & Exit Timezone Check", "Сверка локали и часового пояса выхода"));
    }
}
