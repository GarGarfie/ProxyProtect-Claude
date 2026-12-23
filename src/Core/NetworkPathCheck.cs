namespace RouteProtect.Core;

// One interruption on one guard lease. No event payloads or command lines are persisted.
// The counter is sampled at the Block acknowledgement, not at the last healthy poll.
internal sealed record PathBlock(DateTimeOffset Started, long Baseline, bool Subscribed,
    string[] DesktopPaths, long? DeniedAt = null, bool Recovered = false,
    bool UpstreamUnverified = false, string? Revision = null, long EventGeneration = 0)
{
    internal PathBlock Observe(long total, WfpDropEvent[] recent, bool subscribed, DateTimeOffset now, long generation = 0)
    {
        if (Recovered || !Subscribed) return this;
        if (!subscribed || generation != EventGeneration || total < Baseline || now < Started)
            return this with { Subscribed = false, DeniedAt = null };
        if (total == Baseline || DeniedAt != null) return this;
        var drop = recent.FirstOrDefault(e => e.TimestampMs > Started.ToUnixTimeMilliseconds() &&
            e.TimestampMs <= now.ToUnixTimeMilliseconds() && e.Subject == "Claude Desktop" &&
            e.Reason == "禁止直连外网" && e.RemoteKind is "公网 IPv4" or "公网 IPv6" &&
            e.DesktopScope is { Length: 64 } scope &&
            DesktopPaths.Any(path => RouteInspection.Scope([path]) == scope));
        return drop == null ? this : this with { DeniedAt = drop.TimestampMs };
    }
}

internal static class NetworkPathCheck
{
    internal static string DescribeProxy(DesktopProxyEvidence proxy) => proxy switch
        {
            DesktopProxyEvidence.NotRunning => L10n.T("请启动 Claude Desktop 后重测。",
                "Start Claude Desktop and retry.", "Запустите Claude Desktop и повторите проверку."),
            DesktopProxyEvidence.HostMapping => L10n.T("发现应用级域名映射参数，未验证无配置通信。",
                "Host mapping launch flags detected. Communication without them was not tested.",
                "Обнаружены параметры сопоставления имён. Связь без этих настроек не проверена."),
            DesktopProxyEvidence.HostMappingAndPolicy => L10n.T("发现应用级域名映射参数和 Claude 代理策略，未验证无配置通信。",
                "Host mapping flags and Claude proxy policy detected. Communication without them was not tested.",
                "Обнаружены параметры сопоставления имён и политика прокси Claude. Связь без них не проверена."),
            DesktopProxyEvidence.Flags => L10n.T("发现应用级代理启动参数，未验证无配置通信。",
                "Proxy launch flags detected. Communication without them was not tested.",
                "Обнаружены параметры запуска прокси. Работа без них не проверена."),
            DesktopProxyEvidence.Policy => L10n.T("发现 Claude 代理策略，未验证无配置通信。",
                "Claude proxy policy detected. Communication without it was not tested.",
                "Обнаружена политика прокси Claude. Работа без неё не проверена."),
            DesktopProxyEvidence.FlagsAndPolicy => L10n.T("发现代理启动参数和 Claude 代理策略，未验证无配置通信。",
                "Proxy launch flags and Claude policy detected. Communication without them was not tested.",
                "Обнаружены параметры запуска и политика прокси Claude. Работа без них не проверена."),
            DesktopProxyEvidence.NoVisibleConfig => L10n.T("未发现代理参数或策略。进程环境和请求结果未核实。",
                "No proxy flags or policy found. Process environment and request success are unverified.",
                "Параметры и политика прокси не найдены. Среда процесса и результат запросов не проверены."),
            DesktopProxyEvidence.EndpointMismatch => L10n.T("至少一个 Desktop 主进程的启动配置与当前专用入口不一致。",
                "At least one Desktop instance does not match the current dedicated endpoint.",
                "Параметры запуска хотя бы одного процесса Desktop не соответствуют текущему выделенному входу."),
            _ => L10n.T("无法核实进程或代理策略，请检查权限后重测。",
                "Process or proxy policy unavailable. Check permissions and retry.",
                "Не удалось проверить процесс или политику прокси. Проверьте права и повторите.")
        };

    internal static Finding Evaluate(Dashboard state, DesktopProxyEvidence proxy, TrafficSample tcp,
        PathBlock? block, string[] desktops, DateTimeOffset now)
    {
        // No proxy flag is not evidence about the target process's environment.
        // An ESTABLISHED connection also says nothing about a successful Claude request.
        string config = DescribeProxy(proxy);

        bool protectedPath = state is { State: GuardState.Protected, RulesOk: true, ProcessOk: true, TunnelOk: true };
        bool blocked = state is { State: GuardState.Blocked, RulesOk: true, ProcessOk: true, TunnelOk: false };
        bool offTunnel = tcp.Available && tcp.DesktopExternalTcp > 0;
        bool residual = tcp.Available && tcp.DesktopOtherLoopbackTcp > 0;
        bool uncertain = proxy == DesktopProxyEvidence.Unknown || !tcp.Available ||
            proxy == DesktopProxyEvidence.NotRunning && tcp.DesktopTunnelTcp > 0;
        int tunnel = tcp.DesktopTunnelTcp;
        int loopback = tcp.DesktopOtherLoopbackTcp;
        int external = tcp.DesktopExternalTcp;
        bool needsRelaunch = ConnectionEvidence.Ready(state) && state.ClaudeRunning &&
            state.DesktopIngressPort != 0 && proxy is not (DesktopProxyEvidence.NotRunning or
                DesktopProxyEvidence.Unknown or DesktopProxyEvidence.HostMapping);
        if (needsRelaunch)
            config += proxy is DesktopProxyEvidence.NoVisibleConfig or DesktopProxyEvidence.EndpointMismatch or DesktopProxyEvidence.Flags
                ? L10n.T(" 请保存工作，完全退出 Claude，再从仪表盘启动。",
                    " Save your work, quit Claude and launch it from the dashboard.",
                    " Сохраните работу, закройте Claude и запустите его с панели.")
                : L10n.T(" 专用入口与现有代理策略冲突。请在代理管理中检查当前模式。",
                    " The dedicated endpoint conflicts with a proxy policy. Review your proxy mode.",
                    " Выделенный вход конфликтует с политикой прокси. Проверьте режим прокси.");
        string connections = !tcp.Available
            ? L10n.T("无法读取连接表。", "Connection table unavailable.", "Таблица подключений недоступна.")
            : L10n.T($"已建立 TCP · 专用端口 {tunnel}，其他回环 {loopback}，非回环 {external}。",
                $"Established TCP · dedicated port {tunnel}, other loopback {loopback}, non-loopback {external}.",
                $"Установленные TCP · выделенный порт {tunnel}, прочие локальные {loopback}, внешние {external}.");
        if (proxy == DesktopProxyEvidence.NoVisibleConfig && tcp.Available && tunnel > 0)
            connections += state.DesktopIngressPort > 0
                ? L10n.T(" 仍检测到本机专用入口连接。", " A local ingress connection is still present.",
                    " Есть подключение к локальному входу.")
                : L10n.T(" 仍检测到专用代理连接。", " A dedicated proxy connection is still present.",
                    " Есть подключение к выделенному прокси.");
        if (offTunnel)
            connections += L10n.T(" 请在「进程连接监测」复查通道外连接。", " Recheck off-tunnel connections in Process Connection Audit.",
                " Проверьте подключения вне туннеля в мониторинге соединений.");
        // A quiet Desktop and an application unable to connect can both show zero
        // sockets. Traffic from Claude Code cannot distinguish those cases.
        if (proxy == DesktopProxyEvidence.NoVisibleConfig && ConnectionEvidence.Ready(state) &&
            state.ClaudeRunning && state.DesktopIngressPort == 0 && tcp.Available && !tcp.Unsafe &&
            tunnel == 0 && loopback == 0 && external == 0)
            connections += L10n.T(
                " 暂无 Desktop 通信证据。空闲时也可能没有连接，无法据此判断是否被阻断。如无法联网，请在设置中检查「同步官方 Claude Desktop 代理策略」。",
                " No Desktop traffic observed. An idle app can also have no connections, so this does not confirm a block. If offline, check “Sync official Claude Desktop proxy policy” in Settings.",
                " Трафик Desktop не обнаружен. При простое соединений также может не быть, поэтому блокировка не подтверждена. Если нет сети, проверьте в настройках пункт «Синхронизировать политику прокси Claude Desktop».");

        bool usable = block != null && (block.Recovered ? protectedPath && now - block.Started <= TimeSpan.FromMinutes(5) : blocked)
            && now >= block.Started && desktops.Length != 0 &&
            block.DesktopPaths.SequenceEqual(desktops, StringComparer.OrdinalIgnoreCase);
        string failure;
        if (usable && block != null)
        {
            string time = block.Started.LocalDateTime.ToString("HH:mm:ss");
            string caption = block.Recovered
                ? L10n.T($"{time} 自动阻断，现已恢复。", $"Auto-blocked at {time}, now restored. ",
                    $"В {time} включена блокировка, сейчас туннель восстановлен. ")
                : L10n.T($"{time} 已自动阻断。", $"Auto-blocked at {time}. ", $"Блокировка с {time}. ");
            if (block.UpstreamUnverified)
                caption = L10n.T("上游无法核验，", "Upstream verification failed. ",
                    "Не удалось проверить вышестоящий узел. ") + caption;
            failure = caption + (!block.Subscribed
                ? L10n.T("拦截日志不可用，未验证。", "Drop events unavailable. Unverified.", "Журнал блокировок недоступен. Нет подтверждения.")
                : block.DeniedAt != null
                    ? L10n.T("WFP 已拒绝 Claude Desktop 的公网连接尝试，仅证实该次拦截。",
                        "WFP denied a Claude Desktop public connection attempt. Only that attempt is confirmed.",
                        "WFP отклонила попытку внешнего подключения Claude Desktop. Подтверждён только этот отказ.")
                    : L10n.T("未观测到新的公网拦截，断网效果待验证。",
                        "No new public connection denial observed. Isolation remains unverified.",
                        "Новых отказов во внешнем подключении нет. Изоляция не подтверждена."));
        }
        else if (state.State == GuardState.Manual)
            failure = L10n.T("当前为手动阻断，未验证通道故障。", "Manual block. Tunnel failure was not tested.",
                "Доступ заблокирован вручную. Сбой туннеля не проверен.");
        else
            failure = L10n.T("尚无通道故障后的阻断证据。发生故障后请重测。",
                "No evidence of blocking after a tunnel failure yet. Retry after a failure.",
                "Нет данных о блокировке после сбоя туннеля. Повторите проверку после сбоя.");

        if (state.RulesOk && !state.EventsSubscribed)
        {
            string code = state.EventSubscriptionError == 0 ? "" : $" (0x{state.EventSubscriptionError:X8})";
            failure += L10n.T(
                $" 当前无法读取 WFP 拦截事件{code}，不能据此判断有无拦截。",
                $" WFP drop events unavailable{code}. The absence of records is inconclusive.",
                $" События блокировок WFP недоступны{code}. Отсутствие записей не подтверждает отсутствие блокировок.");
        }
        string level = offTunnel && (protectedPath || blocked || state.State == GuardState.Manual) ? "异常"
            : offTunnel || residual || needsRelaunch ? "提醒" : uncertain ? "未知" : "信息";
        string ingress = IngressNote(state, Environment.TickCount64);
        return new("31", level,
            L10n.T("① 无应用级代理通信 · ", "① Without an app proxy · ", "① Без прокси приложения · ") + config +
            "\nClaude Desktop · " + connections + "\n" +
            L10n.T("② 通道失效阻断 · ", "② Blocking on tunnel failure · ", "② Блокировка при сбое · ") + failure + ingress,
            L10n.T("本机只读 · 启动参数、策略、TCP 与 WFP", "Read-only · launch flags, policy, TCP and WFP",
                "Только чтение · параметры, политика, TCP и WFP"));
    }

    internal static string IngressNote(Dashboard state, long tick)
    {
        if (!ConnectionEvidence.Ready(state) || state.DesktopIngressPort == 0 ||
            state.DesktopIngressActivity is not { } activity || string.IsNullOrEmpty(state.ChannelId) ||
            activity.Channel != state.ChannelId || activity.Port != state.DesktopIngressPort ||
            tick - activity.Tick is < 0 or >= 4000) return "";
        var text = L10n.T(
            $"③ 当前专用入口累计 · DoH 成功 {activity.Resolutions} 次，失败 {activity.Failed} 次。已转发 {activity.Forwarded} 条连接，其中 {activity.Responses} 条收到上游数据。不能据此判断会话是否成功。",
            $"③ Current endpoint totals · DoH successes {activity.Resolutions}, failures {activity.Failed}. Forwarded {activity.Forwarded} connections, {activity.Responses} received upstream data. Chat success is unverified.",
            $"③ За время работы входа · DoH успешно {activity.Resolutions}, ошибок {activity.Failed}. Передано соединений {activity.Forwarded}, с ответом {activity.Responses}. Успех чата не подтверждён.");
        return "\n" + text;
    }
}
