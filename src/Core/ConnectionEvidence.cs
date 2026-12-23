namespace RouteProtect.Core;

// A verified route is useful even before an app starts. Only a separate TCP sample
// can establish that the app has connected to the dedicated port.
public static class ConnectionEvidence
{
    public static bool Ready(Dashboard state) => state.State == GuardState.Protected &&
        state.Issue == GuardIssue.None && state.RulesOk && state.TunnelOk && state.ProcessOk;

    public static bool Observed(Dashboard state) => Ready(state) && state.ProtectedConnectionObserved == true &&
        (state.ClaudeRunning ? state.DesktopConnectionObserved == true : state.ClaudeCodeRunning);

    // The visible list is sampled independently of the service loop. A newer
    // snapshot takes precedence, including a failed read or a changed tunnel.
    public static (string Title, string Detail) Banner(Dashboard state, LiveStatusSnapshot? live) =>
        Banner(state, live, out _);

    public static (string Title, string Detail) Banner(Dashboard state, LiveStatusSnapshot? live, out bool desktopIdle)
    {
        desktopIdle = false;
        if (!Ready(state))
            return (L10n.T("保护待确认", "Protection unverified", "Защита не подтверждена"), Description(state));
        if (live is not null)
        {
            if (live.Available && live.Rows.Any(row => row.Unsafe))
                return (L10n.T("检测到异常连接", "Unexpected connection", "Неожиданное соединение"), live.Summary);
            bool sameTunnel = live.Available && live.WorkerPid > 0 && live.WorkerPid == state.TunnelPid &&
                live.LocalPort == state.TunnelPort && live.LocalPort > 0;
            state = state with
            {
                ProtectedConnectionObserved = sameTunnel ? live.ProtectedConnectionObserved : null,
                DesktopConnectionObserved = sameTunnel ? live.DesktopConnectionObserved : null
            };
        }
        // Offer a local path check only for a valid Desktop sample. No TCP
        // connection can also mean the app is idle, so keep the status neutral.
        desktopIdle = state.ClaudeRunning && state.DesktopConnectionObserved == false &&
            state.ProtectedConnectionObserved.HasValue;
        string title = Observed(state)
            ? L10n.T("已观测到受保护连接", "Protected connection observed", "Защищённое соединение")
            : L10n.T("保护已就绪", "Protection ready", "Защита готова");
        return (title, Description(state));
    }

    public static string Description(Dashboard state)
    {
        if (!Ready(state))
            return L10n.T("保护尚未就绪，无法确认受保护连接。",
                "Protection is not ready. A protected connection cannot be confirmed.",
                "Защита не готова. Защищённое соединение не подтверждено.");
        if (state.ProtectedConnectionObserved is null || (state.ClaudeRunning && state.DesktopConnectionObserved is null))
            return L10n.T("暂时无法核实应用的 TCP 连接，请刷新进程连接。",
                "App TCP data is unavailable. Refresh the connection list.",
                "Нет данных о TCP-соединениях приложения. Обновите список соединений.");
        if (!state.ClaudeRunning && !state.ClaudeCodeRunning)
            return L10n.T("Claude 和 Claude Code 未运行。启动后自动检查连接。",
                "Claude and Claude Code are not running. Connections are checked on launch.",
                "Claude и Claude Code не запущены. Соединения проверяются при запуске.");
        if (state.ClaudeRunning && state.DesktopConnectionObserved == false)
            return state.ProtectedConnectionObserved.Value
                ? L10n.T("暂未观测到 Claude Desktop 的专用连接。当前只有其他应用连接了专用端口。",
                    "No Claude Desktop connection observed. Only other apps are connected to the dedicated port.",
                    "Подключений Claude Desktop пока нет. К выделенному порту подключены только другие приложения.")
                : L10n.T("Claude Desktop 正在运行，暂未观测到专用连接。可查看「网络路径独立性检查」。",
                    "Claude Desktop is running. No dedicated connection observed yet. See Network path independence.",
                    "Claude Desktop запущен. Выделенное подключение пока не обнаружено. См. «Независимость сетевого маршрута».");
        if (!state.ProtectedConnectionObserved.Value)
            return L10n.T("应用正在运行，暂未观测到连至专用端口的 TCP 连接。",
                "The app is running. No TCP connection to the dedicated port was observed.",
                "Приложение запущено. TCP-соединений с выделенным портом пока нет.");
        return L10n.T("已观测到应用与专用端口之间的 TCP 连接。",
            "An app TCP connection to the dedicated port was observed.",
            "Обнаружено TCP-соединение приложения с выделенным портом.");
    }
}
