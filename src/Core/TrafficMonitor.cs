using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

internal sealed record TrafficSample(bool Available, bool Unsafe, string Summary, string IPv6)
{
    // A probe from RouteProtect or a connection owned by the worker does not prove
    // that Claude itself has opened a stream.
    public bool Observed { get; init; }
    public bool IPv6Observed { get; init; }
    public bool IPv6Unsafe { get; init; }
    // Desktop-only ESTABLISHED sockets. Observed also covers other protected roles.
    public int DesktopTunnelTcp { get; init; }
    public int DesktopOtherLoopbackTcp { get; init; }
    public int DesktopExternalTcp { get; init; }
}

internal static class TrafficMonitor
{
    internal enum Role { Other, Claude, ClaudeCode, Helper, Worker, OldWorker, Ingress }
    internal readonly record struct Connection(Role Owner, int State, IPAddress Local, int LocalPort,
        IPAddress Remote, int RemotePort);

    // Capture is on the lease renewal path. No event-log, DNS, disk enumeration,
    // credential, HTTP or process-command-line queries are made on this path.
    internal static TrafficSample Capture(string claudePath, int workerPid, int port, IPAddress? upstream, int upstreamPort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, bool allowEmptyClaudePath = false,
        IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0)
    {
        bool active = IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        var connections = ReadConnections(claudePath, workerPid, active, allowedClaudeCode, blockedClaudeCode,
            allowEmptyClaudePath, desktopPaths, desktopIngressPort != 0);
        return connections is null ? Missing()
            : Evaluate(connections, workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp, desktopIngressPort);
    }

    internal static LiveStatusSnapshot Snapshot(string claudePath, int workerPid, int port, IPAddress? upstream, int upstreamPort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, bool allowEmptyClaudePath = false,
        IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0)
    {
        string endpoint = FormatEndpoint(upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel);
        bool active = IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        var connections = ReadConnections(claudePath, workerPid, active, allowedClaudeCode, blockedClaudeCode,
            allowEmptyClaudePath, desktopPaths, desktopIngressPort != 0);
        if (connections is null)
            return new(false,
                L10n.T("无法核验程序路径或读取双栈连接表。", "Unable to verify executable path or read dual-stack TCP tables.", "Не удалось проверить путь к процессу или прочитать таблицы TCP IPv4/IPv6."),
                L10n.T("IPv6 连接表未核实。", "IPv6 connection table unverified.", "Таблица соединений IPv6 не проверена."),
                workerPid, port, endpoint, []);
        return EvaluateSnapshot(connections, workerPid, port, upstream, upstreamPort,
            upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp, desktopIngressPort);
    }

    private static bool ExpectedAppPort(Connection row, int httpPort, int desktopIngressPort) => row.Owner switch
    {
        Role.Claude => row.RemotePort == (desktopIngressPort == 0 ? httpPort : desktopIngressPort),
        Role.ClaudeCode => row.RemotePort == httpPort,
        _ => false
    };

    private static bool ValidIngress(int port, int desktopIngressPort, string upstreamMode) =>
        desktopIngressPort == 0 || (upstreamMode == "direct" && desktopIngressPort == GuardProtocol.IngressPort(port));

    private static bool IsActive(int workerPid, int port, IPAddress? upstream, int upstreamPort,
        string upstreamMode, IReadOnlyCollection<IPAddress>? workerLocalIps) => upstreamMode switch
    {
        "direct" => workerPid > 0 && port is > 0 and <= 65535 && upstream is not null && upstreamPort is > 0 and <= 65535,
        "loopback" => workerPid > 0 && port is > 0 and <= 65535 && upstreamPort is > 0 and <= 65535 && upstreamPort != port,
        "interface" => workerPid > 0 && port is > 0 and <= 65535 && workerLocalIps is { Count: > 0 },
        _ => false
    };

    private static string FormatEndpoint(IPAddress? upstream, int upstreamPort, string upstreamMode,
        IReadOnlyCollection<IPAddress>? workerLocalIps, string adapterLabel) => upstreamMode switch
    {
        "loopback" => upstreamPort > 0 ? $"127.0.0.1:{upstreamPort} ({L10n.T("本地代理", "Local Proxy", "Лок. прокси")})" : "",
        "interface" => !string.IsNullOrWhiteSpace(adapterLabel)
            ? $"{L10n.T("VPN 网卡", "VPN Adapter", "VPN-адаптер")} · {adapterLabel}"
            : (workerLocalIps?.FirstOrDefault()?.ToString() ?? ""),
        _ => upstream is not null && upstreamPort > 0 ? new IPEndPoint(upstream, upstreamPort).ToString() : ""
    };

    private static bool MatchesLocalIp(IPAddress local, IReadOnlyCollection<IPAddress>? allowed)
    {
        if (allowed is null || allowed.Count == 0 || local.IsIPv4MappedToIPv6 || local.IsIPv6LinkLocal)
            return false;
        foreach (var ip in allowed)
        {
            if (ip.Equals(local)) return true;
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && local.AddressFamily == AddressFamily.InterNetworkV6 &&
                ip.GetAddressBytes().AsSpan().SequenceEqual(local.GetAddressBytes()))
                return true;
        }
        return false;
    }

    private static bool IsWorkerOutboundAllowed(Connection row, IPAddress? upstream, int upstreamPort,
        string upstreamMode, IReadOnlyCollection<IPAddress>? workerLocalIps, bool loop, out string verdict)
    {
        switch (upstreamMode)
        {
            case "direct":
                if (upstream is not null && row.Remote.Equals(upstream) && row.RemotePort == upstreamPort)
                {
                    verdict = L10n.T("上游节点", "Upstream Node", "Узел прокси");
                    return true;
                }
                break;
            case "loopback":
                if (loop && row.RemotePort == upstreamPort)
                {
                    verdict = L10n.T("上级代理", "Local Proxy", "Лок. прокси");
                    return true;
                }
                break;
            case "interface":
                if (!IPAddress.IsLoopback(row.Remote) && !row.Remote.IsIPv4MappedToIPv6 &&
                    MatchesLocalIp(row.Local, workerLocalIps))
                {
                    verdict = L10n.T("VPN 网卡", "VPN Adapter", "VPN-адаптер");
                    return true;
                }
                break;
        }
        verdict = "";
        return false;
    }

    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidParameter = 87;

    // Image paths of PIDs that currently own active TCP sockets. A PID that has no active
    // socket in the latest pass is evicted at commit, so a recycled PID is always re-resolved.
    internal sealed class ActiveSocketPathCache
    {
        private readonly object sync = new();
        private Dictionary<int, string> current = new();

        internal int Count { get { lock (sync) return current.Count; } }

        internal Pass BeginPass()
        {
            Dictionary<int, string> previous;
            lock (sync) previous = current;
            return new Pass(this, previous);
        }

        internal sealed class Pass
        {
            private readonly ActiveSocketPathCache owner;
            private readonly Dictionary<int, string> previous;
            private readonly Dictionary<int, string> next = new();

            internal Pass(ActiveSocketPathCache owner, Dictionary<int, string> previous)
            {
                this.owner = owner;
                this.previous = previous;
            }

            // alwaysLive PIDs (the dedicated worker) are re-resolved on every pass and never cached.
            internal string? Resolve(int pid, bool alwaysLive, Func<int, string?> resolver)
            {
                if (!alwaysLive && previous.TryGetValue(pid, out var cached))
                {
                    next[pid] = cached;
                    return cached;
                }
                string? path = resolver(pid);
                if (path is not null && !alwaysLive) next[pid] = path;
                return path;
            }

            internal void Commit()
            {
                lock (owner.sync) owner.current = next;
            }
        }
    }

    private static readonly ActiveSocketPathCache SocketPaths = new();

    internal static Role IdentifyOwner(Scope scope, int pid, int workerPid, bool active, string? image, bool accessDenied = false)
    {
        var role = scope.Classify(image, pid);
        if (workerPid > 4 && pid == workerPid)
        {
            if (active)
            {
                if (image is null || role != Role.Worker)
                    role = Role.OldWorker;
            }
            else if (image is null && !accessDenied)
            {
                role = Role.OldWorker;
            }
        }
        return role;
    }

    private static List<Connection>? ReadConnections(string claudePath, int workerPid, bool active,
        IEnumerable<string>? allowedClaudeCode, IEnumerable<string>? blockedClaudeCode, bool allowEmptyClaudePath,
        IEnumerable<string>? desktopPaths, bool requireApprovedDesktop)
    {
        try
        {
            if (string.IsNullOrEmpty(claudePath) ? !allowEmptyClaudePath : !Path.IsPathFullyQualified(claudePath))
                return null;
            if (requireApprovedDesktop)
            {
                var approved = desktopPaths as string[] ?? desktopPaths?.Take(3).ToArray() ?? [];
                if (!ValidDesktopScope(approved) || !approved.Contains(claudePath, StringComparer.OrdinalIgnoreCase))
                    return null;
                desktopPaths = approved;
            }
            var scope = new Scope(claudePath, workerPid, allowedClaudeCode, blockedClaudeCode, desktopPaths);
            var pass = SocketPaths.BeginPass();
            var connections = new List<Connection>();
            var owners = new Dictionary<int, Role>();
            // Live (non-absent) socket owners whose image path could not be resolved.
            var unresolved = new HashSet<int>();

            Role Identify(int pid)
            {
                if (owners.TryGetValue(pid, out var role)) return role;
                bool isWorker = workerPid > 4 && pid == workerPid;
                int win32Error = 0;
                string? image = pass.Resolve(pid, isWorker, p =>
                {
                    if (isWorker)
                    {
                        // Always live: a recycled worker PID resolves to its real (possibly PPL) image and is rejected.
                        return ImageWithError(p, out win32Error);
                    }
                    if (NativeProcessInfo.TryGetImagePathHandleless(p, out var path, out int status))
                        return path;
                    // Zero OpenProcess for unrelated processes: failures stay unresolved (fail-closed below).
                    if (!NativeProcessInfo.IsProcessAbsentStatus(status)) unresolved.Add(p);
                    return null;
                });
                return owners[pid] = IdentifyOwner(scope, pid, workerPid, active, image, win32Error == ErrorAccessDenied);
            }
            ReadTable(false, Identify, connections);
            ReadTable(true, Identify, connections);

            // A restricted process can have a socket but no readable image path.
            // Refuse to declare a clean snapshot if one of these PIDs belongs to Claude.
            if (unresolved.Count > 0)
            {
                var snap = ProcessTableCache.GetSnapshot(forceIfOlderThanMinGap: true);
                if (!snap.Available) return null;
                foreach (int pid in unresolved)
                {
                    if (!snap.NameByPid.ContainsKey(pid))
                    {
                        snap = ProcessTableCache.GetFreshSnapshot();
                        if (!snap.Available) return null;
                    }
                    if (snap.NameByPid.TryGetValue(pid, out var exe) &&
                        exe.Equals("Claude.exe", StringComparison.OrdinalIgnoreCase))
                        return null;
                }
            }
            pass.Commit();
            return connections;
        }
        catch { return null; }
    }

    private static TrafficSample Missing() => new(false, false,
        L10n.T("无法核验程序路径或读取双栈连接表。", "Unable to verify executable path or read dual-stack TCP tables.", "Не удалось проверить путь к процессу или прочитать таблицы TCP IPv4/IPv6."),
        L10n.T("IPv6 连接表未核实。", "IPv6 connection table unverified.", "Таблица соединений IPv6 не проверена."));

    internal static TrafficSample Evaluate(IEnumerable<Connection> rows, int workerPid,
        int port, IPAddress? upstream, int upstreamPort,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, int desktopIngressPort = 0)
    {
        if (!ValidIngress(port, desktopIngressPort, upstreamMode))
            return new(false, true, L10n.T("Desktop 入口与当前通道不匹配，无法核实连接。",
                "Desktop ingress does not match the current channel. Connections are unverified.",
                "Вход Desktop не соответствует текущему каналу. Соединения не проверены."), "");
        bool active = IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        int claude = 0, claudeCode = 0, worker = 0, helper = 0, otherWorker = 0, otherApp = 0;
        int desktopOtherLoopback = 0, desktopExternal = 0;
        int open = 0, pending = 0, v6 = 0, v6Outside = 0;
        string? example = null;
        (bool External, bool Unexpected, bool Established) examplePriority = default;
        bool previousPortOnly = !active && port is > 0 and <= 65535;
        foreach (var row in rows)
        {
            // SYN_SENT through LAST_ACK. TIME_WAIT has no usable stream.
            if (row.Owner == Role.Other || row.State is < 3 or > 10) continue;
            bool ipv6 = row.Remote.AddressFamily == AddressFamily.InterNetworkV6;
            if (ipv6) v6++;
            bool loop = row.Local.Equals(IPAddress.Loopback) && row.Remote.Equals(IPAddress.Loopback);
            bool expectedLoopback = loop && ExpectedAppPort(row, port, desktopIngressPort);
            if (active && expectedLoopback)
            {
                if (row.State == 5)
                {
                    if (row.Owner == Role.Claude) claude++;
                    else claudeCode++;
                }
                continue;
            }
            if (active && row.Owner == Role.Worker)
            {
                if (loop && row.LocalPort == port) continue; // Inbound half of the worker's loopback proxy.
                if (IsWorkerOutboundAllowed(row, upstream, upstreamPort, upstreamMode, workerLocalIps, loop, out _))
                {
                    if (row.State == 5) worker++;
                    continue;
                }
            }

            if (row.Owner == Role.Helper) helper++;
            else if (row.Owner is Role.Claude or Role.ClaudeCode) otherApp++;
            else otherWorker++;
            bool external = !IPAddress.IsLoopback(row.Remote);
            if (row.Owner == Role.Claude && row.State == 5)
            {
                if (external) desktopExternal++;
                else desktopOtherLoopback++;
            }
            // Rank examples only. Every outstanding socket still counts against recovery.
            previousPortOnly &= expectedLoopback;
            var priority = (External: external, Unexpected: !expectedLoopback, Established: row.State == 5);
            if (example == null || priority.CompareTo(examplePriority) > 0)
            {
                examplePriority = priority;
                string subject = row.Owner switch
                {
                    Role.Claude => "Claude",
                    Role.ClaudeCode => "Claude Code",
                    Role.Helper => L10n.T("辅助程序", "Helper", "Вспом. процесс"),
                    _ => L10n.T("专用代理", "Dedicated Proxy", "Выделенный прокси")
                };
                string destination = !priority.External
                    ? L10n.T("本机回环", "loopback", "loopback")
                    : ipv6
                        ? L10n.T("外部 IPv6", "external IPv6", "внешний IPv6")
                        : L10n.T("外部 IPv4", "external IPv4", "внешний IPv4");
                var ep = new IPEndPoint(row.Remote, row.RemotePort);
                example = L10n.T(
                    $"{subject} 至{destination} {ep}。",
                    $"{subject} -> {destination} {ep}. ",
                    $"{subject} -> {destination} {ep}. ");
            }
            if (row.State == 5) open++;
            else pending++;
            if (ipv6) v6Outside++;
        }

        bool outside = open + pending > 0;
        string workerSummary = worker <= 0 ? "" : upstreamMode switch
        {
            "loopback" => L10n.T($"专用代理至上级代理 {worker} 条。", $" Dedicated proxy -> local proxy: {worker}.", $" Выделенный прокси -> лок. прокси: {worker}."),
            "interface" => L10n.T($"专用代理经 VPN 网卡 {worker} 条。", $" Dedicated proxy via VPN adapter: {worker}.", $" Выделенный прокси через VPN-адаптер: {worker}."),
            _ => L10n.T($"专用代理至节点 {worker} 条。", $" Dedicated proxy -> node: {worker}.", $" Выделенный прокси -> узел: {worker}.")
        };
        string summary = outside
            ? L10n.T(
                $"{(active ? "通道外" : "残留")} TCP 已建立 {open}，握手或关闭中 {pending}。{example}" +
                    (open + pending > 1 ? $"Claude {otherApp}，辅助程序 {helper}，专用代理 {otherWorker}。" : ""),
                $"{(active ? "Off-tunnel" : "Stale")} TCP: {open} established, {pending} handshaking/closing. {example}" +
                    (open + pending > 1 ? $"Claude: {otherApp}, Helper: {helper}, Worker: {otherWorker}." : ""),
                $"{(active ? "Внетуннельные" : "Остаточные")} TCP: установлено {open}, в процессе {pending}. {example}" +
                    (open + pending > 1 ? $"Claude: {otherApp}, вспомог.: {helper}, воркер: {otherWorker}." : ""))
            : (claude > 0 || claudeCode > 0
                ? (claude > 0 ? L10n.T($"Claude 至专用端口 {claude} 条。", $"Claude -> dedicated port: {claude}.", $"Claude -> выделенный порт: {claude}.") : "") +
                  (claudeCode > 0 ? L10n.T($"Claude Code 至专用端口 {claudeCode} 条。", $" Claude Code -> dedicated port: {claudeCode}.", $" Claude Code -> выделенный порт: {claudeCode}.") : "")
                : L10n.T("未观测到 Claude 已建立的 TCP 连接。", "No established Claude TCP connections observed.", "Установленных TCP-соединений Claude не наблюдается.")) + workerSummary;
        if (outside && previousPortOnly)
            summary = L10n.T("旧专用端口存在本机连接。",
                "Local connections remain on the previous dedicated port. ",
                "На прежнем выделенном порту остались локальные соединения. ") + summary;
        summary = summary.Trim();
        string ipv6Detail = v6Outside > 0
            ? L10n.T($"检测到 {v6Outside} 条通道外或残留 IPv6 连接。", $"Detected {v6Outside} off-tunnel or stale IPv6 connection(s).", $"Обнаружено внетуннельных/остаточных IPv6-соединений: {v6Outside}.")
            : v6 == 0
                ? L10n.T("未观测到受保护进程的 IPv6 连接。", "No IPv6 connections observed for protected processes.", "IPv6-соединений защищаемых процессов не наблюдается.")
                : upstreamMode == "interface"
                    ? L10n.T($"观测到 {v6} 条专用代理经 VPN 网卡的 IPv6 连接。", $"Observed {v6} dedicated proxy IPv6 connection(s) via VPN adapter.", $"Зафиксировано IPv6-соединений воркера через VPN-адаптер: {v6}.")
                    : L10n.T($"观测到 {v6} 条专用代理至指定节点的 IPv6 连接。", $"Observed {v6} dedicated proxy IPv6 connection(s) to target node.", $"Зафиксировано IPv6-соединений воркера к узлу: {v6}.");
        return new(true, outside, summary, ipv6Detail)
        {
            Observed = claude > 0 || claudeCode > 0 || otherApp > 0 || helper > 0,
            DesktopTunnelTcp = claude,
            DesktopOtherLoopbackTcp = desktopOtherLoopback,
            DesktopExternalTcp = desktopExternal,
            IPv6Observed = v6 > 0,
            IPv6Unsafe = v6Outside > 0
        };
    }

    internal static LiveStatusSnapshot EvaluateSnapshot(IEnumerable<Connection> rows, int workerPid,
        int port, IPAddress? upstream, int upstreamPort,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, int desktopIngressPort = 0)
    {
        var list = rows as IReadOnlyCollection<Connection> ?? rows.ToArray();
        var sample = Evaluate(list, workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp, desktopIngressPort);
        bool active = sample.Available && IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        string endpoint = FormatEndpoint(upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel);
        var items = new List<ConnectionRow>();
        foreach (var row in list)
        {
            if (row.Owner == Role.Other || row.State is < 3 or > 10) continue;
            bool loop = row.Local.Equals(IPAddress.Loopback) && row.Remote.Equals(IPAddress.Loopback);
            bool isUnsafe;
            string verdict;
            if (active && loop && ExpectedAppPort(row, port, desktopIngressPort))
            {
                isUnsafe = false;
                verdict = L10n.T("受控回环", "Protected Loopback", "Защищ. loopback");
            }
            else if (active && row.Owner == Role.Worker && loop && row.LocalPort == port)
            {
                isUnsafe = false;
                verdict = L10n.T("回环监听", "Loopback Listener", "Прослушивание");
            }
            else if (active && row.Owner == Role.Worker &&
                IsWorkerOutboundAllowed(row, upstream, upstreamPort, upstreamMode, workerLocalIps, loop, out var outVerdict))
            {
                isUnsafe = false;
                verdict = outVerdict;
            }
            else
            {
                isUnsafe = true;
                verdict = active ? L10n.T("通道外", "Off-Tunnel", "Вне туннеля") : L10n.T("残留连接", "Stale", "Остаточное");
            }

            string subject = row.Owner switch
            {
                Role.Claude => "Claude Desktop",
                Role.ClaudeCode => "Claude Code",
                Role.Helper => L10n.T("辅助程序", "Helper", "Вспом. процесс"),
                Role.Worker => L10n.T("专用代理", "Dedicated Proxy", "Выделенный прокси"),
                _ => L10n.T("旧专用代理", "Old Worker", "Старый воркер")
            };
            string family = row.Remote.AddressFamily == AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4";
            string tcpState = row.State switch
            {
                3 => "SYN_SENT",
                4 => "SYN_RCVD",
                5 => "ESTABLISHED",
                6 => "FIN_WAIT1",
                7 => "FIN_WAIT2",
                8 => "CLOSE_WAIT",
                9 => "CLOSING",
                10 => "LAST_ACK",
                _ => row.State.ToString()
            };
            items.Add(new ConnectionRow(
                subject,
                family,
                new IPEndPoint(row.Local, row.LocalPort).ToString(),
                new IPEndPoint(row.Remote, row.RemotePort).ToString(),
                tcpState,
                verdict,
                isUnsafe));
        }

        var ordered = items
            .OrderByDescending(r => r.Unsafe)
            .ThenByDescending(r => r.TcpState == "ESTABLISHED")
            .ThenBy(r => r.Subject, StringComparer.Ordinal)
            .ThenBy(r => r.Remote, StringComparer.Ordinal)
            .ToArray();
        return new LiveStatusSnapshot(sample.Available, sample.Summary, sample.IPv6, workerPid, port, endpoint, ordered)
        {
            ProtectedConnectionObserved = active && !sample.Unsafe ? sample.Observed : null,
            DesktopConnectionObserved = active && !sample.Unsafe ? sample.DesktopTunnelTcp > 0 : null
        };
    }

    internal static IReadOnlyList<Finding> Inspect(string claudePath, int workerPid, int port,
        IPAddress? upstream, int upstreamPort, bool? nodeRequiresDns,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, bool allowEmptyClaudePath = false,
        IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0)
    {
        var now = Capture(claudePath, workerPid, port, upstream, upstreamPort, allowedClaudeCode, blockedClaudeCode,
            upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp, allowEmptyClaudePath, desktopPaths, desktopIngressPort);
        return TrafficAudit.Read(claudePath, workerPid, nodeRequiresDns, now, allowedClaudeCode, blockedClaudeCode,
            upstreamMode, allowWorkerUdp, allowEmptyClaudePath, desktopPaths);
    }

    internal sealed class Scope(string claudePath, int workerPid,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        IEnumerable<string>? desktopPaths = null)
    {
        private readonly string claude = claudePath ?? "";
        private readonly string? otherDesktop = OtherDesktop(claudePath, desktopPaths);
        private readonly string app = string.IsNullOrEmpty(claudePath) ? "" : Path.GetDirectoryName(claudePath) ?? "";
        private readonly string worker = GuardProtocol.Worker;
        private readonly HashSet<string>? allowedCode = ToSet(allowedClaudeCode);
        private readonly HashSet<string>? blockedCode = ToSet(blockedClaudeCode);

        private static HashSet<string>? ToSet(IEnumerable<string>? paths)
        {
            if (paths is null) return null;
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in paths)
                if (!string.IsNullOrWhiteSpace(p)) set.Add(p);
            return set.Count > 0 ? set : null;
        }

        // Only the service-confirmed main executable of the other package family can
        // share the dedicated port. A stale version of the primary must remain blocked.
        private static string? OtherDesktop(string? primary, IEnumerable<string>? paths)
        {
            if (paths is null || GuardProtocol.DesktopFamilyForPath(primary) is not { } family) return null;
            return GuardProtocol.LatestDesktopPaths(paths)
                .FirstOrDefault(p => GuardProtocol.DesktopFamilyForPath(p) != family);
        }

        internal Role Classify(string? path, int pid)
        {
            if (string.IsNullOrEmpty(path)) return Role.Other;
            const StringComparison ignoreCase = StringComparison.OrdinalIgnoreCase;
            if (path.Equals(worker, ignoreCase)) return workerPid > 0 && pid == workerPid ? Role.Worker : Role.OldWorker;
            if (path.Equals(claude, ignoreCase) || path.Equals(otherDesktop, ignoreCase)) return Role.Claude;
            if (blockedCode?.Contains(path) == true) return Role.Helper;
            if (allowedCode?.Contains(path) == true) return Role.ClaudeCode;
            if (app.Length > 0 && path.StartsWith(app + @"\resources\", ignoreCase)) return Role.Helper;
            // Catch other executables in this MSIX package, a previous version still running after
            // an upgrade, or any MSIX Claude process when claudePath is empty (pre-protection mode).
            if (GuardProtocol.DesktopPackageRoot(path) is not null) return Role.Helper;
            return Role.Other;
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref int length);

    internal static string? Image(int pid, DateTimeOffset? eventTime = null) =>
        ImageWithError(pid, out _, eventTime);

    internal static string? ImageWithError(int pid, out int win32Error, DateTimeOffset? eventTime = null)
    {
        win32Error = 0;
        if (pid <= 4) return null;
        if (eventTime is null)
        {
            // Handleless first: NtQuerySystemInformation(SystemProcessIdInformation) opens no process handle.
            if (NativeProcessInfo.TryGetImagePathHandleless(pid, out var handleless, out int status))
                return handleless;
            if (NativeProcessInfo.IsProcessAbsentStatus(status))
            {
                win32Error = ErrorInvalidParameter;
                return null;
            }
        }
        using var handle = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle.IsInvalid)
        {
            win32Error = Marshal.GetLastWin32Error();
            return null;
        }
        var name = ArrayPool<char>.Shared.Rent(2048);
        try
        {
            int length = name.Length;
            if (!QueryFullProcessImageNameW(handle, 0, name, ref length)) return null;
            if (eventTime is not null)
            {
                // A historical PID alone must not identify a reused process.
                using var process = Process.GetProcessById(pid);
                if (process.StartTime.ToUniversalTime() > eventTime.Value.UtcDateTime) return null;
            }
            return new string(name, 0, length);
        }
        catch { return null; }
        finally { ArrayPool<char>.Shared.Return(name, clearArray: true); }
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[] table, ref int size, bool sorted, int family, int kind, int reserved);

    // Called with a connected socket still held by the relay. Never authorize by a
    // listening port, a process name, or the sampled PID/image cache alone.
    internal static bool VerifiedDesktopFlow(int clientPort, int ingressPort, string[] paths)
    {
        try
        {
            if (!ValidDesktopScope(paths)) return false;
            int Resolve(ReadOnlySpan<byte> table) => DesktopFlowPid(table, clientPort, ingressPort, Environment.ProcessId);
            var sampledAt = DateTimeOffset.UtcNow;
            int pid = VisitTable(false, Resolve);
            // Only open a handle after a handleless match on a service-approved Desktop image.
            if (pid <= 4 || !NativeProcessInfo.TryGetImagePathHandleless(pid, out var path) || path is null ||
                !paths.Contains(path, StringComparer.OrdinalIgnoreCase)) return false;
            // The historical image lookup rejects a new process reusing the sampled PID.
            // Re-pair both endpoints after lookup to reject a closed or replaced stream.
            return path.Equals(Image(pid, sampledAt), StringComparison.OrdinalIgnoreCase) && VisitTable(false, Resolve) == pid;
        }
        catch { return false; }
    }

    // Only a process launched from the installation's restricted test image
    // may send the live probe. Never add it to the set of approved Desktops.
    internal static bool VerifiedRouteTestFlow(int clientPort, int ingressPort, int expectedPid)
    {
        if (expectedPid <= 4 || expectedPid == Environment.ProcessId) return false;
        try
        {
            int Resolve(ReadOnlySpan<byte> table) => DesktopFlowPid(table, clientPort, ingressPort, Environment.ProcessId);
            var sampledAt = DateTimeOffset.UtcNow;
            return VisitTable(false, Resolve) == expectedPid &&
                string.Equals(Image(expectedPid, sampledAt), GuardProtocol.RouteTestWorker, StringComparison.OrdinalIgnoreCase) &&
                VisitTable(false, Resolve) == expectedPid;
        }
        catch { return false; }
    }

    // The service can authorize one classic installation or one current
    // executable per MSIX family. It never grants a classic/MSIX mix.
    internal static bool ValidDesktopScope(string[] paths) => paths switch
    {
        [string path] => ClaudePackage.IsDesktopImage(path) && Path.IsPathFullyQualified(path) &&
            path.Equals(Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase),
        [_, _] => GuardProtocol.LatestDesktopPaths(paths).Length == 2,
        _ => false
    };

    internal static int DesktopFlowPid(ReadOnlySpan<byte> table, int clientPort, int ingressPort, int relayPid)
    {
        if (table.Length < 4 || relayPid <= 4 || clientPort is < 1 or > 65535 ||
            ingressPort is < 1 or > 65535 || clientPort == ingressPort) return 0;
        const int stride = 24; // MIB_TCPROW_OWNER_PID, IPv4 only.
        int count = BinaryPrimitives.ReadInt32LittleEndian(table);
        if (count < 2 || count > (table.Length - 4) / stride) return 0;
        int clientPid = 0;
        bool paired = false;
        for (int i = 0; i < count; i++)
        {
            var row = table.Slice(4 + i * stride, stride);
            int local = BinaryPrimitives.ReadUInt16BigEndian(row[8..]);
            int remote = BinaryPrimitives.ReadUInt16BigEndian(row[16..]);
            bool client = local == clientPort && remote == ingressPort;
            if (!client && (local != ingressPort || remote != clientPort)) continue;
            if (BinaryPrimitives.ReadUInt32BigEndian(row[4..]) != 0x7f000001 ||
                BinaryPrimitives.ReadUInt32BigEndian(row[12..]) != 0x7f000001) continue;
            if (BinaryPrimitives.ReadInt32LittleEndian(row) != 5) return 0; // ESTABLISHED
            int owner = BinaryPrimitives.ReadInt32LittleEndian(row[20..]);
            if (client)
            {
                if (clientPid != 0 || owner <= 4 || owner == relayPid) return 0;
                clientPid = owner;
            }
            else
            {
                if (paired || owner != relayPid) return 0;
                paired = true;
            }
        }
        return paired ? clientPid : 0;
    }

    private delegate int TableVisitor(ReadOnlySpan<byte> table);

    internal static void ReadTable(bool ipv6, Func<int, Role> identify, List<Connection> rows) =>
        VisitTable(ipv6, table => { Decode(table, ipv6, identify, rows); return 0; });

    private static int VisitTable(bool ipv6, TableVisitor visit)
    {
        // TCP_TABLE_OWNER_PID_CONNECTIONS, bounded retries if the table grows.
        int size = 32768;
        for (int i = 0; i < 3 && size is >= 4 and <= 16777216; ++i)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                size = buffer.Length;
                uint error = GetExtendedTcpTable(buffer, ref size, false, ipv6 ? 23 : 2, 4, 0);
                if (error == 122) continue;
                if (error != 0) throw new IOException();
                return visit(buffer.AsSpan(0, size));
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
        }
        throw new IOException();
    }

    internal static void Decode(ReadOnlySpan<byte> table, bool ipv6, Func<int, Role> identify, List<Connection> rows)
    {
        // IP Helper MIB_TCP[6]ROW_OWNER_PID. DWORD fields are native endian
        // except for the first two bytes of each port, which use network order.
        int count = BinaryPrimitives.ReadInt32LittleEndian(table);
        int stride = ipv6 ? 56 : 24;
        if (count < 0 || count > (table.Length - 4) / stride) throw new InvalidDataException();
        for (int i = 0; i < count; ++i)
        {
            var row = table.Slice(4 + i * stride, stride);
            int state = BinaryPrimitives.ReadInt32LittleEndian(row[(ipv6 ? 48 : 0)..]);
            if (state is < 3 or > 10) continue;
            int pid = BinaryPrimitives.ReadInt32LittleEndian(row[^4..]);
            if (pid <= 4) continue;
            var owner = identify(pid);
            if (owner == Role.Other) continue;
            IPAddress local = ipv6 ? new(row[..16], BinaryPrimitives.ReadUInt32LittleEndian(row[16..])) : new(row[4..8]);
            IPAddress remote = ipv6 ? new(row[24..40], BinaryPrimitives.ReadUInt32LittleEndian(row[40..])) : new(row[12..16]);
            rows.Add(new(owner, state, local, BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 20 : 8)..]),
                remote, BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 44 : 16)..])));
        }
    }
}

