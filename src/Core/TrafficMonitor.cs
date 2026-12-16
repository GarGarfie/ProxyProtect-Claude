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
}

internal static class TrafficMonitor
{
    internal enum Role { Other, Claude, ClaudeCode, Helper, Worker, OldWorker }
    internal readonly record struct Connection(Role Owner, int State, IPAddress Local, int LocalPort,
        IPAddress Remote, int RemotePort);

    // Capture is on the lease renewal path. No event-log, DNS, disk enumeration,
    // credential, HTTP or process-command-line queries are made on this path.
    internal static TrafficSample Capture(string claudePath, int workerPid, int port, IPAddress? upstream, int upstreamPort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, bool allowEmptyClaudePath = false)
    {
        bool active = IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        var connections = ReadConnections(claudePath, workerPid, active, allowedClaudeCode, blockedClaudeCode, allowEmptyClaudePath);
        return connections is null ? Missing()
            : Evaluate(connections, workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp);
    }

    internal static LiveStatusSnapshot Snapshot(string claudePath, int workerPid, int port, IPAddress? upstream, int upstreamPort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, bool allowEmptyClaudePath = false)
    {
        string endpoint = FormatEndpoint(upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel);
        bool active = IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        var connections = ReadConnections(claudePath, workerPid, active, allowedClaudeCode, blockedClaudeCode, allowEmptyClaudePath);
        if (connections is null)
            return new(false,
                L10n.T("无法核验程序路径或读取双栈连接表。", "Unable to verify executable path or read dual-stack TCP tables.", "Не удалось проверить путь к процессу или прочитать таблицы TCP IPv4/IPv6."),
                L10n.T("IPv6 连接表未核实。", "IPv6 connection table unverified.", "Таблица соединений IPv6 не проверена."),
                workerPid, port, endpoint, []);
        return EvaluateSnapshot(connections, workerPid, port, upstream, upstreamPort,
            upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp);
    }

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
    private const uint Th32csSnapProcess = 0x00000002;
    private static readonly object PackageExeCacheSync = new();
    private static string? cachedPackageExeKey;
    private static long cachedPackageExeExpires;
    private static string[] cachedPackageExeNames = [];

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32W
    {
        public uint DwSize;
        public uint CntUsage;
        public uint Th32ProcessID;
        public IntPtr Th32DefaultHeapID;
        public uint Th32ModuleID;
        public uint CntThreads;
        public uint Th32ParentProcessID;
        public int PcPriClassBase;
        public uint DwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string SzExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref ProcessEntry32W lppe);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref ProcessEntry32W lppe);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    internal static Dictionary<int, string>? SnapshotProcessNames()
    {
        IntPtr snap = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return null;
        var map = new Dictionary<int, string>();
        try
        {
            var entry = new ProcessEntry32W { DwSize = (uint)Marshal.SizeOf<ProcessEntry32W>() };
            if (!Process32FirstW(snap, ref entry)) return null;
            do
            {
                int pid = unchecked((int)entry.Th32ProcessID);
                if (pid <= 4) continue;
                map[pid] = entry.SzExeFile ?? "";
            }
            while (Process32NextW(snap, ref entry));
            return map;
        }
        catch { return null; }
        finally { CloseHandle(snap); }
    }

    internal static HashSet<string> BuildCandidateExeNames(
        string claudePath,
        IEnumerable<string>? allowedClaudeCode = null,
        IEnumerable<string>? blockedClaudeCode = null,
        IEnumerable<string>? packageHelperNames = null)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Claude.exe",
            "sing-box.exe",
            "chrome-native-host.exe",
            "github-mcp-server.exe",
            "crashpad-handler.exe",
            "crashpad_handler.exe",
            "claude-make-data-folder.exe",
            "cowork-svc.exe",
            "Update.exe"
        };
        static void AddPathName(HashSet<string> set, string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            try
            {
                string file = Path.GetFileName(path.Trim());
                if (file.Length > 0) set.Add(file);
            }
            catch { }
        }
        AddPathName(names, claudePath);
        AddPathName(names, GuardProtocol.Worker);
        if (allowedClaudeCode is not null) foreach (var p in allowedClaudeCode) AddPathName(names, p);
        if (blockedClaudeCode is not null) foreach (var p in blockedClaudeCode) AddPathName(names, p);
        if (packageHelperNames is not null)
        {
            foreach (var h in packageHelperNames)
                if (!string.IsNullOrWhiteSpace(h)) names.Add(h.Trim());
        }
        return names;
    }

    internal static bool ShouldInspectPid(int pid, int workerPid,
        IReadOnlyDictionary<int, string>? pidNames, IReadOnlySet<string> candidateNames)
    {
        if (workerPid > 4 && pid == workerPid) return true;
        if (pidNames is null) return true;
        if (!pidNames.TryGetValue(pid, out var exeName)) return true;
        if (candidateNames.Contains(exeName)) return true;
        return exeName.StartsWith("claude-ssh-", StringComparison.OrdinalIgnoreCase) &&
               exeName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
    }

    private static string[] CachedPackageExeNames(string claudePath)
    {
        string key = claudePath ?? "";
        long now = Environment.TickCount64;
        lock (PackageExeCacheSync)
        {
            if (string.Equals(cachedPackageExeKey, key, StringComparison.OrdinalIgnoreCase) &&
                now < cachedPackageExeExpires)
                return cachedPackageExeNames;
        }

        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var opts = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        void ScanDir(string? dir)
        {
            if (string.IsNullOrWhiteSpace(dir)) return;
            try
            {
                if (!Directory.Exists(dir) || (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                    return;
                foreach (var file in Directory.EnumerateFiles(dir, "*.exe", opts))
                {
                    string name = Path.GetFileName(file);
                    if (name.Length > 0) found.Add(name);
                }
            }
            catch { }
        }

        if (!string.IsNullOrEmpty(key) && Path.IsPathFullyQualified(key))
        {
            try
            {
                string? appDir = Path.GetDirectoryName(key);
                if (!string.IsNullOrEmpty(appDir))
                {
                    var parent = Directory.GetParent(appDir);
                    string appDirName = Path.GetFileName(appDir);
                    bool isMsixRoot = appDirName.Equals("app", StringComparison.OrdinalIgnoreCase) &&
                        parent is not null &&
                        (parent.Name.EndsWith("__pzs8sxrjxfjjc", StringComparison.OrdinalIgnoreCase) ||
                         File.Exists(Path.Combine(parent.FullName, "AppxManifest.xml")));
                    bool isSquirrelRoot = appDirName.StartsWith("app-", StringComparison.OrdinalIgnoreCase) &&
                        parent is not null &&
                        (parent.Name.Equals("AnthropicClaude", StringComparison.OrdinalIgnoreCase) ||
                         File.Exists(Path.Combine(parent.FullName, "Update.exe")));
                    ScanDir(isMsixRoot || isSquirrelRoot ? parent!.FullName : appDir);
                }
            }
            catch { }
        }

        // Works non-elevated: individual WindowsApps\<PackageFullName> folders are readable even when WindowsApps itself is not listable.
        foreach (var msixDir in ClaudePackage.InstalledMsixDirectories())
            ScanDir(msixDir);

        // Elevated fallback for any side-by-side or residual Claude MSIX directories.
        try
        {
            string winApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
            if (Directory.Exists(winApps))
            {
                foreach (var folder in Directory.EnumerateDirectories(winApps, "Claude_*__pzs8sxrjxfjjc"))
                    ScanDir(folder);
            }
        }
        catch { }

        string[] result = [.. found];
        lock (PackageExeCacheSync)
        {
            cachedPackageExeKey = key;
            cachedPackageExeNames = result;
            cachedPackageExeExpires = Environment.TickCount64 + 15000;
        }
        return result;
    }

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
        IEnumerable<string>? allowedClaudeCode, IEnumerable<string>? blockedClaudeCode, bool allowEmptyClaudePath = false)
    {
        try
        {
            if (string.IsNullOrEmpty(claudePath) ? !allowEmptyClaudePath : !Path.IsPathFullyQualified(claudePath))
                return null;
            var scope = new Scope(claudePath, workerPid, allowedClaudeCode, blockedClaudeCode);
            var pidNames = SnapshotProcessNames();
            var candidateNames = BuildCandidateExeNames(claudePath, allowedClaudeCode, blockedClaudeCode,
                CachedPackageExeNames(claudePath));
            var connections = new List<Connection>();
            var owners = new Dictionary<int, Role>();
            Role Identify(int pid)
            {
                if (owners.TryGetValue(pid, out var role)) return role;
                if (!ShouldInspectPid(pid, workerPid, pidNames, candidateNames))
                    return owners[pid] = Role.Other;
                var image = ImageWithError(pid, out int win32Error);
                return owners[pid] = IdentifyOwner(scope, pid, workerPid, active, image, win32Error == ErrorAccessDenied);
            }
            ReadTable(false, Identify, connections);
            ReadTable(true, Identify, connections);
            // A restricted process can have a socket but no readable image path.
            // Refuse to declare a clean snapshot if one of these PIDs belongs to Claude.
            if (owners.Count > 0)
            {
                var processes = Process.GetProcessesByName("Claude");
                try
                {
                    if (processes.Any(p => owners.TryGetValue(p.Id, out var role) &&
                        role == Role.Other && Image(p.Id) == null)) return null;
                }
                finally { foreach (var process in processes) process.Dispose(); }
            }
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
        string adapterLabel = "", bool allowWorkerUdp = false)
    {
        bool active = IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        int claude = 0, claudeCode = 0, worker = 0, helper = 0, otherWorker = 0, otherApp = 0;
        int open = 0, pending = 0, v6 = 0, v6Outside = 0;
        string? example = null;
        foreach (var row in rows)
        {
            // SYN_SENT through LAST_ACK. TIME_WAIT has no usable stream.
            if (row.Owner == Role.Other || row.State is < 3 or > 10) continue;
            bool ipv6 = row.Remote.AddressFamily == AddressFamily.InterNetworkV6;
            if (ipv6) v6++;
            bool loop = row.Local.Equals(IPAddress.Loopback) && row.Remote.Equals(IPAddress.Loopback);
            if (active && row.Owner == Role.Claude && loop && row.RemotePort == port)
            {
                if (row.State == 5) claude++;
                continue;
            }
            if (active && row.Owner == Role.ClaudeCode && loop && row.RemotePort == port)
            {
                if (row.State == 5) claudeCode++;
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
            if (example == null || open == 0 && row.State == 5)
            {
                string subject = row.Owner switch
                {
                    Role.Claude => "Claude",
                    Role.ClaudeCode => "Claude Code",
                    Role.Helper => L10n.T("辅助程序", "Helper", "Вспом. процесс"),
                    _ => L10n.T("专用代理", "Dedicated Proxy", "Выделенный прокси")
                };
                string destination = IPAddress.IsLoopback(row.Remote)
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
            IPv6Observed = v6 > 0,
            IPv6Unsafe = v6Outside > 0
        };
    }

    internal static LiveStatusSnapshot EvaluateSnapshot(IEnumerable<Connection> rows, int workerPid,
        int port, IPAddress? upstream, int upstreamPort,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false)
    {
        var list = rows as IReadOnlyCollection<Connection> ?? rows.ToArray();
        var sample = Evaluate(list, workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp);
        bool active = IsActive(workerPid, port, upstream, upstreamPort, upstreamMode, workerLocalIps);
        string endpoint = FormatEndpoint(upstream, upstreamPort, upstreamMode, workerLocalIps, adapterLabel);
        var items = new List<ConnectionRow>();
        foreach (var row in list)
        {
            if (row.Owner == Role.Other || row.State is < 3 or > 10) continue;
            bool loop = row.Local.Equals(IPAddress.Loopback) && row.Remote.Equals(IPAddress.Loopback);
            bool isUnsafe;
            string verdict;
            if (active && row.Owner is Role.Claude or Role.ClaudeCode && loop && row.RemotePort == port)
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
        return new LiveStatusSnapshot(true, sample.Summary, sample.IPv6, workerPid, port, endpoint, ordered);
    }

    internal static IReadOnlyList<Finding> Inspect(string claudePath, int workerPid, int port,
        IPAddress? upstream, int upstreamPort, bool? nodeRequiresDns,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        string adapterLabel = "", bool allowWorkerUdp = false, bool allowEmptyClaudePath = false)
    {
        var now = Capture(claudePath, workerPid, port, upstream, upstreamPort, allowedClaudeCode, blockedClaudeCode,
            upstreamMode, workerLocalIps, adapterLabel, allowWorkerUdp, allowEmptyClaudePath);
        return TrafficAudit.Read(claudePath, workerPid, nodeRequiresDns, now, allowedClaudeCode, blockedClaudeCode,
            upstreamMode, allowWorkerUdp, allowEmptyClaudePath);
    }

    internal sealed class Scope(string claudePath, int workerPid,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null)
    {
        private static readonly string DefaultWindowsApps =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + @"\";
        private readonly string claude = claudePath ?? "";
        private readonly string app = string.IsNullOrEmpty(claudePath) ? "" : Path.GetDirectoryName(claudePath) ?? "";
        private readonly string worker = GuardProtocol.Worker;
        private readonly string? packages = Packages(claudePath);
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

        private static string? Packages(string? path)
        {
            if (string.IsNullOrEmpty(path)) return DefaultWindowsApps;
            var app = Path.GetDirectoryName(path);
            var root = Path.GetDirectoryName(app);
            if (root == null || !Path.GetFileName(root).EndsWith("__pzs8sxrjxfjjc", StringComparison.OrdinalIgnoreCase))
                return DefaultWindowsApps;
            return Path.GetDirectoryName(root) + @"\";
        }

        private static bool IsMsixClaudePackagePath(string path, string? packagesPrefix)
        {
            const StringComparison ignoreCase = StringComparison.OrdinalIgnoreCase;
            if (packagesPrefix is not null && path.StartsWith(packagesPrefix + "Claude_", ignoreCase))
            {
                int end = path.IndexOf('\\', packagesPrefix.Length);
                if (end > 0 && path[..end].EndsWith("__pzs8sxrjxfjjc", ignoreCase)) return true;
            }
            const string marker = @"\WindowsApps\Claude_";
            int idx = path.IndexOf(marker, ignoreCase);
            if (idx >= 0)
            {
                int pkgStart = idx + @"\WindowsApps\".Length;
                int end = path.IndexOf('\\', pkgStart);
                if (end > pkgStart && path[pkgStart..end].EndsWith("__pzs8sxrjxfjjc", ignoreCase))
                    return true;
            }
            return false;
        }

        internal Role Classify(string? path, int pid)
        {
            if (string.IsNullOrEmpty(path)) return Role.Other;
            const StringComparison ignoreCase = StringComparison.OrdinalIgnoreCase;
            if (path.Equals(worker, ignoreCase)) return workerPid > 0 && pid == workerPid ? Role.Worker : Role.OldWorker;
            if (claude.Length > 0 && path.Equals(claude, ignoreCase)) return Role.Claude;
            if (blockedCode?.Contains(path) == true) return Role.Helper;
            if (allowedCode?.Contains(path) == true) return Role.ClaudeCode;
            if (app.Length > 0 && path.StartsWith(app + @"\resources\", ignoreCase)) return Role.Helper;
            // Catch other executables in this MSIX package, a previous version still running after
            // an upgrade, or any MSIX Claude process when claudePath is empty (pre-protection mode).
            if (IsMsixClaudePackagePath(path, packages)) return Role.Helper;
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

    private static void ReadTable(bool ipv6, Func<int, Role> identify, List<Connection> rows)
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
                Decode(buffer.AsSpan(0, size), ipv6, identify, rows);
                return;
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

