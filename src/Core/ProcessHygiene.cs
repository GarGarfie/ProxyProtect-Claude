using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

public sealed record HygieneReport(bool AnyRunning, bool AllProtected, int RootCount, int OrphanCount, string Summary)
{
    internal string? PolicyRoot { get; init; }
    internal bool PolicyPending { get; init; }
}
public sealed record OrphanProcess(int Pid, string Name, string Path, DateTime StartTimeUtc);
public sealed record ChildConnectionAlert(int Pid, string ProcessName, int ParentPid, string ParentRole,
    string RemoteAddress, int RemotePort, bool HighRisk = false, string RiskReason = "");

internal enum DesktopProxyEvidence { NotRunning, Unknown, Flags, Policy, FlagsAndPolicy, NoVisibleConfig, HostMapping, HostMappingAndPolicy, EndpointMismatch }

public static class ProcessHygiene
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int ProcessBasicInformationClass = 0;
    private const int ProcessCommandLineInformationClass = 60;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const int StatusBufferTooSmall = unchecked((int)0xC0000023);
    private const int StatusBufferOverflow = unchecked((int)0x80000005);

    private static readonly HashSet<string> ExcludedFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cowork-svc.exe",
        "powershell.exe",
        "pwsh.exe",
        "wt.exe",
        "windowsterminal.exe",
        "cmd.exe",
        "conhost.exe",
        "openconsole.exe",
        "bash.exe",
        "wsl.exe",
        "wslhost.exe",
        "sh.exe",
        "mintty.exe",
        "git-bash.exe"
    };

    private static readonly HashSet<string> ExactHelperNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "github-mcp-server.exe",
        "chrome-native-host.exe",
        "crashpad-handler.exe",
        "crashpad_handler.exe",
        "claude-make-data-folder.exe"
    };

    private static readonly string[] CandidateProcessPrefixes =
    [
        "claude",
        "github-mcp-server",
        "chrome-native-host",
        "crashpad-handler",
        "crashpad_handler",
        "claude-ssh-",
        "claude-make-data-folder"
    ];

    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe",
        "msedge.exe",
        "chromium.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "headless_shell.exe"
    };

    private static readonly string[] AnthropicCloudflareCidrs =
    [
        "160.79.104.0/23",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "162.158.0.0/15",
        "131.0.72.0/22",
        "188.114.96.0/22",
        "190.93.240.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "2606:4700::/32",
        "2607:6bc0::/48"
    ];

    internal static (bool HighRisk, string Reason) ClassifyChildExternalConnection(string processName, IPAddress remote)
    {
        string name = Path.GetFileName(processName ?? "").Trim();
        if (BrowserProcessNames.Contains(name) ||
            name.Contains("playwright", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("puppeteer", StringComparison.OrdinalIgnoreCase))
        {
            return (true, L10n.T(
                "浏览器子进程直连外网，若在其中打开 claude.ai 会暴露宿主机 IP",
                "Browser child process connecting directly — opening claude.ai inside it exposes host IP",
                "Дочерний браузер подключается напрямую — открытие claude.ai в нём раскроет IP хоста"));
        }

        IPAddress normalized = remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4() : remote;
        string ipText = normalized.ToString();
        foreach (var cidr in AnthropicCloudflareCidrs)
        {
            if (ExitPolicy.MatchesIpOrCidr(ipText, cidr))
                return (true, L10n.T(
                    "子进程直连 Anthropic / Cloudflare 网段，存在暴露宿主机 IP 风险",
                    "Child process connecting directly to Anthropic/Cloudflare IP range — host IP leak risk",
                    "Дочерний процесс подключается напрямую к диапазону Anthropic/Cloudflare — риск утечки IP хоста"));
        }

        return (false, L10n.T(
            "第三方服务外连（一般不影响 Anthropic 封号；如需加速出海可为其启用定向 MCP 代理）",
            "Third-party outbound (usually does not affect Anthropic bans; enable targeted MCP proxy if needed)",
            "Внешнее соединение стороннего сервиса (обычно не влияет на блокировку Anthropic; при желании включите целевой MCP-прокси)"));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(SafeProcessHandle processHandle,
        int processInformationClass, IntPtr processInformation, uint processInformationLength, out uint returnLength);

    private const uint ScManagerConnect = 1;
    private const uint ServiceQueryStatus = 4;
    private const uint ServiceRunningState = 4;
    private const uint ServiceStoppedState = 1;

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[] table, ref int size, bool sorted,
        int family, int tableClass, int reserved);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr handle, int infoLevel,
        [Out] uint[] status, int size, out int needed);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    internal sealed record ProcessNode(int Pid, int ParentPid, string ExeName, string? ImagePath, DateTime? StartTimeUtc);
    internal readonly record struct RawProcessEntry(int Pid, int ParentPid, string ExeName);
    internal sealed record TcpEndpointRow(int Pid, int State, IPAddress Remote, int RemotePort);
    internal sealed record ProcessSnapshot(int Pid, int? ParentPid, string Path, string? CommandLine, DateTime StartTimeUtc);

    public static string? QueryCommandLine(int pid)
    {
        if (pid <= 4) return null;
        try
        {
            using var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (handle.IsInvalid) return null;

            int size = 1024;
            int headerSize = Marshal.SizeOf<UnicodeString>();
            for (int attempt = 0; attempt < 4 && size <= 65536; ++attempt)
            {
                IntPtr mem = Marshal.AllocHGlobal(size);
                try
                {
                    int status = NtQueryInformationProcess(handle, ProcessCommandLineInformationClass, mem, (uint)size, out uint needed);
                    if (status is StatusInfoLengthMismatch or StatusBufferTooSmall or StatusBufferOverflow)
                    {
                        long next = Math.Max((long)needed, (long)size * 2);
                        if (next <= size || next > 65536) return null;
                        size = (int)next;
                        continue;
                    }
                    if (status != 0) return null;
                    if (size < headerSize) return null;

                    var us = Marshal.PtrToStructure<UnicodeString>(mem);
                    if (us.Length == 0) return "";
                    if ((us.Length & 1) != 0 || us.Length > us.MaximumLength || us.Buffer == IntPtr.Zero)
                        return null;

                    long baseAddr = mem.ToInt64();
                    long endAddr = baseAddr + size;
                    long ptrAddr = us.Buffer.ToInt64();
                    if (ptrAddr < baseAddr + headerSize || ptrAddr > endAddr - us.Length)
                        return null;

                    return Marshal.PtrToStringUni(us.Buffer, us.Length / 2);
                }
                finally
                {
                    Marshal.FreeHGlobal(mem);
                }
            }
            return null;
        }
        catch
        {
            return null;
        }
    }

    internal static int? QueryParentPid(int pid)
    {
        if (pid <= 4) return null;
        try
        {
            using var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (handle.IsInvalid) return null;

            int size = Marshal.SizeOf<ProcessBasicInformation>();
            IntPtr mem = Marshal.AllocHGlobal(size);
            try
            {
                int status = NtQueryInformationProcess(handle, ProcessBasicInformationClass, mem, (uint)size, out uint retLen);
                if (status != 0 || retLen < (uint)size) return null;
                var pbi = Marshal.PtrToStructure<ProcessBasicInformation>(mem);
                if (pbi.UniqueProcessId.ToInt64() != pid) return null;
                long parent = pbi.InheritedFromUniqueProcessId.ToInt64();
                return parent is > 0 and <= int.MaxValue ? (int)parent : null;
            }
            finally
            {
                Marshal.FreeHGlobal(mem);
            }
        }
        catch
        {
            return null;
        }
    }

    public static bool HasProtectedDesktopFlags(string? commandLine, int expectedPort, int desktopIngressPort = 0)
    {
        if (string.IsNullOrWhiteSpace(commandLine) || expectedPort is < 1 or > 65535)
            return false;

        if (desktopIngressPort != 0 && desktopIngressPort != GuardProtocol.IngressPort(expectedPort)) return false;
        var tokens = TokenizeCommandLine(commandLine);
        static string Name(string token)
        {
            int end = token.IndexOf('=');
            return end < 0 ? token : token[..end];
        }
        // Only pre-upgrade HTTP launches declare their port in the command line.
        // Validate that legacy endpoint exactly. Current launches require all common
        // restrictions. The connection monitor independently checks the real port.
        bool legacyHttp = desktopIngressPort == 0 && tokens.TakeWhile(t => t != "--")
            .Any(t => Name(t).Equals("--proxy-server", StringComparison.OrdinalIgnoreCase));
        var required = ClaudePackage.DesktopArguments(expectedPort, desktopIngressPort)
            .Where(arg => !legacyHttp || arg != "--dns-prefetch-disable")
            .ToDictionary(Name, StringComparer.OrdinalIgnoreCase);
        if (legacyHttp) required.Add("--proxy-server", $"--proxy-server=http://127.0.0.1:{expectedPort}");

        for (int i = 0; i < tokens.Count; ++i)
        {
            string tok = tokens[i];
            if (tok == "--") break;
            string name = Name(tok);
            if (required.Remove(name, out var expected))
            {
                if (desktopIngressPort == 0 && tok.Length == name.Length && expected.Contains('=') && i + 1 < tokens.Count)
                    tok += "=" + Unquote(tokens[++i]);
                if (!tok.Equals(expected, StringComparison.OrdinalIgnoreCase)) return false;
                continue;
            }
            // Do not accept contradictory or repeated routing switches, including a
            // second resolver mapping which could supersede the protected one.
            if (name.ToLowerInvariant() is "--no-proxy-server" or "--proxy-server" or "--host-resolver-rules"
                or "--host-rules" or "--proxy-pac-url" or "--proxy-auto-detect" or "--proxy-bypass-list"
                or "--enable-quic" or "--force-webrtc-ip-handling-policy") return false;
        }

        return required.Count == 0;
    }

    internal static DesktopProxyEvidence InspectDesktopProxy(IEnumerable<string> desktopPaths, int port = 0, int ingressPort = 0) =>
        InspectDesktopProxy(desktopPaths, ProcessTableCache.GetFreshSnapshot, ResolveImagePath, QueryCommandLine,
            DesktopProxyPolicy.HasProxyConfiguration, port, ingressPort);

    // This is a point-in-time check of visible arguments and policy only. Never return
    // the command line or policy URL, and do not infer what a running process inherited.
    internal static DesktopProxyEvidence InspectDesktopProxy(IEnumerable<string> desktopPaths,
        Func<ProcessTableSnapshot> snapshot, Func<int, string?> image, Func<int, string?> commandLine,
        Func<bool?> policy, int port = 0, int ingressPort = 0)
    {
        try
        {
            var processes = snapshot();
            if (!processes.Available) return DesktopProxyEvidence.Unknown;
            var registered = desktopPaths.ToHashSet(StringComparer.OrdinalIgnoreCase);
            bool seenDesktop = false, seenRoot = false, configured = false, mapped = false, noProxy = false;
            bool mismatched = false;
            foreach (var row in processes.Rows)
            {
                if (!row.ExeName.Equals("Claude.exe", StringComparison.OrdinalIgnoreCase)) continue;
                string? path = image(row.Pid);
                if (string.IsNullOrWhiteSpace(path)) return DesktopProxyEvidence.Unknown;
                if (!registered.Contains(path))
                {
                    // A stale Desktop installation cannot be matched to the current path.
                    if (ClaudePackage.IsDesktopImage(path)) return DesktopProxyEvidence.Unknown;
                    continue; // e.g. Claude Code
                }

                seenDesktop = true;
                string? line = commandLine(row.Pid);
                if (string.IsNullOrWhiteSpace(line) || !path.Equals(image(row.Pid), StringComparison.OrdinalIgnoreCase))
                    return DesktopProxyEvidence.Unknown;
                var tokens = TokenizeCommandLine(line);
                if (tokens.Count == 0) return DesktopProxyEvidence.Unknown;
                if (tokens.TakeWhile(token => token != "--").Any(IsElectronChildSwitch)) continue;
                seenRoot = true;
                // Check every root. A second instance, a stale port, or a
                // contradictory switch cannot borrow another root's evidence.
                if (ingressPort != 0 && !HasProtectedDesktopFlags(line, port, ingressPort)) mismatched = true;
                foreach (string token in tokens)
                {
                    if (token == "--") break;
                    int separator = token.IndexOf('=');
                    string name = separator < 0 ? token : token[..separator];
                    if (name.Equals("--host-resolver-rules", StringComparison.OrdinalIgnoreCase))
                        mapped = true;
                    else if (name.Equals("--no-proxy-server", StringComparison.OrdinalIgnoreCase))
                        noProxy = true;
                    else if (name.Equals("--proxy-server", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("--proxy-pac-url", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("--proxy-auto-detect", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("--proxy-bypass-list", StringComparison.OrdinalIgnoreCase))
                        configured = true;
                }
            }
            if (!seenDesktop) return DesktopProxyEvidence.NotRunning;
            if (!seenRoot || policy() is not bool hasPolicy) return DesktopProxyEvidence.Unknown;
            if (mismatched && !hasPolicy) return DesktopProxyEvidence.EndpointMismatch;
            if (mapped && !configured) return hasPolicy ? DesktopProxyEvidence.HostMappingAndPolicy : DesktopProxyEvidence.HostMapping;
            if (configured || noProxy) return hasPolicy ? DesktopProxyEvidence.FlagsAndPolicy : DesktopProxyEvidence.Flags;
            return hasPolicy ? DesktopProxyEvidence.Policy : DesktopProxyEvidence.NoVisibleConfig;
        }
        catch
        {
            return DesktopProxyEvidence.Unknown;
        }
    }

    public static HygieneReport AuditDesktop(string? claudeExePath, int expectedPort, int desktopIngressPort = 0)
    {
        var snapshots = CaptureRelevantSnapshots(claudeExePath, out bool complete);
        var audit = AuditSnapshot(snapshots, claudeExePath, expectedPort, desktopIngressPort);
        return complete ? audit : audit with { PolicyRoot = null };
    }

    // Only annotate a plain, externally launched Desktop. Never grant a connection
    // or treat a registry entry, stale lease or CLI socket alone as proof.
    internal static HygieneReport WithPolicy(HygieneReport audit, Settings options, Dashboard state,
        string? currentChannel, Func<int, bool>? policyMatches = null)
    {
        if (!options.SyncDesktopProxyPolicy || options.DesktopIngress || state.DesktopIngressPort != 0 ||
            audit.PolicyRoot is not { } root || audit.AllProtected || audit.OrphanCount != 0 || audit.RootCount != 1 ||
            !state.CanCheckLogin || !state.ClaudeRunning || !state.DesktopPolicyActive ||
            state.PolicyObservation is not { } sample || currentChannel == null || currentChannel != state.ChannelId ||
            sample.Channel != currentChannel || sample.Port != state.TunnelPort ||
            Environment.TickCount64 - sample.Tick is < 0 or >= 4000 ||
            !sample.Paths.Contains(root, StringComparer.OrdinalIgnoreCase) ||
            !(policyMatches?.Invoke(sample.Port) ?? DesktopProxyPolicy.MatchesCurrentPort(sample.Port)))
            return audit;
        if (sample.Established <= 0)
            return audit with { PolicyPending = true, Summary = L10n.T(
                "Desktop 代理策略与专用端口一致。尚未观测到 Desktop 的 TCP 连接，实际路径未核验。",
                "The Desktop policy matches the dedicated port. No Desktop TCP connection observed yet. Route unverified.",
                "Политика Desktop соответствует выделенному порту. TCP-соединений Desktop пока нет. Маршрут не проверен.") };
        return audit with { AllProtected = true, Summary = L10n.T(
            $"Desktop 代理策略与专用端口一致，已观测到 {sample.Established} 条 Desktop 到 127.0.0.1:{sample.Port} 的 TCP 连接。未核验远端请求结果。",
            $"Desktop policy matches. Observed {sample.Established} Desktop TCP connection(s) to 127.0.0.1:{sample.Port}. Remote responses are unverified.",
            $"Политика Desktop совпадает. TCP-соединений Desktop с 127.0.0.1:{sample.Port} — {sample.Established}. Ответы сервера не проверены.") };
    }

    private static bool PlainDesktopCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return false;
        var tokens = TokenizeCommandLine(command);
        if (tokens.Count == 0) return false;
        foreach (string token in tokens)
        {
            if (token == "--") break;
            var name = token.Split('=', 2)[0].TrimStart('-', '/').ToLowerInvariant();
            if (name is "proxy-server" or "no-proxy-server" or "proxy-pac-url" or "proxy-auto-detect" or
                "proxy-bypass-list" or "host-resolver-rules" or "host-rules" or "enable-quic" or
                "force-webrtc-ip-handling-policy") return false;
        }
        return true;
    }

    public static IReadOnlyList<OrphanProcess> FindOrphans(string? claudeExePath)
    {
        var snapshots = CaptureRelevantSnapshots(claudeExePath);
        return SelectOrphans(snapshots, claudeExePath);
    }

    public static (int Cleaned, int Failed, string Message) CleanOrphans(string? claudeExePath)
    {
        var orphans = FindOrphans(claudeExePath);
        if (orphans.Count == 0)
            return (0, 0, L10n.T("未发现残留的 Claude Desktop 子进程。", "No orphaned Claude Desktop child processes found.", "Остаточных дочерних процессов Claude Desktop не найдено."));

        int cleaned = 0;
        int failed = 0;
        int selfPid = Environment.ProcessId;

        foreach (var orphan in orphans)
        {
            if (orphan.Pid <= 4 || orphan.Pid == selfPid)
            {
                failed++;
                continue;
            }

            try
            {
                Process process;
                try
                {
                    process = Process.GetProcessById(orphan.Pid);
                }
                catch (ArgumentException)
                {
                    // There is no longer a process with this PID.
                    cleaned++;
                    continue;
                }

                using var proc = process;
                if (proc.HasExited)
                {
                    cleaned++;
                    continue;
                }

                // Re-verify (PID, StartTimeUtc, FullImagePath) before Kill.
                string? livePath = LocalPorts.ProcessImagePath(orphan.Pid);
                DateTime? liveStart = ProxyAdapter.ProcessStartTimeUtc(orphan.Pid);
                if (livePath is null || liveStart is null)
                {
                    // A metadata query can fail for a process that is still running.
                    if (proc.HasExited)
                        cleaned++;
                    else
                        failed++;
                    continue;
                }
                if (!livePath.Equals(orphan.Path, StringComparison.OrdinalIgnoreCase) ||
                    liveStart.Value != orphan.StartTimeUtc ||
                    IsExcludedProcess(livePath, claudeExePath))
                {
                    failed++;
                    continue;
                }

                if (proc.HasExited)
                {
                    cleaned++;
                    continue;
                }
                proc.Kill(entireProcessTree: false);
                if (proc.WaitForExit(1500))
                    cleaned++;
                else
                    failed++;
            }
            catch
            {
                failed++;
            }
        }

        string msg = failed == 0
            ? L10n.T($"已安全清理 {cleaned} 个残留的 Claude Desktop 子进程。", $"Safely cleaned {cleaned} orphaned Claude Desktop child process(es).", $"Безопасно завершено остаточных процессов Claude Desktop: {cleaned}.")
            : L10n.T($"已清理 {cleaned} 个残留子进程，{failed} 个未能终止（未确认退出、身份无法核实或权限不足）。", $"Cleaned {cleaned} orphan(s); {failed} could not be terminated (exit not confirmed, process identity could not be verified, or access denied).", $"Завершено: {cleaned}, не удалось завершить: {failed} (выход не подтверждён, не удалось проверить процесс или нет прав).");
        return (cleaned, failed, msg);
    }

    internal static HygieneReport AuditSnapshot(IReadOnlyList<ProcessSnapshot> processes, string? claudeExePath, int expectedPort,
        int desktopIngressPort = 0)
    {
        var roots = new List<ProcessSnapshot>();
        foreach (var proc in processes)
        {
            if (IsExcludedProcess(proc.Path, claudeExePath)) continue;
            if (IsDesktopRootExe(proc.Path, claudeExePath) && !IsChildElectronProcess(proc.CommandLine))
                roots.Add(proc);
        }

        int protectedCount = roots.Count(r => HasProtectedDesktopFlags(r.CommandLine, expectedPort, desktopIngressPort));
        var orphans = SelectOrphans(processes, claudeExePath);
        int rootCount = roots.Count;
        int orphanCount = orphans.Count;
        bool anyRunning = rootCount > 0;
        bool allProtected = rootCount > 0 && protectedCount == rootCount;

        string summary;
        if (rootCount == 0)
        {
            summary = orphanCount == 0
                ? L10n.T("Claude Desktop 当前未运行，无残留子进程。", "Claude Desktop is not running; no orphaned child processes.", "Claude Desktop не запущен; остаточных процессов нет.")
                : L10n.T($"Claude Desktop 未运行，但检测到 {orphanCount} 个残留子进程，建议清理。", $"Claude Desktop is not running, but {orphanCount} orphaned child process(es) remain; cleanup recommended.", $"Claude Desktop не запущен, но обнаружено остаточных процессов: {orphanCount}; рекомендуется очистка.");
        }
        else if (allProtected && desktopIngressPort != 0)
        {
            summary = L10n.T($"Claude Desktop 主进程（{rootCount} 个）的专用入口映射与网络限制参数符合预期。",
                $"All {rootCount} Claude Desktop main process(es) have the expected ingress mapping and network restrictions.",
                $"У всех основных процессов Claude Desktop ({rootCount}) задано ожидаемое перенаправление и сетевые ограничения.");
            if (orphanCount > 0)
                summary += L10n.T($" 同时发现 {orphanCount} 个残留子进程。", $" Also found {orphanCount} orphaned child process(es).", $" Также найдено остаточных процессов: {orphanCount}.");
        }
        else if (allProtected)
        {
            summary = L10n.T(
                $"Claude Desktop 主进程（{rootCount} 个）的网络限制参数符合预期。实际连接请查看进程连接监测。",
                $"All {rootCount} Claude Desktop main processes have the expected network flags. Check the connection monitor for actual traffic.",
                $"Параметры сети основных процессов Claude Desktop ({rootCount}) соответствуют ожидаемым. Фактический трафик виден в мониторе соединений.");
            if (orphanCount > 0)
                summary += L10n.T($" 同时发现 {orphanCount} 个残留子进程。", $" Also found {orphanCount} orphaned child process(es).", $" Также найдено остаточных процессов: {orphanCount}.");
        }
        else
        {
            int unprotected = rootCount - protectedCount;
            summary = L10n.T(
                $"检测到 {unprotected}/{rootCount} 个 Claude Desktop 主进程未携带完整受保护启动参数，建议通过本工具重启。",
                $"{unprotected}/{rootCount} Claude Desktop main process(es) lack full protected launch flags; relaunch from ProxyProtect.",
                $"У {unprotected}/{rootCount} основных процессов Claude Desktop отсутствуют защитные флаги; перезапустите через ProxyProtect.");
            if (orphanCount > 0)
                summary += L10n.T($" 同时发现 {orphanCount} 个残留子进程。", $" Also found {orphanCount} orphaned child process(es).", $" Также найдено остаточных процессов: {orphanCount}.");
        }

        string? candidate = !allProtected && desktopIngressPort == 0 && roots.Count == 1 && orphanCount == 0 &&
            roots[0].Pid > 4 && PlainDesktopCommand(roots[0].CommandLine) &&
            processes.Where(p => IsDesktopRootExe(p.Path, claudeExePath)).All(p =>
                p.Path.Equals(roots[0].Path, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(p.CommandLine))
            ? roots[0].Path : null;
        return new HygieneReport(anyRunning, allProtected, rootCount, orphanCount, summary) { PolicyRoot = candidate };
    }

    internal static IReadOnlyList<OrphanProcess> SelectOrphans(IReadOnlyList<ProcessSnapshot> processes, string? claudeExePath)
    {
        var byPid = new Dictionary<int, ProcessSnapshot>(processes.Count);
        foreach (var p in processes)
            byPid.TryAdd(p.Pid, p);

        var liveRoots = new HashSet<int>();
        foreach (var p in processes)
        {
            if (IsExcludedProcess(p.Path, claudeExePath)) continue;
            if (IsDesktopRootExe(p.Path, claudeExePath) && !IsChildElectronProcess(p.CommandLine))
                liveRoots.Add(p.Pid);
        }

        var orphanSnapshots = new List<ProcessSnapshot>();
        foreach (var p in processes)
        {
            if (p.Pid <= 4) continue;
            if (IsExcludedProcess(p.Path, claudeExePath)) continue;

            bool isDesktopChild = IsDesktopRootExe(p.Path, claudeExePath) && IsChildElectronProcess(p.CommandLine);
            bool isDesktopHelper = IsDesktopHelperExe(p.Path, claudeExePath);
            if (!isDesktopChild && !isDesktopHelper) continue;

            bool isOrphan;
            if (liveRoots.Count == 0)
            {
                isOrphan = true;
            }
            else if (p.ParentPid is not int ppid)
            {
                isOrphan = false; // Conservative when parent PID cannot be queried while root is live.
            }
            else
            {
                isOrphan = IsDetachedFromLiveRoots(p, byPid, liveRoots);
            }

            if (isOrphan)
                orphanSnapshots.Add(p);
        }

        if (orphanSnapshots.Count == 0) return [];

        // Order children-first: deeper nodes in the orphan tree first, then newest start time first.
        var orphanMap = orphanSnapshots.ToDictionary(x => x.Pid);
        int Depth(ProcessSnapshot item)
        {
            int depth = 0;
            var cur = item;
            var seen = new HashSet<int> { cur.Pid };
            while (cur.ParentPid is int parentPid && orphanMap.TryGetValue(parentPid, out var parent) && seen.Add(parentPid))
            {
                depth++;
                cur = parent;
                if (depth >= 16) break;
            }
            return depth;
        }

        return orphanSnapshots
            .OrderByDescending(Depth)
            .ThenByDescending(x => x.StartTimeUtc)
            .ThenByDescending(x => x.Pid)
            .Select(x => new OrphanProcess(x.Pid, Path.GetFileName(x.Path), x.Path, x.StartTimeUtc))
            .ToArray();
    }

    internal static bool IsExcludedProcess(string? imagePath, string? claudeExePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath)) return true;
        string fileName = Path.GetFileName(imagePath);
        if (ExcludedFileNames.Contains(fileName)) return true;
        if (fileName.Equals("claude.exe", StringComparison.OrdinalIgnoreCase) && !IsDesktopRootExe(imagePath, claudeExePath))
            return true;
        return false;
    }

    private static bool IsElectronChildSwitch(string token) =>
        token.StartsWith("--type=", StringComparison.OrdinalIgnoreCase) && token.Length > "--type=".Length;

    internal static bool IsChildElectronProcess(string? commandLine) =>
        !string.IsNullOrWhiteSpace(commandLine) && TokenizeCommandLine(commandLine).Any(IsElectronChildSwitch);

    private static bool IsDetachedFromLiveRoots(ProcessSnapshot proc, Dictionary<int, ProcessSnapshot> byPid, HashSet<int> liveRoots)
    {
        var current = proc;
        var visited = new HashSet<int> { current.Pid };

        for (int hop = 0; hop < 16; ++hop)
        {
            if (current.ParentPid is not int ppid) return false;
            if (!byPid.TryGetValue(ppid, out var parent))
                return true; // Parent is dead.
            if (parent.StartTimeUtc > current.StartTimeUtc.AddSeconds(2))
                return true; // Original parent died and PID was reused.
            if (liveRoots.Contains(parent.Pid))
                return false; // Attached to a live Claude Desktop root.
            if (!visited.Add(parent.Pid))
                return true;
            current = parent;
        }
        return true;
    }

    private static bool IsDesktopRootExe(string imagePath, string? claudeExePath)
    {
        if (!Path.GetFileName(imagePath).Equals("Claude.exe", StringComparison.OrdinalIgnoreCase))
            return false;
        if (ClaudePackage.IsMsixPath(imagePath)) return GuardProtocol.DesktopFamilyForPath(imagePath) is not null;
        if (!string.IsNullOrWhiteSpace(claudeExePath))
        {
            try
            {
                return Path.GetFullPath(imagePath).Equals(Path.GetFullPath(claudeExePath), StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }
        return IsInKnownDesktopRoot(imagePath) &&
            !imagePath.Contains(@"\claude-code\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsDesktopHelperExe(string imagePath, string? claudeExePath)
    {
        string fileName = Path.GetFileName(imagePath);
        bool matchesName = ExactHelperNames.Contains(fileName) ||
            (fileName.StartsWith("claude-ssh-", StringComparison.OrdinalIgnoreCase) &&
             fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
        if (!matchesName) return false;
        if (imagePath.Contains(@"\claude-code\", StringComparison.OrdinalIgnoreCase)) return false;

        string? desktopRoot = ResolveDesktopRoot(claudeExePath);
        if (!string.IsNullOrEmpty(desktopRoot) &&
            imagePath.StartsWith(desktopRoot, StringComparison.OrdinalIgnoreCase))
            return true;

        return IsInKnownDesktopRoot(imagePath);
    }

    private static string? ResolveDesktopRoot(string? claudeExePath)
    {
        if (string.IsNullOrWhiteSpace(claudeExePath)) return null;
        try
        {
            string full = Path.GetFullPath(claudeExePath);
            string? dir = Path.GetDirectoryName(full);
            if (string.IsNullOrEmpty(dir)) return null;
            string leaf = Path.GetFileName(dir);
            if (leaf.Equals("app", StringComparison.OrdinalIgnoreCase) ||
                leaf.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
            {
                string? parent = Path.GetDirectoryName(dir);
                if (!string.IsNullOrEmpty(parent)) dir = parent;
            }
            return dir.EndsWith('\\') ? dir : dir + @"\";
        }
        catch
        {
            return null;
        }
    }

    private static bool IsInKnownDesktopRoot(string imagePath)
    {
        if (ClaudePackage.IsMsixPath(imagePath))
            return true;
        if (imagePath.Contains(@"\AnthropicClaude\", StringComparison.OrdinalIgnoreCase))
            return true;
        if (imagePath.Contains(@"\Programs\Claude\", StringComparison.OrdinalIgnoreCase))
            return true;
        if (imagePath.Contains(@"\Claude-Data\", StringComparison.OrdinalIgnoreCase))
            return true;
        if (imagePath.Contains(@"\Roaming\Claude\", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    internal static bool IsRelevantDesktopCandidatePath(string? imagePath, string? claudeExePath) =>
        !string.IsNullOrEmpty(imagePath) &&
        !IsExcludedProcess(imagePath, claudeExePath) &&
        (IsDesktopRootExe(imagePath, claudeExePath) || IsDesktopHelperExe(imagePath, claudeExePath));

    private static IReadOnlyList<ProcessSnapshot> CaptureRelevantSnapshots(string? claudeExePath)
        => CaptureRelevantSnapshots(claudeExePath, out _);

    private static IReadOnlyList<ProcessSnapshot> CaptureRelevantSnapshots(string? claudeExePath, out bool complete)
    {
        var snap = ProcessTableCache.GetSnapshot();
        complete = snap.Available;
        var candidates = new List<(int Pid, string ProcessName)>();
        foreach (var row in snap.Rows)
        {
            string name = Path.GetFileNameWithoutExtension(row.ExeName);
            if (IsCandidateProcessName(name))
                candidates.Add((row.Pid, name));
        }
        if (candidates.Count == 0) return [];

        var unresolved = candidates.Where(c => c.ProcessName.Equals("Claude", StringComparison.OrdinalIgnoreCase))
            .Select(c => c.Pid).ToHashSet();
        string? Resolve(int pid)
        {
            string? image = ResolveImagePath(pid);
            if (!string.IsNullOrEmpty(image) && !IsDesktopRootExe(image, claudeExePath)) unresolved.Remove(pid);
            return image;
        }
        var result = BuildRelevantSnapshots(candidates, claudeExePath,
            Resolve, ProxyAdapter.ProcessStartTimeUtc, QueryCommandLine, QueryParentPid);
        complete &= unresolved.All(pid => result.Any(p => p.Pid == pid && !string.IsNullOrWhiteSpace(p.CommandLine)));
        return result;
    }

    // Handleless first (NtQuerySystemInformation class 88); OpenProcess only if the native query is unavailable.
    internal static string? ResolveImagePath(int pid) => TrafficMonitor.Image(pid);

    internal static IReadOnlyList<ProcessSnapshot> BuildRelevantSnapshots(
        IReadOnlyList<(int Pid, string ProcessName)> processes,
        string? claudeExePath,
        Func<int, string?> imageResolver,
        Func<int, DateTime?> startTimeResolver,
        Func<int, string?> commandLineResolver,
        Func<int, int?> parentPidResolver)
    {
        var snapshots = new Dictionary<int, ProcessSnapshot>();
        var parentPidsToCheck = new HashSet<int>();

        foreach (var (pid, procName) in processes)
        {
            if (pid <= 4 || !IsCandidateProcessName(procName)) continue;
            string? path = imageResolver(pid);
            if (!IsRelevantDesktopCandidatePath(path, claudeExePath)) continue;
            DateTime? start = startTimeResolver(pid);
            if (!start.HasValue) continue;

            string? cmdLine = commandLineResolver(pid);
            int? parentPid = parentPidResolver(pid);
            snapshots[pid] = new ProcessSnapshot(pid, parentPid, path!, cmdLine, start.Value);
            bool needsParentCheck = IsDesktopHelperExe(path!, claudeExePath) || IsChildElectronProcess(cmdLine);
            if (needsParentCheck && parentPid is int ppid && ppid > 4)
                parentPidsToCheck.Add(ppid);
        }

        // Capture liveness of referenced parent PIDs ONLY for verified Claude Desktop children/helpers.
        var frontier = new Queue<int>(parentPidsToCheck);
        int hops = 0;
        while (frontier.Count > 0 && hops++ < 64)
        {
            int pid = frontier.Dequeue();
            if (snapshots.ContainsKey(pid)) continue;
            string? path = imageResolver(pid);
            DateTime? start = startTimeResolver(pid);
            if (string.IsNullOrEmpty(path) || !start.HasValue) continue;
            int? ppid = parentPidResolver(pid);
            snapshots[pid] = new ProcessSnapshot(pid, ppid, path, null, start.Value);
            if (ppid is int next && next > 4 && !snapshots.ContainsKey(next))
                frontier.Enqueue(next);
        }

        return snapshots.Values.ToArray();
    }

    private static bool IsCandidateProcessName(string? name)
    {
        if (string.IsNullOrEmpty(name)) return false;
        foreach (var prefix in CandidateProcessPrefixes)
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    internal static List<string> TokenizeCommandLine(string commandLine)
    {
        var tokens = new List<string>();
        int i = 0;
        int n = commandLine.Length;
        while (i < n)
        {
            while (i < n && char.IsWhiteSpace(commandLine[i])) i++;
            if (i >= n) break;

            var sb = new System.Text.StringBuilder();
            bool inQuotes = false;
            while (i < n)
            {
                char c = commandLine[i];
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                    i++;
                    continue;
                }
                if (!inQuotes && char.IsWhiteSpace(c)) break;
                sb.Append(c);
                i++;
            }
            if (sb.Length > 0) tokens.Add(sb.ToString());
        }
        return tokens;
    }

    private static string Unquote(string value)
    {
        var trimmed = value.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
            return trimmed[1..^1].Trim();
        return trimmed;
    }

    public static ChildConnectionAlert[] AuditChildNetwork(string? claudeDesktopPath, IEnumerable<string>? claudeCodePaths = null)
    {
        var raw = SnapshotRawProcesses();
        if (raw.Count == 0) return [];

        var tree = BuildScopedProcessTree(raw, claudeDesktopPath, claudeCodePaths,
            ResolveImagePath, ProxyAdapter.ProcessStartTimeUtc);
        if (tree.Count == 0) return [];

        var connections = new List<TcpEndpointRow>();
        _ = ReadActiveTcpConnections(ipv6: false, connections);
        _ = ReadActiveTcpConnections(ipv6: true, connections);
        if (connections.Count == 0) return [];

        return EvaluateChildConnections(tree, connections, claudeDesktopPath, claudeCodePaths, GuardProtocol.Worker);
    }

    internal static List<ProcessNode> BuildScopedProcessTree(
        IReadOnlyList<RawProcessEntry> rawEntries,
        string? claudeDesktopPath,
        IEnumerable<string>? claudeCodePaths,
        Func<int, string?> imageResolver,
        Func<int, DateTime?> startTimeResolver)
    {
        if (rawEntries.Count == 0) return [];

        var seedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Claude.exe" };
        var codePathSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(claudeDesktopPath))
        {
            string name = Path.GetFileName(claudeDesktopPath.Trim());
            if (name.Length > 0) seedNames.Add(name);
        }
        if (claudeCodePaths is not null)
        {
            foreach (var p in claudeCodePaths)
            {
                if (string.IsNullOrWhiteSpace(p)) continue;
                try
                {
                    string full = Path.GetFullPath(p);
                    codePathSet.Add(full);
                    string name = Path.GetFileName(full);
                    if (name.Length > 0) seedNames.Add(name);
                }
                catch { }
            }
        }

        var candidateSeeds = new List<RawProcessEntry>();
        var childrenByParent = new Dictionary<int, List<RawProcessEntry>>();
        foreach (var entry in rawEntries)
        {
            if (entry.Pid <= 4) continue;
            if (entry.ParentPid > 4)
            {
                if (!childrenByParent.TryGetValue(entry.ParentPid, out var list))
                {
                    list = [];
                    childrenByParent[entry.ParentPid] = list;
                }
                list.Add(entry);
            }
            if (!string.IsNullOrWhiteSpace(entry.ExeName) && seedNames.Contains(entry.ExeName))
                candidateSeeds.Add(entry);
        }

        // Fast path: when no candidate Claude process exists, touch zero OpenProcess handles.
        if (candidateSeeds.Count == 0) return [];

        bool IsVerifiedSeed(string? imagePath)
        {
            if (string.IsNullOrWhiteSpace(imagePath)) return false;
            if (IsDesktopRootExe(imagePath, claudeDesktopPath)) return true;
            try
            {
                string full = Path.GetFullPath(imagePath);
                if (codePathSet.Count > 0 && codePathSet.Contains(full)) return true;
                return Path.GetFileName(full).Equals("claude.exe", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        var result = new List<ProcessNode>();
        var queue = new Queue<ProcessNode>();
        var visited = new HashSet<int>();

        foreach (var seed in candidateSeeds)
        {
            if (visited.Contains(seed.Pid)) continue;
            string? imagePath = imageResolver(seed.Pid);
            if (!IsVerifiedSeed(imagePath)) continue;
            DateTime? startUtc = startTimeResolver(seed.Pid);
            if (!visited.Add(seed.Pid)) continue;
            var node = new ProcessNode(seed.Pid, seed.ParentPid, seed.ExeName, imagePath, startUtc);
            result.Add(node);
            queue.Enqueue(node);
        }

        if (queue.Count == 0) return [];

        while (queue.Count > 0)
        {
            var parent = queue.Dequeue();
            if (!childrenByParent.TryGetValue(parent.Pid, out var kids)) continue;
            foreach (var kid in kids)
            {
                if (!visited.Add(kid.Pid)) continue;
                string? imagePath = imageResolver(kid.Pid);
                DateTime? startUtc = startTimeResolver(kid.Pid);
                // Guard against PID reuse: child must not predate parent by more than 2 seconds.
                if (parent.StartTimeUtc.HasValue && startUtc.HasValue &&
                    startUtc.Value < parent.StartTimeUtc.Value.AddSeconds(-2))
                    continue;
                var childNode = new ProcessNode(kid.Pid, kid.ParentPid, kid.ExeName, imagePath, startUtc);
                result.Add(childNode);
                queue.Enqueue(childNode);
            }
        }

        return result;
    }

    internal static ChildConnectionAlert[] EvaluateChildConnections(
        IReadOnlyList<ProcessNode> processTree,
        IReadOnlyList<TcpEndpointRow> connections,
        string? claudeDesktopPath,
        IEnumerable<string>? claudeCodePaths,
        string? workerExePath = null)
    {
        if (processTree.Count == 0 || connections.Count == 0) return [];

        var codePathSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (claudeCodePaths is not null)
        {
            foreach (var p in claudeCodePaths)
            {
                if (string.IsNullOrWhiteSpace(p)) continue;
                try { codePathSet.Add(Path.GetFullPath(p)); } catch { }
            }
        }

        string? normalizedWorker = null;
        if (!string.IsNullOrWhiteSpace(workerExePath))
        {
            try { normalizedWorker = Path.GetFullPath(workerExePath); } catch { }
        }

        var byPid = new Dictionary<int, ProcessNode>(processTree.Count);
        var childrenByParent = new Dictionary<int, List<ProcessNode>>();
        foreach (var node in processTree)
        {
            if (node.Pid <= 4) continue;
            byPid[node.Pid] = node;
            if (node.ParentPid > 4)
            {
                if (!childrenByParent.TryGetValue(node.ParentPid, out var list))
                {
                    list = [];
                    childrenByParent[node.ParentPid] = list;
                }
                list.Add(node);
            }
        }

        bool IsDesktopImage(ProcessNode n) =>
            !string.IsNullOrWhiteSpace(n.ImagePath) && IsDesktopRootExe(n.ImagePath, claudeDesktopPath);

        bool IsCodeImage(ProcessNode n)
        {
            if (string.IsNullOrWhiteSpace(n.ImagePath) || IsDesktopImage(n)) return false;
            try
            {
                string full = Path.GetFullPath(n.ImagePath);
                if (codePathSet.Count > 0 && codePathSet.Contains(full)) return true;
                return Path.GetFileName(full).Equals("claude.exe", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        bool IsWorkerOrSelfClaude(ProcessNode n)
        {
            if (IsDesktopImage(n) || IsCodeImage(n)) return true;
            if (!string.IsNullOrWhiteSpace(n.ImagePath) && !string.IsNullOrWhiteSpace(normalizedWorker))
            {
                try
                {
                    if (Path.GetFullPath(n.ImagePath).Equals(normalizedWorker, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                catch { }
            }
            return false;
        }

        // Seed BFS with live Claude Desktop & Claude Code processes.
        var queue = new Queue<(ProcessNode Node, string Role)>();
        var visited = new HashSet<int>();
        foreach (var node in byPid.Values)
        {
            if (IsDesktopImage(node) && visited.Add(node.Pid))
                queue.Enqueue((node, "Claude Desktop"));
            else if (IsCodeImage(node) && visited.Add(node.Pid))
                queue.Enqueue((node, "Claude Code"));
        }

        var descendants = new Dictionary<int, (ProcessNode Node, string ParentRole)>();
        while (queue.Count > 0)
        {
            var (parent, role) = queue.Dequeue();
            if (!childrenByParent.TryGetValue(parent.Pid, out var kids)) continue;
            foreach (var child in kids)
            {
                if (!visited.Add(child.Pid)) continue;
                // Guard against PID reuse: child must not predate parent by more than 2 seconds.
                if (parent.StartTimeUtc.HasValue && child.StartTimeUtc.HasValue &&
                    child.StartTimeUtc.Value < parent.StartTimeUtc.Value.AddSeconds(-2))
                    continue;

                if (!IsWorkerOrSelfClaude(child))
                    descendants[child.Pid] = (child, role);
                queue.Enqueue((child, role));
            }
        }

        if (descendants.Count == 0) return [];

        var alerts = new List<ChildConnectionAlert>();
        var dedup = new HashSet<(int Pid, string Remote, int Port)>();
        foreach (var row in connections)
        {
            if (row.State is not (3 or 5)) continue; // SYN_SENT (3) or ESTABLISHED (5)
            if (!descendants.TryGetValue(row.Pid, out var info)) continue;

            IPAddress remote = row.Remote.IsIPv4MappedToIPv6 ? row.Remote.MapToIPv4() : row.Remote;
            if (IsLoopbackOrUnspecified(remote)) continue;

            string remoteText = remote.ToString();
            if (!dedup.Add((row.Pid, remoteText, row.RemotePort))) continue;
            string procName = !string.IsNullOrWhiteSpace(info.Node.ImagePath)
                ? Path.GetFileName(info.Node.ImagePath)
                : info.Node.ExeName;
            var (highRisk, riskReason) = ClassifyChildExternalConnection(procName, remote);
            alerts.Add(new ChildConnectionAlert(row.Pid, procName, info.Node.ParentPid, info.ParentRole, remoteText, row.RemotePort, highRisk, riskReason));
        }

        return alerts
            .OrderByDescending(a => a.HighRisk)
            .ThenBy(a => a.ParentRole, StringComparer.Ordinal)
            .ThenBy(a => a.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(a => a.Pid)
            .ThenBy(a => a.RemotePort)
            .ToArray();
    }

    public static CoworkVmStatus InspectCoworkVm(bool hostUsesTun)
    {
        try
        {
            var storage = CoworkStorage.Read();
            var history = CoworkHistory.Read();
            var services = ReadCoworkServices();
            int? tcp = null;
            long? memory = null;
            bool? active = null;
            if (services.State == CoworkServiceState.Running)
            {
                var processes = ProcessTableCache.GetSnapshot(forceIfOlderThanMinGap: true);
                bool? worker = processes.Available ? processes.Rows.Any(r =>
                    r.ExeName.Equals("vmwp.exe", StringComparison.OrdinalIgnoreCase) ||
                    r.ExeName.Equals("Vmmem", StringComparison.OrdinalIgnoreCase)) : null;
                active = InspectCoworkActivity(worker, storage.DiskAttached, history, CoworkCompute.Read);

                var rows = new List<TcpEndpointRow>();
                bool complete = ReadActiveTcpConnections(false, rows);
                complete &= ReadActiveTcpConnections(true, rows);
                services = services.Recheck(ReadCoworkServices());
                (memory, tcp) = services.Measure(processes.NameByPid, rows, complete, ReadCoworkMemory);
                if (services.State == CoworkServiceState.Unknown) active = null;
            }
            else if (services.State != CoworkServiceState.Unknown)
            {
                active = storage.DiskAttached switch
                {
                    false => false,
                    true => CoworkCompute.Read() == true ? true : null,
                    null => null
                };
            }
            return new(services.State, active, memory, storage.ImageBytes, storage.DiskAttached, tcp,
                history.LastStarted, history.LastStopped, hostUsesTun)
            {
                Channels = (services.Direct.State, services.Store.State)
            };
        }
        catch (Exception) { return CoworkVmStatus.Unknown; }
    }

    internal static bool? InspectCoworkActivity(bool? worker, bool? attached, CoworkHistory history, Func<bool?> query)
    {
        // Avoid waking the host compute service on idle machines. A worker may belong to Docker or WSL.
        bool openStart = history.LastStarted is DateTime start &&
            (history.LastStopped is null || start > history.LastStopped) &&
            (history.LastServiceStart is null || start > history.LastServiceStart);
        if (worker == false && attached == false && !openStart) return false;
        var running = query();
        // Never infer a live guest from an attached disk or an old log alone.
        return running == false && attached == true ? null : running;
    }

    internal static int? CountCoworkConnections(int pid, IEnumerable<TcpEndpointRow> rows, bool complete)
    {
        if (pid <= 4) return null;
        int count = rows.Count(row => row.Pid == pid && row.State == 5 &&
            GuardProtocol.PublicIp(row.Remote.IsIPv4MappedToIPv6 ? row.Remote.MapToIPv4() : row.Remote));
        return count == 0 && !complete ? null : count;
    }

    private static long? ReadCoworkMemory(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.WorkingSet64;
        }
        catch (Exception) { return null; }
    }

    private static CoworkServices ReadCoworkServices()
    {
        IntPtr manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager == IntPtr.Zero) return default;
        try { return CoworkServices.Read(Query); }
        finally { CloseServiceHandle(manager); }

        CoworkService Query(string name)
        {
            IntPtr service = OpenServiceW(manager, name, ServiceQueryStatus);
            if (service == IntPtr.Zero)
                return Marshal.GetLastWin32Error() == 1060 ? new(CoworkServiceState.Missing) : default;
            try
            {
                var status = new uint[9];
                if (!QueryServiceStatusEx(service, 0, status, 36, out _)) return default;
                return status[1] switch
                {
                    ServiceStoppedState => new(CoworkServiceState.Stopped),
                    ServiceRunningState when status[7] is > 4 and <= int.MaxValue => new(CoworkServiceState.Running, (int)status[7]),
                    _ => default
                };
            }
            finally { CloseServiceHandle(service); }
        }
    }

    private static List<RawProcessEntry> SnapshotRawProcesses()
    {
        var snap = ProcessTableCache.GetSnapshot();
        var nodes = new List<RawProcessEntry>(snap.Rows.Count);
        foreach (var row in snap.Rows)
            nodes.Add(new RawProcessEntry(row.Pid, row.ParentPid, row.ExeName));
        return nodes;
    }

    internal static bool ReadActiveTcpConnections(bool ipv6, List<TcpEndpointRow> output)
    {
        int size = 32768;
        for (int attempt = 0; attempt < 4 && size is >= 4 and <= 16777216; ++attempt)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                size = buffer.Length;
                uint err = GetExtendedTcpTable(buffer, ref size, false, ipv6 ? 23 : 2, 4, 0);
                if (err == 122) continue;
                if (err != 0 || size < 4 || size > buffer.Length) return false;

                ReadOnlySpan<byte> table = buffer.AsSpan(0, size);
                int count = BinaryPrimitives.ReadInt32LittleEndian(table);
                int stride = ipv6 ? 56 : 24;
                if (count < 0 || count > (table.Length - 4) / stride) return false;

                for (int i = 0; i < count; ++i)
                {
                    var row = table.Slice(4 + i * stride, stride);
                    int state = BinaryPrimitives.ReadInt32LittleEndian(row[(ipv6 ? 48 : 0)..]);
                    if (state is not (3 or 5)) continue;
                    int pid = BinaryPrimitives.ReadInt32LittleEndian(row[^4..]);
                    if (pid <= 4) continue;

                    IPAddress remote = ipv6
                        ? new IPAddress(row[24..40], BinaryPrimitives.ReadUInt32LittleEndian(row[40..]))
                        : new IPAddress(row[12..16]);
                    int remotePort = BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 44 : 16)..]);
                    output.Add(new TcpEndpointRow(pid, state, remote, remotePort));
                }
                return true;
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
        }
        return false;
    }

    private static bool IsLoopbackOrUnspecified(IPAddress ip) =>
        IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);

}
