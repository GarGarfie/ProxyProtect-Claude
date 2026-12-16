using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

public sealed record HygieneReport(bool AnyRunning, bool AllProtected, int RootCount, int OrphanCount, string Summary);
public sealed record OrphanProcess(int Pid, string Name, string Path, DateTime StartTimeUtc);
public sealed record ChildConnectionAlert(int Pid, string ProcessName, int ParentPid, string ParentRole,
    string RemoteAddress, int RemotePort, bool HighRisk = false, string RiskReason = "");
public sealed record CoworkVmStatus(bool ServiceInstalled, bool ServiceRunning, bool VmBundlesPresent, bool RiskWarning, string Summary);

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

    private const uint Th32csSnapProcess = 0x00000002;
    private const uint ScManagerConnect = 1;
    private const uint ServiceQueryStatus = 4;
    private const uint ServiceRunningState = 4;
    private const uint ServiceStartPendingState = 2;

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

    public static bool HasProtectedDesktopFlags(string? commandLine, int expectedPort)
    {
        if (string.IsNullOrWhiteSpace(commandLine) || expectedPort is < 1 or > 65535)
            return false;

        var tokens = TokenizeCommandLine(commandLine);
        string expectedProxy = $"http://127.0.0.1:{expectedPort}";
        bool hasProxy = false;
        bool hasDisableQuic = false;
        bool hasWebRtcPolicy = false;

        for (int i = 0; i < tokens.Count; ++i)
        {
            string tok = tokens[i];
            if (tok.Equals("--disable-quic", StringComparison.OrdinalIgnoreCase))
            {
                hasDisableQuic = true;
                continue;
            }
            if (tok.StartsWith("--proxy-server=", StringComparison.OrdinalIgnoreCase))
            {
                string val = Unquote(tok["--proxy-server=".Length..]);
                if (val.Equals(expectedProxy, StringComparison.OrdinalIgnoreCase))
                    hasProxy = true;
                continue;
            }
            if (tok.Equals("--proxy-server", StringComparison.OrdinalIgnoreCase) && i + 1 < tokens.Count)
            {
                if (Unquote(tokens[i + 1]).Equals(expectedProxy, StringComparison.OrdinalIgnoreCase))
                    hasProxy = true;
                continue;
            }
            if (tok.StartsWith("--force-webrtc-ip-handling-policy=", StringComparison.OrdinalIgnoreCase))
            {
                string val = Unquote(tok["--force-webrtc-ip-handling-policy=".Length..]);
                if (val.Equals("disable_non_proxied_udp", StringComparison.OrdinalIgnoreCase))
                    hasWebRtcPolicy = true;
                continue;
            }
            if (tok.Equals("--force-webrtc-ip-handling-policy", StringComparison.OrdinalIgnoreCase) && i + 1 < tokens.Count)
            {
                if (Unquote(tokens[i + 1]).Equals("disable_non_proxied_udp", StringComparison.OrdinalIgnoreCase))
                    hasWebRtcPolicy = true;
            }
        }

        return hasProxy && hasDisableQuic && hasWebRtcPolicy;
    }

    public static HygieneReport AuditDesktop(string? claudeExePath, int expectedPort)
    {
        var snapshots = CaptureRelevantSnapshots(claudeExePath);
        return AuditSnapshot(snapshots, claudeExePath, expectedPort);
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
                // Re-verify (PID, StartTimeUtc, FullImagePath) triple right before Kill to avoid PID reuse races.
                string? livePath = LocalPorts.ProcessImagePath(orphan.Pid);
                DateTime? liveStart = ProxyAdapter.ProcessStartTimeUtc(orphan.Pid);
                if (livePath is null || liveStart is null)
                {
                    cleaned++; // Process already exited.
                    continue;
                }
                if (!livePath.Equals(orphan.Path, StringComparison.OrdinalIgnoreCase) ||
                    liveStart.Value != orphan.StartTimeUtc ||
                    IsExcludedProcess(livePath, claudeExePath))
                {
                    failed++;
                    continue;
                }

                using var proc = Process.GetProcessById(orphan.Pid);
                if (proc.HasExited)
                {
                    cleaned++;
                    continue;
                }
                proc.Kill(entireProcessTree: false);
                proc.WaitForExit(1500);
                cleaned++;
            }
            catch (ArgumentException)
            {
                cleaned++; // Already exited.
            }
            catch
            {
                failed++;
            }
        }

        string msg = failed == 0
            ? L10n.T($"已安全清理 {cleaned} 个残留的 Claude Desktop 子进程。", $"Safely cleaned {cleaned} orphaned Claude Desktop child process(es).", $"Безопасно завершено остаточных процессов Claude Desktop: {cleaned}.")
            : L10n.T($"已清理 {cleaned} 个残留子进程，{failed} 个未能终止（可能已退出或权限不足）。", $"Cleaned {cleaned} orphan(s); {failed} could not be terminated (exited or access denied).", $"Завершено: {cleaned}, не удалось завершить: {failed} (уже закрыты или нет прав).");
        return (cleaned, failed, msg);
    }

    internal static HygieneReport AuditSnapshot(IReadOnlyList<ProcessSnapshot> processes, string? claudeExePath, int expectedPort)
    {
        var roots = new List<ProcessSnapshot>();
        foreach (var proc in processes)
        {
            if (IsExcludedProcess(proc.Path, claudeExePath)) continue;
            if (IsDesktopRootExe(proc.Path, claudeExePath) && !IsChildElectronProcess(proc.CommandLine))
                roots.Add(proc);
        }

        int protectedCount = roots.Count(r => HasProtectedDesktopFlags(r.CommandLine, expectedPort));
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
        else if (allProtected)
        {
            summary = orphanCount == 0
                ? L10n.T($"Claude Desktop 主进程（{rootCount} 个）已全部携带代理、禁用 QUIC 与 WebRTC 防泄露参数。", $"All {rootCount} Claude Desktop main process(es) have proxy, disable-QUIC, and WebRTC anti-leak flags.", $"Все основные процессы Claude Desktop ({rootCount}) запущены с прокси и защитой от утечек QUIC/WebRTC.")
                : L10n.T($"Claude Desktop 主进程已受保护，但检测到 {orphanCount} 个残留子进程，建议清理。", $"Claude Desktop main process is protected, but {orphanCount} orphaned child process(es) remain; cleanup recommended.", $"Основной процесс Claude Desktop защищён, но найдено остаточных процессов: {orphanCount}; рекомендуется очистка.");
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

        return new HygieneReport(anyRunning, allProtected, rootCount, orphanCount, summary);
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

    internal static bool IsChildElectronProcess(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return false;
        foreach (var tok in TokenizeCommandLine(commandLine))
        {
            if (tok.StartsWith("--type=", StringComparison.OrdinalIgnoreCase) && tok.Length > "--type=".Length)
                return true;
        }
        return false;
    }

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
        if (imagePath.Contains(@"\WindowsApps\Claude_", StringComparison.OrdinalIgnoreCase) &&
            imagePath.Contains("__pzs8sxrjxfjjc\\", StringComparison.OrdinalIgnoreCase))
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
    {
        var candidates = new List<(int Pid, string ProcessName)>();
        Process[] all = Process.GetProcesses();
        try
        {
            foreach (var proc in all)
            {
                try
                {
                    if (IsCandidateProcessName(proc.ProcessName))
                        candidates.Add((proc.Id, proc.ProcessName));
                }
                catch { }
            }
        }
        finally
        {
            foreach (var proc in all) proc.Dispose();
        }
        if (candidates.Count == 0) return [];

        return BuildRelevantSnapshots(candidates, claudeExePath,
            LocalPorts.ProcessImagePath, ProxyAdapter.ProcessStartTimeUtc,
            QueryCommandLine, QueryParentPid);
    }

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
            LocalPorts.ProcessImagePath, ProxyAdapter.ProcessStartTimeUtc);
        if (tree.Count == 0) return [];

        var connections = new List<TcpEndpointRow>();
        ReadActiveTcpConnections(ipv6: false, connections);
        ReadActiveTcpConnections(ipv6: true, connections);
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
        bool installed = false;
        bool running = false;
        IntPtr manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager != IntPtr.Zero)
        {
            try
            {
                IntPtr service = OpenServiceW(manager, "CoworkVMService", ServiceQueryStatus);
                if (service != IntPtr.Zero)
                {
                    installed = true;
                    try
                    {
                        var status = new uint[9];
                        if (QueryServiceStatusEx(service, 0, status, 36, out _))
                            running = status[1] is ServiceRunningState or ServiceStartPendingState;
                    }
                    finally { CloseServiceHandle(service); }
                }
            }
            catch { }
            finally { CloseServiceHandle(manager); }
        }

        bool bundlesPresent = false;
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            string claudeData = Path.Combine(localAppData, "Claude-Data", "claude_pzs8sxrjxfjjc");
            bundlesPresent = IsSafeExistingDirectory(Path.Combine(claudeData, "vm_bundles")) ||
                             IsSafeExistingDirectory(Path.Combine(claudeData, "claude-code-vm"));
        }

        return BuildCoworkVmStatus(installed, running, bundlesPresent, hostUsesTun);
    }

    internal static CoworkVmStatus BuildCoworkVmStatus(
        bool serviceInstalled, bool serviceRunning, bool vmBundlesPresent, bool hostUsesTun)
    {
        bool riskWarning = serviceRunning && !hostUsesTun;
        string summary;
        if (riskWarning)
        {
            summary = L10n.T(
                "CoworkVMService 后台服务待命中（未使用 Cowork 沙箱时无虚拟机流量；若使用 Cowork 且未开启全局 TUN，虚拟机内部流量经 WinNAT 绕过宿主机 WFP）。",
                "CoworkVMService is standing by (no VM traffic unless Cowork sandbox is used; without global TUN, VM traffic bypasses host WFP via WinNAT).",
                "Служба CoworkVMService в режиме ожидания (трафика ВМ нет, пока не используется Cowork; без глобального TUN трафик ВМ обходит WFP через WinNAT).");
        }
        else if (serviceRunning && hostUsesTun)
        {
            summary = L10n.T(
                "检测到 CoworkVMService 正在运行，宿主机已启用 TUN 模式，请确认代理客户端已接管虚拟网卡流量。",
                "CoworkVMService is running with host TUN enabled; confirm your proxy client captures virtual NIC traffic.",
                "CoworkVMService запущена при активном TUN; убедитесь, что прокси-клиент перехватывает трафик виртуальной сети.");
        }
        else if (serviceInstalled || vmBundlesPresent)
        {
            summary = L10n.T(
                "检测到 Cowork 虚拟机组件已存在，但 CoworkVMService 当前未运行。",
                "Cowork VM components detected, but CoworkVMService is currently stopped.",
                "Обнаружены компоненты ВМ Cowork, но служба CoworkVMService остановлена.");
        }
        else
        {
            summary = L10n.T(
                "未检测到 Cowork 虚拟机服务或虚拟机镜像目录。",
                "No Cowork VM service or VM bundle directory detected.",
                "Служба Cowork VM и образы виртуальных машин не обнаружены.");
        }

        return new CoworkVmStatus(serviceInstalled, serviceRunning, vmBundlesPresent, riskWarning, summary);
    }

    private static List<RawProcessEntry> SnapshotRawProcesses()
    {
        var nodes = new List<RawProcessEntry>();
        IntPtr snap = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return nodes;
        try
        {
            var entry = new ProcessEntry32W { DwSize = (uint)Marshal.SizeOf<ProcessEntry32W>() };
            if (!Process32FirstW(snap, ref entry)) return nodes;
            do
            {
                int pid = unchecked((int)entry.Th32ProcessID);
                int ppid = unchecked((int)entry.Th32ParentProcessID);
                if (pid <= 4) continue;
                nodes.Add(new RawProcessEntry(pid, ppid, entry.SzExeFile ?? ""));
            }
            while (Process32NextW(snap, ref entry));
        }
        catch { }
        finally { CloseHandle(snap); }
        return nodes;
    }

    private static void ReadActiveTcpConnections(bool ipv6, List<TcpEndpointRow> output)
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
                if (err != 0 || size < 4 || size > buffer.Length) return;

                ReadOnlySpan<byte> table = buffer.AsSpan(0, size);
                int count = BinaryPrimitives.ReadInt32LittleEndian(table);
                int stride = ipv6 ? 56 : 24;
                if (count < 0 || count > (table.Length - 4) / stride) return;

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
                return;
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
        }
    }

    private static bool IsLoopbackOrUnspecified(IPAddress ip) =>
        IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);

    private static bool IsSafeExistingDirectory(string path)
    {
        try
        {
            string full = Path.GetFullPath(path);
            if (full.Length < 4 || !char.IsAsciiLetter(full[0]) || full[1] != ':' || full[2] != '\\')
                return false;
            if (new DriveInfo(full[..3]).DriveType != DriveType.Fixed) return false;
            if (!Directory.Exists(full)) return false;

            string? cur = full;
            while (!string.IsNullOrEmpty(cur))
            {
                if ((File.GetAttributes(cur) & FileAttributes.ReparsePoint) != 0)
                    return false;
                string? parent = Path.GetDirectoryName(cur);
                if (string.IsNullOrEmpty(parent) || parent.Equals(cur, StringComparison.OrdinalIgnoreCase))
                    break;
                cur = parent;
            }
            return true;
        }
        catch { return false; }
    }
}
