using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

public sealed record HygieneReport(bool AnyRunning, bool AllProtected, int RootCount, int OrphanCount, string Summary);
public sealed record OrphanProcess(int Pid, string Name, string Path, DateTime StartTimeUtc);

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
            return (0, 0, "未发现残留的 Claude Desktop 子进程。");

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
            ? $"已安全清理 {cleaned} 个残留的 Claude Desktop 子进程。"
            : $"已清理 {cleaned} 个残留子进程，{failed} 个未能终止（可能已退出或权限不足）。";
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
                ? "Claude Desktop 当前未运行，无残留子进程。"
                : $"Claude Desktop 未运行，但检测到 {orphanCount} 个残留子进程，建议清理。";
        }
        else if (allProtected)
        {
            summary = orphanCount == 0
                ? $"Claude Desktop 主进程（{rootCount} 个）已全部携带代理、禁用 QUIC 与 WebRTC 防泄露参数。"
                : $"Claude Desktop 主进程已受保护，但检测到 {orphanCount} 个残留子进程，建议清理。";
        }
        else
        {
            int unprotected = rootCount - protectedCount;
            summary = $"检测到 {unprotected}/{rootCount} 个 Claude Desktop 主进程未携带完整受保护启动参数，建议通过本工具重启。";
            if (orphanCount > 0)
                summary += $" 同时发现 {orphanCount} 个残留子进程。";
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

    private static IReadOnlyList<ProcessSnapshot> CaptureRelevantSnapshots(string? claudeExePath)
    {
        var snapshots = new Dictionary<int, ProcessSnapshot>();
        var parentPidsToCheck = new HashSet<int>();

        Process[] all = Process.GetProcesses();
        try
        {
            foreach (var proc in all)
            {
                try
                {
                    if (!IsCandidateProcessName(proc.ProcessName)) continue;
                    int pid = proc.Id;
                    string? path = LocalPorts.ProcessImagePath(pid);
                    DateTime? start = ProxyAdapter.ProcessStartTimeUtc(pid);
                    if (string.IsNullOrEmpty(path) || !start.HasValue) continue;
                    if (IsExcludedProcess(path, claudeExePath)) continue;

                    string? cmdLine = QueryCommandLine(pid);
                    int? parentPid = QueryParentPid(pid);
                    snapshots[pid] = new ProcessSnapshot(pid, parentPid, path, cmdLine, start.Value);
                    if (parentPid is int ppid && ppid > 4)
                        parentPidsToCheck.Add(ppid);
                }
                catch { }
            }
        }
        finally
        {
            foreach (var proc in all) proc.Dispose();
        }

        // Capture liveness of any referenced parent PIDs not already in our candidate set.
        var frontier = new Queue<int>(parentPidsToCheck);
        int hops = 0;
        while (frontier.Count > 0 && hops++ < 64)
        {
            int pid = frontier.Dequeue();
            if (snapshots.ContainsKey(pid)) continue;
            string? path = LocalPorts.ProcessImagePath(pid);
            DateTime? start = ProxyAdapter.ProcessStartTimeUtc(pid);
            if (string.IsNullOrEmpty(path) || !start.HasValue) continue;
            int? ppid = QueryParentPid(pid);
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
}
