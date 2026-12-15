using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Unicode;

namespace RouteProtect.Core;

public sealed record DesktopCleanupReport(
    bool Applied,
    string[] DiscoveredRoots,
    string Root,
    int TargetCount,
    long BytesReclaimed,
    string[] Targets,
    string[] StrippedConfigKeys,
    string[] PreservedFiles,
    string Summary);

public static class DesktopCleanup
{
    private const int MaxConfigBytes = 2 * 1024 * 1024;
    private static readonly char[] InvalidPathChars = ['*', '?', '<', '>', '|', '"'];

    private static readonly HashSet<string> TargetDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "Network",
        "Local Storage",
        "Session Storage",
        "IndexedDB",
        "WebStorage",
        "Service Worker",
        "Storage",
        "File System",
        "Shared Dictionary",
        "blob_storage",
        "Cache",
        "Code Cache",
        "GPUCache",
        "GPUPersistentCache",
        "DawnGraphiteCache",
        "DawnWebGPUCache",
        "GrShaderCache",
        "ShaderCache",
        "Crashpad",
        "logs",
        "sentry",
        "Sessions"
    };

    private static readonly HashSet<string> ExactTargetFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "ant-did",
        "fcache",
        "Cookies",
        "Cookies-journal",
        "Cookies-wal",
        "Cookies-shm",
        "ant-device-registry.json",
        "plan-usage-history.json",
        "Network Persistent State",
        "TransportSecurity"
    };

    private static readonly string[] TargetFilePrefixes =
    [
        "Login Data",
        "SharedStorage",
        "DIPS",
        "declarative_performance_observer.db"
    ];

    private static readonly string[] LoginConfigKeys =
    [
        "windowSizeWasSignedIn",
        "planUsageLastTrayOpenAt",
        "lastKnownAccountUuid",
        "oauth:tokenCache",
        "oauth:tokenCacheV2"
    ];

    private static readonly string[] PreservedFileNames =
    [
        "claude_desktop_config.json",
        "git-worktrees.json",
        "Local State",
        "Preferences"
    ];

    private static readonly HashSet<string> ProtectedDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "local-agent-mode-sessions",
        "scratch-workspaces",
        "vm_bundles"
    };

    private static readonly JsonDocumentOptions StrictJson = new()
    {
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false
    };

    private static readonly JsonSerializerOptions JsonFormat = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.Create(
            UnicodeRanges.BasicLatin,
            UnicodeRanges.CjkUnifiedIdeographs,
            UnicodeRanges.CjkSymbolsandPunctuation,
            UnicodeRanges.HalfwidthandFullwidthForms,
            UnicodeRanges.GeneralPunctuation)
    };

    public static string[] DiscoverRoots(string? localAppData = null, string? roamingAppData = null)
    {
        string local = string.IsNullOrWhiteSpace(localAppData)
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : localAppData;
        string roaming = string.IsNullOrWhiteSpace(roamingAppData)
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : roamingAppData;

        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(local))
        {
            candidates.Add(Path.Combine(local, "Claude-Data", "claude_pzs8sxrjxfjjc"));
            candidates.Add(Path.Combine(local, "Claude"));
            candidates.Add(Path.Combine(local, "Packages", GuardProtocol.Family, "LocalCache", "Roaming", "Claude"));
            candidates.Add(Path.Combine(local, "Packages", GuardProtocol.Family, "LocalCache", "Local", "Claude"));
        }
        if (!string.IsNullOrWhiteSpace(roaming))
        {
            candidates.Insert(Math.Min(1, candidates.Count), Path.Combine(roaming, "Claude"));
        }

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in candidates)
        {
            if (!TryNormalizeFixedLocalPath(raw, out string full)) continue;
            if (ContainsForbiddenSegment(full)) continue;
            if (!Directory.Exists(full) || !NoReparsePointsInChain(full)) continue;
            if (seen.Add(full)) result.Add(full);
        }
        return [.. result];
    }

    public static DesktopCleanupReport Inspect(string? rootPath = null,
        string? localAppData = null, string? roamingAppData = null)
    {
        string[] discovered = DiscoverRoots(localAppData, roamingAppData);
        if (!TryResolveTargetRoot(rootPath, discovered, out string root, out string error))
        {
            return new DesktopCleanupReport(false, discovered, "", 0, 0, [], [], [], error);
        }

        var (targetDirs, targetFiles, hasReparse) = ScanRoot(root);
        if (hasReparse)
        {
            return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                "检测到目标目录树内包含符号链接或目录联接（ReparsePoint），已拒绝清理。");
        }

        long totalBytes = 0;
        var targetNames = new List<string>();
        foreach (var dir in targetDirs)
        {
            targetNames.Add(Path.GetFileName(dir) + @"\");
            totalBytes += MeasureDirectoryBytes(dir, out bool subReparse);
            if (subReparse)
            {
                return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                    "检测到子目录包含符号链接或目录联接（ReparsePoint），已拒绝清理。");
            }
        }
        foreach (var file in targetFiles)
        {
            targetNames.Add(Path.GetFileName(file));
            try { totalBytes += new FileInfo(file).Length; } catch { }
        }
        targetNames.Sort(StringComparer.OrdinalIgnoreCase);

        string[] configKeys = InspectLoginConfigKeys(root, out bool configReparse);
        if (configReparse)
        {
            return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                "检测到 config.json 为符号链接，已拒绝清理。");
        }

        string[] preserved = FindPreservedFiles(root);
        int count = targetNames.Count + (configKeys.Length > 0 ? 1 : 0);
        string summary = count == 0
            ? "未发现需要清理的 Claude Desktop 登录与缓存残留。"
            : $"只读扫描完成：发现 {targetNames.Count} 项缓存/会话残留（约 {FormatBytes(totalBytes)}）" +
              (configKeys.Length > 0 ? $" 及 {configKeys.Length} 个 config.json 登录键" : "") +
              $"；将完整保留 {preserved.Length} 项关键配置文件。";

        return new DesktopCleanupReport(false, discovered, root, targetNames.Count, totalBytes,
            [.. targetNames], configKeys, preserved, summary);
    }

    public static DesktopCleanupReport Apply(string rootPath, Func<bool>? isClaudeRunning = null,
        string? localAppData = null, string? roamingAppData = null)
    {
        string[] discovered = DiscoverRoots(localAppData, roamingAppData);

        bool running;
        try { running = (isClaudeRunning ?? ClaudePackage.Running)(); }
        catch { running = true; }
        if (running)
        {
            return new DesktopCleanupReport(false, discovered, rootPath ?? "", 0, 0, [], [], [],
                "Claude Desktop 正在运行，请先完全退出后再执行登录残留清理。");
        }

        if (string.IsNullOrWhiteSpace(rootPath))
        {
            return new DesktopCleanupReport(false, discovered, "", 0, 0, [], [], [],
                "未指定要清理的 Claude Desktop 数据目录，已拒绝清理。");
        }

        if (!TryResolveTargetRoot(rootPath, discovered, out string root, out string resolveErr))
        {
            return new DesktopCleanupReport(false, discovered, "", 0, 0, [], [], [],
                string.IsNullOrEmpty(resolveErr) ? "目标目录不在受信任的 Claude Desktop 数据目录列表中，已拒绝清理。" : resolveErr);
        }

        if (!NoReparsePointsInChain(root) || ContainsForbiddenSegment(root))
        {
            return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], [],
                "目标目录路径不受信任或包含符号链接，已中止清理。");
        }

        // Pre-validate the entire target tree for reparse points BEFORE deleting a single byte.
        var (targetDirs, targetFiles, hasTopReparse) = ScanRoot(root);
        if (hasTopReparse)
        {
            return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                "检测到目标目录包含符号链接或目录联接（ReparsePoint），已中止清理且未删除任何文件。");
        }

        foreach (var dir in targetDirs)
        {
            _ = MeasureDirectoryBytes(dir, out bool subReparse);
            if (subReparse)
            {
                return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                    "检测到目标子目录树内存在符号链接或目录联接（ReparsePoint），已中止清理且未删除任何文件。");
            }
        }
        foreach (var file in targetFiles)
        {
            if (IsReparsePoint(file))
            {
                return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                    "检测到目标文件为符号链接，已中止清理且未删除任何文件。");
            }
        }

        string configPath = Path.Combine(root, "config.json");
        if (File.Exists(configPath) && IsReparsePoint(configPath))
        {
            return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                "检测到 config.json 为符号链接，已中止清理且未删除任何文件。");
        }

        // Hash all existing preserved files BEFORE deletion.
        var preservedHashesBefore = HashPreservedFiles(root, out bool preservedReparse);
        if (preservedReparse)
        {
            return new DesktopCleanupReport(false, discovered, root, 0, 0, [], [], FindPreservedFiles(root),
                "检测到保留配置文件为符号链接，已中止清理。");
        }

        var deletedTargets = new List<string>();
        long reclaimedBytes = 0;
        int failures = 0;

        foreach (var dir in targetDirs)
        {
            string name = Path.GetFileName(dir);
            if (IsProtectedDirectoryName(name)) continue;
            long dirSize = MeasureDirectoryBytes(dir, out bool lateReparse);
            if (lateReparse || IsReparsePoint(dir))
            {
                failures++;
                continue;
            }
            try
            {
                Directory.Delete(dir, recursive: true);
                deletedTargets.Add(name + @"\");
                reclaimedBytes += dirSize;
            }
            catch
            {
                failures++;
            }
        }

        foreach (var file in targetFiles)
        {
            string name = Path.GetFileName(file);
            if (IsPreservedFileName(name) || IsReparsePoint(file)) continue;
            long size = 0;
            try { size = new FileInfo(file).Length; } catch { }
            try
            {
                File.Delete(file);
                deletedTargets.Add(name);
                reclaimedBytes += size;
            }
            catch
            {
                failures++;
            }
        }

        string[] strippedKeys = StripLoginConfigKeys(root);
        deletedTargets.Sort(StringComparer.OrdinalIgnoreCase);

        // Verify every preserved file still exists with the exact identical SHA-256 hash.
        var preservedHashesAfter = HashPreservedFiles(root, out _);
        bool preservedIntact = preservedHashesBefore.Count == preservedHashesAfter.Count;
        if (preservedIntact)
        {
            foreach (var (name, beforeHash) in preservedHashesBefore)
            {
                if (!preservedHashesAfter.TryGetValue(name, out var afterHash) ||
                    !string.Equals(beforeHash, afterHash, StringComparison.Ordinal))
                {
                    preservedIntact = false;
                    break;
                }
            }
        }

        string[] preservedList = [.. preservedHashesBefore.Keys.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)];
        if (!preservedIntact)
        {
            return new DesktopCleanupReport(false, discovered, root, deletedTargets.Count, reclaimedBytes,
                [.. deletedTargets], strippedKeys, preservedList,
                "清理后保留文件完整性校验异常，请立即核查 Claude Desktop 配置文件。");
        }

        string summary = failures == 0
            ? $"清理完成：已移除 {deletedTargets.Count} 项残留（释放 {FormatBytes(reclaimedBytes)}）" +
              (strippedKeys.Length > 0 ? $"，并从 config.json 清除 {strippedKeys.Length} 个登录键" : "") +
              $"；{preservedList.Length} 项关键配置 SHA-256 校验未变更。"
            : $"清理部分完成：已移除 {deletedTargets.Count} 项残留（释放 {FormatBytes(reclaimedBytes)}），{failures} 项因占用或权限未删除；保留配置完整性已验证。";

        return new DesktopCleanupReport(true, discovered, root, deletedTargets.Count, reclaimedBytes,
            [.. deletedTargets], strippedKeys, preservedList, summary);
    }

    private static bool TryResolveTargetRoot(string? requested, string[] discovered, out string resolved, out string error)
    {
        resolved = "";
        error = "";
        if (discovered.Length == 0)
        {
            error = "未检测到可清理的 Claude Desktop 本地数据目录。";
            return false;
        }
        if (string.IsNullOrWhiteSpace(requested))
        {
            resolved = discovered[0];
            return true;
        }
        if (!TryNormalizeFixedLocalPath(requested, out string full) || ContainsForbiddenSegment(full))
        {
            error = "指定路径不受信任，已拒绝访问。";
            return false;
        }
        foreach (var root in discovered)
        {
            if (root.Equals(full, StringComparison.OrdinalIgnoreCase))
            {
                resolved = root;
                return true;
            }
        }
        error = "指定目录不在已发现的 Claude Desktop 数据目录范围内，已拒绝清理。";
        return false;
    }

    private static (List<string> Dirs, List<string> Files, bool HasReparse) ScanRoot(string root)
    {
        var dirs = new List<string>();
        var files = new List<string>();
        bool hasReparse = false;

        try
        {
            foreach (var dir in Directory.EnumerateDirectories(root))
            {
                string name = Path.GetFileName(dir);
                if (IsProtectedDirectoryName(name)) continue;
                if (!TargetDirectories.Contains(name)) continue;
                if (IsReparsePoint(dir)) { hasReparse = true; return (dirs, files, true); }
                dirs.Add(dir);
            }

            foreach (var file in Directory.EnumerateFiles(root))
            {
                string name = Path.GetFileName(file);
                if (IsPreservedFileName(name)) continue;
                if (!IsTargetFileName(name)) continue;
                if (IsReparsePoint(file)) { hasReparse = true; return (dirs, files, true); }
                files.Add(file);
            }
        }
        catch { }

        return (dirs, files, hasReparse);
    }

    private static long MeasureDirectoryBytes(string dir, out bool hasReparse)
    {
        hasReparse = false;
        long total = 0;
        var stack = new Stack<string>();
        stack.Push(dir);

        while (stack.Count > 0)
        {
            string cur = stack.Pop();
            if (IsReparsePoint(cur))
            {
                hasReparse = true;
                return total;
            }
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(cur))
                {
                    if (IsReparsePoint(sub)) { hasReparse = true; return total; }
                    stack.Push(sub);
                }
                foreach (var file in Directory.EnumerateFiles(cur))
                {
                    if (IsReparsePoint(file)) { hasReparse = true; return total; }
                    try { total += new FileInfo(file).Length; } catch { }
                }
            }
            catch { }
        }
        return total;
    }

    private static string[] InspectLoginConfigKeys(string root, out bool isReparse)
    {
        isReparse = false;
        string path = Path.Combine(root, "config.json");
        if (!File.Exists(path)) return [];
        if (IsReparsePoint(path)) { isReparse = true; return []; }
        try
        {
            var info = new FileInfo(path);
            if (info.Length is <= 0 or > MaxConfigBytes) return [];
            string raw = File.ReadAllText(path, Encoding.UTF8);
            if (JsonNode.Parse(raw, null, StrictJson) is not JsonObject obj) return [];
            // Read-only key-name check only — never read or expose OAuth/token values!
            return LoginConfigKeys.Where(obj.ContainsKey).ToArray();
        }
        catch
        {
            return [];
        }
    }

    private static string[] StripLoginConfigKeys(string root)
    {
        string path = Path.Combine(root, "config.json");
        if (!File.Exists(path) || IsReparsePoint(path)) return [];
        try
        {
            var info = new FileInfo(path);
            if (info.Length is <= 0 or > MaxConfigBytes) return [];
            string raw = File.ReadAllText(path, Encoding.UTF8);
            if (JsonNode.Parse(raw, null, StrictJson) is not JsonObject obj) return [];

            var removed = new List<string>();
            foreach (var key in LoginConfigKeys)
            {
                if (obj.Remove(key))
                    removed.Add(key);
            }
            if (removed.Count == 0) return [];

            string tmp = path + ".ccrp-tmp-" + Guid.NewGuid().ToString("N")[..8];
            try
            {
                byte[] bytes = new UTF8Encoding(false).GetBytes(obj.ToJsonString(JsonFormat) + "\n");
                using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(flushToDisk: true);
                }
                File.Move(tmp, path, overwrite: true);
                return [.. removed];
            }
            catch
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                return [];
            }
        }
        catch
        {
            return [];
        }
    }

    private static string[] FindPreservedFiles(string root)
    {
        var found = new List<string>();
        foreach (var name in PreservedFileNames)
        {
            string full = Path.Combine(root, name);
            if (File.Exists(full) && !IsReparsePoint(full))
                found.Add(name);
        }
        return [.. found];
    }

    private static Dictionary<string, string> HashPreservedFiles(string root, out bool foundReparse)
    {
        foundReparse = false;
        var hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in PreservedFileNames)
        {
            string full = Path.Combine(root, name);
            if (!File.Exists(full)) continue;
            if (IsReparsePoint(full))
            {
                foundReparse = true;
                return hashes;
            }
            using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read);
            hashes[name] = Convert.ToHexString(SHA256.HashData(fs));
        }
        return hashes;
    }

    private static bool IsTargetFileName(string name)
    {
        if (ExactTargetFiles.Contains(name)) return true;
        foreach (var prefix in TargetFilePrefixes)
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    private static bool IsPreservedFileName(string name)
    {
        foreach (var p in PreservedFileNames)
            if (name.Equals(p, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static bool IsProtectedDirectoryName(string name) =>
        ProtectedDirNames.Contains(name) ||
        name.StartsWith("claude-code", StringComparison.OrdinalIgnoreCase);

    private static bool ContainsForbiddenSegment(string path) =>
        path.Contains("openai.codex_", StringComparison.OrdinalIgnoreCase);

    private static bool IsReparsePoint(string path)
    {
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
        catch { return true; }
    }

    private static bool NoReparsePointsInChain(string fullPath)
    {
        try
        {
            string? current = fullPath;
            while (!string.IsNullOrEmpty(current))
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    return false;
                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || parent.Equals(current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = parent;
            }
            return true;
        }
        catch { return false; }
    }

    private static bool TryNormalizeFixedLocalPath(string? path, out string full)
    {
        full = "";
        if (string.IsNullOrWhiteSpace(path)) return false;
        string s = path.Trim();
        if (s.Length is < 4 or > 260 || s.Any(char.IsControl) || s.IndexOfAny(InvalidPathChars) >= 0 ||
            s.Contains("://", StringComparison.Ordinal) ||
            !char.IsAsciiLetter(s[0]) || s[1] != ':' || s[2] is not ('\\' or '/') ||
            s.AsSpan(2).Contains(':') || !Path.IsPathFullyQualified(s))
            return false;
        try
        {
            full = Path.GetFullPath(s);
            if (full.Length is < 4 or > 260 || !char.IsAsciiLetter(full[0]) ||
                full[1] != ':' || full[2] != '\\' || full.AsSpan(2).Contains(':'))
                return false;
            return new DriveInfo(full[..3]).DriveType == DriveType.Fixed;
        }
        catch { return false; }
    }

    private static string FormatBytes(long bytes) => bytes switch
    {
        >= 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024 * 1024):F2} GB",
        >= 1024L * 1024 => $"{bytes / (1024.0 * 1024):F1} MB",
        >= 1024L => $"{bytes / 1024.0:F1} KB",
        _ => $"{bytes} B"
    };
}
