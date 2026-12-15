using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed record ClaudeCodeBinary(string Path, bool SignatureValid, string Source, string Version, string Detail);

public static class ClaudeCode
{
    public const int MaxExtraPaths = 8;
    private const string AnthropicSigner = "Anthropic, PBC";
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdRevocationCheckNone = 0x00000010;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00100000;
    private const uint CertNameSimpleDisplayType = 4;
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private static readonly string[] EditorRoots =
        [".vscode", ".vscode-insiders", ".cursor", ".windsurf", ".antigravity"];
    private static readonly char[] InvalidPathChars = ['*', '?', '<', '>', '|', '"'];

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint CbStruct;
        public IntPtr FilePath;
        public IntPtr File;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint CbStruct;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProvFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid actionId, ref WinTrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr stateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provData, uint idxSigner,
        [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint idxCert);

    [DllImport("crypt32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint CertGetNameStringW(IntPtr certContext, uint type, uint flags,
        IntPtr typePara, [Out] char[] nameString, uint nameLength);

    public static string? ResolveUserProfile(string sid)
    {
        if (string.IsNullOrWhiteSpace(sid) || sid.Length > 128 ||
            !sid.StartsWith("S-", StringComparison.OrdinalIgnoreCase))
            return null;
        for (int i = 2; i < sid.Length; ++i)
            if (!char.IsAsciiDigit(sid[i]) && sid[i] != '-') return null;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
            var raw = key?.GetValue("ProfileImagePath") as string;
            if (!TryNormalizeLocalPath(raw, out var full) || !Directory.Exists(full) || !NoReparsePointsInChain(full))
                return null;
            return full;
        }
        catch { return null; }
    }

    public static string[] ParseExtraPaths(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>(MaxExtraPaths);
        foreach (var part in raw.Split(['\r', '\n', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var entry = CleanEntry(part);
            if (entry.Length == 0) continue;
            if (!TryNormalizeClaudeExePath(entry, out var full) || !NoExistingReparsePointsInChain(full))
                continue;
            if (seen.Add(full))
            {
                result.Add(full);
                if (result.Count >= MaxExtraPaths) break;
            }
        }
        return [.. result];
    }

    public static bool ValidExtraPathsText(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return true;
        foreach (var part in raw.Split(['\r', '\n', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var entry = CleanEntry(part);
            if (entry.Length == 0) continue;
            if (!TryNormalizeClaudeExePath(entry, out var full) || !NoExistingReparsePointsInChain(full))
                return false;
        }
        return true;
    }

    public static bool IsSafeLocalFile(string path) =>
        TryNormalizeLocalPath(path, out var full) && File.Exists(full) && NoReparsePointsInChain(full);

    public static (bool Valid, string Version, string Detail) VerifyAnthropicSignature(string exePath)
    {
        string version = "";
        try
        {
            if (!TryNormalizeLocalPath(exePath, out var full) || !File.Exists(full) || !NoReparsePointsInChain(full))
                return (false, "", "文件不存在或路径不受信任");

            string productName = "";
            try
            {
                var info = FileVersionInfo.GetVersionInfo(full);
                version = (info.ProductVersion ?? "").Trim();
                if (version.Length == 0) version = (info.FileVersion ?? "").Trim();
                productName = (info.ProductName ?? "").Trim();
            }
            catch { }

            var action = GenericVerifyV2;
            IntPtr pPath = IntPtr.Zero;
            IntPtr pFile = IntPtr.Zero;
            var data = new WinTrustData
            {
                CbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                UiChoice = WtdUiNone,
                RevocationChecks = WtdRevokeNone,
                UnionChoice = WtdChoiceFile,
                StateAction = WtdStateActionVerify,
                ProvFlags = WtdRevocationCheckNone | WtdCacheOnlyUrlRetrieval
            };

            try
            {
                pPath = Marshal.StringToHGlobalUni(full);
                var fileInfo = new WinTrustFileInfo
                {
                    CbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                    FilePath = pPath
                };
                pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
                Marshal.StructureToPtr(fileInfo, pFile, false);
                data.File = pFile;

                int status = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                if (status != 0)
                    return (false, version, "签名无效或文件已损坏");

                string signer = ReadSignerSimpleName(data.StateData);
                if (!signer.Equals(AnthropicSigner, StringComparison.OrdinalIgnoreCase))
                    return (false, version, "非 Anthropic 官方签名");

                if (productName.Length > 0 && !productName.Contains("Claude", StringComparison.OrdinalIgnoreCase))
                    return (false, version, "非 Claude 官方程序");

                return (true, version, "Anthropic, PBC 官方签名有效");
            }
            finally
            {
                if (data.StateData != IntPtr.Zero)
                {
                    data.StateAction = WtdStateActionClose;
                    WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                }
                if (pFile != IntPtr.Zero) Marshal.FreeHGlobal(pFile);
                if (pPath != IntPtr.Zero) Marshal.FreeHGlobal(pPath);
            }
        }
        catch
        {
            return (false, version, "签名校验失败");
        }
    }

    public static IReadOnlyList<(string Path, string Source)> EnumerateCandidates(string? userProfile = null, IEnumerable<string>? extraPaths = null)
    {
        var profile = string.IsNullOrWhiteSpace(userProfile)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : userProfile;

        var candidates = new List<(string Path, string Source)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddFile(string? candidate, string source)
        {
            if (string.IsNullOrWhiteSpace(candidate)) return;
            if (!TryNormalizeLocalPath(candidate, out var full) || !File.Exists(full) || !NoReparsePointsInChain(full))
                return;
            if (seen.Add(full)) candidates.Add((full, source));
        }

        void AddMatchingDirs(string parent, string dirPattern, string relativeExe, string source)
        {
            try
            {
                if (!Directory.Exists(parent) || !NoReparsePointsInChain(parent)) return;
                foreach (var dir in Directory.EnumerateDirectories(parent, dirPattern))
                    AddFile(Path.Combine(dir, relativeExe), source);
            }
            catch { }
        }

        void AddMatchingFiles(string parent, string filePattern, string source)
        {
            try
            {
                if (!Directory.Exists(parent) || !NoReparsePointsInChain(parent)) return;
                foreach (var file in Directory.EnumerateFiles(parent, filePattern))
                    AddFile(file, source);
            }
            catch { }
        }

        static bool IsReparseDir(string dir)
        {
            try { return (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0; }
            catch { return true; }
        }

        void AddClaudeCodeTree(string root, string source)
        {
            const int maxPerLevel = 64;
            try
            {
                if (!Directory.Exists(root) || !NoReparsePointsInChain(root)) return;
                AddFile(Path.Combine(root, "claude.exe"), source);
                int level1Count = 0;
                foreach (var d1 in Directory.EnumerateDirectories(root))
                {
                    if (++level1Count > maxPerLevel) break;
                    if (IsReparseDir(d1)) continue;
                    AddFile(Path.Combine(d1, "claude.exe"), source);
                    try
                    {
                        int level2Count = 0;
                        foreach (var d2 in Directory.EnumerateDirectories(d1))
                        {
                            if (++level2Count > maxPerLevel) break;
                            if (IsReparseDir(d2)) continue;
                            AddFile(Path.Combine(d2, "claude.exe"), source);
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        bool hasProfile = TryNormalizeLocalPath(profile, out var profileDir) && Directory.Exists(profileDir);
        if (hasProfile)
        {
            // 1. npm
            AddFile(Path.Combine(profileDir, "AppData", "Roaming", "npm", "node_modules",
                "@anthropic-ai", "claude-code", "bin", "claude.exe"), "npm");
            AddFile(Path.Combine(profileDir, "AppData", "Roaming", "npm", "node_modules",
                "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "npm");

            // 2. Native installer
            AddFile(Path.Combine(profileDir, ".local", "bin", "claude.exe"), "原生安装");
            var nativeVersions = Path.Combine(profileDir, ".local", "share", "claude", "versions");
            AddMatchingDirs(nativeVersions, "*", "claude.exe", "原生安装");
            AddMatchingFiles(nativeVersions, "claude*.exe", "原生安装");

            // 3. Local programs
            AddFile(Path.Combine(profileDir, "AppData", "Local", "Programs", "claude", "claude.exe"), "本地安装");
            AddFile(Path.Combine(profileDir, "AppData", "Local", "AnthropicClaude", "claude.exe"), "本地安装");

            // 4. WinGet packages
            AddMatchingDirs(Path.Combine(profileDir, "AppData", "Local", "Microsoft", "WinGet", "Packages"),
                "Anthropic.ClaudeCode*", "claude.exe", "WinGet");
        }

        // 5. Extra custom paths (must be existing safe local claude.exe, bounded to MaxExtraPaths)
        if (extraPaths != null)
        {
            int count = 0;
            foreach (var extra in extraPaths)
            {
                if (++count > MaxExtraPaths) break;
                var cleaned = CleanEntry(extra);
                if (TryNormalizeClaudeExePath(cleaned, out var full))
                    AddFile(full, "自定义");
            }
        }

        if (hasProfile)
        {
            // 6. Claude Desktop bundled Claude Code (0/1/2-level trees including migrated Claude-Data)
            AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Local", "Claude-Data",
                "claude_pzs8sxrjxfjjc", "claude-code"), "Desktop 内置");
            AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Local", "Claude-Data",
                "claude_pzs8sxrjxfjjc", "claude-code-spare"), "Desktop 内置");
            AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Local", "Claude-Data",
                "claude-code"), "Desktop 内置");
            AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Roaming", "Claude",
                "claude-code"), "Desktop 内置");
            AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Local", "Packages",
                GuardProtocol.Family, "LocalCache", "Roaming", "Claude", "claude-code"), "Desktop 内置");

            // 7. IDE extensions
            foreach (var editor in EditorRoots)
            {
                AddMatchingDirs(Path.Combine(profileDir, editor, "extensions"),
                    "anthropic.claude-code*", Path.Combine("resources", "native-binary", "claude.exe"), "编辑器扩展");
            }
        }

        return candidates;
    }

    public static IReadOnlyList<ClaudeCodeBinary> Discover(string? userProfile = null, IEnumerable<string>? extraPaths = null)
    {
        var candidates = EnumerateCandidates(userProfile, extraPaths);
        var results = new List<ClaudeCodeBinary>(candidates.Count);
        foreach (var (path, source) in candidates)
        {
            var (valid, version, detail) = VerifyAnthropicSignature(path);
            results.Add(new ClaudeCodeBinary(path, valid, source, version, detail));
        }

        return results
            .OrderByDescending(b => b.SignatureValid)
            .ThenBy(b => SourcePriority(b.Source))
            .ToArray();
    }

    public static ClaudeCodeBinary? SelectPrimary(IReadOnlyList<ClaudeCodeBinary> discovered)
    {
        var valid = discovered
            .Where(b => b.SignatureValid)
            .OrderBy(b => SourcePriority(b.Source))
            .ToArray();
        if (valid.Length == 0) return null;

        var byPath = new Dictionary<string, ClaudeCodeBinary>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in valid)
        {
            try { byPath.TryAdd(Path.GetFullPath(item.Path), item); }
            catch { }
        }

        var rawPath = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(rawPath))
        {
            foreach (var segment in rawPath.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var dir = CleanEntry(segment);
                if (dir.Length == 0) continue;
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    string direct = Path.GetFullPath(Path.Combine(dir, "claude.exe"));
                    if (byPath.TryGetValue(direct, out var directMatch))
                        return directMatch;
                    if (File.Exists(direct))
                    {
                        var resolved = new FileInfo(direct).ResolveLinkTarget(returnFinalTarget: true);
                        if (resolved != null && byPath.TryGetValue(Path.GetFullPath(resolved.FullName), out var linkMatch))
                            return linkMatch;
                    }
                    if (File.Exists(Path.Combine(dir, "claude.cmd")) || File.Exists(Path.Combine(dir, "claude.ps1")))
                    {
                        string npmActive = Path.GetFullPath(Path.Combine(dir, "node_modules", "@anthropic-ai",
                            "claude-code", "bin", "claude.exe"));
                        if (byPath.TryGetValue(npmActive, out var npmMatch))
                            return npmMatch;
                        string npmPlatform = Path.GetFullPath(Path.Combine(dir, "node_modules", "@anthropic-ai",
                            "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"));
                        if (byPath.TryGetValue(npmPlatform, out var npmPlatformMatch))
                            return npmPlatformMatch;
                    }
                }
                catch { }
            }
        }

        return valid[0];
    }

    private static int SourcePriority(string source) => source switch
    {
        "npm" => 0,
        "原生安装" => 1,
        "本地安装" => 2,
        "WinGet" => 3,
        "自定义" => 4,
        "Desktop 内置" => 5,
        "编辑器扩展" => 6,
        _ => 7
    };

    private static string ReadSignerSimpleName(IntPtr stateData)
    {
        if (stateData == IntPtr.Zero) return "";
        IntPtr prov = WTHelperProvDataFromStateData(stateData);
        if (prov == IntPtr.Zero) return "";
        IntPtr signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if (signer == IntPtr.Zero) return "";
        IntPtr provCert = WTHelperGetProvCertFromChain(signer, 0);
        if (provCert == IntPtr.Zero) return "";
        IntPtr certContext = Marshal.ReadIntPtr(provCert, IntPtr.Size);
        if (certContext == IntPtr.Zero) return "";
        var buffer = new char[256];
        uint count = CertGetNameStringW(certContext, CertNameSimpleDisplayType, 0, IntPtr.Zero, buffer, (uint)buffer.Length);
        return count > 1 ? new string(buffer, 0, Math.Min((int)count - 1, buffer.Length)) : "";
    }

    private static string CleanEntry(string? entry)
    {
        if (string.IsNullOrWhiteSpace(entry)) return "";
        var trimmed = entry.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
            trimmed = trimmed[1..^1].Trim();
        return trimmed;
    }

    private static bool TryNormalizeLocalPath(string? path, out string full)
    {
        full = "";
        if (string.IsNullOrWhiteSpace(path)) return false;
        var s = path.Trim();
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

    private static bool TryNormalizeClaudeExePath(string? path, out string full) =>
        TryNormalizeLocalPath(path, out full) &&
        full.EndsWith(@"\claude.exe", StringComparison.OrdinalIgnoreCase);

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

    private static bool NoExistingReparsePointsInChain(string fullPath)
    {
        try
        {
            string? current = fullPath;
            while (!string.IsNullOrEmpty(current))
            {
                try
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                        return false;
                }
                catch (FileNotFoundException) { }
                catch (DirectoryNotFoundException) { }
                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || parent.Equals(current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = parent;
            }
            return true;
        }
        catch { return false; }
    }
}
