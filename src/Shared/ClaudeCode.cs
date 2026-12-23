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
    private static readonly string[] EnvRootKeys =
        ["NPM_CONFIG_PREFIX", "NVM_SYMLINK", "NVM_HOME", "FNM_DIR", "PNPM_HOME", "VOLTA_HOME", "BUN_INSTALL"];
    private static readonly char[] InvalidPathChars = ['*', '?', '<', '>', '|', '"'];
    private enum VerifyOutcome
    {
        Valid = 0,
        WinTrustError = 1,
        NotAnthropic = 2,
        NotClaude = 3
    }

    private const int MaxSignatureCacheEntries = 256;
    private const long FailedSignatureRetryMs = 30_000;
    internal const int CertEUntrustedRoot = unchecked((int)0x800B0109);
    internal const int CertEChaining = unchecked((int)0x800B010A);
    private readonly record struct SignatureCacheEntry(long Ticks, long Length, string Version, int TrustStatus,
        string Signer, string ProductName, long VerifiedAt);
    private static readonly object SignatureCacheSync = new();
    private static readonly Dictionary<string, SignatureCacheEntry> SignatureCache = new(StringComparer.OrdinalIgnoreCase);
    private static long signatureCacheHits;
    internal static long SignatureCacheHits => Volatile.Read(ref signatureCacheHits);
    internal static void ClearSignatureCache()
    {
        lock (SignatureCacheSync) SignatureCache.Clear();
        Interlocked.Exchange(ref signatureCacheHits, 0);
    }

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

    private static bool IsValidSid(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid) || sid.Length > 128 ||
            !sid.StartsWith("S-", StringComparison.OrdinalIgnoreCase))
            return false;
        for (int i = 2; i < sid.Length; ++i)
            if (!char.IsAsciiDigit(sid[i]) && sid[i] != '-') return false;
        return true;
    }

    public static string? ResolveUserProfile(string sid)
    {
        if (!IsValidSid(sid)) return null;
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

    public static bool IsValidAnthropicDesktopExe(string path) =>
        TryNormalizeLocalPath(path, out var full) &&
        full.EndsWith(@"\Claude.exe", StringComparison.OrdinalIgnoreCase) &&
        File.Exists(full) && NoReparsePointsInChain(full) &&
        VerifyAnthropicSignature(full).Valid;

    public static string FormatSource(string? source) => source switch
    {
        "原生安装" => L10n.T("原生安装", "Native Install", "Нативная установка"),
        "本地安装" => L10n.T("本地安装", "Local Install", "Локальная установка"),
        "自定义" => L10n.T("自定义", "Custom", "Пользовательский"),
        "Desktop 内置" => L10n.T("Desktop 内置", "Desktop Bundled", "Встроен в Desktop"),
        "编辑器扩展" => L10n.T("编辑器扩展", "IDE Extension", "Расширение IDE"),
        "JetBrains 插件" => L10n.T("JetBrains 插件", "JetBrains Plugin", "Плагин JetBrains"),
        _ => source ?? ""
    };

    internal static string DescribeTrustFailure(int status) => status switch
    {
        unchecked((int)0x80096010) => L10n.T(
            "文件内容与签名哈希不匹配（可能下载受损或被改动）",
            "File hash does not match digital signature (corrupted download or modified)",
            "Хэш файла не совпадает с цифровой подписью (файл повреждён или изменён)"),
        unchecked((int)0x800B0100) => L10n.T(
            "未包含有效的数字签名",
            "Missing valid digital signature",
            "Отсутствует действительная цифровая подпись"),
        unchecked((int)0x800B0101) or unchecked((int)0x800B0109) or unchecked((int)0x800B010A) => L10n.T(
            "签名证书已过期或不受系统信任",
            "Signing certificate is expired or untrusted by Windows",
            "Сертификат подписи истёк или не пользуется доверием системы"),
        unchecked((int)0x800B010C) => L10n.T(
            "签名证书已被吊销",
            "Signing certificate has been revoked",
            "Сертификат подписи отозван"),
        unchecked((int)0x800B0111) => L10n.T(
            "签名证书已被系统明确拒绝",
            "Signing certificate is explicitly distrusted by Windows",
            "Сертификат подписи явно отклонён системой"),
        _ => L10n.T(
            "签名无效或文件已损坏",
            "Invalid signature or corrupted file",
            "Недействительная подпись или повреждённый файл")
    };

    private static string FormatOutcome(VerifyOutcome outcome, int trustStatus) => outcome switch
    {
        VerifyOutcome.Valid => L10n.T("Anthropic, PBC 官方签名有效", "Valid official Anthropic, PBC signature", "Действительная официальная подпись Anthropic, PBC"),
        VerifyOutcome.WinTrustError => DescribeTrustFailure(trustStatus),
        VerifyOutcome.NotAnthropic => L10n.T("非 Anthropic 官方签名", "Not officially signed by Anthropic", "Подписано не официальным сертификатом Anthropic"),
        VerifyOutcome.NotClaude => L10n.T("非 Claude 官方程序", "Not an official Claude binary", "Не является официальным исполняемым файлом Claude"),
        _ => L10n.T("签名校验失败", "Signature verification failed", "Ошибка проверки цифровой подписи")
    };

    internal static (bool Valid, string Detail) EvaluateTrustDecision(
        int trustStatus, string signer, string productName, bool allowMsixColdChainFallback)
    {
        var (valid, outcome) = EvaluateTrustOutcome(trustStatus, signer, productName, allowMsixColdChainFallback);
        return (valid, FormatOutcome(outcome, trustStatus));
    }

    private static (bool Valid, VerifyOutcome Outcome) EvaluateTrustOutcome(
        int trustStatus, string signer, string productName, bool allowMsixColdChainFallback)
    {
        bool coldChainAllowed = allowMsixColdChainFallback &&
            trustStatus is CertEUntrustedRoot or CertEChaining;
        if (trustStatus != 0 && !coldChainAllowed)
            return (false, VerifyOutcome.WinTrustError);
        if (!string.Equals(signer, AnthropicSigner, StringComparison.OrdinalIgnoreCase))
            return (false, VerifyOutcome.NotAnthropic);
        if (coldChainAllowed)
        {
            if (string.IsNullOrWhiteSpace(productName) ||
                !productName.Contains("Claude", StringComparison.OrdinalIgnoreCase))
                return (false, VerifyOutcome.NotClaude);
        }
        else if (productName.Length > 0 && !productName.Contains("Claude", StringComparison.OrdinalIgnoreCase))
        {
            return (false, VerifyOutcome.NotClaude);
        }
        return (true, VerifyOutcome.Valid);
    }

    public static (bool Valid, string Version, string Detail) VerifyAnthropicSignature(string exePath) =>
        VerifyAnthropicSignature(exePath, allowMsixColdChainFallback: false);

    public static (bool Valid, string Version, string Detail) VerifyAnthropicSignature(
        string exePath, bool allowMsixColdChainFallback) =>
        VerifyAnthropicSignature(exePath, allowMsixColdChainFallback, static () => Environment.TickCount64);

    internal static (bool Valid, string Version, string Detail) VerifyAnthropicSignature(
        string exePath, bool allowMsixColdChainFallback, Func<long> monotonicMilliseconds)
    {
        string version = "";
        try
        {
            if (!TryNormalizeLocalPath(exePath, out var full) || !File.Exists(full) || !NoReparsePointsInChain(full))
                return (false, "", L10n.T("文件不存在或路径不受信任", "File not found or untrusted path", "Файл не найден или путь не является доверенным"));

            long ticksBefore, lengthBefore;
            try
            {
                var before = new FileInfo(full);
                if (!before.Exists) return (false, "", L10n.T("文件不存在或路径不受信任", "File not found or untrusted path", "Файл не найден или путь не является доверенным"));
                ticksBefore = before.LastWriteTimeUtc.Ticks;
                lengthBefore = before.Length;
            }
            catch { return (false, "", L10n.T("文件不存在或路径不受信任", "File not found or untrusted path", "Файл не найден или путь не является доверенным")); }

            string cacheKey = (allowMsixColdChainFallback ? "msix:" : "std:") + full;
            lock (SignatureCacheSync)
            {
                if (SignatureCache.TryGetValue(cacheKey, out var hit) &&
                    hit.Ticks == ticksBefore && hit.Length == lengthBefore)
                {
                    var (hitValid, hitOutcome) = EvaluateTrustOutcome(hit.TrustStatus, hit.Signer, hit.ProductName, allowMsixColdChainFallback);
                    // During an update, Windows can temporarily fail to build the signing chain
                    // without changing the executable. Reads do not extend the retry deadline.
                    if (hitValid || monotonicMilliseconds() - hit.VerifiedAt is >= 0 and < FailedSignatureRetryMs)
                    {
                        Interlocked.Increment(ref signatureCacheHits);
                        return (hitValid, hit.Version, FormatOutcome(hitOutcome, hit.TrustStatus));
                    }
                    SignatureCache.Remove(cacheKey);
                }
            }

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

            string signer = "";
            int trustStatus = 0;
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

                trustStatus = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                if (trustStatus is 0 or CertEUntrustedRoot or CertEChaining)
                    signer = ReadSignerSimpleName(data.StateData);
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

            var (valid, outcome) = EvaluateTrustOutcome(trustStatus, signer, productName, allowMsixColdChainFallback);

            try
            {
                var after = new FileInfo(full);
                if (!after.Exists || !NoReparsePointsInChain(full) ||
                    after.LastWriteTimeUtc.Ticks != ticksBefore || after.Length != lengthBefore)
                    return (false, version, L10n.T("文件在签名校验期间发生变化", "File changed during signature verification", "Файл изменился во время проверки подписи"));
                lock (SignatureCacheSync)
                {
                    if (SignatureCache.Count >= MaxSignatureCacheEntries && !SignatureCache.ContainsKey(cacheKey))
                        SignatureCache.Clear();
                    SignatureCache[cacheKey] = new SignatureCacheEntry(ticksBefore, lengthBefore, version, trustStatus,
                        signer, productName, monotonicMilliseconds());
                }
            }
            catch
            {
                return (false, version, L10n.T("签名校验失败", "Signature verification failed", "Ошибка проверки цифровой подписи"));
            }
            return (valid, version, FormatOutcome(outcome, trustStatus));
        }
        catch
        {
            return (false, version, L10n.T("签名校验失败", "Signature verification failed", "Ошибка проверки цифровой подписи"));
        }
    }

    public static IReadOnlyList<(string Path, string Source)> EnumerateCandidates(
        string? userProfile = null, IEnumerable<string>? extraPaths = null, string? userSid = null) =>
        EnumerateCandidates(userProfile, extraPaths, userSid, envOverrides: null);

    public static IReadOnlyList<(string Path, string Source)> EnumerateCandidates(
        string? userProfile, IEnumerable<string>? extraPaths, string? userSid,
        IReadOnlyDictionary<string, string>? envOverrides)
    {
        var realProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var profile = string.IsNullOrWhiteSpace(userProfile) ? realProfile : userProfile;

        var candidates = new List<(string Path, string Source)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddFile(string? candidate, string source)
        {
            if (string.IsNullOrWhiteSpace(candidate)) return;
            if (!TryNormalizeLocalPath(candidate, out var full) || !File.Exists(full) || !NoReparsePointsInChain(full))
                return;
            if (seen.Add(full)) candidates.Add((full, source));
        }

        void AddLinkTarget(string linkPath, string source)
        {
            try
            {
                if (!TryNormalizeLocalPath(linkPath, out var normalizedLink) || !File.Exists(normalizedLink))
                    return;
                var info = new FileInfo(normalizedLink);
                var target = info.ResolveLinkTarget(returnFinalTarget: true);
                string resolvedPath = target?.FullName ?? normalizedLink;
                if (TryNormalizeClaudeExePath(resolvedPath, out var finalPath))
                    AddFile(finalPath, source);
            }
            catch { }
        }

        void AddMatchingDirs(string parent, string dirPattern, string relativeExe, string source)
        {
            try
            {
                if (!Directory.Exists(parent) || !NoReparsePointsInChain(parent)) return;
                int count = 0;
                foreach (var dir in Directory.EnumerateDirectories(parent, dirPattern))
                {
                    if (++count > 64) break;
                    if (IsReparseDir(dir)) continue;
                    AddFile(Path.Combine(dir, relativeExe), source);
                }
            }
            catch { }
        }

        void AddMatchingFiles(string parent, string filePattern, string source, Func<string, bool>? filter = null)
        {
            try
            {
                if (!Directory.Exists(parent) || !NoReparsePointsInChain(parent)) return;
                int count = 0;
                foreach (var file in Directory.EnumerateFiles(parent, filePattern))
                {
                    if (++count > 128) break;
                    if (filter != null && !filter(Path.GetFileName(file))) continue;
                    AddFile(file, source);
                }
            }
            catch { }
        }

        static bool IsReparseDir(string dir)
        {
            try { return (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0; }
            catch { return true; }
        }

        static bool IsNativeVersionExe(string fileName)
        {
            if (fileName.StartsWith("claude", StringComparison.OrdinalIgnoreCase) &&
                fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                return true;
            if (!fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || fileName.Length <= 4)
                return false;
            var stem = fileName.AsSpan(0, fileName.Length - 4);
            if (!char.IsAsciiDigit(stem[0])) return false;
            foreach (char c in stem)
                if (!char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_')) return false;
            return true;
        }

        void AddNpmPackageDir(string packageDir, string source)
        {
            AddFile(Path.Combine(packageDir, "bin", "claude.exe"), source);
            AddFile(Path.Combine(packageDir, "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), source);
        }

        void AddNodeModulesRoot(string nodeModules, string source)
        {
            AddNpmPackageDir(Path.Combine(nodeModules, "@anthropic-ai", "claude-code"), source);
        }

        void AddPrefixRoot(string prefixRoot, string source)
        {
            AddFile(Path.Combine(prefixRoot, "claude.exe"), source);
            AddNodeModulesRoot(Path.Combine(prefixRoot, "node_modules"), source);
            AddNodeModulesRoot(prefixRoot, source);
        }

        void AddClaudeCodeTree(string root, string source, int maxDepth = 2)
        {
            const int maxPerLevel = 64;
            void Walk(string dir, int depth)
            {
                AddFile(Path.Combine(dir, "claude.exe"), source);
                if (depth >= maxDepth) return;
                try
                {
                    int count = 0;
                    foreach (var sub in Directory.EnumerateDirectories(dir))
                    {
                        if (++count > maxPerLevel) break;
                        if (IsReparseDir(sub)) continue;
                        Walk(sub, depth + 1);
                    }
                }
                catch { }
            }
            try
            {
                if (!Directory.Exists(root) || !NoReparsePointsInChain(root)) return;
                Walk(root, 0);
            }
            catch { }
        }

        bool hasProfile = TryNormalizeLocalPath(profile, out var profileDir) && Directory.Exists(profileDir);
        bool includeMachineEnv = envOverrides == null &&
            (!string.IsNullOrWhiteSpace(userSid) ||
             string.IsNullOrWhiteSpace(userProfile) ||
             (hasProfile && !string.IsNullOrWhiteSpace(realProfile) &&
              profileDir.Equals(Path.GetFullPath(realProfile), StringComparison.OrdinalIgnoreCase)));

        if (hasProfile)
        {
            // 1. npm (default Roaming\npm + ~/.npmrc prefix)
            AddNodeModulesRoot(Path.Combine(profileDir, "AppData", "Roaming", "npm", "node_modules"), "npm");
            if (TryReadNpmrcPrefix(profileDir, out var npmrcPrefix))
                AddPrefixRoot(npmrcPrefix, "npm");

            // 2. Native installer & ~/.claude local channels
            AddFile(Path.Combine(profileDir, ".local", "bin", "claude.exe"), "原生安装");
            AddFile(Path.Combine(profileDir, ".claude", "bin", "claude.exe"), "原生安装");
            AddFile(Path.Combine(profileDir, ".claude", "local", "claude.exe"), "原生安装");
            AddNodeModulesRoot(Path.Combine(profileDir, ".claude", "local", "node_modules"), "原生安装");
            var nativeVersions = Path.Combine(profileDir, ".local", "share", "claude", "versions");
            AddMatchingDirs(nativeVersions, "*", "claude.exe", "原生安装");
            AddMatchingFiles(nativeVersions, "*.exe", "原生安装", IsNativeVersionExe);

            // 3. Local programs
            AddFile(Path.Combine(profileDir, "AppData", "Local", "Programs", "claude", "claude.exe"), "本地安装");
            AddFile(Path.Combine(profileDir, "AppData", "Local", "AnthropicClaude", "claude.exe"), "本地安装");

            // 4. Node version managers & alternative package managers
            foreach (var appData in new[] { "Roaming", "Local" })
            {
                AddMatchingDirs(Path.Combine(profileDir, "AppData", appData, "nvm"), "*",
                    Path.Combine("node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), "nvm");
                AddMatchingDirs(Path.Combine(profileDir, "AppData", appData, "nvm"), "*",
                    Path.Combine("node_modules", "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "nvm");

                AddMatchingDirs(Path.Combine(profileDir, "AppData", appData, "fnm", "node-versions"), "*",
                    Path.Combine("installation", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), "fnm");
                AddMatchingDirs(Path.Combine(profileDir, "AppData", appData, "fnm", "node-versions"), "*",
                    Path.Combine("installation", "node_modules", "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "fnm");
            }
            AddMatchingDirs(Path.Combine(profileDir, ".fnm", "node-versions"), "*",
                Path.Combine("installation", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), "fnm");
            AddMatchingDirs(Path.Combine(profileDir, ".fnm", "node-versions"), "*",
                Path.Combine("installation", "node_modules", "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "fnm");

            AddFile(Path.Combine(profileDir, "AppData", "Local", "Volta", "bin", "claude.exe"), "Volta");
            AddNpmPackageDir(Path.Combine(profileDir, "AppData", "Local", "Volta", "tools", "image", "packages", "@anthropic-ai", "claude-code"), "Volta");

            AddFile(Path.Combine(profileDir, "AppData", "Local", "pnpm", "claude.exe"), "pnpm");
            AddMatchingDirs(Path.Combine(profileDir, "AppData", "Local", "pnpm", "global"), "*",
                Path.Combine("node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), "pnpm");
            AddMatchingDirs(Path.Combine(profileDir, "AppData", "Local", "pnpm", "global"), "*",
                Path.Combine("node_modules", "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "pnpm");

            AddFile(Path.Combine(profileDir, ".bun", "bin", "claude.exe"), "Bun");
            AddNodeModulesRoot(Path.Combine(profileDir, ".bun", "install", "global", "node_modules"), "Bun");

            AddClaudeCodeTree(Path.Combine(profileDir, "scoop", "apps", "claude-code"), "Scoop", maxDepth: 2);
            if (includeMachineEnv)
                AddClaudeCodeTree(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "scoop", "apps", "claude-code"), "Scoop", maxDepth: 2);

            // User environment roots (Session-0 safe via HKU\<SID>\Environment, or HKCU\Environment)
            var env = envOverrides ?? (includeMachineEnv ? ReadUserEnvironment(userSid) : null);
            if (env != null)
            {
                if (TryGetSafeEnvRoot(env, "NPM_CONFIG_PREFIX", profileDir, out var npmPrefix))
                    AddPrefixRoot(npmPrefix, "npm");
                if (TryGetSafeEnvRoot(env, "NVM_SYMLINK", profileDir, out var nvmLink, resolveDirectoryLink: true))
                    AddPrefixRoot(nvmLink, "nvm");
                if (TryGetSafeEnvRoot(env, "NVM_HOME", profileDir, out var nvmHome))
                {
                    AddMatchingDirs(nvmHome, "*", Path.Combine("node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), "nvm");
                    AddMatchingDirs(nvmHome, "*", Path.Combine("node_modules", "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "nvm");
                }
                if (TryGetSafeEnvRoot(env, "FNM_DIR", profileDir, out var fnmDir))
                {
                    AddMatchingDirs(Path.Combine(fnmDir, "node-versions"), "*",
                        Path.Combine("installation", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), "fnm");
                    AddMatchingDirs(Path.Combine(fnmDir, "node-versions"), "*",
                        Path.Combine("installation", "node_modules", "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "fnm");
                }
                if (TryGetSafeEnvRoot(env, "PNPM_HOME", profileDir, out var pnpmHome))
                {
                    AddPrefixRoot(pnpmHome, "pnpm");
                    AddMatchingDirs(Path.Combine(pnpmHome, "global"), "*",
                        Path.Combine("node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"), "pnpm");
                    AddMatchingDirs(Path.Combine(pnpmHome, "global"), "*",
                        Path.Combine("node_modules", "@anthropic-ai", "claude-code", "node_modules", "@anthropic-ai", "claude-code-win32-x64", "claude.exe"), "pnpm");
                }
                if (TryGetSafeEnvRoot(env, "VOLTA_HOME", profileDir, out var voltaHome))
                {
                    AddFile(Path.Combine(voltaHome, "bin", "claude.exe"), "Volta");
                    AddNpmPackageDir(Path.Combine(voltaHome, "tools", "image", "packages", "@anthropic-ai", "claude-code"), "Volta");
                }
                if (TryGetSafeEnvRoot(env, "BUN_INSTALL", profileDir, out var bunInstall))
                {
                    AddFile(Path.Combine(bunInstall, "bin", "claude.exe"), "Bun");
                    AddNodeModulesRoot(Path.Combine(bunInstall, "install", "global", "node_modules"), "Bun");
                }
            }

            // 5. WinGet packages + Links (resolved safely to final non-reparse claude.exe)
            AddMatchingDirs(Path.Combine(profileDir, "AppData", "Local", "Microsoft", "WinGet", "Packages"),
                "Anthropic.ClaudeCode*", "claude.exe", "WinGet");
            AddLinkTarget(Path.Combine(profileDir, "AppData", "Local", "Microsoft", "WinGet", "Links", "claude.exe"), "WinGet");
        }

        // 6. Extra custom paths (must be existing safe local claude.exe, bounded to MaxExtraPaths)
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
            // 7. Claude Desktop bundled Claude Code (0/1/2-level trees including migrated Claude-Data)
            foreach (var family in GuardProtocol.DesktopFamilies)
            {
                var data = Path.Combine(profileDir, "AppData", "Local", "Claude-Data", family.ToLowerInvariant());
                AddClaudeCodeTree(Path.Combine(data, "claude-code"), "Desktop 内置");
                AddClaudeCodeTree(Path.Combine(data, "claude-code-spare"), "Desktop 内置");
            }
            AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Local", "Claude-Data",
                "claude-code"), "Desktop 内置");
            AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Roaming", "Claude",
                "claude-code"), "Desktop 内置");
            foreach (var family in GuardProtocol.DesktopFamilies)
                AddClaudeCodeTree(Path.Combine(profileDir, "AppData", "Local", "Packages",
                    family, "LocalCache", "Roaming", "Claude", "claude-code"), "Desktop 内置");

            // 8. IDE extensions (VS Code family + JetBrains plugins)
            foreach (var editor in EditorRoots)
            {
                AddMatchingDirs(Path.Combine(profileDir, editor, "extensions"),
                    "anthropic.claude-code*", Path.Combine("resources", "native-binary", "claude.exe"), "编辑器扩展");
            }
            try
            {
                var jbRoot = Path.Combine(profileDir, "AppData", "Roaming", "JetBrains");
                if (Directory.Exists(jbRoot) && NoReparsePointsInChain(jbRoot))
                {
                    int ideCount = 0;
                    foreach (var ideDir in Directory.EnumerateDirectories(jbRoot))
                    {
                        if (++ideCount > 32) break;
                        if (IsReparseDir(ideDir)) continue;
                        var pluginsDir = Path.Combine(ideDir, "plugins");
                        if (!Directory.Exists(pluginsDir) || IsReparseDir(pluginsDir)) continue;
                        int pluginCount = 0;
                        foreach (var pluginDir in Directory.EnumerateDirectories(pluginsDir))
                        {
                            if (++pluginCount > 64) break;
                            if (IsReparseDir(pluginDir)) continue;
                            var name = Path.GetFileName(pluginDir);
                            if (!name.Contains("claude", StringComparison.OrdinalIgnoreCase) &&
                                !name.Contains("anthropic", StringComparison.OrdinalIgnoreCase))
                                continue;
                            AddClaudeCodeTree(pluginDir, "JetBrains 插件", maxDepth: 3);
                        }
                    }
                }
            }
            catch { }
        }

        return candidates;
    }

    public static IReadOnlyList<ClaudeCodeBinary> Discover(
        string? userProfile = null, IEnumerable<string>? extraPaths = null, string? userSid = null)
    {
        var candidates = EnumerateCandidates(userProfile, extraPaths, userSid);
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
        "nvm" => 3,
        "fnm" => 4,
        "Volta" => 5,
        "pnpm" => 6,
        "Bun" => 7,
        "Scoop" => 8,
        "WinGet" => 9,
        "自定义" => 10,
        "Desktop 内置" => 11,
        "编辑器扩展" => 12,
        "JetBrains 插件" => 13,
        _ => 14
    };

    private static Dictionary<string, string> ReadUserEnvironment(string? userSid)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var key = IsValidSid(userSid)
                ? Registry.Users.OpenSubKey($@"{userSid}\Environment")
                : Registry.CurrentUser.OpenSubKey("Environment");
            if (key == null) return result;
            foreach (var name in EnvRootKeys)
            {
                if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string val &&
                    !string.IsNullOrWhiteSpace(val))
                    result[name] = val;
            }
        }
        catch { }
        return result;
    }

    private static bool TryReadNpmrcPrefix(string profileDir, out string prefixDir)
    {
        prefixDir = "";
        try
        {
            var npmrc = Path.Combine(profileDir, ".npmrc");
            if (!File.Exists(npmrc) || !NoReparsePointsInChain(npmrc)) return false;
            var fi = new FileInfo(npmrc);
            if (fi.Length is <= 0 or > 65536) return false;
            foreach (var rawLine in File.ReadLines(npmrc))
            {
                var line = rawLine.Trim();
                if (line.Length == 0 || line[0] is '#' or ';') continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                var key = line[..eq].Trim();
                if (!key.Equals("prefix", StringComparison.OrdinalIgnoreCase)) continue;
                var val = CleanEntry(line[(eq + 1)..]);
                if (TryNormalizeSafeRoot(val, profileDir, out prefixDir))
                    return true;
            }
        }
        catch { }
        return false;
    }

    private static bool TryGetSafeEnvRoot(IReadOnlyDictionary<string, string> env, string key, string profileDir, out string root,
        bool resolveDirectoryLink = false)
    {
        root = "";
        return env.TryGetValue(key, out var raw) && TryNormalizeSafeRoot(raw, profileDir, out root, resolveDirectoryLink);
    }

    private static bool TryNormalizeSafeRoot(string? raw, string profileDir, out string full, bool resolveDirectoryLink = false)
    {
        full = "";
        var cleaned = CleanEntry(raw);
        if (cleaned.Length == 0 || cleaned.Any(char.IsControl)) return false;
        if (cleaned == "~") cleaned = profileDir;
        else if (cleaned.StartsWith("~/", StringComparison.Ordinal) || cleaned.StartsWith("~\\", StringComparison.Ordinal))
            cleaned = Path.Combine(profileDir, cleaned[2..]);
        cleaned = cleaned
            .Replace("%USERPROFILE%", profileDir, StringComparison.OrdinalIgnoreCase)
            .Replace("${HOME}", profileDir, StringComparison.OrdinalIgnoreCase)
            .Replace("%APPDATA%", Path.Combine(profileDir, "AppData", "Roaming"), StringComparison.OrdinalIgnoreCase)
            .Replace("%LOCALAPPDATA%", Path.Combine(profileDir, "AppData", "Local"), StringComparison.OrdinalIgnoreCase);
        if (HasTraversalSegment(cleaned)) return false;
        if (!TryNormalizeLocalPath(cleaned, out full)) return false;
        if (!Directory.Exists(full)) return false;
        if (resolveDirectoryLink)
        {
            try
            {
                var target = new DirectoryInfo(full).ResolveLinkTarget(returnFinalTarget: true);
                if (target != null && !TryNormalizeLocalPath(target.FullName, out full))
                    return false;
            }
            catch { return false; }
        }
        return Directory.Exists(full) && NoReparsePointsInChain(full);
    }

    private static bool HasTraversalSegment(string path)
    {
        foreach (var part in path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries))
            if (part == "..") return true;
        return false;
    }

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
