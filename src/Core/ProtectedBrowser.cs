using System.Diagnostics;
using System.Runtime.InteropServices;

namespace RouteProtect.Core;

public static class ProtectedBrowser
{
    private const int StdInputHandle = -10;
    private const int StdOutputHandle = -11;
    private const int StdErrorHandle = -12;
    private const uint HandleFlagInherit = 1;
    private static readonly object LaunchGate = new();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetHandleInformation(nint hObject, out uint lpdwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetHandleInformation(nint hObject, uint dwMask, uint dwFlags);

    private static readonly string[] TrustedDomains =
    [
        "claude.ai",
        "anthropic.com",
        "claude.com"
    ];

    private static readonly HashSet<string> InheritedProxyEnvVars = new(StringComparer.OrdinalIgnoreCase)
    {
        "ALL_PROXY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "FTP_PROXY"
    };

    private static readonly string[] SupportedBrowserNames = ["msedge", "chrome"];

    public static string? FindBrowser()
    {
        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        string[] candidates =
        [
            CombineSafe(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
            CombineSafe(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
            CombineSafe(local, "Microsoft", "Edge", "Application", "msedge.exe"),
            CombineSafe(pf, "Google", "Chrome", "Application", "chrome.exe"),
            CombineSafe(pf86, "Google", "Chrome", "Application", "chrome.exe"),
            CombineSafe(local, "Google", "Chrome", "Application", "chrome.exe")
        ];

        foreach (var path in candidates)
        {
            if (!string.IsNullOrEmpty(path) && ClaudeCode.IsSafeLocalFile(path))
                return Path.GetFullPath(path);
        }
        return null;
    }

    public static bool IsTrustedUrl(string? url) => TryValidateUrl(url, out _);

    public static string[] BuildArguments(string profileDir, int tunnelPort, string url = "https://claude.ai/")
    {
        if (tunnelPort is < 30000 or > 46000)
            throw new ArgumentOutOfRangeException(nameof(tunnelPort), L10n.T("专用通道端口必须位于 30000-46000 之间。", "Dedicated tunnel port must be between 30000 and 46000.", "Порт выделенного туннеля должен быть в диапазоне 30000–46000."));
        if (!TryValidateProfileDir(profileDir, out string normalizedProfile))
            throw new ArgumentException(L10n.T("浏览器隔离配置目录路径不受信任。", "Isolated browser profile directory path is untrusted.", "Путь к изолированному профилю браузера не является доверенным."), nameof(profileDir));
        if (!TryValidateUrl(url, out string safeUrl))
            throw new ArgumentException(L10n.T("仅允许打开受信任的 Claude/Anthropic HTTPS 网址。", "Only trusted Claude/Anthropic HTTPS URLs are allowed.", "Разрешены только доверенные HTTPS-адреса Claude/Anthropic."), nameof(url));

        return
        [
            $"--user-data-dir={normalizedProfile}",
            $"--proxy-server=http://127.0.0.1:{tunnelPort}",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-extensions",
            "--disable-background-mode",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
            safeUrl
        ];
    }

    public static IReadOnlyList<OrphanProcess> FindStaleProfileProcesses(string profileDir, int expectedPort)
    {
        if (expectedPort is < 30000 or > 46000) return [];
        if (!TryValidateProfileDir(profileDir, out string normalizedProfile)) return [];

        var snapshots = new List<ProcessHygiene.ProcessSnapshot>();
        foreach (var name in SupportedBrowserNames)
        {
            Process[] procs;
            try { procs = Process.GetProcessesByName(name); }
            catch { continue; }
            try
            {
                foreach (var p in procs)
                {
                    try
                    {
                        int pid = p.Id;
                        string? image = LocalPorts.ProcessImagePath(pid);
                        DateTime? start = ProxyAdapter.ProcessStartTimeUtc(pid);
                        if (string.IsNullOrEmpty(image) || !start.HasValue || !IsSupportedBrowserImage(image))
                            continue;
                        string? cmd = ProcessHygiene.QueryCommandLine(pid);
                        if (!MatchesIsolatedProfile(cmd, normalizedProfile))
                            continue;
                        int? parentPid = ProcessHygiene.QueryParentPid(pid);
                        snapshots.Add(new ProcessHygiene.ProcessSnapshot(pid, parentPid, image, cmd, start.Value));
                    }
                    catch { }
                }
            }
            finally
            {
                foreach (var p in procs) p.Dispose();
            }
        }

        return SelectStaleProfileProcesses(snapshots, normalizedProfile, expectedPort);
    }

    public static (bool Ok, string Message) Launch(int tunnelPort, string url = "https://claude.ai/", bool restartStaleProfile = true,
        Func<bool>? stillCurrent = null)
    {
        static (bool, string) Changed() => (false, L10n.T("专用通道已变化，请重新检查。",
            "Dedicated channel changed. Check protection again.", "Канал изменился. Проверьте защиту снова."));
        if (stillCurrent?.Invoke() == false) return Changed();
        if (tunnelPort is < 30000 or > 46000)
            return (false, L10n.T("专用通道未就绪或端口无效（需位于 30000-46000），已拒绝启动受保护浏览器。", "Dedicated tunnel is not ready or port is invalid (30000-46000); browser launch blocked.", "Выделенный туннель не готов или порт неверен (30000–46000); запуск браузера отклонён."));
        if (!TryValidateUrl(url, out string safeUrl))
            return (false, L10n.T("仅允许在受保护浏览器中打开受信任的 Claude/Anthropic HTTPS 页面。", "Only trusted Claude/Anthropic HTTPS URLs may be opened in the protected browser.", "В защищённом браузере разрешены только доверенные HTTPS-страницы Claude/Anthropic."));

        string? browserPath = FindBrowser();
        if (browserPath is null)
            return (false, L10n.T("未在本机标准安装路径找到受信任的 Microsoft Edge 或 Google Chrome。", "Trusted Microsoft Edge or Google Chrome installation not found.", "Не найдена стандартная установка Microsoft Edge или Google Chrome."));

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
            return (false, L10n.T("无法定位本地应用数据目录。", "Unable to locate local application data directory.", "Не удалось определить каталог локальных данных приложений."));

        string profileDir = Path.Combine(localAppData, "ProxyProtect-Claude", "browser-profile");
        if (!TryValidateProfileDir(profileDir, out string normalizedProfile) ||
            !NoExistingReparsePoints(normalizedProfile))
            return (false, L10n.T("隔离浏览器配置目录包含不受信任的链接或路径，已中止启动。", "Isolated browser profile path contains an untrusted link; launch aborted.", "Каталог профиля браузера содержит недоверенную ссылку; запуск отменён."));

        try
        {
            Directory.CreateDirectory(normalizedProfile);
            if (!NoExistingReparsePoints(normalizedProfile))
                return (false, L10n.T("隔离浏览器配置目录包含不受信任的链接，已中止启动。", "Isolated browser profile contains an untrusted link; launch aborted.", "Каталог профиля браузера содержит недоверенную ссылку; запуск отменён."));

            int replacedCount = 0;
            if (restartStaleProfile)
            {
                var stale = FindStaleProfileProcesses(normalizedProfile, tunnelPort);
                if (stale.Count > 0)
                    replacedCount = TerminateStaleProfileProcesses(stale, normalizedProfile, stillCurrent);
            }

            var psi = CreateStartInfo(browserPath, normalizedProfile, tunnelPort, safeUrl);
            if (stillCurrent?.Invoke() == false) return Changed();
            if (!StartDetached(psi, stillCurrent))
                return (false, L10n.T("启动受保护浏览器失败。", "Failed to launch protected browser.", "Не удалось запустить защищённый браузер."));

            string browserName = Path.GetFileName(browserPath).Equals("msedge.exe", StringComparison.OrdinalIgnoreCase)
                ? "Microsoft Edge"
                : "Google Chrome";
            return (true, replacedCount > 0
                ? L10n.T(
                    $"已替换 {replacedCount} 个旧参数隔离浏览器进程，并使用独立隔离配置通过专用通道（127.0.0.1:{tunnelPort}）启动 {browserName}（已禁用 QUIC、扩展、后台模式与非代理 UDP/WebRTC）。",
                    $"Replaced {replacedCount} stale browser process(es) and launched {browserName} via dedicated tunnel 127.0.0.1:{tunnelPort} (isolated profile; QUIC, extensions, background mode & non-proxied UDP/WebRTC disabled).",
                    $"Заменено устаревших процессов браузера: {replacedCount}. Запущен {browserName} через туннель 127.0.0.1:{tunnelPort} (изолированный профиль; QUIC, расширения, фон и прямой UDP/WebRTC отключены).")
                : L10n.T(
                    $"已使用独立隔离配置通过专用通道（127.0.0.1:{tunnelPort}）启动 {browserName}（已禁用 QUIC、扩展、后台模式与非代理 UDP/WebRTC）。",
                    $"Launched {browserName} via dedicated tunnel 127.0.0.1:{tunnelPort} (isolated profile; QUIC, extensions, background mode & non-proxied UDP/WebRTC disabled).",
                    $"Запущен {browserName} через выделенный туннель 127.0.0.1:{tunnelPort} (изолированный профиль; QUIC, расширения, фон и прямой UDP/WebRTC отключены)."));
        }
        catch
        {
            return (false, L10n.T("启动受保护浏览器失败，请检查本机权限与安全软件设置。", "Failed to launch protected browser. Check local permissions and security software.", "Не удалось запустить защищённый браузер. Проверьте права доступа и антивирус."));
        }
    }

    internal static IReadOnlyList<OrphanProcess> SelectStaleProfileProcesses(
        IReadOnlyList<ProcessHygiene.ProcessSnapshot> processes,
        string normalizedProfileDir,
        int expectedPort)
    {
        if (processes.Count == 0 || expectedPort is < 30000 or > 46000) return [];
        string expectedProfile = NormalizeDirForCompare(normalizedProfileDir);
        if (expectedProfile.Length == 0) return [];

        var isolated = new List<ProcessHygiene.ProcessSnapshot>();
        foreach (var proc in processes)
        {
            if (proc.Pid <= 4) continue;
            if (!IsSupportedBrowserImage(proc.Path)) continue;
            if (!MatchesIsolatedProfile(proc.CommandLine, expectedProfile)) continue;
            isolated.Add(proc);
        }
        if (isolated.Count == 0) return [];

        bool hasHealthyMain = false;
        bool hasStaleMain = false;
        foreach (var proc in isolated)
        {
            if (ProcessHygiene.IsChildElectronProcess(proc.CommandLine)) continue;
            if (HasRequiredIsolatedFlags(proc.CommandLine, expectedPort))
                hasHealthyMain = true;
            else
                hasStaleMain = true;
        }

        // Only replace when a stale main browser process exists on our isolated profile,
        // or when orphaned child processes linger with no healthy main process.
        if (!hasStaleMain && hasHealthyMain)
            return [];

        // Order children-first so Chromium releases locks cleanly.
        return isolated
            .OrderByDescending(p => ProcessHygiene.IsChildElectronProcess(p.CommandLine))
            .ThenByDescending(p => p.StartTimeUtc)
            .ThenByDescending(p => p.Pid)
            .Select(p => new OrphanProcess(p.Pid, Path.GetFileName(p.Path), p.Path, p.StartTimeUtc))
            .ToArray();
    }

    internal static bool IsStaleIsolatedProfileCommandLine(string? commandLine, string profileDir, int expectedPort)
    {
        if (expectedPort is < 30000 or > 46000) return false;
        if (!TryValidateProfileDir(profileDir, out string normalizedProfile)) return false;
        if (!MatchesIsolatedProfile(commandLine, normalizedProfile)) return false;
        return !HasRequiredIsolatedFlags(commandLine, expectedPort);
    }

    internal static bool MatchesIsolatedProfile(string? commandLine, string normalizedProfileDir)
    {
        if (string.IsNullOrWhiteSpace(commandLine) || string.IsNullOrWhiteSpace(normalizedProfileDir))
            return false;
        string expected = NormalizeDirForCompare(normalizedProfileDir);
        if (expected.Length == 0) return false;

        var tokens = ProcessHygiene.TokenizeCommandLine(commandLine);
        for (int i = 0; i < tokens.Count; ++i)
        {
            string tok = tokens[i];
            string? value = null;
            if (tok.StartsWith("--user-data-dir=", StringComparison.OrdinalIgnoreCase))
                value = tok["--user-data-dir=".Length..];
            else if (tok.Equals("--user-data-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < tokens.Count)
                value = tokens[i + 1];

            if (string.IsNullOrWhiteSpace(value)) continue;
            string actual = NormalizeDirForCompare(value);
            if (actual.Length > 0 && actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool HasRequiredIsolatedFlags(string? commandLine, int expectedPort)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return false;
        var tokens = ProcessHygiene.TokenizeCommandLine(commandLine);
        string expectedProxy = $"http://127.0.0.1:{expectedPort}";
        bool hasProxy = false;
        bool hasDisableQuic = false;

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
                if (tok["--proxy-server=".Length..].Trim().Equals(expectedProxy, StringComparison.OrdinalIgnoreCase))
                    hasProxy = true;
                continue;
            }
            if (tok.Equals("--proxy-server", StringComparison.OrdinalIgnoreCase) && i + 1 < tokens.Count)
            {
                if (tokens[i + 1].Trim().Equals(expectedProxy, StringComparison.OrdinalIgnoreCase))
                    hasProxy = true;
            }
        }
        return hasProxy && hasDisableQuic;
    }

    private static int TerminateStaleProfileProcesses(IReadOnlyList<OrphanProcess> stale, string normalizedProfile,
        Func<bool>? stillCurrent)
    {
        int terminated = 0;
        int selfPid = Environment.ProcessId;
        foreach (var procInfo in stale)
        {
            if (procInfo.Pid <= 4 || procInfo.Pid == selfPid) continue;
            try
            {
                // Quadruple-verify (PID + StartTimeUtc + Browser Image + Isolated ProfileDir) before Kill.
                string? livePath = LocalPorts.ProcessImagePath(procInfo.Pid);
                DateTime? liveStart = ProxyAdapter.ProcessStartTimeUtc(procInfo.Pid);
                if (livePath is null || liveStart is null) continue;
                if (!livePath.Equals(procInfo.Path, StringComparison.OrdinalIgnoreCase) ||
                    !IsSupportedBrowserImage(livePath) ||
                    liveStart.Value != procInfo.StartTimeUtc)
                    continue;

                string? liveCmd = ProcessHygiene.QueryCommandLine(procInfo.Pid);
                if (!MatchesIsolatedProfile(liveCmd, normalizedProfile))
                    continue;

                using var proc = Process.GetProcessById(procInfo.Pid);
                if (proc.HasExited) continue;
                if (stillCurrent?.Invoke() == false) break;
                proc.Kill(entireProcessTree: false);
                proc.WaitForExit(1500);
                terminated++;
            }
            catch { }
        }
        return terminated;
    }

    private static bool IsSupportedBrowserImage(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string file = Path.GetFileName(path);
        return file.Equals("msedge.exe", StringComparison.OrdinalIgnoreCase) ||
               file.Equals("chrome.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeDirForCompare(string raw)
    {
        try
        {
            string trimmed = raw.Trim().Trim('"');
            if (trimmed.Length < 4 || !Path.IsPathFullyQualified(trimmed)) return "";
            return Path.GetFullPath(trimmed).TrimEnd('\\', '/');
        }
        catch { return ""; }
    }

    // Temporarily clear HANDLE_FLAG_INHERIT on our own stdio handles during Process.Start
    // so Edge/Chrome never inherits a caller's PowerShell pipeline handle (e.g. `ppc --browser | Out-String`).
    private static bool StartDetached(ProcessStartInfo psi, Func<bool>? stillCurrent)
    {
        lock (LaunchGate)
        {
            Span<nint> cleared = stackalloc nint[3];
            int count = 0;
            try
            {
                foreach (int stdId in new[] { StdInputHandle, StdOutputHandle, StdErrorHandle })
                {
                    nint h = GetStdHandle(stdId);
                    if (h == 0 || h == -1) continue;
                    if (GetHandleInformation(h, out uint flags) && (flags & HandleFlagInherit) != 0 &&
                        SetHandleInformation(h, HandleFlagInherit, 0))
                    {
                        cleared[count++] = h;
                    }
                }

                if (stillCurrent?.Invoke() == false) return false;
                using var proc = Process.Start(psi);
                if (proc is null) return false;
                try { proc.StandardInput.Close(); } catch { }
                try { proc.StandardOutput.Close(); } catch { }
                try { proc.StandardError.Close(); } catch { }
                return true;
            }
            finally
            {
                for (int i = 0; i < count; ++i)
                    SetHandleInformation(cleared[i], HandleFlagInherit, HandleFlagInherit);
            }
        }
    }

    internal static ProcessStartInfo CreateStartInfo(string browserPath, string normalizedProfile, int tunnelPort, string safeUrl)
    {
        string[] args = BuildArguments(normalizedProfile, tunnelPort, safeUrl);
        var psi = new ProcessStartInfo
        {
            FileName = browserPath,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(browserPath) ?? ""
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        foreach (var key in psi.Environment.Keys.Where(k => InheritedProxyEnvVars.Contains(k)).ToArray())
            psi.Environment.Remove(key);
        return psi;
    }

    internal static bool TryValidateUrl(string? url, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(url)) return false;
        string trimmed = url.Trim();
        if (trimmed.Length > 512 || trimmed.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            return false;
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)) return false;
        if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)) return false;
        if (!string.IsNullOrEmpty(uri.UserInfo)) return false;
        if (uri.HostNameType != UriHostNameType.Dns || !uri.IsDefaultPort) return false;

        string host = uri.Host;
        bool trusted = false;
        foreach (var domain in TrustedDomains)
        {
            if (host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
            {
                trusted = true;
                break;
            }
        }
        if (!trusted) return false;

        normalized = uri.AbsoluteUri;
        return true;
    }

    private static bool TryValidateProfileDir(string? dir, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(dir)) return false;
        string trimmed = dir.Trim();
        if (trimmed.Length is < 4 or > 240 || trimmed.Any(char.IsControl) || trimmed.Contains('"') ||
            !char.IsAsciiLetter(trimmed[0]) || trimmed[1] != ':' || trimmed[2] is not ('\\' or '/') ||
            trimmed.AsSpan(2).Contains(':') || !Path.IsPathFullyQualified(trimmed))
            return false;
        try
        {
            string full = Path.GetFullPath(trimmed);
            if (full.Length is < 4 or > 240 || new DriveInfo(full[..3]).DriveType != DriveType.Fixed)
                return false;
            normalized = full;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool NoExistingReparsePoints(string fullPath)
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
        catch
        {
            return false;
        }
    }

    private static string CombineSafe(string root, params string[] parts)
    {
        if (string.IsNullOrWhiteSpace(root)) return "";
        var all = new string[parts.Length + 1];
        all[0] = root;
        Array.Copy(parts, 0, all, 1, parts.Length);
        return Path.Combine(all);
    }
}
