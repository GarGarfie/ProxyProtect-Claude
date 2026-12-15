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
            throw new ArgumentOutOfRangeException(nameof(tunnelPort), "专用通道端口必须位于 30000-46000 之间。");
        if (!TryValidateProfileDir(profileDir, out string normalizedProfile))
            throw new ArgumentException("浏览器隔离配置目录路径不受信任。", nameof(profileDir));
        if (!TryValidateUrl(url, out string safeUrl))
            throw new ArgumentException("仅允许打开受信任的 Claude/Anthropic HTTPS 网址。", nameof(url));

        return
        [
            $"--user-data-dir={normalizedProfile}",
            $"--proxy-server=http://127.0.0.1:{tunnelPort}",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
            safeUrl
        ];
    }

    public static (bool Ok, string Message) Launch(int tunnelPort, string url = "https://claude.ai/")
    {
        if (tunnelPort is < 30000 or > 46000)
            return (false, "专用通道未就绪或端口无效（需位于 30000-46000），已拒绝启动受保护浏览器。");
        if (!TryValidateUrl(url, out string safeUrl))
            return (false, "仅允许在受保护浏览器中打开受信任的 Claude/Anthropic HTTPS 页面。");

        string? browserPath = FindBrowser();
        if (browserPath is null)
            return (false, "未在本机标准安装路径找到受信任的 Microsoft Edge 或 Google Chrome。");

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
            return (false, "无法定位本地应用数据目录。");

        string profileDir = Path.Combine(localAppData, "CC-RouteProtect", "browser-profile");
        if (!TryValidateProfileDir(profileDir, out string normalizedProfile) ||
            !NoExistingReparsePoints(normalizedProfile))
            return (false, "隔离浏览器配置目录包含不受信任的链接或路径，已中止启动。");

        try
        {
            Directory.CreateDirectory(normalizedProfile);
            if (!NoExistingReparsePoints(normalizedProfile))
                return (false, "隔离浏览器配置目录包含不受信任的链接，已中止启动。");

            var psi = CreateStartInfo(browserPath, normalizedProfile, tunnelPort, safeUrl);
            if (!StartDetached(psi))
                return (false, "启动受保护浏览器失败。");

            string browserName = Path.GetFileName(browserPath).Equals("msedge.exe", StringComparison.OrdinalIgnoreCase)
                ? "Microsoft Edge"
                : "Google Chrome";
            return (true, $"已使用独立隔离配置通过专用通道（127.0.0.1:{tunnelPort}）启动 {browserName}（已禁用 QUIC 与非代理 UDP/WebRTC）。");
        }
        catch
        {
            return (false, "启动受保护浏览器失败，请检查本机权限与安全软件设置。");
        }
    }

    // Temporarily clear HANDLE_FLAG_INHERIT on our own stdio handles during Process.Start
    // so Edge/Chrome never inherits a caller's PowerShell pipeline handle (e.g. `ccrp --browser | Out-String`).
    private static bool StartDetached(ProcessStartInfo psi)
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
