using System.Diagnostics;
using System.Globalization;
using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed record DetectedProxyClient(
    string Client,
    string ConfigPath,
    string VpnAdapter,
    string ProxyEndpoint,
    string ProxyProtocol,
    string Summary);

public static class ProxyAutoDetector
{
    private static readonly string[] V2rayNProcessNames = ["v2rayN"];

    private static readonly string[] MihomoProcessNames =
    [
        "clash-verge",
        "clash-verge-service",
        "verge-mihomo",
        "verge-mihomo-alpha",
        "mihomo",
        "mihomo-windows-amd64",
        "mihomo-alpha",
        "clash-meta",
        "flclash",
        "flclashcore",
        "clash-nyanpasu",
        "clash-party",
        "mihomo-party",
        "clash-win64",
        "clash"
    ];

    private static readonly string[] SingBoxProcessNames =
    [
        "hiddify",
        "hiddifycli",
        "nekobox",
        "nekobox_core",
        "nekoray",
        "nekoray_core",
        "karing",
        "sfm",
        "sfi",
        "singbox",
        "sing-box"
    ];

    internal sealed record DetectionProbe(
        bool V2rayNRunning,
        string V2rayNConfig,
        bool MihomoRunning,
        string MihomoConfig,
        bool SingBoxRunning,
        string SingBoxConfig,
        string DefaultVpnAdapter,
        string FallbackVpnAdapter,
        bool SystemProxyEnabled,
        string SystemProxyProtocol,
        string SystemProxyEndpoint,
        string SystemProxyProcess,
        string ListeningProxyEndpoint = "",
        string ListeningProxyProtocol = "http",
        string ListeningProxyProcess = "");

    public static DetectedProxyClient? DetectBest()
    {
        try
        {
            bool v2Running = HasRunningProcess(V2rayNProcessNames, excludeOwnWorker: false);
            string v2Config = SafeFindConfig("v2rayN");

            bool mihomoRunning = HasRunningProcess(MihomoProcessNames, excludeOwnWorker: false);
            string mihomoConfig = SafeFindConfig("Mihomo");

            bool singBoxRunning = HasRunningProcess(SingBoxProcessNames, excludeOwnWorker: true);
            string singBoxConfig = SafeFindConfig("SingBox");

            var adapters = SafeListVirtualAdapters();
            string defaultVpn = adapters.FirstOrDefault(a => a.IsDefaultRoute)?.Name ?? "";
            string fallbackVpn = adapters.FirstOrDefault(a => !a.IsDefaultRoute)?.Name ?? "";

            var sysProxy = ReadEnabledSystemProxy();
            string listenEndpoint = "";
            string listenProto = "http";
            string listenProc = "";
            if (!sysProxy.Enabled)
            {
                var detectedLocal = NetworkChecks.DetectLocalProxy();
                if (detectedLocal is { } hit)
                {
                    listenEndpoint = hit.Endpoint;
                    listenProto = hit.Protocol;
                    listenProc = hit.ProcessName;
                }
            }

            var probe = new DetectionProbe(
                v2Running, v2Config,
                mihomoRunning, mihomoConfig,
                singBoxRunning, singBoxConfig,
                defaultVpn, fallbackVpn,
                sysProxy.Enabled, sysProxy.Protocol, sysProxy.Endpoint, sysProxy.ProcessName,
                listenEndpoint, listenProto, listenProc);

            return SelectBest(probe);
        }
        catch
        {
            return null;
        }
    }

    internal static DetectedProxyClient? SelectBest(DetectionProbe probe)
    {
        // Pass 1: Currently running config-based proxy clients (strongest node-level WFP isolation)
        if (probe.V2rayNRunning && !string.IsNullOrWhiteSpace(probe.V2rayNConfig))
        {
            return new DetectedProxyClient(
                "v2rayN", probe.V2rayNConfig, "", "", "http",
                L10n.T(
                    "已检测到运行中的 v2rayN 及其运行配置",
                    "Detected running v2rayN with active runtime config",
                    "Обнаружен запущенный v2rayN с активной конфигурацией"));
        }

        if (probe.MihomoRunning && !string.IsNullOrWhiteSpace(probe.MihomoConfig))
        {
            return new DetectedProxyClient(
                "Mihomo", probe.MihomoConfig, "", "", "http",
                L10n.T(
                    "已检测到运行中的 Mihomo / Clash 客户端及运行配置",
                    "Detected running Mihomo / Clash client with runtime config",
                    "Обнаружен запущенный клиент Mihomo / Clash с конфигурацией"));
        }

        if (probe.SingBoxRunning && !string.IsNullOrWhiteSpace(probe.SingBoxConfig))
        {
            return new DetectedProxyClient(
                "SingBox", probe.SingBoxConfig, "", "", "http",
                L10n.T(
                    "已检测到运行中的 sing-box 客户端及运行配置",
                    "Detected running sing-box client with runtime config",
                    "Обнаружен запущенный клиент sing-box с конфигурацией"));
        }

        // Pass 2: Active VPN virtual adapter owning the default route (NIC-level kill-switch)
        if (!string.IsNullOrWhiteSpace(probe.DefaultVpnAdapter))
        {
            string name = probe.DefaultVpnAdapter.Trim();
            return new DetectedProxyClient(
                "VpnInterface", "", name, "", "http",
                L10n.T(
                    $"已检测到接管默认路由的 VPN 虚拟网卡：{name}",
                    $"Detected active default-route VPN adapter: {name}",
                    $"Обнаружен активный VPN-адаптер с маршрутом по умолчанию: {name}"));
        }

        // Pass 3: Active Windows System Proxy pointing to local loopback
        if (probe.SystemProxyEnabled)
        {
            string proto = NormalizeProtocol(probe.SystemProxyProtocol);
            string label = FormatProxyTarget(probe.SystemProxyEndpoint, probe.SystemProxyProcess);
            return new DetectedProxyClient(
                "LocalProxy", "", "", "", proto,
                L10n.T(
                    $"已检测到开启的 Windows 系统代理（{label}）",
                    $"Detected enabled Windows System Proxy ({label})",
                    $"Обнаружен включённый системный прокси Windows ({label})"));
        }

        // Pass 4: Installed config on disk fallback, non-default active VPN, or local listening proxy
        if (!string.IsNullOrWhiteSpace(probe.V2rayNConfig))
        {
            return new DetectedProxyClient(
                "v2rayN", probe.V2rayNConfig, "", "", "http",
                L10n.T(
                    "已发现本机 v2rayN 配置文件（客户端暂未运行）",
                    "Found local v2rayN config on disk (client not running yet)",
                    "Найдена локальная конфигурация v2rayN (клиент ещё не запущен)"));
        }

        if (!string.IsNullOrWhiteSpace(probe.MihomoConfig))
        {
            return new DetectedProxyClient(
                "Mihomo", probe.MihomoConfig, "", "", "http",
                L10n.T(
                    "已发现本机 Mihomo / Clash 配置文件（客户端暂未运行）",
                    "Found local Mihomo / Clash config on disk (client not running yet)",
                    "Найдена локальная конфигурация Mihomo / Clash (клиент ещё не запущен)"));
        }

        if (!string.IsNullOrWhiteSpace(probe.SingBoxConfig))
        {
            return new DetectedProxyClient(
                "SingBox", probe.SingBoxConfig, "", "", "http",
                L10n.T(
                    "已发现本机 sing-box 配置文件（客户端暂未运行）",
                    "Found local sing-box config on disk (client not running yet)",
                    "Найдена локальная конфигурация sing-box (клиент ещё не запущен)"));
        }

        if (!string.IsNullOrWhiteSpace(probe.FallbackVpnAdapter))
        {
            string name = probe.FallbackVpnAdapter.Trim();
            return new DetectedProxyClient(
                "VpnInterface", "", name, "", "http",
                L10n.T(
                    $"已检测到活动中的 VPN 虚拟网卡：{name}",
                    $"Detected active VPN virtual adapter: {name}",
                    $"Обнаружен активный виртуальный VPN-адаптер: {name}"));
        }

        if (!string.IsNullOrWhiteSpace(probe.ListeningProxyEndpoint))
        {
            string proto = NormalizeProtocol(probe.ListeningProxyProtocol);
            string label = FormatProxyTarget(probe.ListeningProxyEndpoint, probe.ListeningProxyProcess);
            return new DetectedProxyClient(
                "LocalProxy", "", "", probe.ListeningProxyEndpoint.Trim(), proto,
                L10n.T(
                    $"已检测到本机监听的代理端口（{label}）",
                    $"Detected listening local proxy port ({label})",
                    $"Обнаружен локальный прослушиваемый прокси-порт ({label})"));
        }

        return null;
    }

    private static string SafeFindConfig(string client)
    {
        try { return ProxyAdapter.FindConfig(client); }
        catch { return ""; }
    }

    private static IReadOnlyList<VirtualAdapterInfo> SafeListVirtualAdapters()
    {
        try { return NetworkChecks.ListVirtualAdapters(); }
        catch { return []; }
    }

    private static bool HasRunningProcess(string[] names, bool excludeOwnWorker)
    {
        string workerPath = GuardProtocol.Worker;
        foreach (string name in names)
        {
            Process[] list;
            try { list = Process.GetProcessesByName(name); }
            catch { continue; }
            try
            {
                foreach (var proc in list)
                {
                    try
                    {
                        if (proc.HasExited) continue;
                    }
                    catch { }

                    if (excludeOwnWorker)
                    {
                        string? img = LocalPorts.ProcessImagePath(proc.Id);
                        if (!string.IsNullOrEmpty(img) &&
                            img.Equals(workerPath, StringComparison.OrdinalIgnoreCase))
                            continue;
                    }
                    return true;
                }
            }
            finally
            {
                foreach (var proc in list) proc.Dispose();
            }
        }
        return false;
    }

    private static (bool Enabled, string Protocol, string Endpoint, string ProcessName) ReadEnabledSystemProxy()
    {
        try
        {
            using var policy = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (policy?.GetValue("ProxySettingsPerUser") is 0)
                return (false, "http", "", "");

            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key?.GetValue("ProxyEnable") is not 1)
                return (false, "http", "", "");
            if (!string.IsNullOrWhiteSpace(key.GetValue("AutoConfigURL") as string))
                return (false, "http", "", "");

            string raw = (key.GetValue("ProxyServer") as string)?.Trim() ?? "";
            if (!TryParseSystemProxyLoopback(raw, out string protocol, out int port))
                return (false, "http", "", "");

            int owner = LocalPorts.Owner(port);
            if (owner <= 0 || IsProtectedSelf(owner))
                return (false, "http", "", "");

            string procName = LocalPorts.OwnerProcessName(port) ?? "";
            return (true, protocol, $"127.0.0.1:{port}", procName);
        }
        catch
        {
            return (false, "http", "", "");
        }
    }

    private static bool TryParseSystemProxyLoopback(string text, out string protocol, out int port)
    {
        protocol = "http";
        port = 0;
        if (string.IsNullOrWhiteSpace(text)) return false;

        if (TryParseHostPort(text, out port))
            return true;

        var fields = text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        int httpPort = 0, httpsPort = 0, socksPort = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string field in fields)
        {
            var split = field.Split('=', 2);
            if (split.Length != 2 || !seen.Add(split[0]) || !TryParseHostPort(split[1], out int p))
                return false;
            switch (split[0].ToLowerInvariant())
            {
                case "http": httpPort = p; break;
                case "https": httpsPort = p; break;
                case "socks": socksPort = p; break;
                case "ftp": break;
                default: return false;
            }
        }
        if (httpPort > 0 && httpPort == httpsPort)
        {
            protocol = "http";
            port = httpPort;
            return true;
        }
        if (httpPort == 0 && httpsPort == 0 && socksPort > 0)
        {
            protocol = "socks";
            port = socksPort;
            return true;
        }
        return false;
    }

    private static bool TryParseHostPort(string value, out int port)
    {
        port = 0;
        var pair = value.Split(':', 2);
        return pair.Length == 2
            && (pair[0] == "127.0.0.1" || pair[0].Equals("localhost", StringComparison.OrdinalIgnoreCase))
            && pair[1].Length > 0 && pair[1][0] != '0'
            && int.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out port)
            && port is >= 1 and <= 65535;
    }

    private static bool IsProtectedSelf(int pid)
    {
        string? image = LocalPorts.ProcessImagePath(pid);
        if (string.IsNullOrEmpty(image)) return false;
        if (image.Equals(GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase)) return true;
        string? claude = ClaudePackage.Current();
        if (!string.IsNullOrEmpty(claude) && image.Equals(claude, StringComparison.OrdinalIgnoreCase)) return true;
        return image.EndsWith(@"\Claude.exe", StringComparison.OrdinalIgnoreCase) &&
               image.Contains("__pzs8sxrjxfjjc\\", StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeProtocol(string? raw) =>
        (raw ?? "").Trim().ToLowerInvariant() is "socks" or "socks5" ? "socks" : "http";

    private static string FormatProxyTarget(string endpoint, string process)
    {
        string ep = string.IsNullOrWhiteSpace(endpoint) ? "127.0.0.1" : endpoint.Trim();
        return string.IsNullOrWhiteSpace(process) ? ep : $"{ep} · {process.Trim()}";
    }
}
