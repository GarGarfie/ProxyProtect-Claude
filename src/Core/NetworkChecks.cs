using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed record VirtualAdapterInfo(string Name, string Description, ulong Luid, bool IsDefaultRoute, string[] Addresses);

internal static class NetworkChecks
{
    private static readonly int[] CommonProxyPorts = [7890, 7897, 10808, 10809, 2080, 2081, 1080, 20171, 2334, 12334];
    private static readonly HashSet<string> KnownProxyProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "mihomo", "verge-mihomo", "verge-mihomo-alpha", "clash-meta", "clash-verge-service",
        "mihomo-windows-amd64", "mihomo-alpha", "flclashcore", "clash-nyanpasu", "clash-party",
        "mihomo-party", "clash-win64", "clash", "sing-box", "singbox", "xray", "v2ray", "wv2ray",
        "hiddifycli", "nekobox_core", "nekoray_core", "karing", "sfm", "sfi", "v2raya",
        "naive", "sslocal", "trojan-go", "hysteria"
    };

    public static IReadOnlyList<VirtualAdapterInfo> ListVirtualAdapters()
    {
        int defaultIndex = 0;
        try
        {
            int first = BestInterface(IPAddress.Parse("23.0.0.1"));
            if (first == BestInterface(IPAddress.Parse("151.101.0.1")))
                defaultIndex = first;
        }
        catch { }

        var seen = new HashSet<ulong>();
        var list = new List<VirtualAdapterInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                (!nic.Supports(NetworkInterfaceComponent.IPv4) && !nic.Supports(NetworkInterfaceComponent.IPv6)))
                continue;
            try
            {
                var props = nic.GetIPProperties();
                int index = nic.Supports(NetworkInterfaceComponent.IPv4)
                    ? props.GetIPv4Properties().Index
                    : props.GetIPv6Properties().Index;
                if (index <= 0) continue;
                var row = new InterfaceRow { InterfaceIndex = index };
                if (GetIfEntry2(ref row) != 0 || !IsVirtualRow(in row) || row.Luid == 0 || !seen.Add(row.Luid))
                    continue;
                var addresses = props.UnicastAddresses
                    .Select(u => u.Address)
                    .Where(a => !IPAddress.IsLoopback(a) && !a.Equals(IPAddress.Any) &&
                                !a.Equals(IPAddress.IPv6Any) && !a.IsIPv6LinkLocal && !a.IsIPv4MappedToIPv6)
                    .Select(a => a.ToString())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                list.Add(new VirtualAdapterInfo(nic.Name, nic.Description, row.Luid,
                    defaultIndex > 0 && index == defaultIndex, addresses));
            }
            catch { }
        }
        return list
            .OrderByDescending(a => a.IsDefaultRoute)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static VirtualAdapterInfo ResolveVirtualAdapter(string? preferredName)
    {
        var adapters = ListVirtualAdapters();
        if (string.IsNullOrWhiteSpace(preferredName))
        {
            var defaults = adapters.Where(a => a.IsDefaultRoute).ToArray();
            if (defaults.Length != 1)
                throw new AdapterError("未检测到接管默认路由的 VPN 虚拟网卡，请先连接 VPN 或手动选择虚拟网卡。");
            return defaults[0];
        }
        var target = preferredName.Trim();
        return adapters.FirstOrDefault(a => a.Name.Equals(target, StringComparison.OrdinalIgnoreCase))
            ?? throw new AdapterError("未找到活动中的指定 VPN 虚拟网卡，请确认 VPN 已连接。");
    }

    public static void VerifyVirtualInterface(ulong luid, string adapterName)
    {
        if (luid == 0)
            throw new AdapterError("所选 VPN 虚拟网卡已断开或不可用。");
        var row = new InterfaceRow { Luid = luid };
        if (GetIfEntry2(ref row) != 0 || !IsVirtualRow(in row))
            throw new AdapterError("所选 VPN 虚拟网卡已断开或不可用。");
    }

    public static (string Protocol, string Endpoint, int Port, int OwnerPid, string ProcessName)? DetectLocalProxy()
    {
        try
        {
            if (TryReadSystemProxyPort(out int sysPort, out _))
            {
                int owner = LocalPorts.Owner(sysPort);
                if (owner > 0 && !IsProtectedSelf(owner))
                    return ("http", $"127.0.0.1:{sysPort}", sysPort, owner, LocalPorts.OwnerProcessName(sysPort) ?? "");
            }

            (string Protocol, string Endpoint, int Port, int OwnerPid, string ProcessName)? fallback = null;
            foreach (int port in CommonProxyPorts)
            {
                int owner = LocalPorts.Owner(port);
                if (owner <= 0 || IsProtectedSelf(owner)) continue;
                string proc = LocalPorts.OwnerProcessName(port) ?? "";
                string proto = port == 1080 ? "socks" : "http";
                var hit = (proto, $"127.0.0.1:{port}", port, owner, proc);
                if (proc.Length > 0 && KnownProxyProcesses.Contains(proc)) return hit;
                fallback ??= hit;
            }
            return fallback;
        }
        catch { return null; }
    }

    public static (string Protocol, int Port, int OwnerPid, string ProcessName) ResolveLocalProxy(Settings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.ProxyEndpoint))
        {
            if (!TryReadSystemProxyPort(out int port, out string error))
                throw new AdapterError(error);
            int owner = LocalPorts.Owner(port);
            if (owner <= 0)
                throw new AdapterError($"本机系统代理端口 127.0.0.1:{port} 当前无监听进程。");
            if (IsProtectedSelf(owner))
                throw new AdapterError("本机代理端口不能指向 RouteProtect 专用代理或 Claude 自身。");
            return ("http", port, owner, LocalPorts.OwnerProcessName(port) ?? "");
        }
        else
        {
            var (proto, port) = ParseLoopbackProxyEndpoint(settings.ProxyEndpoint, settings.ProxyProtocol);
            int owner = LocalPorts.Owner(port);
            if (owner <= 0)
                throw new AdapterError($"指定的本机代理端口 127.0.0.1:{port} 当前无监听进程。");
            if (IsProtectedSelf(owner))
                throw new AdapterError("本机代理端口不能指向 RouteProtect 专用代理或 Claude 自身。");
            return (proto, port, owner, LocalPorts.OwnerProcessName(port) ?? "");
        }
    }

    internal static (string Protocol, int Port) ParseLoopbackProxyEndpoint(string raw, string? defaultProtocol)
    {
        string text = raw.Trim();
        if (text.Length == 0 || text.Any(char.IsControl) || text.Contains('@') || text.Contains(' '))
            throw new AdapterError("仅支持本机 HTTP 或 SOCKS5 代理地址（如 127.0.0.1:7890）。");

        string proto = (defaultProtocol ?? "").Trim().ToLowerInvariant() is "socks" or "socks5" ? "socks" : "http";
        int schemeIdx = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx >= 0)
        {
            string scheme = text[..schemeIdx].ToLowerInvariant();
            proto = scheme switch
            {
                "http" => "http",
                "socks" or "socks5" => "socks",
                _ => throw new AdapterError("仅支持本机 HTTP 或 SOCKS5 代理地址（如 127.0.0.1:7890）。")
            };
            text = text[(schemeIdx + 3)..];
        }
        if (text.Contains('/'))
            throw new AdapterError("仅支持本机 HTTP 或 SOCKS5 代理地址（如 127.0.0.1:7890）。");
        var pair = text.Split(':', 2);
        if (pair.Length != 2 ||
            !(pair[0] == "127.0.0.1" || pair[0].Equals("localhost", StringComparison.OrdinalIgnoreCase)) ||
            pair[1].Length == 0 || pair[1][0] == '0' ||
            !int.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
            port is < 1 or > 65535)
            throw new AdapterError("仅支持本机回环地址与有效端口（127.0.0.1:端口 或 localhost:端口）。");
        return (proto, port);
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

    private static bool TryReadSystemProxyPort(out int port, out string error)
    {
        port = 0;
        error = "无法读取系统代理设置。";
        using var policy = Registry.LocalMachine.OpenSubKey(
            @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings");
        if (policy?.GetValue("ProxySettingsPerUser") is 0)
        {
            error = "系统使用计算机级代理策略，无法验证用户级代理。";
            return false;
        }
        using var key = Registry.CurrentUser.OpenSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        if (key?.GetValue("ProxyEnable") is not 1)
        {
            error = "系统代理已关闭。请开启代理客户端的系统代理，或手动指定本机代理端口。";
            return false;
        }
        if (!string.IsNullOrWhiteSpace(key.GetValue("AutoConfigURL") as string))
        {
            error = "检测到 PAC 配置。请切换到固定的本机系统代理，或手动指定本机代理端口。";
            return false;
        }
        string text = (key.GetValue("ProxyServer") as string)?.Trim() ?? "";
        if (TryParseLoopbackHostPort(text, out port)) return true;

        var fields = text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        int httpPort = 0, httpsPort = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string field in fields)
        {
            var split = field.Split('=', 2);
            if (split.Length != 2 || !seen.Add(split[0]) || !TryParseLoopbackHostPort(split[1], out int p))
            {
                error = "系统代理未指向本机固定端口。请检查代理设置或手动指定端口。";
                return false;
            }
            switch (split[0].ToLowerInvariant())
            {
                case "http": httpPort = p; break;
                case "https": httpsPort = p; break;
                case "socks": case "ftp": break;
                default:
                    error = "系统代理未指向本机固定端口。请检查代理设置或手动指定端口。";
                    return false;
            }
        }
        if (httpPort > 0 && httpPort == httpsPort)
        {
            port = httpPort;
            return true;
        }
        error = "系统代理未同时指向同一本机 HTTP/HTTPS 端口。请检查设置或手动指定端口。";
        return false;
    }

    private static bool TryParseLoopbackHostPort(string value, out int port)
    {
        port = 0;
        var pair = value.Split(':', 2);
        return pair.Length == 2
            && (pair[0] == "127.0.0.1" || pair[0].Equals("localhost", StringComparison.OrdinalIgnoreCase))
            && pair[1].Length > 0 && pair[1][0] != '0'
            && int.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out port)
            && port is >= 1 and <= 65535;
    }

    public static string Verify(Settings settings, ProxySnapshot snapshot)
    {
        try
        {
            if (settings.Client == "LocalProxy")
            {
                if (snapshot.UpstreamOwnerPid <= 0 || LocalPorts.Owner(snapshot.Port) != snapshot.UpstreamOwnerPid ||
                    IsProtectedSelf(snapshot.UpstreamOwnerPid))
                    throw new AdapterError("本机代理监听进程已退出或发生变化。");
                if (string.IsNullOrWhiteSpace(settings.ProxyEndpoint))
                    VerifySystemProxyRegistry(snapshot.Port, snapshot.UpstreamOwnerPid);
                return "";
            }

            if (settings.Client == "VpnInterface")
            {
                VerifyVirtualInterface(snapshot.InterfaceLuid, snapshot.AdapterName);
                return snapshot.AdapterName;
            }

            int owner;
            if (settings.Client == "v2rayN" && snapshot.ApiPort == 0)
            {
                owner = LocalPorts.Owner(snapshot.Port);
                if (owner == 0 || (snapshot.UpstreamOwnerPid > 0 && owner != snapshot.UpstreamOwnerPid) ||
                    !LocalPorts.IsCore(snapshot.Port, "v2rayN"))
                    throw new AdapterError("Xray 代理端口必须由受支持的内核监听。");
            }
            else
            {
                owner = LocalPorts.Owner(snapshot.ApiPort);
                if (owner == 0 || owner != LocalPorts.Owner(snapshot.Port) || snapshot.Port == snapshot.ApiPort ||
                    !LocalPorts.IsCore(snapshot.ApiPort, settings.Client))
                    throw new AdapterError("代理与控制端口必须由同一个受支持的内核监听。");
            }

            if (settings.Client == "v2rayN")
            {
                using var self = Process.GetCurrentProcess();
                var processes = Process.GetProcessesByName("v2rayN");
                try
                {
                    if (!processes.Any(p => p.SessionId == self.SessionId && !p.HasExited))
                        throw new AdapterError("当前会话的 v2rayN 已退出。");
                }
                finally { foreach (var process in processes) process.Dispose(); }
            }

            if (settings.Tun) return TunUplink(snapshot.TunName);
            VerifySystemProxyRegistry(snapshot.Port, owner);
            return "";
        }
        catch (AdapterError) { throw; }
        catch { throw new AdapterError("无法验证本机代理状态或活动网络接口。"); }
    }

    private static void VerifySystemProxyRegistry(int port, int owner)
    {
        using var policy = Registry.LocalMachine.OpenSubKey(
            @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings");
        if (policy?.GetValue("ProxySettingsPerUser") is 0)
            throw new AdapterError("系统使用计算机级代理策略，无法验证用户级代理。");
        using var key = Registry.CurrentUser.OpenSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        VerifyProxy(key?.GetValue("ProxyEnable") is 1,
            key?.GetValue("ProxyServer") as string, key?.GetValue("AutoConfigURL") as string, port,
            p => LocalPorts.Owner(p) == owner);
    }

    internal static void VerifyProxy(bool enabled, string? server, string? pac, int port,
        Func<int, bool>? sameCore = null)
    {
        if (!enabled) throw new AdapterError("系统代理已关闭。请开启所选客户端的系统代理。");
        if (!string.IsNullOrWhiteSpace(pac))
            throw new AdapterError("检测到 PAC 配置。请切换到固定的本机系统代理。");
        bool Matches(string value) =>
            value == $"127.0.0.1:{port}" || value.Equals($"localhost:{port}", StringComparison.OrdinalIgnoreCase);
        bool LocalEndpoint(string value) =>
            TryParseLoopbackHostPort(value, out int p) && (sameCore == null || sameCore(p));
        string text = server?.Trim() ?? "";
        if (Matches(text)) return;
        var fields = text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string field in fields)
        {
            var split = field.Split('=', 2);
            if (split.Length != 2 || !names.Add(split[0]))
                throw new AdapterError("系统代理与所选客户端的监听地址不匹配。");
            bool valid = split[0].ToLowerInvariant() switch
            {
                "http" or "https" => Matches(split[1]),
                "socks" or "ftp" => LocalEndpoint(split[1]),
                _ => false
            };
            if (!valid)
                throw new AdapterError("系统代理与所选客户端的监听地址不匹配。");
        }
        if (!names.Contains("http") || !names.Contains("https"))
            throw new AdapterError("系统代理未同时覆盖 HTTP 与 HTTPS。");
    }

    internal static string TunUplink(string expected)
    {
        // Route table lookups only. The two addresses test both halves of a split IPv4 default;
        // no connection, DNS lookup or test packet is generated.
        int first = BestInterface(IPAddress.Parse("23.0.0.1"));
        if (first != BestInterface(IPAddress.Parse("151.101.0.1")) || IsHardware(first))
            throw new AdapterError("TUN 未接管默认路由或存在多个出口。");
        var up = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.Supports(NetworkInterfaceComponent.IPv4))
            .ToArray();
        var tun = up.SingleOrDefault(n => n.GetIPProperties().GetIPv4Properties().Index == first);
        if (tun == null || tun.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
            (expected != "" && !tun.Name.Equals(expected, StringComparison.OrdinalIgnoreCase)) ||
            (expected == "" && !KnownTun(tun)))
            throw new AdapterError("活动虚拟网卡与代理客户端的 TUN 不匹配。");
        var physical = up.Where(n =>
        {
            var ip = n.GetIPProperties();
            return ip.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork) &&
                IsHardware(ip.GetIPv4Properties().Index);
        }).ToArray();
        if (physical.Length != 1) throw new AdapterError("无法确定唯一活动的物理上联网卡。");
        return physical[0].Name;
    }

    static bool KnownTun(NetworkInterface nic)
    {
        string id = (nic.Name + " " + nic.Description).ToLowerInvariant();
        return id.Contains("mihomo") || id.Contains("clash") || id.Contains("sing-box") ||
               id.Contains("singbox") || id.Contains("wintun");
    }

    public static void VerifyRoute(IPAddress server, string bindName)
    {
        try
        {
            if (!GuardProtocol.PublicIp(server)) throw new AdapterError("节点解析到本地、保留或虚拟地址。");
            if (bindName == "")
            {
                if (!IsHardware(BestInterface(server)))
                    throw new AdapterError("节点路由经过虚拟网卡。请检查是否需要启用 TUN 模式。");
                return;
            }
            var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
                n.OperationalStatus == OperationalStatus.Up && n.Name.Equals(bindName, StringComparison.OrdinalIgnoreCase));
            if (nic == null) throw new AdapterError("绑定的物理网卡已断开。");
            var props = nic.GetIPProperties();
            int index = server.AddressFamily == AddressFamily.InterNetwork
                ? props.GetIPv4Properties().Index : props.GetIPv6Properties().Index;
            if (!IsHardware(index) ||
                GetBestRoute2(0, index, 0, SockAddr(server), 0, out var route, out _) != 0 ||
                route.InterfaceIndex != index)
                throw new AdapterError("节点无法通过指定物理网卡出站。");
        }
        catch (AdapterError) { throw; }
        catch { throw new AdapterError("无法验证节点出站路由。"); }
    }

    private static bool IsVirtualRow(in InterfaceRow row) =>
        row.OperStatus == 1 && row.Type != 24 && row.AccessType != 1 && (row.Flags & 1) == 0;

    internal static bool IsHardware(int index)
    {
        var row = new InterfaceRow { InterfaceIndex = index };
        if (index <= 0 || GetIfEntry2(ref row) != 0 || row.OperStatus != 1)
            throw new AdapterError("当前接口不可用。");
        return (row.Flags & 1) != 0;
    }

    internal static int BestInterface(IPAddress destination)
    {
        if (GetBestInterfaceEx(SockAddr(destination), out int index) != 0 || index <= 0)
            throw new AdapterError("找不到有效的出站路由。");
        return index;
    }

    static byte[] SockAddr(IPAddress address)
    {
        var socket = new IPEndPoint(address, 0).Serialize();
        var result = new byte[28]; // SOCKADDR_INET
        for (int i = 0; i < socket.Size; i++) result[i] = socket[i];
        return result;
    }

    // Windows SDK netioapi.h, x64. Explicit layout only exposes fields consumed here.
    [StructLayout(LayoutKind.Explicit, Size = 1352)]
    struct InterfaceRow
    {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(8)] public int InterfaceIndex;
        [FieldOffset(1128)] public uint Type;
        [FieldOffset(1144)] public uint AccessType;
        [FieldOffset(1152)] public byte Flags;
        [FieldOffset(1156)] public int OperStatus;
    }

    [StructLayout(LayoutKind.Explicit, Size = 104)]
    struct ForwardRow { [FieldOffset(8)] public int InterfaceIndex; }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    struct SockAddrInet { [FieldOffset(0)] public ushort Family; }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    static extern uint GetIfEntry2(ref InterfaceRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    static extern uint GetBestInterfaceEx([In] byte[] destination, out int index);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    static extern uint GetBestRoute2(nint luid, int index, nint source, [In] byte[] destination,
        uint sortOptions, out ForwardRow route, out SockAddrInet address);
}
