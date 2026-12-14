using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace RouteProtect.Core;

internal static class NetworkChecks
{
    public static string Verify(Settings settings, ProxySnapshot snapshot)
    {
        try
        {
            int owner = LocalPorts.Owner(snapshot.ApiPort);
            if (owner == 0 || owner != LocalPorts.Owner(snapshot.Port) || snapshot.Port == snapshot.ApiPort ||
                !LocalPorts.IsCore(snapshot.ApiPort, settings.Client))
                throw new AdapterError("代理与控制端口必须由同一个受支持的内核监听。");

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
            using var policy = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (policy?.GetValue("ProxySettingsPerUser") is 0)
                throw new AdapterError("系统使用计算机级代理策略，无法验证用户级代理。");
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            VerifyProxy(key?.GetValue("ProxyEnable") is 1,
                key?.GetValue("ProxyServer") as string, key?.GetValue("AutoConfigURL") as string, snapshot.Port);
            return "";
        }
        catch (AdapterError) { throw; }
        catch { throw new AdapterError("无法验证本机代理状态或活动网络接口。"); }
    }

    internal static void VerifyProxy(bool enabled, string? server, string? pac, int port)
    {
        if (!enabled) throw new AdapterError("系统代理已关闭。请开启所选客户端的系统代理。");
        if (!string.IsNullOrWhiteSpace(pac))
            throw new AdapterError("检测到 PAC 配置。请切换到固定的本机系统代理。");
        bool Matches(string value) =>
            value == $"127.0.0.1:{port}" || value.Equals($"localhost:{port}", StringComparison.OrdinalIgnoreCase);
        string text = server?.Trim() ?? "";
        if (Matches(text)) return;
        var fields = text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string field in fields)
        {
            var split = field.Split('=', 2);
            if (split.Length != 2 || !names.Add(split[0]) ||
                split[0].ToLowerInvariant() is not ("http" or "https" or "socks" or "ftp") || !Matches(split[1]))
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
        [FieldOffset(8)] public int InterfaceIndex;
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
