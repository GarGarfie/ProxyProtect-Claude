using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;

namespace RouteProtect.Core;

// Only non-secret configuration identities are compared. Runtime revision also contains
// the core PID and a per-run key, so it is unsuitable for comparisons across restarts.
internal sealed record EnvironmentStamp(string Version, string Server, string Adapters, string Mode)
{
    private static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    public static string Node(ProxySnapshot snapshot)
    {
        var outbound = snapshot.Outbound;
        if (snapshot.UpstreamMode == "interface")
            return Digest($"interface|{outbound["bind_interface"]}|{snapshot.InterfaceLuid}|{snapshot.AdapterName}");
        return Digest($"{outbound["type"]}|{outbound["server"]}|{outbound["server_port"]}|{snapshot.SelectionName}");
    }

    public static EnvironmentStamp Capture(string server, string mode, Settings options)
    {
        var adapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(n => n.Id + "/" + string.Join(',', n.GetIPProperties().GatewayAddresses.Select(a => a.Address.ToString()).Order()))
            .Order();
        return new(Digest(ClaudePackage.Current() ?? "unknown"), server, Digest(string.Join('|', adapters)),
            options.Client + "/" + mode + "/" + (options.Tun ? "TUN" : "System"));
    }

    public string Changes(EnvironmentStamp other)
    {
        var list = new List<string>();
        if (Version != other.Version) list.Add("Claude 版本");
        if (Server != other.Server) list.Add("节点");
        if (Mode != other.Mode) list.Add("代理模式");
        if (Adapters != other.Adapters) list.Add("网卡或网关");
        return string.Join("、", list);
    }
}

internal sealed class ExitTracker
{
    private string node = "", address = "", country = "", alert = "";
    public Dashboard Observe(Dashboard value, Action<string, string> log)
    {
        if (!value.TunnelOk || value.NodeKey == "") return value;
        if (node != value.NodeKey)
        {
            bool changed = node != "";
            node = value.NodeKey;
            address = country = alert = "";
            if (changed) log("节点切换", "已切换代理节点，重新核对出口。");
        }
        if (!IPAddress.TryParse(value.Ip, out var current) || !GuardProtocol.PublicIp(current)) return value with { Alert = alert };
        if (address == value.Ip && country == value.Country) return value with { Alert = alert };
        alert = address.Length == 0 ? "" : "同一节点的出口 IP 或地区发生变化，请核对出口记录。";
        address = value.Ip;
        country = value.Country;
        log(alert == "" ? "出口记录" : "出口变化", $"出口 {current}  {country}");
        return value with { Alert = alert };
    }

    // Keep free-form event text out of JSON. Older masked rows have no recoverable IP.
    internal static string? RecordedIp(LogEntry row)
    {
        if (row.Status is not ("出口记录" or "出口变化") || !row.Reason.StartsWith("出口 ", StringComparison.Ordinal))
            return null;
        string token = row.Reason.Split(' ', 3)[1];
        return IPAddress.TryParse(token, out var ip) && GuardProtocol.PublicIp(ip) ? ip.ToString() : null;
    }
}
