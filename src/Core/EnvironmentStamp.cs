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
        if (Version != other.Version) list.Add(L10n.T("Claude 版本", "Claude version", "версия Claude"));
        if (Server != other.Server) list.Add(L10n.T("节点", "proxy node", "узел прокси"));
        if (Mode != other.Mode) list.Add(L10n.T("代理模式", "proxy mode", "режим прокси"));
        if (Adapters != other.Adapters) list.Add(L10n.T("网卡或网关", "network adapter/gateway", "сетевой адаптер/шлюз"));
        return string.Join(L10n.T("、", ", ", ", "), list);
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
            if (changed) log(
                L10n.T("节点切换", "Node Switched", "Смена узла"),
                L10n.T("已切换代理节点，重新核对出口。", "Proxy node switched; re-verifying exit.", "Узел прокси переключён; повторная проверка выхода."));
        }
        if (!IPAddress.TryParse(value.Ip, out var current) || !GuardProtocol.PublicIp(current)) return value with { Alert = alert };
        if (address == value.Ip && country == value.Country) return value with { Alert = alert };
        alert = address.Length == 0 ? "" : L10n.T(
            "同一节点的出口 IP 或地区发生变化，请核对出口记录。",
            "Exit IP or country changed on the same node; check exit history.",
            "IP или регион выхода изменились на том же узле; проверьте журнал.");
        address = value.Ip;
        country = value.Country;
        string loc = !string.IsNullOrWhiteSpace(value.Location)
            ? value.Location.Trim()
            : LocationFormatter.CountryName(country);
        string prefix = L10n.T("出口", "Exit", "Выход");
        string detail = !string.IsNullOrEmpty(loc) && !loc.Equals(country, StringComparison.OrdinalIgnoreCase)
            ? $"{prefix} {current}  {country}  {loc}"
            : $"{prefix} {current}  {country}";
        log(
            alert == ""
                ? L10n.T("出口记录", "Exit Record", "Запись выхода")
                : L10n.T("出口变化", "Exit Changed", "Смена выхода"),
            detail);
        return value with { Alert = alert };
    }

    // Keep free-form event text out of JSON. Older masked rows have no recoverable IP.
    internal static string? RecordedIp(LogEntry row)
    {
        if (row.Status is not ("出口记录" or "出口变化" or "Exit Record" or "Exit Changed" or "Запись выхода" or "Смена выхода"))
            return null;
        if (!row.Reason.StartsWith("出口 ", StringComparison.Ordinal) &&
            !row.Reason.StartsWith("Exit ", StringComparison.Ordinal) &&
            !row.Reason.StartsWith("Выход ", StringComparison.Ordinal))
            return null;
        var parts = row.Reason.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return null;
        return IPAddress.TryParse(parts[1], out var ip) && GuardProtocol.PublicIp(ip) ? ip.ToString() : null;
    }
}
