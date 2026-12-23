using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace RouteProtect.Core;

// Only non-secret configuration identities are compared. Runtime revision also contains
// the core PID and a per-run key, so it is unsuitable for comparisons across restarts.
internal sealed record EnvironmentStamp(string Version, string Server, string Adapters, string Mode)
{
    // Display data is optional for older baselines. It never participates in change detection.
    public DateTime? CapturedAt { get; init; }
    public string? NodeName { get; init; }
    public string? ClaudeVersion { get; init; }
    public string? DirectVersion { get; init; }
    public string? StoreVersion { get; init; }
    public string? AdapterSummary { get; init; }

    private static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    public static string Node(ProxySnapshot snapshot)
    {
        var outbound = snapshot.Outbound;
        if (snapshot.UpstreamMode == "interface")
            return Digest($"interface|{outbound["bind_interface"]}|{snapshot.InterfaceLuid}|{snapshot.AdapterName}");
        return Digest($"{outbound["type"]}|{outbound["server"]}|{outbound["server_port"]}|{snapshot.SelectionName}");
    }

    // A custom proxy label or interface name can itself be a link, path or credential.
    // Never copy the outbound configuration or the application's path into the display data.
    private static string? DisplayName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 160 || name.Any(char.IsControl) ||
            name.IndexOfAny(['/', '\\', '@', '?', '=', '&']) >= 0 ||
            Regex.IsMatch(name, @"password|passwd|secret|token|api[-_ ]?key|bearer\s|sk-|[a-z0-9_-]{32,}",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            return null;
        return name.Trim();
    }

    private static string? ReadClaudeVersion(string? path)
    {
        if (path == null) return null;
        try
        {
            var info = FileVersionInfo.GetVersionInfo(path);
            return string.IsNullOrWhiteSpace(info.FileVersion) ? null
                : $"{info.FileMajorPart}.{info.FileMinorPart}.{info.FileBuildPart}.{info.FilePrivatePart}";
        }
        catch (Exception) { return null; } // Display metadata must not prevent recording the baseline.
    }

    public static EnvironmentStamp Capture(string server, string mode, Settings options, string? nodeName = null)
    {
        var adapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(n => (n.Id, Name: DisplayName(n.Name),
                Gateways: string.Join(',', n.GetIPProperties().GatewayAddresses.Select(a => a.Address.ToString()).Order())))
            .ToArray();
        string identity = string.Join('|', adapters.Select(n => n.Id + "/" + n.Gateways).Order());
        var labels = adapters.Select(n => n.Gateways.Length == 0 ? n.Name ?? "—" : $"{n.Name ?? "—"} · {n.Gateways}").Order();
        var stamp = new EnvironmentStamp("", server, Digest(identity),
            options.Client + "/" + mode + "/" + (options.Tun ? "TUN" : "System"))
        {
            CapturedAt = DateTime.UtcNow,
            NodeName = DisplayName(nodeName),
            AdapterSummary = string.Join('\n', labels)
        };
        return stamp.WithDesktops(ClaudePackage.CurrentDesktops());
    }

    internal EnvironmentStamp WithDesktops(IEnumerable<string> desktops)
    {
        // Keep the old single-path and empty digests. NUL cannot occur in a file path.
        var paths = desktops.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray();
        string? PackageVersion(string family) =>
            paths.FirstOrDefault(path => GuardProtocol.DesktopFamilyForPath(path) == family) is { } path
                ? Session.DesktopPackageVersion(path) : null;
        string? direct = PackageVersion(GuardProtocol.Family), store = PackageVersion(GuardProtocol.StoreFamily);
        return this with
        {
            Version = Digest(paths.Length == 0 ? "unknown" : string.Join('\0', paths)),
            DirectVersion = direct,
            StoreVersion = store,
            ClaudeVersion = direct ?? store ?? ReadClaudeVersion(paths.FirstOrDefault())
        };
    }

    private string? DesktopSummary()
    {
        if (DirectVersion is null && StoreVersion is null) return ClaudeVersion;
        var labels = new List<string>();
        if (DirectVersion is not null)
            labels.Add($"{L10n.T("官网版", "Direct", "С сайта")} {DirectVersion}");
        if (StoreVersion is not null)
            labels.Add($"Microsoft Store {StoreVersion}");
        return string.Join('\n', labels);
    }

    public EnvironmentChangeReport Compare(EnvironmentStamp other)
    {
        var rows = new List<EnvironmentChangeRow>();
        string missing = L10n.T("未记录", "Not recorded", "Нет записи");
        string unknown = L10n.T("未获取", "Unavailable", "Нет данных");
        void Add(string label, string? before, string? after, string? sameLabelNote = null)
        {
            if (sameLabelNote != null && !string.IsNullOrEmpty(after) && before == after)
                after += " · " + sameLabelNote;
            rows.Add(new(label, before ?? missing, after ?? unknown));
        }
        if (Version != other.Version)
            Add(L10n.T("Claude 版本", "Claude version", "версия Claude"), DesktopSummary(), other.DesktopSummary(),
                L10n.T("安装位置或包标识已变", "Installation path or package changed", "Изменён путь или пакет"));
        if (Server != other.Server)
            Add(L10n.T("节点", "proxy node", "узел прокси"), NodeName, other.NodeName,
                L10n.T("同名节点的连接参数已变", "Connection details changed under the same name", "При том же имени изменились параметры подключения"));
        if (Mode != other.Mode)
            Add(L10n.T("代理模式", "proxy mode", "режим прокси"), Mode.Replace("/", " · "), other.Mode.Replace("/", " · "));
        if (Adapters != other.Adapters)
        {
            string none = L10n.T("无活动网卡", "No active adapters", "Нет активных адаптеров");
            Add(L10n.T("网卡或网关", "network adapter/gateway", "сетевой адаптер/шлюз"),
                AdapterSummary == "" ? none : AdapterSummary, other.AdapterSummary == "" ? none : other.AdapterSummary,
                L10n.T("网卡标识已变", "Adapter identity changed", "Изменился идентификатор адаптера"));
        }
        return new(CapturedAt, other.CapturedAt ?? DateTime.UtcNow, rows.ToArray());
    }

    public string Changes(EnvironmentStamp other) => ChangeLabels(Compare(other));

    internal static string ChangeLabels(EnvironmentChangeReport report) =>
        string.Join(L10n.T("、", ", ", ", "), report.Rows.Select(row => row.Label));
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
