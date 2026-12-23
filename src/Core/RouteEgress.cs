using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using static RouteProtect.Core.TrafficMonitor;

namespace RouteProtect.Core;

// Only aggregates cross the reporting boundary. A source address and a best-route
// prediction cannot prove packet egress or authorize a WFP exception.
internal sealed record RouteEgressObservation(string Code, string Detail, int IPv4Count = 0, int IPv6Count = 0,
    string IPv4Source = "not_observed", string IPv6Source = "not_observed");

internal static class RouteEgress
{
    internal readonly record struct Source(IPAddress Address, int Index, ulong Luid);
    private const int MaxRows = 1024;

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);

    internal static RouteEgressObservation Observe(string[] paths, ulong expectedLuid, string? selectedDesktop = null,
        ulong? expectedV6Luid = null)
    {
        try
        {
            if (paths.Length is < 1 or > 2 || paths.Any(p => !ClaudePackage.IsDesktopImage(p))) return Unknown();
            var owners = Owners(paths);
            // Keep the entire registered scope for stale-version detection. Only the
            // chosen channel may supply Desktop traffic for its own observation.
            if (selectedDesktop != null && !paths.Contains(selectedDesktop, StringComparer.OrdinalIgnoreCase))
                return Unknown();
            bool Selected(string image) => selectedDesktop == null ||
                image.Equals(selectedDesktop, StringComparison.OrdinalIgnoreCase);
            if (!owners.Desktop.Values.Any(Selected))
                return new("not_running", L10n.T("Claude Desktop 未运行，暂无 TCP 路径样本。",
                    "Claude Desktop is not running. No TCP path sample.",
                    "Claude Desktop не запущен. Нет данных о пути TCP."));

            var rows = new List<Connection>();
            Role Identify(int pid)
            {
                if (rows.Count >= MaxRows) throw new InvalidDataException();
                return owners.Desktop.TryGetValue(pid, out var image) && Selected(image) ? Role.Claude : pid == owners.Worker ? Role.Worker :
                    pid == owners.Ingress ? Role.Ingress : Role.Other;
            }
            ReadTable(false, Identify, rows);
            ReadTable(true, Identify, rows);
            var after = Owners(paths);
            if (after.Worker != owners.Worker || after.Ingress != owners.Ingress || owners.Desktop.Count != after.Desktop.Count ||
                owners.Desktop.Any(p => after.Desktop.GetValueOrDefault(p.Key) != p.Value)) return Unknown();
            return Evaluate(rows, expectedLuid, Sources, NetworkChecks.BestInterface,
                port => owners.Worker > 4 && LocalPorts.Owner(port) == owners.Worker,
                port => owners.Ingress > 4 && LocalPorts.Owner(port) == owners.Ingress, expectedV6Luid);
        }
        catch { return Unknown(); }
    }

    private static (Dictionary<int, string> Desktop, int Worker, int Ingress) Owners(string[] paths)
    {
        var processes = ProcessTableCache.GetFreshSnapshot();
        if (!processes.Available) throw new IOException();
        var desktop = new Dictionary<int, string>();
        int worker = 0, ingress = 0, candidates = 0;
        const string ui = "ProxyProtect-Claude.exe";
        foreach (var row in processes.Rows)
        {
            bool claude = row.ExeName.Equals("Claude.exe", StringComparison.OrdinalIgnoreCase);
            bool relay = row.ExeName.Equals(ui, StringComparison.OrdinalIgnoreCase);
            if (!claude && !relay && !row.ExeName.Equals("sing-box.exe", StringComparison.OrdinalIgnoreCase)) continue;
            if (++candidates > 128) throw new InvalidDataException();
            var image = Image(row.Pid);
            if (!claude)
            {
                if (relay && string.Equals(image, Path.Combine(GuardProtocol.Home, "app", ui), StringComparison.OrdinalIgnoreCase))
                    ingress = ingress == 0 ? row.Pid : -1;
                else if (string.Equals(image, GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase))
                    worker = worker == 0 ? row.Pid : -1;
                continue;
            }
            if (string.IsNullOrEmpty(image)) throw new IOException();
            if (paths.Contains(image, StringComparer.OrdinalIgnoreCase)) desktop.Add(row.Pid, image);
            else if (ClaudePackage.IsDesktopImage(image)) throw new IOException(); // stale Desktop version
        }
        return (desktop, worker, ingress);
    }

    // Include physical as well as virtual interfaces. Filtering to VPN adapters
    // here could turn duplicate addresses into an apparently unique match.
    private static IReadOnlyList<Source> Sources()
    {
        var result = new List<Source>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            var properties = adapter.GetIPProperties();
            foreach (var address in properties.UnicastAddresses)
            {
                IPAddress ip = address.Address;
                if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal) continue;
                int index = ip.AddressFamily == AddressFamily.InterNetwork
                    ? properties.GetIPv4Properties().Index : properties.GetIPv6Properties().Index;
                if (result.Count >= MaxRows || index <= 0 ||
                    ConvertInterfaceIndexToLuid((uint)index, out ulong luid) != 0 || luid == 0) throw new IOException();
                result.Add(new(ip, index, luid));
            }
        }
        return result;
    }

    internal static RouteEgressObservation Evaluate(IReadOnlyList<Connection> rows, ulong expectedLuid,
        Func<IReadOnlyList<Source>> sources, Func<IPAddress, int> predict, Func<int, bool> ownsPort,
        Func<int, bool>? ownsIngress = null, ulong? expectedV6Luid = null)
    {
        if (rows.Count > MaxRows) return Unknown();
        var desktop = rows.Where(c => c.Owner == Role.Claude && c.State == 5).ToArray();
        if (desktop.Length == 0)
            return new("idle", L10n.T("Claude Desktop 当前没有已建立的 TCP 连接。",
                "No established Claude Desktop TCP connections.",
                "У Claude Desktop нет установленных TCP-соединений."));
        var external = desktop.Where(c => !IPAddress.IsLoopback(c.Remote)).ToArray();
        if (external.Length == 0)
        {
            int port = desktop[0].RemotePort;
            static bool Loopback(Connection c) => c.State == 5 && c.Local.Equals(IPAddress.Loopback) &&
                c.Remote.Equals(IPAddress.Loopback);
            bool Paired(Role role)
            {
                var peers = rows.Where(c => c.Owner == role && Loopback(c) && c.LocalPort == port)
                    .Select(c => c.RemotePort).ToHashSet();
                return desktop.All(c => c.RemotePort == port && Loopback(c) && peers.Contains(c.LocalPort));
            }
            if (Paired(Role.Worker) && ownsPort(port))
                return new("dedicated_only", L10n.T($"仅观测到 Claude Desktop 与专用内核的 {desktop.Length} 条回环连接。",
                    $"Only {desktop.Length} loopback connections from Claude Desktop to the dedicated worker were observed.",
                    $"У Claude Desktop обнаружены только локальные соединения с выделенным ядром ({desktop.Length})."));
            if (ownsIngress != null && port > 0 && Paired(Role.Ingress) && ownsIngress(port))
            {
                // Check for a second, independently paired hop. This cannot prove
                // that any particular TLS request succeeded or used that hop.
                var workers = rows.Where(c => c.Owner == Role.Worker && Loopback(c) &&
                    GuardProtocol.IngressPort(c.LocalPort) == port).Select(c => (c.LocalPort, c.RemotePort)).ToHashSet();
                var hop = rows.FirstOrDefault(c => c.Owner == Role.Ingress && Loopback(c) &&
                    workers.Contains((c.RemotePort, c.LocalPort)));
                if (hop.RemotePort > 0 && ownsPort(hop.RemotePort))
                    return new("ingress_only", L10n.T(
                        $"观测到 Claude Desktop 至专用入口的 {desktop.Length} 条回环连接，入口与专用内核也有连接。未核实请求结果。",
                        $"Observed {desktop.Length} Desktop connections to the local ingress and a connection from ingress to worker. Request results are unverified.",
                        $"Локальные соединения Desktop со входом ({desktop.Length}) и соединение входа с ядром обнаружены. Результат запросов не проверен."));
            }
            return new("loopback_only", L10n.T("仅观测到本机回环 TCP 连接，无法全部归属到专用内核。",
                "Only loopback TCP connections observed. Some could not be paired with the dedicated worker.",
                "Есть только локальные TCP-соединения. Не все удалось связать с выделенным ядром."));
        }

        var https = external.Where(c => c.RemotePort == 443).ToArray();
        if (https.Length == 0)
            return new("other_tcp", L10n.T("存在非回环 TCP 连接，但没有 TCP 443 样本。",
                "Non-loopback TCP connections observed, none on TCP 443.",
                "Есть нелокальные TCP-соединения, но нет данных по TCP 443."));
        var v4 = https.Where(c => c.Remote.AddressFamily == AddressFamily.InterNetwork).ToArray();
        var v6 = https.Where(c => c.Remote.AddressFamily == AddressFamily.InterNetworkV6).ToArray();
        IReadOnlyList<Source> interfaces;
        try { interfaces = sources(); }
        catch { interfaces = []; }
        var predictions = new Dictionary<IPAddress, int>();
        (string Code, string Detail) Family(Connection[] flows, ulong target)
        {
            if (flows.Length == 0) return ("not_observed", L10n.T("无样本", "no sample", "нет данных"));
            bool unknown = false, mismatch = false, differs = false, missing = false;
            foreach (var flow in flows)
            {
                var candidates = interfaces.Where(i => i.Address.Equals(flow.Local)).Distinct().Take(2).ToArray();
                if (candidates.Length != 1 || candidates[0].Index <= 0 || candidates[0].Luid == 0 ||
                    flow.Local.AddressFamily != flow.Remote.AddressFamily || flow.Local.IsIPv4MappedToIPv6 ||
                    flow.Remote.IsIPv4MappedToIPv6 || IPAddress.IsLoopback(flow.Local) || flow.Local.IsIPv6LinkLocal ||
                    flow.Local.Equals(IPAddress.Any) || flow.Local.Equals(IPAddress.IPv6Any) ||
                    interfaces.Any(i => i.Address.Equals(flow.Remote)))
                {
                    unknown = true;
                    continue;
                }
                var source = candidates[0];
                mismatch |= target != 0 && source.Luid != target;
                if (!predictions.TryGetValue(flow.Remote, out int index) && predictions.Count < 64)
                {
                    try { index = predict(flow.Remote); }
                    catch { index = 0; }
                    predictions.Add(flow.Remote, index);
                }
                missing |= index <= 0;
                differs |= index > 0 && source.Index != index;
            }
            string code = mismatch ? "source_mismatch" : unknown ? "unverified" :
                target == 0 ? "no_target" : "source_match";
            string sourceText = code switch
            {
                "source_mismatch" => L10n.T("发现其他接口的源地址", "source on another interface", "есть адрес другого интерфейса"),
                "source_match" => L10n.T("源地址属于指定接口", "source on selected interface", "адрес выбранного интерфейса"),
                "no_target" => L10n.T("源地址归属唯一，未指定接口", "unique source interface, none selected", "адрес определён, интерфейс не выбран"),
                _ => L10n.T("源地址归属未确认", "source interface uncertain", "интерфейс источника не подтверждён")
            };
            string prediction = differs ? L10n.T("常规路由预测有差异", "system route prediction differs", "обычный маршрут отличается")
                : missing || unknown ? L10n.T("路由预测不完整", "incomplete route prediction", "неполный прогноз маршрута")
                : L10n.T("常规路由预测一致", "system route prediction agrees", "обычный маршрут совпадает");
            return (code, $"{flows.Length} · {sourceText} · {prediction}");
        }

        var a = Family(v4, expectedLuid);
        var b = Family(v6, expectedV6Luid ?? expectedLuid);
        string status = a.Code == "source_mismatch" || b.Code == "source_mismatch" ? "source_mismatch" :
            a.Code == "unverified" || b.Code == "unverified" ? "unverified" :
            a.Code == "no_target" || b.Code == "no_target" ? "no_target" : a.Code == "not_observed" ? b.Code : a.Code;
        string detail = $"TCP 443 · IPv4 {a.Detail}\nTCP 443 · IPv6 {b.Detail}\n" +
            L10n.T("仅核对源地址和系统路由预测，实际出接口仍待验证。",
                "Source addresses and route predictions only. Actual egress remains unverified.",
                "Проверены адреса источника и прогноз маршрута. Фактический интерфейс выхода не подтверждён.");
        int other = external.Length - https.Length;
        if (other > 0)
            detail += L10n.T($" 另有 {other} 条非回环 TCP 连接使用其他端口，未纳入比对。",
                $" Excluded {other} non-loopback TCP connections on other ports.",
                $" Не учтены нелокальные TCP-соединения с другими портами ({other}).");
        return new(status, detail, v4.Length, v6.Length, a.Code, b.Code);
    }

    private static RouteEgressObservation Unknown() => new("unverified", L10n.T(
        "无法完整核对 Claude Desktop 进程与双栈 TCP 连接，请重测。",
        "Unable to verify Claude Desktop processes and both TCP tables. Retry.",
        "Не удалось проверить процессы Claude Desktop и обе таблицы TCP. Повторите проверку."),
        IPv4Source: "unverified", IPv6Source: "unverified");
}
