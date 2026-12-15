using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace RouteProtect.Core;

// Manual checks only. Read existing local records without enabling any channel
// or audit policy. Event XML, host names, PIDs and image paths stay out of reports.
internal sealed class TrafficAudit
{
    private readonly TrafficMonitor.Scope scope;
    private readonly bool allowWorkerUdp;
    private readonly List<(string Device, string Drive)> devices = [];
    private int tcpDenied, tcpAllowed, udpDenied, udpAllowed, udpSent, udp443;
    private int dnsSent, dnsUnknown, dnsLocal;
    private bool securityRead, kernelRead, dnsRead;
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    internal TrafficAudit(string claudePath, int workerPid,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        bool allowWorkerUdp = false)
    {
        scope = new(claudePath, workerPid, allowedClaudeCode, blockedClaudeCode);
        this.allowWorkerUdp = allowWorkerUdp;
        var seenDrives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var buffer = new char[1024];
        void RegisterDrive(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            var d = Path.GetPathRoot(p)?.TrimEnd('\\') ?? "";
            if (d.Length != 2 || !seenDrives.Add(d)) return;
            if (QueryDosDeviceW(d, buffer, buffer.Length) > 0)
            {
                int end = Array.IndexOf(buffer, '\0');
                if (end > 0) devices.Add((new string(buffer, 0, end), d));
            }
        }
        RegisterDrive(claudePath);
        if (allowedClaudeCode is not null) foreach (var p in allowedClaudeCode) RegisterDrive(p);
        if (blockedClaudeCode is not null) foreach (var p in blockedClaudeCode) RegisterDrive(p);
    }

    internal static IReadOnlyList<Finding> Read(string claudePath, int workerPid, bool? nodeRequiresDns, TrafficSample sample,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", bool allowWorkerUdp = false)
    {
        var audit = new TrafficAudit(claudePath, workerPid, allowedClaudeCode, blockedClaudeCode, allowWorkerUdp);
        if (Path.IsPathFullyQualified(claudePath))
        {
            audit.securityRead = audit.Scan("Security", "Microsoft-Windows-Security-Auditing",
                "EventID=5156 or EventID=5157 or EventID=5152");
            audit.dnsRead = audit.Scan("Microsoft-Windows-DNS-Client/Operational", "Microsoft-Windows-DNS-Client",
                "EventID=3010 or EventID=3008");
            // Analytic channels support only forward queries and may be unavailable
            // while active. Failure to read one must not be counted as zero sends.
            audit.kernelRead = audit.Scan("Microsoft-Windows-Kernel-Network/Analytic", "Microsoft-Windows-Kernel-Network",
                "EventID=42 or EventID=58", forward: true);
        }
        return audit.Results(nodeRequiresDns, sample, upstreamMode);
    }

    internal IReadOnlyList<Finding> Results(bool? nodeRequiresDns, TrafficSample sample, string upstreamMode = "direct")
    {
        const string window = "近 60 秒，最多 192 条/日志";
        string tcpEvidence = tcpDenied + tcpAllowed > 0
            ? $" 外部 TCP 审计记录中，拦截 {tcpDenied}，许可 {tcpAllowed}。许可不代表已建立。"
            : securityRead ? " 未查到外部 TCP 审计记录。" : " 安全日志不可用或不完整。";
        string bootstrap = upstreamMode switch
        {
            "loopback" => "使用上级本地代理，专用通道无需系统 DNS 解析。",
            "interface" => "VPN 虚拟网卡模式由专用通道经 DoH 解析，无需系统 DNS。",
            _ => nodeRequiresDns switch
            {
                true => "节点使用域名，建连前需系统解析。",
                false => "节点使用 IP，无需解析节点域名。",
                _ => "节点解析方式未知。"
            }
        };
        string dns = dnsSent > 0 ? $"系统为受保护进程发出 {dnsSent} 次聊天域名解析。"
            : dnsUnknown > 0 ? $"发现 {dnsUnknown} 次聊天域名解析发出记录，发起进程未知。"
            : dnsLocal > 0 ? "有聊天域名解析记录，发起进程与是否发往网络未知。"
            : dnsRead ? "未查到聊天域名记录，实际解析路径未知。" : "DNS 日志未启用、不可读或样本不足。";
        string udp = (udpDenied + udpAllowed > 0 ? $"UDP 拦截 {udpDenied}，许可 {udpAllowed}。"
            : securityRead ? "未查到 UDP 审计记录。" : "UDP 拦截与许可记录不足。") +
            (udpSent > 0 ? $"内核记录外发 {udpSent} 次，其中 UDP/443 为 {udp443} 次，协议待核实。"
             : kernelRead ? "未观测到内核外发记录，实际发送未知。" : "内核发送记录不足，实际发送未知。");
        return [
            new("02", sample.Unsafe ? "异常" : tcpAllowed > 0 || tcpDenied > 0 ? "提醒" :
                sample.Available && sample.Observed ? "通过" : "未知",
                sample.Summary + tcpEvidence, "可识别进程的 TCP 快照及安全日志，" + window),
            new("05", dnsSent > 0 ? "提醒" : "未知", bootstrap + dns, "DNS Client 3010/3008，" + window),
            new("06", sample.IPv6Unsafe ? "异常" : sample.IPv6Observed ? "通过" : "未知",
                sample.IPv6, "Windows IPv6 TCP 快照，按进程和端点核对"),
            new("07", udpSent > 0 ? "异常" : udpDenied + udpAllowed > 0 ? "提醒" : "未知",
                udp, "安全日志与 Kernel-Network 42/58，" + window)
        ];
    }

    internal void Consume(string xml, Func<int, DateTimeOffset?, string?> resolve)
    {
        var root = XElement.Parse(xml);
        var system = root.Element(Ns + "System");
        if (!int.TryParse(system?.Element(Ns + "EventID")?.Value, out int id)) return;
        var fields = root.Element(Ns + "EventData")?.Elements(Ns + "Data")
            .Where(e => e.Attribute("Name") != null)
            .ToDictionary(e => e.Attribute("Name")!.Value, e => e.Value, StringComparer.OrdinalIgnoreCase);
        if (fields == null) return;
        string Field(string name) => fields.GetValueOrDefault(name, "");
        TrafficMonitor.Role? SenderRole(string pidField)
        {
            if (!int.TryParse(Field(pidField), out int pid) || pid <= 4 ||
                !DateTimeOffset.TryParse(system?.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value,
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)) return null;
            string? image = resolve(pid, time);
            return image is null ? null : scope.Classify(image, pid);
        }
        static bool External(string address) =>
            IPAddress.TryParse(address, out var ip) && !IPAddress.IsLoopback(ip) &&
            !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any);

        switch (id)
        {
            case 5152 or 5156 or 5157:
                if (Field("Direction") != "%%14593" || !External(Field("DestAddress"))) break;
                var path = Field("Application");
                foreach (var (dev, drv) in devices)
                {
                    if (path.StartsWith(dev + @"\", StringComparison.OrdinalIgnoreCase))
                    {
                        path = drv + path[dev.Length..];
                        break;
                    }
                }
                int.TryParse(Field("ProcessID"), out int pid);
                var role = scope.Classify(path, pid);
                if (role == TrafficMonitor.Role.Other) break;
                if (Field("Protocol") == "17")
                {
                    if (allowWorkerUdp && role == TrafficMonitor.Role.Worker && id == 5156) break;
                    if (id == 5156) udpAllowed++;
                    else udpDenied++;
                }
                // Upstream TCP from the dedicated worker is expected. Its exact
                // endpoint is checked against the current route in the snapshot.
                if (Field("Protocol") == "6" && role is TrafficMonitor.Role.Claude or TrafficMonitor.Role.ClaudeCode or TrafficMonitor.Role.Helper)
                {
                    if (id == 5156) tcpAllowed++;
                    else tcpDenied++;
                }
                break;
            case 42 or 58:
                if (External(Field("daddr")) && SenderRole("PID") is { } senderRole &&
                    senderRole != TrafficMonitor.Role.Other &&
                    !(allowWorkerUdp && senderRole == TrafficMonitor.Role.Worker))
                {
                    udpSent++;
                    if (Field("dport") == "443") udp443++;
                }
                break;
            case 3008 or 3010:
                string host = Field("QueryName").TrimEnd('.').ToLowerInvariant();
                if (!new[] { "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com" }
                    .Any(zone => host == zone || host.EndsWith("." + zone, StringComparison.Ordinal))) break;
                if (id == 3008) dnsLocal++;
                else switch (SenderRole("ClientPID"))
                {
                    case null: dnsUnknown++; break;
                    case TrafficMonitor.Role.Other: break;
                    default: dnsSent++; break;
                }
                break;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int QueryDosDeviceW(string name, [Out] char[] target, int size);
    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern nint EvtQuery(nint session, string path, string query, uint flags);
    [DllImport("wevtapi.dll", SetLastError = true)]
    private static extern bool EvtNext(nint query, int count, [Out] nint[] handles, int timeout, int flags, out int returned);
    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool EvtRender(nint context, nint handle, int flags, int bytes, [Out] char[] buffer, out int used, out int count);
    [DllImport("wevtapi.dll")]
    private static extern bool EvtClose(nint handle);

    private bool Scan(string log, string provider, string events, bool forward = false)
    {
        long deadline = Environment.TickCount64 + 600;
        nint query = 0;
        try
        {
            const int max = 192;
            var xpath = $"*[System[Provider[@Name='{provider}'] and ({events}) and TimeCreated[timediff(@SystemTime) <= 60000]]]";
            query = EvtQuery(0, log, xpath, forward ? 0x101u : 0x201u);
            if (query == 0) return false;
            var handles = new nint[16];
            var xml = new char[16384];
            int read = 0;
            bool complete = true;
            while (read < max && Environment.TickCount64 < deadline)
            {
                if (!EvtNext(query, handles.Length, handles, 100, 0, out int count))
                    return complete && Marshal.GetLastWin32Error() == 259; // ERROR_NO_MORE_ITEMS
                try
                {
                    if (count <= 0) return false;
                    for (int i = 0; i < count; ++i)
                    {
                        if (!EvtRender(0, handles[i], 1, xml.Length * 2, xml, out int size, out _) ||
                            size < 2 || size > xml.Length * 2)
                        {
                            complete = false;
                            continue;
                        }
                        Consume(new string(xml, 0, size / 2 - 1), TrafficMonitor.Image);
                    }
                    read += count;
                }
                finally
                {
                    for (int i = 0; i < count; ++i) EvtClose(handles[i]);
                }
            }
        }
        catch { /* This channel is optional and local. Do not change its settings. */ }
        finally { if (query != 0) EvtClose(query); }
        return false;
    }
}

