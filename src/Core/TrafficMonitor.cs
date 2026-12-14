using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

internal sealed record TrafficSample(bool Available, bool Unsafe, string Summary, string IPv6)
{
    // A probe from RouteProtect or a connection owned by the worker does not prove
    // that Claude itself has opened a stream.
    public bool Observed { get; init; }
    public bool IPv6Observed { get; init; }
    public bool IPv6Unsafe { get; init; }
}

internal static class TrafficMonitor
{
    internal enum Role { Other, Claude, Helper, Worker, OldWorker }
    internal readonly record struct Connection(Role Owner, int State, IPAddress Local, int LocalPort,
        IPAddress Remote, int RemotePort);

    // Capture is on the lease renewal path. No event-log, DNS, disk enumeration,
    // credential, HTTP or process-command-line queries are made on this path.
    internal static TrafficSample Capture(string claudePath, int workerPid, int port, IPAddress? upstream, int upstreamPort)
    {
        try
        {
            if (!Path.IsPathFullyQualified(claudePath)) return Missing();
            var scope = new Scope(claudePath, workerPid);
            var connections = new List<Connection>();
            var owners = new Dictionary<int, Role>();
            Role Identify(int pid)
            {
                if (owners.TryGetValue(pid, out var role)) return role;
                var image = Image(pid);
                role = scope.Classify(image, pid);
                if (pid == workerPid && (image is null || upstream != null && role != Role.Worker))
                    role = Role.OldWorker;
                return owners[pid] = role;
            }
            ReadTable(false, Identify, connections);
            ReadTable(true, Identify, connections);
            // A restricted process can have a socket but no readable image path.
            // Refuse to declare a clean snapshot if one of these PIDs belongs to Claude.
            if (owners.Count > 0)
            {
                var processes = Process.GetProcessesByName("Claude");
                try
                {
                    if (processes.Any(p => owners.TryGetValue(p.Id, out var role) &&
                        role == Role.Other && Image(p.Id) == null)) return Missing();
                }
                finally { foreach (var process in processes) process.Dispose(); }
            }
            return Evaluate(connections, workerPid, port, upstream, upstreamPort);
        }
        catch { return Missing(); }
    }

    private static TrafficSample Missing() => new(false, false,
        "无法核验程序路径或读取双栈连接表。", "IPv6 连接表未核实。");

    internal static TrafficSample Evaluate(IEnumerable<Connection> rows, int workerPid,
        int port, IPAddress? upstream, int upstreamPort)
    {
        bool active = workerPid > 0 && port is > 0 and <= 65535 && upstream is not null && upstreamPort is > 0 and <= 65535;
        int claude = 0, worker = 0, helper = 0, otherWorker = 0, otherApp = 0;
        int open = 0, pending = 0, v6 = 0, v6Outside = 0;
        string? example = null;
        foreach (var row in rows)
        {
            // SYN_SENT through LAST_ACK. TIME_WAIT has no usable stream.
            if (row.Owner == Role.Other || row.State is < 3 or > 10) continue;
            bool ipv6 = row.Remote.AddressFamily == AddressFamily.InterNetworkV6;
            if (ipv6) v6++;
            bool loop = row.Local.Equals(IPAddress.Loopback) && row.Remote.Equals(IPAddress.Loopback);
            if (active && row.Owner == Role.Claude && loop && row.RemotePort == port)
            {
                if (row.State == 5) claude++;
                continue;
            }
            if (active && row.Owner == Role.Worker)
            {
                if (loop && row.LocalPort == port) continue; // Inbound half of the worker's loopback proxy.
                if (row.Remote.Equals(upstream) && row.RemotePort == upstreamPort)
                {
                    if (row.State == 5) worker++;
                    continue;
                }
            }

            if (row.Owner == Role.Helper) helper++;
            else if (row.Owner == Role.Claude) otherApp++;
            else otherWorker++;
            if (example == null || open == 0 && row.State == 5)
            {
                string subject = row.Owner switch { Role.Claude => "Claude", Role.Helper => "辅助程序", _ => "专用代理" };
                string destination = IPAddress.IsLoopback(row.Remote) ? "本机回环" : ipv6 ? "外部 IPv6" : "外部 IPv4";
                example = $"{subject} 至{destination} {new IPEndPoint(row.Remote, row.RemotePort)}。";
            }
            if (row.State == 5) open++;
            else pending++;
            if (ipv6) v6Outside++;
        }

        bool outside = open + pending > 0;
        string summary = outside
            ? $"{(active ? "通道外" : "残留")} TCP 已建立 {open}，握手或关闭中 {pending}。{example}" +
                (open + pending > 1 ? $"Claude {otherApp}，辅助程序 {helper}，专用代理 {otherWorker}。" : "")
            : (claude > 0 ? $"Claude 至专用端口 {claude} 条。" : "未观测到 Claude 已建立的 TCP 连接。") +
              (worker > 0 ? $"专用代理至节点 {worker} 条。" : "");
        string ipv6Detail = v6Outside > 0 ? $"检测到 {v6Outside} 条通道外或残留 IPv6 连接。"
            : v6 == 0 ? "未观测到受保护进程的 IPv6 连接。" : $"观测到 {v6} 条专用代理至指定节点的 IPv6 连接。";
        return new(true, outside, summary, ipv6Detail)
        {
            Observed = claude > 0 || otherApp > 0 || helper > 0,
            IPv6Observed = v6 > 0,
            IPv6Unsafe = v6Outside > 0
        };
    }

    internal static IReadOnlyList<Finding> Inspect(string claudePath, int workerPid, int port,
        IPAddress? upstream, int upstreamPort, bool? nodeRequiresDns)
    {
        var now = Capture(claudePath, workerPid, port, upstream, upstreamPort);
        return TrafficAudit.Read(claudePath, workerPid, nodeRequiresDns, now);
    }

    internal sealed class Scope(string claudePath, int workerPid)
    {
        private readonly string app = Path.GetDirectoryName(claudePath) ?? "";
        private readonly string worker = GuardProtocol.Worker;
        private readonly string? packages = Packages(claudePath);

        private static string? Packages(string path)
        {
            var app = Path.GetDirectoryName(path);
            var root = Path.GetDirectoryName(app);
            if (root == null || !Path.GetFileName(root).EndsWith("__pzs8sxrjxfjjc", StringComparison.OrdinalIgnoreCase))
                return null;
            return Path.GetDirectoryName(root) + @"\";
        }

        internal Role Classify(string? path, int pid)
        {
            if (string.IsNullOrEmpty(path)) return Role.Other;
            const StringComparison ignoreCase = StringComparison.OrdinalIgnoreCase;
            if (path.Equals(worker, ignoreCase)) return workerPid > 0 && pid == workerPid ? Role.Worker : Role.OldWorker;
            if (path.Equals(claudePath, ignoreCase)) return Role.Claude;
            if (app.Length > 0 && path.StartsWith(app + @"\resources\", ignoreCase)) return Role.Helper;
            // Catch other executables in this MSIX package and a previous version
            // still running after an upgrade. Only the exact current main image may use the listener.
            if (packages is not null && path.StartsWith(packages + "Claude_", ignoreCase))
            {
                int end = path.IndexOf('\\', packages.Length);
                if (end > 0 && path[..end].EndsWith("__pzs8sxrjxfjjc", ignoreCase)) return Role.Helper;
            }
            return Role.Other;
        }
    }

    [DllImport("kernel32.dll")]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref int length);

    internal static string? Image(int pid, DateTimeOffset? eventTime = null)
    {
        if (pid <= 4) return null;
        using var handle = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle.IsInvalid) return null;
        var name = ArrayPool<char>.Shared.Rent(2048);
        try
        {
            int length = name.Length;
            if (!QueryFullProcessImageNameW(handle, 0, name, ref length)) return null;
            if (eventTime is not null)
            {
                // A historical PID alone must not identify a reused process.
                using var process = Process.GetProcessById(pid);
                if (process.StartTime.ToUniversalTime() > eventTime.Value.UtcDateTime) return null;
            }
            return new string(name, 0, length);
        }
        catch { return null; }
        finally { ArrayPool<char>.Shared.Return(name, clearArray: true); }
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[] table, ref int size, bool sorted, int family, int kind, int reserved);

    private static void ReadTable(bool ipv6, Func<int, Role> identify, List<Connection> rows)
    {
        // TCP_TABLE_OWNER_PID_CONNECTIONS, bounded retries if the table grows.
        int size = 32768;
        for (int i = 0; i < 3 && size is >= 4 and <= 16777216; ++i)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                size = buffer.Length;
                uint error = GetExtendedTcpTable(buffer, ref size, false, ipv6 ? 23 : 2, 4, 0);
                if (error == 122) continue;
                if (error != 0) throw new IOException();
                Decode(buffer.AsSpan(0, size), ipv6, identify, rows);
                return;
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
        }
        throw new IOException();
    }

    internal static void Decode(ReadOnlySpan<byte> table, bool ipv6, Func<int, Role> identify, List<Connection> rows)
    {
        // IP Helper MIB_TCP[6]ROW_OWNER_PID. DWORD fields are native endian
        // except for the first two bytes of each port, which use network order.
        int count = BinaryPrimitives.ReadInt32LittleEndian(table);
        int stride = ipv6 ? 56 : 24;
        if (count < 0 || count > (table.Length - 4) / stride) throw new InvalidDataException();
        for (int i = 0; i < count; ++i)
        {
            var row = table.Slice(4 + i * stride, stride);
            int state = BinaryPrimitives.ReadInt32LittleEndian(row[(ipv6 ? 48 : 0)..]);
            if (state is < 3 or > 10) continue;
            int pid = BinaryPrimitives.ReadInt32LittleEndian(row[^4..]);
            if (pid <= 4) continue;
            var owner = identify(pid);
            if (owner == Role.Other) continue;
            IPAddress local = ipv6 ? new(row[..16], BinaryPrimitives.ReadUInt32LittleEndian(row[16..])) : new(row[4..8]);
            IPAddress remote = ipv6 ? new(row[24..40], BinaryPrimitives.ReadUInt32LittleEndian(row[40..])) : new(row[12..16]);
            rows.Add(new(owner, state, local, BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 20 : 8)..]),
                remote, BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 44 : 16)..])));
        }
    }
}

