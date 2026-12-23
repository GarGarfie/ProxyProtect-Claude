using System.Net;
using System.Runtime.InteropServices;
using TcpRow = RouteProtect.Core.ProcessHygiene.TcpEndpointRow;

namespace RouteProtect.Core;

public sealed record ThirdPartyObservation(string Id, bool Running, bool ClaudeChild,
    int ExternalConnections, int TunnelConnections, bool PossibleAnthropic,
    bool NetworkChecked, bool DnsChecked, bool ProcessChecked = true, bool UnmatchedImage = false);

// Advisory snapshots only. No process arguments, account data or endpoint addresses leave this class.
public static class ThirdPartyMonitor
{
    public static IReadOnlyList<ThirdPartyObservation> Capture(IReadOnlyList<ThirdPartyApp> apps, int localPort)
    {
        if (apps.Count == 0) return [];
        var sampledAt = DateTime.UtcNow;
        var table = ProcessTableCache.GetFreshSnapshot();
        if (!table.Available)
            return apps.Select(a => new ThirdPartyObservation(a.Id, false, false, 0, 0, false, false, false, false)).ToArray();

        var names = apps.SelectMany(a => a.Paths).Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var sockets = new List<TcpRow>();
        bool complete = false;
        if (table.Rows.Any(p => names.Contains(p.ExeName)))
        {
            // Collect both families before validating the identities and birth times of the socket owners.
            complete = ProcessHygiene.ReadActiveTcpConnections(false, sockets);
            complete &= ProcessHygiene.ReadActiveTcpConnections(true, sockets);
        }
        var dns = new Lazy<HashSet<IPAddress>>(ReadCachedAddresses);
        var processes = table.Rows.ToDictionary(p => p.Pid, p => (p.ParentPid, p.ExeName));
        return apps.Select(app => Evaluate(app, localPort, processes, sampledAt, sockets, complete,
            pid => NativeProcessInfo.TryGetImagePathHandleless(pid, out var path) ? path : null,
            ProxyAdapter.ProcessStartTimeUtc, dns)).ToArray();
    }

    internal static ThirdPartyObservation Evaluate(ThirdPartyApp app, int localPort,
        IReadOnlyDictionary<int, (int ParentPid, string ExeName)> processes, DateTime sampledAt,
        IReadOnlyList<TcpRow> sockets, bool complete, Func<int, string?> image,
        Func<int, DateTime?> started, Lazy<HashSet<IPAddress>> dns)
    {
        var paths = app.Paths.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var names = paths.Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var owners = new Dictionary<int, DateTime>();
        bool checkedProcesses = !app.Truncated;
        bool unmatched = false;
        foreach (var (pid, row) in processes)
        {
            if (!names.Contains(row.ExeName)) continue;
            string? path = image(pid);
            // Python and Node filenames are not Hermes identities. Ignore unrelated
            // installations while still catching a newly published private runtime.
            if (app.Id == "hermes" && !row.ExeName.StartsWith("hermes", StringComparison.OrdinalIgnoreCase) &&
                (path is null || (!paths.Contains(path) &&
                    !path.Contains(@"\hermes\tools\", StringComparison.OrdinalIgnoreCase) &&
                    !path.Contains(@"\.hermes\tools\", StringComparison.OrdinalIgnoreCase)))) continue;
            if (path is null) { checkedProcesses = false; continue; }
            if (!paths.Contains(path))
            {
                // A second installation or a new host version must not inherit the
                // known image's protection badge just because its filename matches.
                unmatched = true;
                checkedProcesses = false;
                continue;
            }
            // A PID created after the table snapshot cannot identify the original process.
            if (started(pid) is not DateTime birth || birth > sampledAt) { checkedProcesses = false; continue; }
            owners[pid] = birth;
        }

        bool HasClaudeChild()
        {
            foreach (var (pid, row) in processes)
            {
                if (!row.ExeName.Equals("claude.exe", StringComparison.OrdinalIgnoreCase)) continue;
                // Follow only the chain between a Claude process and a matching app. Do not open
                // handles for unrelated processes or assume a missing intermediate parent was ours.
                var chain = new List<int> { pid };
                int parent = row.ParentPid;
                while (!owners.ContainsKey(parent) && processes.TryGetValue(parent, out var next) &&
                       chain.Count < 64 && !chain.Contains(parent))
                {
                    chain.Add(parent);
                    parent = next.ParentPid;
                }
                if (!owners.TryGetValue(parent, out var prior)) continue;
                string? path = image(pid);
                if (path is null || !path.EndsWith(@"\claude.exe", StringComparison.OrdinalIgnoreCase) ||
                    ProcessHygiene.IsRelevantDesktopCandidatePath(path, null) ||
                    path.EndsWith(@"\Anthropic\Claude\Claude.exe", StringComparison.OrdinalIgnoreCase)) continue;
                bool valid = true;
                for (int i = chain.Count - 1; i >= 0; --i)
                {
                    if (started(chain[i]) is not DateTime birth || birth < prior || birth > sampledAt)
                    {
                        valid = false;
                        break;
                    }
                    prior = birth;
                }
                if (valid) return true;
            }
            return false;
        }

        int external = 0, tunnel = 0;
        bool possible = false, dnsChecked = false;
        foreach (var socket in sockets)
        {
            if (socket.State != 5 || !owners.ContainsKey(socket.Pid)) continue; // ESTABLISHED, app's own sockets only
            var address = Normalize(socket.Remote);
            if (IPAddress.IsLoopback(address))
            {
                if (localPort is >= 30000 and <= 46000 && socket.RemotePort == localPort &&
                    address.Equals(IPAddress.Loopback)) tunnel++;
                continue;
            }
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) continue;
            ++external;
            if (socket.RemotePort != 443 || !GuardProtocol.PublicIp(address)) continue;
            // CDN addresses may be shared. This is a hint, never proof of a domain, route or policy failure.
            dnsChecked = dns.Value.Count > 0;
            possible |= dns.Value.Contains(address);
        }
        bool running = owners.Count > 0;
        return new(app.Id, running, running && HasClaudeChild(), external, tunnel, possible,
            running && checkedProcesses && complete, dnsChecked, checkedProcesses, unmatched);
    }

    private static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    // DNS_RECORDW up to its Data union. A and AAAA contain the address in network byte order.
    [StructLayout(LayoutKind.Sequential)]
    private struct DnsRecordHeader
    {
        public nint Next, Name;
        public ushort Type, DataLength;
        public uint Flags, Ttl, Reserved;
    }

    [DllImport("dnsapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DnsQuery_W(string name, ushort type, uint options,
        nint extra, out nint records, nint reserved);

    [DllImport("dnsapi.dll", ExactSpelling = true)]
    private static extern void DnsFree(nint records, int freeType);

    private static HashSet<IPAddress> ReadCachedAddresses() => ReadCachedAddresses(
        ["api.anthropic.com", "claude.ai", "api.claude.ai", "platform.claude.com", "console.anthropic.com"]);

    internal static HashSet<IPAddress> ReadCachedAddresses(string[] hosts)
    {
        // DNS_QUERY_NO_WIRE_QUERY is mandatory. Never fall back to a network lookup.
        const uint noWire = 0x10, noHosts = 0x40, noNetBt = 0x80, noMulticast = 0x800, fqdn = 0x1000;
        const int freeRecordList = 1;
        const ushort a = 1, aaaa = 28;
        var ips = new HashSet<IPAddress>();
        try
        {
            foreach (var host in hosts)
            foreach (var type in new[] { a, aaaa })
            {
                int status = DnsQuery_W(host, type, noWire | noHosts | noNetBt | noMulticast | fqdn, 0, out var result, 0);
                if (result == 0) continue;
                try
                {
                    if (status != 0) continue;
                    nint p = result;
                    for (int i = 0; p != 0 && i < 128; ++i)
                    {
                        var record = Marshal.PtrToStructure<DnsRecordHeader>(p);
                        int length = type == a ? 4 : 16;
                        if (record.Type == type && record.DataLength == length && record.Ttl > 0 && (record.Flags & 3) <= 1)
                        {
                            var bytes = new byte[length];
                            Marshal.Copy(p + Marshal.SizeOf<DnsRecordHeader>(), bytes, 0, length);
                            var ip = Normalize(new IPAddress(bytes));
                            if (GuardProtocol.PublicIp(ip)) ips.Add(ip);
                        }
                        p = record.Next;
                    }
                }
                finally { DnsFree(result, freeRecordList); }
            }
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return [];
        }
        return ips;
    }
}
