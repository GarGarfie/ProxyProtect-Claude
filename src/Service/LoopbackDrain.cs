using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using RouteProtect.Core;

namespace RouteProtect.Service;

// WFP has already revoked the lease. A reset from a terminating worker may no longer
// reach the client. Retire only proven client halves of this exact loopback tunnel.
internal static class LoopbackDrain
{
    private const uint Loopback = 0x0100007F, Established = 5, DeleteTcb = 12;
    private const int MaxPairs = 32;

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpRow
    {
        public uint State, LocalAddress, LocalPort, RemoteAddress, RemotePort;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[] table, ref int size, bool sorted,
        int family, int tableClass, int reserved);

    [DllImport("iphlpapi.dll")]
    private static extern uint SetTcpEntry(ref TcpRow row);

    internal readonly record struct Client(ushort Port, int Pid);

    // MIB_TCPTABLE_OWNER_PID for AF_INET. Keep both directions and reject ambiguous tuples.
    internal static HashSet<Client> Pairs(ReadOnlySpan<byte> data, int port, int worker)
    {
        if (data.Length < 4 || port is < 1 or > 65535 || worker <= 4) return [];
        int count = BinaryPrimitives.ReadInt32LittleEndian(data);
        const int stride = 24;
        if (count < 0 || count > (data.Length - 4) / stride) return [];
        Dictionary<ushort, int> clients = [], peers = [];
        for (int i = 0; i < count; ++i)
        {
            var row = data.Slice(4 + i * stride, stride);
            if (BinaryPrimitives.ReadUInt32LittleEndian(row) != Established ||
                BinaryPrimitives.ReadUInt32LittleEndian(row[4..]) != Loopback ||
                BinaryPrimitives.ReadUInt32LittleEndian(row[12..]) != Loopback) continue;
            ushort source = BinaryPrimitives.ReadUInt16BigEndian(row[8..]);
            ushort destination = BinaryPrimitives.ReadUInt16BigEndian(row[16..]);
            if (source == destination || source == 0 || destination == 0) continue;
            int pid = BinaryPrimitives.ReadInt32LittleEndian(row[20..]);
            if (destination == port && !clients.TryAdd(source, pid)) clients[source] = 0;
            if (source == port && !peers.TryAdd(destination, pid)) peers[destination] = 0;
        }
        return clients.Where(c => c.Value > 4 && c.Value != worker && peers.GetValueOrDefault(c.Key) == worker)
            .Select(c => new Client(c.Key, c.Value)).ToHashSet();
    }

    internal static HashSet<Client> Snapshot(int port, int worker)
    {
        int size = 65536;
        for (int i = 0; i < 3 && size is >= 4 and <= 4194304; ++i)
        {
            byte[] data = new byte[size];
            uint result = GetExtendedTcpTable(data, ref size, false, 2, 4, 0);
            if (result == 122) continue;
            if (result != 0 || size < 4 || size > data.Length) break;
            return Pairs(data.AsSpan(0, size), port, worker);
        }
        return [];
    }

    internal static bool RelayClient(Client client, string path, int relayPid) =>
        relayPid > 4 && client.Pid == relayPid &&
        path.Equals(GuardService.InstalledClientPath, StringComparison.OrdinalIgnoreCase);

    internal static void TryClose(int port, int worker, string[] desktops, GuardService.CodeScope? code, int relayPid = 0)
    {
        if (port is < 30000 or > 46000 || worker <= 4) return;
        Drain(port, worker, GuardProtocol.Worker, (client, path) =>
            desktops.Contains(path, StringComparer.OrdinalIgnoreCase) || code?.Allows(path) == true ||
            RelayClient(client, path, relayPid));
    }

    internal static void TryCloseIngress(int httpPort, int ingressPort, int relayPid, string[] desktops)
    {
        if (relayPid <= 4 || ingressPort <= 0 || ingressPort != GuardProtocol.IngressPort(httpPort) ||
            desktops.Length == 0) return;
        Drain(ingressPort, relayPid, GuardService.InstalledClientPath,
            (_, path) => desktops.Contains(path, StringComparer.OrdinalIgnoreCase));
    }

    private static void Drain(int port, int worker, string listenerImage, Func<Client, string, bool> inScope)
    {
        bool OwnsListener() => LocalPorts.Owner(port) == worker &&
            string.Equals(LocalPorts.ProcessImagePath(worker), listenerImage, StringComparison.OrdinalIgnoreCase);
        try
        {
            var elapsed = Stopwatch.StartNew();
            if (!OwnsListener()) return;
            var candidates = Snapshot(port, worker);
            if (candidates.Count == 0 || !OwnsListener()) return;
            int attempts = 0;
            // SetTcpEntry accepts a tuple, not a PID. Revalidate it just before use.
            foreach (var client in candidates)
            {
                if (elapsed.ElapsedMilliseconds >= 150 || attempts == MaxPairs) return;
                if (LocalPorts.ProcessImagePath(client.Pid) is not { } path || !inScope(client, path) ||
                    !OwnsListener() || !Snapshot(port, worker).Contains(client)) continue;
                var row = new TcpRow
                {
                    State = DeleteTcb, LocalAddress = Loopback, RemoteAddress = Loopback,
                    LocalPort = BinaryPrimitives.ReverseEndianness(client.Port),
                    RemotePort = BinaryPrimitives.ReverseEndianness((ushort)port)
                };
                attempts++;
                if (SetTcpEntry(ref row) == 5) return; // Access denied. Fall back to normal observation.
            }
        }
        catch (Exception) { /* Best effort. Session independently checks all remaining sockets before Enable. */ }
    }
}
