using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using RouteProtect.Core;
using RouteProtect.Service;

namespace RouteProtect.Tests;

internal static class LoopbackDrainCases
{
    public static async Task Run()
    {
        const int worker = 6001, client = 6002, port = 41236, local = 61023;
        static byte[] Row(int pid, ushort source, ushort destination, int state = 5,
            string from = "127.0.0.1", string to = "127.0.0.1")
        {
            var data = new byte[24];
            BinaryPrimitives.WriteInt32LittleEndian(data, state);
            IPAddress.Parse(from).GetAddressBytes().CopyTo(data, 4);
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(8), source);
            IPAddress.Parse(to).GetAddressBytes().CopyTo(data, 12);
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(16), destination);
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(20), pid);
            return data;
        }
        static byte[] Table(params byte[][] rows) =>
            [.. BitConverter.GetBytes(rows.Length), .. rows.SelectMany(r => r)];
        var a = Row(client, local, port);
        var b = Row(worker, port, local);
        var expected = new LoopbackDrain.Client(local, client);
        if (!LoopbackDrain.Pairs(Table(a, b, Row(1234, 50401, port)), port, worker).SetEquals([expected]))
            throw new InvalidOperationException("A confirmed stream must be selected without unrelated streams");
        foreach (var data in new byte[][] {
            [], Table(a), Table(b), Table(a,b)[..^1], Table(b, a, a), Table(a, b, Row(9876, port, local)),
            Table(a, Row(1111, port, local)), Table(a, Row(worker, port, local + 1)),
            Table(Row(worker, local, port), b), Table(Row(4, local, port), b),
            Table(Row(client, local, port, 8), b), Table(a, Row(worker, port, local, 2)),
            Table(a, Row(worker, port, local, to: "127.0.0.2")),
            Table(Row(client, local, port, from: "192.0.2.1"), b)
        })
            if (LoopbackDrain.Pairs(data, port, worker).Count != 0)
                throw new InvalidOperationException("Unverified, non-local or ambiguous stream selected");

        const int ingress = port - 18000, relay = 6003;
        var chain = Table(Row(client, local, ingress), Row(relay, ingress, local),
            Row(relay, local + 1, port), Row(worker, port, local + 1));
        var relayHalf = new LoopbackDrain.Client(local + 1, relay);
        if (!LoopbackDrain.Pairs(chain, ingress, relay).SetEquals([expected]) ||
            !LoopbackDrain.Pairs(chain, port, worker).SetEquals([relayHalf]) ||
            LoopbackDrain.Pairs(chain, ingress, worker).Count != 0 ||
            !LoopbackDrain.RelayClient(relayHalf, GuardService.InstalledClientPath, relay) ||
            LoopbackDrain.RelayClient(relayHalf, GuardService.InstalledClientPath, client) ||
            LoopbackDrain.RelayClient(relayHalf, GuardProtocol.Worker, relay) ||
            LoopbackDrain.RelayClient(relayHalf, GuardService.InstalledClientPath, 0))
            throw new InvalidOperationException("Relay drain must match both ports, process IDs and the installed image");

        // A real IP Helper table read must not treat this test's own two sockets as a worker/client pair.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var socket = new TcpClient(AddressFamily.InterNetwork);
        int listenerPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        if (LocalPorts.IsFree(listenerPort) || LocalPorts.IsFree(0) || LocalPorts.IsFree(65536))
            throw new InvalidOperationException("Occupied or invalid listener considered available");
        await socket.ConnectAsync(IPAddress.Loopback, listenerPort);
        using var accepted = await listener.AcceptTcpClientAsync();
        if (LoopbackDrain.Snapshot(listenerPort, Environment.ProcessId).Count > 0)
            throw new InvalidOperationException("Adopted a self-connection");
        LoopbackDrain.TryClose(listenerPort, Environment.ProcessId, [Environment.ProcessPath!], null);
        socket.GetStream().WriteByte(37);
        accepted.ReceiveTimeout = 1500;
        if (accepted.GetStream().ReadByte() != 37) throw new InvalidOperationException("Unexpected local disconnect");
    }
}
