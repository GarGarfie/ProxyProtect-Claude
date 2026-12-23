using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace RouteProtect.Core;

// Counters belong to one listener and are never persisted with a host, PID or address.
internal sealed record IngressActivity(string Channel, int Port, long Tick, long Resolutions, long Failed,
    long Forwarded, long Responses);

// The WFP lease admits the approved Desktop to this listener only. The relay
// never terminates client TLS. Read the bounded ClientHello, then forward
// the original bytes over a numeric CONNECT to the pinned private worker.
internal sealed class DesktopIngressRelay : IDisposable
{
    private readonly TcpListener listener;
    private readonly Func<int, bool> authorized;
    private readonly string? onlyHost;
    private readonly Func<bool> lease;
    private readonly IngressDns dns;
    private readonly CancellationTokenSource lifetime = new();
    private readonly CancellationToken stopped;
    private readonly object gate = new();
    private readonly HashSet<TcpClient> sockets = [];
    private int active, closed;
    private long forwarded, responses;
    internal int Port { get; }
    internal IngressActivity? Snapshot(string? channel)
    {
        if (string.IsNullOrEmpty(channel) || Volatile.Read(ref active) == 0 ||
            Volatile.Read(ref closed) != 0 || onlyHost != null) return null;
        long received = Interlocked.Read(ref responses);
        long sent = Interlocked.Read(ref forwarded);
        var counts = dns.QueryCounts;
        return Volatile.Read(ref closed) == 0
            ? new(channel, Port, Environment.TickCount64, counts.Completed, counts.Failed, sent, received)
            : null;
    }
    internal bool Healthy => Volatile.Read(ref closed) == 0 && LocalPorts.Owner(Port) == Environment.ProcessId;

    internal DesktopIngressRelay(int port, int workerPort, string[] paths, Func<bool> current)
        : this(port, workerPort, current, source => TrafficMonitor.VerifiedDesktopFlow(source, port, paths), null)
    {
    }

    // The live probe also checks its restricted child PID and fixed TLS host.
    // Only offline fixtures may replace DNS replies.
    internal DesktopIngressRelay(int port, int workerPort, Func<bool> current, Func<int, bool> verify,
        Func<string, CancellationToken, Task<byte[]>>? query, string? onlyHost = null)
    {
        this.onlyHost = onlyHost;
        stopped = lifetime.Token;
        lease = current;
        authorized = verify;
        listener = new TcpListener(IPAddress.Loopback, port) { ExclusiveAddressUse = true };
        try
        {
            listener.Start(128);
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            dns = query == null ? new IngressDns(workerPort, Current) : new IngressDns(workerPort, Current, query);
        }
        catch { listener.Stop(); lifetime.Dispose(); throw; }
        _ = AcceptAsync();
    }

    internal void Activate()
    {
        if (!Healthy || !lease()) throw new IOException("Desktop route unavailable.");
        if (Interlocked.Exchange(ref active, 1) == 0) _ = WatchAsync();
    }

    private bool Current() => !stopped.IsCancellationRequested && Volatile.Read(ref active) == 1 && lease();

    private async Task WatchAsync()
    {
        try
        {
            while (Current() && Healthy) await Task.Delay(250, stopped).ConfigureAwait(false);
        }
        catch (Exception) { }
        finally { Dispose(); }
    }

    private bool Track(TcpClient socket)
    {
        lock (gate)
            return Volatile.Read(ref closed) == 0 && sockets.Count < 256 && sockets.Add(socket);
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!stopped.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync(stopped).ConfigureAwait(false);
                if (Volatile.Read(ref active) == 0 || !Track(client)) { client.Dispose(); continue; }
                _ = Task.Run(() => ForwardAsync(client));
            }
        }
        catch (Exception) { /* Never keep a lease for a failed listener. */ }
        finally { Dispose(); }
    }

    private async Task ForwardAsync(TcpClient client)
    {
        TcpClient? peer = null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopped);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            var ct = deadline.Token;
            if (client.Client.RemoteEndPoint is not IPEndPoint remote || !remote.Address.Equals(IPAddress.Loopback) ||
                !Current() || !authorized(remote.Port)) return;
            var local = client.GetStream();
            var (name, hello) = await ReadHelloAsync(local, ct).ConfigureAwait(false);
            if (onlyHost != null && !name.Equals(onlyHost, StringComparison.OrdinalIgnoreCase)) return;
            if (!Current() || !authorized(remote.Port)) return;
            peer = await dns.ConnectAsync(name, ct).ConfigureAwait(false);
            if (!Track(peer) || !Current() || !authorized(remote.Port)) return;
            var upstream = peer.GetStream();
            await upstream.WriteAsync(hello, ct).ConfigureAwait(false);
            Interlocked.Increment(ref forwarded);
            deadline.CancelAfter(Timeout.Infinite);
            using var flow = CancellationTokenSource.CreateLinkedTokenSource(stopped);
            var send = local.CopyToAsync(upstream, 32768, flow.Token);
            var receive = ReceiveAsync(upstream, local, flow.Token);
            await Task.WhenAny(send, receive).ConfigureAwait(false);
            flow.Cancel();
            await Task.WhenAll(send, receive).ConfigureAwait(false);
        }
        catch (Exception) { /* No fallback. In particular, don't log SNI or DNS data. */ }
        finally
        {
            if (stopped.IsCancellationRequested)
            {
                Abort(client);
                if (peer != null) Abort(peer);
            }
            lock (gate)
            {
                sockets.Remove(client);
                if (peer != null) sockets.Remove(peer);
            }
            client.Dispose();
            peer?.Dispose();
        }
    }

    private async Task ReceiveAsync(Stream source, Stream destination, CancellationToken token)
    {
        // Count the first successful relay in this direction, not a DNS lookup,
        // loopback connection, or inferred TLS/application-level success.
        var buffer = new byte[4096];
        int n = await source.ReadAsync(buffer, token).ConfigureAwait(false);
        if (n == 0 || !Current()) return;
        await destination.WriteAsync(buffer.AsMemory(0, n), token).ConfigureAwait(false);
        Interlocked.Increment(ref responses);
        await source.CopyToAsync(destination, 32768, token).ConfigureAwait(false);
    }

    private static async Task<(string Host, byte[] Wire)> ReadHelloAsync(Stream stream, CancellationToken ct)
    {
        using var wire = new MemoryStream();
        using var hello = new MemoryStream();
        byte[] header = new byte[5];
        for (int parts = 0; parts < 16; parts++)
        {
            await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
            int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
            if (header[0] != 22 || header[1] != 3 || header[2] > 3 ||
                length is 0 or > 16384 || hello.Length + length > 65536) throw new InvalidDataException();
            byte[] payload = new byte[length];
            await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
            wire.Write(header);
            wire.Write(payload);
            hello.Write(payload);
            if (hello.Length < 4) continue;
            var bytes = hello.GetBuffer();
            int size = (bytes[1] << 16) + (bytes[2] << 8) + bytes[3] + 4;
            if (bytes[0] != 1 || size > 65536) throw new InvalidDataException();
            if (size <= hello.Length)
                return (ServerName(bytes.AsSpan(4, size - 4)), wire.ToArray());
        }
        throw new InvalidDataException();
    }

    private static ReadOnlySpan<byte> Take(ref ReadOnlySpan<byte> data, int count)
    {
        if (count > data.Length) throw new InvalidDataException();
        var value = data[..count];
        data = data[count..];
        return value;
    }
    private static int Short(ref ReadOnlySpan<byte> data) =>
        BinaryPrimitives.ReadUInt16BigEndian(Take(ref data, 2));

    internal static string ServerName(ReadOnlySpan<byte> data)
    {
        Take(ref data, 34); // version, random
        int session = Take(ref data, 1)[0];
        if (session > 32) throw new InvalidDataException();
        Take(ref data, session);
        int ciphers = Short(ref data);
        if (ciphers == 0 || (ciphers & 1) != 0) throw new InvalidDataException();
        Take(ref data, ciphers);
        int compression = Take(ref data, 1)[0];
        if (compression == 0) throw new InvalidDataException();
        Take(ref data, compression);
        if (Short(ref data) != data.Length) throw new InvalidDataException();
        string? name = null;
        while (!data.IsEmpty)
        {
            int type = Short(ref data), size = Short(ref data);
            var extension = Take(ref data, size);
            if (type != 0) continue;
            if (name != null || Short(ref extension) != extension.Length || Take(ref extension, 1)[0] != 0 ||
                Short(ref extension) != extension.Length || extension.Length is 0 or > 253)
                throw new InvalidDataException();
            foreach (byte b in extension)
                if (!char.IsAsciiLetterOrDigit((char)b) && b != '-' && b != '.') throw new InvalidDataException();
            name = Encoding.ASCII.GetString(extension);
        }
        return name ?? throw new InvalidDataException();
    }

    // Revoke both ends even when the guard cannot re-pair a closed listener.
    // A graceful FIN can leave Desktop in CLOSE_WAIT until the app notices it.
    private static void Abort(TcpClient socket)
    {
        try { socket.LingerState = new LingerOption(true, 0); }
        catch (Exception) { }
        socket.Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref closed, 1) != 0) return;
        lifetime.Cancel();
        listener.Stop();
        lock (gate)
        {
            foreach (var socket in sockets) Abort(socket);
            sockets.Clear();
        }
        dns.Dispose();
        lifetime.Dispose();
    }
}
