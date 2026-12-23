using System.Net;
using System.Net.Sockets;
using System.Text;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class IngressDnsCases
{
    private const string Host = "example.com";
    private const string Response = """
        {"Status":0,"TC":false,"Question":[{"name":"example.com.","type":1}],"Answer":[
            {"name":"edge.example.net.","type":1,"TTL":120,"data":"93.184.216.34"},
            {"name":"example.com","type":5,"TTL":20,"data":"edge.example.net."}]}
        """;

    private static void Check(bool pass, string test)
    {
        if (!pass) throw new InvalidOperationException($"Ingress DNS: {test}");
    }

    private static async Task Reject(Task<TcpClient> task)
    {
        try
        {
            using var unexpected = await task;
            throw new InvalidOperationException("Ingress DNS accepted an invalid connection.");
        }
        catch (IOException ex)
        {
            Check(ex.InnerException == null && !ex.Message.Contains(Host) && !ex.Message.Contains("93.184"),
                "query or address exposed");
        }
    }

    private static async Task ExpectConnect(TcpClient peer, string ip, CancellationToken token)
    {
        var expected = Encoding.ASCII.GetBytes($"CONNECT {ip}:443 HTTP/1.1\r\nHost: {ip}:443\r\n\r\n");
        var actual = new byte[expected.Length];
        await peer.GetStream().ReadExactlyAsync(actual, token);
        Check(actual.SequenceEqual(expected), "expected an IP-only CONNECT request");
    }

    internal static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = timeout.Token;
        using var worker = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        worker.Start();
        int port = ((IPEndPoint)worker.LocalEndpoint).Port;
        bool active = true;
        int calls = 0;
        Task<byte[]> Resolve(string host, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Check(host == Host, "name normalization");
            calls++;
            return Task.FromResult(Encoding.UTF8.GetBytes(Response));
        }
        using var resolver = new IngressDns(port, () => active, Resolve);
        foreach (string malformed in new[] { "", "localhost", "localhost.", "local.", "a.local", "a.internal",
            "169.254.169.254", "example.com\r\n", "example.com/path", "https://example.com", "ex..com",
            "example.com?test=1", "example.com:80", "evil-.com", "a.localhost", "127.0.0.1.", "::1" })
            await Reject(resolver.ConnectAsync(malformed, token));
        Check(calls == 0 && !worker.Pending(), "invalid names sent to DNS");

        foreach (string bad in new[]
        {
            "", "{}", new string('x', 33000), Response.Replace("\"Status\":0", "\"Status\":2"),
            Response.Replace("\"TC\":false", "\"TC\":true"), Response.Replace("\"TC\":false", "\"TC\":false,\"TC\":false"),
            Response.Replace("example.com.", "other.com."), Response.Replace("example.com.\",\"type\":1", "example.com.\",\"type\":28"),
            Response.Replace("edge.example.net.\",\"type\":1", "unrelated.org.\",\"type\":1"),
            Response.Replace("edge.example.net.", "example.com."), Response.Replace("93.184.216.34", "127.0.0.1"),
            Response.Replace("93.184.216.34", "10.0.0.1"), Response.Replace("93.184.216.34", "169.254.169.254"),
            Response.Replace("93.184.216.34", "::ffff:93.184.216.34"), Response.Replace("93.184.216.34", "198.18.1.1"),
            Response.Replace("93.184.216.34", "1572395042"),
            Response.Replace("\"Answer\":[", "\"Answer\":[{\"name\":\"edge.example.net\",\"type\":1,\"TTL\":1,\"data\":\"192.168.1.1\"},")
        })
        {
            using var invalid = new IngressDns(port, () => true, (_, _) => Task.FromResult(Encoding.UTF8.GetBytes(bad)));
            await Reject(invalid.ConnectAsync(Host, token));
        }
        Check(!worker.Pending(), "unsafe response produced a connection");

        // Exercise the production DoH transport without sending anything outside loopback.
        using (var live = new IngressDns(port, () => true))
        {
            var dialing = live.ConnectAsync(Host, token);
            using var peer = await worker.AcceptTcpClientAsync(token);
            await ExpectConnect(peer, "1.1.1.1", token);
            var stream = peer.GetStream();
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), token);
            var header = new byte[5];
            await stream.ReadExactlyAsync(header, token);
            Check(header[0] == 22 && header[1] == 3, "query sent without TLS");
            // An invalid TLS response must not trigger a second endpoint or system fallback.
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), token);
            await Reject(dialing);
            Check(!worker.Pending(), "DoH failure retried another endpoint");
        }

        async Task RoundTrip(IngressDns scope)
        {
            var dialing = scope.ConnectAsync("EXAMPLE.COM.", token);
            using var peer = await worker.AcceptTcpClientAsync(token);
            await ExpectConnect(peer, "93.184.216.34", token);
            await peer.GetStream().WriteAsync("HTTP/1.1 200 Connection established\r\n\r\nX"u8.ToArray(), token);
            using var client = await dialing;
            var buffer = new byte[1];
            await client.GetStream().ReadExactlyAsync(buffer, token);
            Check(buffer[0] == 'X', "coalesced response data lost");
            await client.GetStream().WriteAsync("Y"u8.ToArray(), token);
            await peer.GetStream().ReadExactlyAsync(buffer, token);
            Check(buffer[0] == 'Y', "request did not traverse tunnel");
        }

        await RoundTrip(resolver);
        await RoundTrip(resolver);
        Check(calls == 1, "lease-local cache");
        foreach (string reply in new[] { "HTTP/1.1 502 Bad Gateway\r\n\r\n", "HTTP/1.1 2000 OK\r\n\r\n", "" })
        {
            var dialing = resolver.ConnectAsync(Host, token);
            using var peer = await worker.AcceptTcpClientAsync(token);
            await ExpectConnect(peer, "93.184.216.34", token);
            await peer.GetStream().WriteAsync(Encoding.ASCII.GetBytes(reply), token);
            peer.Close();
            await Reject(dialing);
        }
        active = false;
        await Reject(resolver.ConnectAsync(Host, token));
        Check(!worker.Pending(), "inactive lease accepted a cached answer");
        active = true;
        var interrupted = resolver.ConnectAsync(Host, token);
        using (var peer = await worker.AcceptTcpClientAsync(token))
        {
            Check(calls == 2, "reactivated resolver reused an invalidated answer");
            await ExpectConnect(peer, "93.184.216.34", token);
            resolver.Dispose();
            try
            {
                using var client = await interrupted;
                throw new InvalidOperationException("Ingress DNS kept a revoked connection.");
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        }
        using var recovered = new IngressDns(port, () => true, Resolve);
        await RoundTrip(recovered);
        Check(calls == 3, "new lease reused previous DNS data");
        await SharedQueriesAsync(worker, port, token);
        Console.WriteLine("PASS application DNS, coalescing, cancellation, bounds, TTL, DoH failure, revocation and recovery");
    }

    private static async Task SharedQueriesAsync(TcpListener worker, int port, CancellationToken token)
    {
        static async Task Cancelled(Task<TcpClient> task, CancellationToken deadline)
        {
            try
            {
                using var result = await task;
                throw new InvalidOperationException("Cancelled DNS waiter obtained a connection.");
            }
            catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { }
        }

        async Task Complete(params Task<TcpClient>[] tasks)
        {
            // Coalesced DNS must still result in one independently paired stream per waiter.
            foreach (var _ in tasks)
            {
                using var peer = await worker.AcceptTcpClientAsync(token);
                await ExpectConnect(peer, "93.184.216.34", token);
                await peer.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), token);
            }
            foreach (var task in tasks) (await task).Dispose();
            Check(!worker.Pending(), "unexpected extra TCP connection");
        }

        var bytes = Encoding.UTF8.GetBytes(Response);
        var reply = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var first = CancellationTokenSource.CreateLinkedTokenSource(token);
        int calls = 0;
        CancellationToken producer = default;
        using (var dns = new IngressDns(port, () => true, (_, ct) =>
        {
            Interlocked.Increment(ref calls);
            producer = ct;
            return reply.Task;
        }))
        {
            var leader = dns.ConnectAsync(Host, first.Token);
            var a = dns.ConnectAsync("EXAMPLE.COM.", token);
            var b = dns.ConnectAsync(Host, token);
            Check(calls == 1 && !worker.Pending(), "equivalent names did not share a query");
            first.Cancel();
            await Cancelled(leader, token);
            Check(!producer.IsCancellationRequested, "one cancellation stopped the other waiters");
            reply.SetResult(bytes);
            await Complete(a, b);
            await Complete(dns.ConnectAsync(Host, token));
            Check(calls == 1, "coalesced answer did not retain its TTL");
        }

        calls = 0;
        var invalid = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var uncached = Encoding.UTF8.GetBytes(Response.Replace("\"TTL\":20", "\"TTL\":0"));
        using (var dns = new IngressDns(port, () => true, (_, _) =>
            Interlocked.Increment(ref calls) == 1 ? invalid.Task : Task.FromResult(uncached)))
        {
            var a = dns.ConnectAsync(Host, token);
            var b = dns.ConnectAsync(Host, token);
            Check(calls == 1, "duplicate query for pending failure");
            invalid.SetException(new IOException("secret example.com"));
            await Task.WhenAll(Reject(a), Reject(b));
            Check(!worker.Pending(), "query failure reached a worker");
            await Complete(dns.ConnectAsync(Host, token));
            await Complete(dns.ConnectAsync(Host, token));
            Check(calls == 3, "negative answer or zero CNAME TTL was cached");
        }

        // The fake provider intentionally ignores cancellation. A late response
        // must not replace, complete, or evict the next lookup for the same name.
        calls = 0;
        var old = new TaskCompletionSource<byte[]>();
        var next = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(token);
        using (var dns = new IngressDns(port, () => true, (_, ct) =>
        {
            if (Interlocked.Increment(ref calls) != 1) return next.Task;
            producer = ct;
            return old.Task;
        }))
        {
            var a = dns.ConnectAsync(Host, cancelled.Token);
            var b = dns.ConnectAsync(Host, cancelled.Token);
            cancelled.Cancel();
            await Task.WhenAll(Cancelled(a, token), Cancelled(b, token));
            Check(producer.IsCancellationRequested && calls == 1, "abandoned query remained active");
            var waiting = dns.ConnectAsync(Host, token);
            old.SetResult(Encoding.UTF8.GetBytes(Response.Replace("93.184.216.34", "93.184.216.35")));
            var joined = dns.ConnectAsync(Host, token);
            Check(!worker.Pending() && calls == 2, "late answer affected a replacement query");
            next.SetResult(bytes);
            await Complete(waiting, joined);
        }

        var late = new TaskCompletionSource<byte[]>();
        using (var previous = new IngressDns(port, () => true, (_, ct) => { producer = ct; return late.Task; }))
        using (var fresh = new IngressDns(port, () => true, (_, _) => Task.FromResult(bytes)))
        {
            var a = previous.ConnectAsync(Host, token);
            var b = previous.ConnectAsync(Host, token);
            await Complete(fresh.ConnectAsync(Host, token));
            previous.Dispose();
            await Task.WhenAll(Cancelled(a, token), Cancelled(b, token));
            Check(producer.IsCancellationRequested, "revocation left a DNS request active");
            late.SetResult(bytes);
            Check(!worker.Pending(), "revoked answer opened a socket");
        }

        calls = 0;
        bool available = true;
        var inactive = new TaskCompletionSource<byte[]>();
        using (var dns = new IngressDns(port, () => Volatile.Read(ref available), (_, ct) =>
        {
            if (Interlocked.Increment(ref calls) != 1) return Task.FromResult(bytes);
            producer = ct;
            return inactive.Task;
        }))
        {
            var a = dns.ConnectAsync(Host, token);
            var b = dns.ConnectAsync(Host, token);
            Volatile.Write(ref available, false);
            await Reject(dns.ConnectAsync(Host, token));
            await Task.WhenAll(Reject(a), Reject(b));
            Check(producer.IsCancellationRequested && !worker.Pending(), "inactive lease retained a pending query");
            Volatile.Write(ref available, true);
            inactive.SetResult(bytes);
            await Complete(dns.ConnectAsync(Host, token));
            Check(calls == 2, "inactive lease retained a late DNS answer");
        }

        calls = 0;
        var release = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var bounded = new IngressDns(port, () => true, (_, _) =>
        {
            Interlocked.Increment(ref calls);
            return release.Task;
        });
        var batch = Enumerable.Range(0, 128).Select(i => bounded.ConnectAsync($"h{i}.example.com", token)).ToArray();
        Check(calls == 8, "too many distinct lookups ran concurrently");
        await Reject(bounded.ConnectAsync("overflow.example.com", token));
        var duplicate = bounded.ConnectAsync("h127.example.com", token);
        Check(!duplicate.IsCompleted, "pending host rejected at capacity");
        release.SetResult([]);
        await Task.WhenAll(batch.Append(duplicate).Select(Reject));
        Check(calls == batch.Length && !worker.Pending(), "queued names did not drain exactly once");
    }
}
