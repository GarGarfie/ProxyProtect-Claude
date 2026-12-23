using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace RouteProtect.Core;

// One resolver per verified worker lease. Both connections start with HTTP CONNECT
// to that worker using a numeric destination. No system proxy, DNS fallback or PAC.
internal sealed class IngressDns : IDisposable
{
    private const int MaxResponse = 32 * 1024;
    private const int MaxQueries = 8;
    private const int MaxHosts = 128;
    private const string ResolverName = "cloudflare-dns.com";
    private static readonly IPAddress ResolverAddress = IPAddress.Parse("1.1.1.1");
    private readonly int workerPort;
    private readonly Func<bool> current;
    private readonly CancellationTokenSource lifetime = new();
    private readonly CancellationToken stopped;
    private readonly HttpClient? client;
    private readonly Func<string, CancellationToken, Task<byte[]>> queryJson;
    private readonly object gate = new();
    private readonly SemaphoreSlim slots = new(MaxQueries, MaxQueries);
    private readonly Dictionary<string, (IPAddress Address, long Until)> cache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Lookup> pending = new(StringComparer.Ordinal);
    private long completed, failed;
    internal (long Completed, long Failed) QueryCounts
    {
        get { lock (gate) return stopped.IsCancellationRequested ? default : (completed, failed); }
    }
    private int disposed;

    private sealed class Lookup
    {
        internal readonly List<CancellationToken> Waiters = [];
        internal readonly CancellationTokenSource Abandoned = new();
        internal readonly TaskCompletionSource<IPAddress?> Answer = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    internal IngressDns(int workerPort, Func<bool> current) : this(workerPort, current, null) { }

    // A fresh resolver is intentional. An old cached answer must not make an
    // unavailable DoH endpoint look healthy during a new admission or recheck.
    internal static async Task<bool> ProbeAsync(int port, Func<bool> current, CancellationToken token)
    {
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(TimeSpan.FromSeconds(8));
            using var resolver = new IngressDns(port, current);
            using var socket = await resolver.ConnectAsync(ResolverName, limit.Token).ConfigureAwait(false);
            using var tls = new SslStream(socket.GetStream());
            var options = Tunnel.TlsOptions();
            options.TargetHost = ResolverName;
            await tls.AuthenticateAsClientAsync(options, limit.Token).ConfigureAwait(false);
            return current();
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch { return false; }
    }

    // Test fixtures substitute DNS response bytes, never certificate validation.
    internal IngressDns(int workerPort, Func<bool> current, Func<string, CancellationToken, Task<byte[]>>? queryJson)
    {
        if (workerPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(workerPort));
        this.workerPort = workerPort;
        this.current = current;
        stopped = lifetime.Token;
        if (queryJson != null)
        {
            this.queryJson = queryJson;
            return;
        }
        var handler = new SocketsHttpHandler
        {
            UseProxy = false, UseCookies = false, AllowAutoRedirect = false,
            ActivityHeadersPropagator = null, MaxResponseHeadersLength = 16,
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(15), MaxConnectionsPerServer = MaxQueries,
            SslOptions = Tunnel.TlsOptions(),
            ConnectCallback = async (context, ct) =>
            {
                if (context.DnsEndPoint.Host != ResolverName || context.DnsEndPoint.Port != 443)
                    throw new IOException();
                // HttpClient authenticates the HTTPS URI hostname on top of this stream.
                var socket = await OpenAsync(ResolverAddress, ct).ConfigureAwait(false);
                return socket.GetStream();
            }
        };
        client = new HttpClient(handler) { MaxResponseContentBufferSize = MaxResponse, Timeout = TimeSpan.FromSeconds(8) };
        this.queryJson = QueryAsync;
    }

    private void RequireCurrent(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        stopped.ThrowIfCancellationRequested();
        try { if (current()) return; }
        catch { /* An unreadable lease must also invalidate earlier DNS data. */ }
        Invalidate();
        throw new IOException();
    }

    private async Task<byte[]> QueryAsync(string host, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{ResolverName}/dns-query?name={host}&type=A")
        {
            Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        request.Headers.Accept.ParseAdd("application/dns-json");
        using var response = await client!.SendAsync(request, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK ||
            response.Content.Headers.ContentType?.MediaType is not ("application/dns-json" or "application/json"))
            throw new IOException();
        return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
    }

    internal async Task<TcpClient> ConnectAsync(string host, CancellationToken token)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token, stopped);
        limit.CancelAfter(TimeSpan.FromSeconds(12));
        var ct = limit.Token;
        try
        {
            RequireCurrent(ct);
            var ip = await ResolveAsync(Normalize(host), ct).ConfigureAwait(false);
            return await OpenAsync(ip, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested || stopped.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            // Parser and HTTP error strings can include the query or resolved address.
            throw new IOException("Dedicated DNS or tunnel unavailable.");
        }
    }

    // Share the DNS answer within this lease, never a socket or a caller's deadline.
    private async Task<IPAddress> ResolveAsync(string host, CancellationToken ct)
    {
        Lookup lookup;
        bool start = false;
        lock (gate)
        {
            ct.ThrowIfCancellationRequested();
            if (cache.TryGetValue(host, out var hit))
            {
                if (hit.Until > Environment.TickCount64) return hit.Address;
                cache.Remove(host);
            }
            if (pending.TryGetValue(host, out var found) && found.Waiters.Any(t => !t.IsCancellationRequested))
                lookup = found;
            else
            {
                if (found == null && pending.Count >= MaxHosts) throw new IOException();
                pending[host] = lookup = new Lookup();
                start = true;
            }
            lookup.Waiters.Add(ct);
        }

        if (start) _ = QuerySharedAsync(host, lookup);
        try
        {
            var address = await lookup.Answer.Task.WaitAsync(ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            stopped.ThrowIfCancellationRequested();
            return address ?? throw new IOException();
        }
        finally
        {
            bool last;
            lock (gate)
            {
                lookup.Waiters.Remove(ct);
                last = lookup.Waiters.Count == 0;
                if (last && pending.GetValueOrDefault(host) == lookup) pending.Remove(host);
            }
            if (last)
            {
                using var abandoned = lookup.Abandoned;
                abandoned.Cancel();
            }
        }
    }

    private async Task QuerySharedAsync(string host, Lookup lookup)
    {
        (IPAddress Address, int Ttl)? answer = null;
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(stopped, lookup.Abandoned.Token);
            limit.CancelAfter(TimeSpan.FromSeconds(8));
            var ct = limit.Token;
            await slots.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                RequireCurrent(ct);
                // A queued item may have been detached before a slot became free.
                lock (gate)
                    if (pending.GetValueOrDefault(host) != lookup ||
                        !lookup.Waiters.Any(t => !t.IsCancellationRequested)) throw new IOException();
                var response = await queryJson(host, ct).ConfigureAwait(false);
                RequireCurrent(ct);
                answer = Parse(host, response);
            }
            finally { slots.Release(); }
        }
        catch (Exception) { /* Only the failure signal may be shared with callers. */ }

        lock (gate)
        {
            // A cancelled producer can finish after a replacement for the same
            // name. It may neither publish an answer nor remove that replacement.
            if (pending.GetValueOrDefault(host) != lookup) return;
            pending.Remove(host);
            if (stopped.IsCancellationRequested || !lookup.Waiters.Any(t => !t.IsCancellationRequested))
                answer = null;
            else if (answer.HasValue) completed++;
            else failed++;
            if (answer is { Ttl: > 0 } valid)
            {
                if (cache.Count >= MaxHosts) cache.Clear();
                cache[host] = (valid.Address, Environment.TickCount64 + 1000L * valid.Ttl);
            }
            lookup.Answer.TrySetResult(answer?.Address);
        }
    }

    private void Invalidate()
    {
        lock (gate)
        {
            cache.Clear();
            foreach (var lookup in pending.Values) lookup.Answer.TrySetResult(null);
            pending.Clear();
        }
    }

    private async Task<TcpClient> OpenAsync(IPAddress address, CancellationToken ct)
    {
        RequireCurrent(ct);
        if (address.AddressFamily != AddressFamily.InterNetwork || !GuardProtocol.PublicIp(address))
            throw new IOException();
        var socket = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, workerPort, ct).ConfigureAwait(false);
            RequireCurrent(ct);
            var stream = socket.GetStream();
            string target = $"{address}:443";
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"), ct)
                .ConfigureAwait(false);
            // Do not read past the header boundary, even if peer bytes were coalesced.
            var bytes = new byte[4096];
            for (int count = 1; count <= bytes.Length; count++)
            {
                await stream.ReadExactlyAsync(bytes.AsMemory(count - 1, 1), ct).ConfigureAwait(false);
                if (count < 4 || !bytes.AsSpan(count - 4, 4).SequenceEqual("\r\n\r\n"u8)) continue;
                string status = Encoding.ASCII.GetString(bytes, 0, count).Split("\r\n", 2)[0];
                if (status is not ("HTTP/1.1 200" or "HTTP/1.0 200") &&
                    !status.StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal) &&
                    !status.StartsWith("HTTP/1.0 200 ", StringComparison.Ordinal)) throw new IOException();
                RequireCurrent(ct);
                return socket;
            }
            throw new IOException();
        }
        catch { socket.Dispose(); throw; }
    }

    private static string Normalize(string value)
    {
        if (value.EndsWith('.')) value = value[..^1];
        if (value.Length is < 3 or > 253 || value.Any(c => !char.IsAscii(c)) || IPAddress.TryParse(value, out _))
            throw new InvalidDataException();
        var labels = value.ToLowerInvariant().Split('.');
        if (labels.Length < 2 || !labels[^1].Any(char.IsAsciiLetter) ||
            labels[^1] is "localhost" or "local" or "internal" or "home" or "lan" or "onion" or "invalid" or
                "example" or "test" or "arpa" or "alt" ||
            labels.Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
                label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw new InvalidDataException();
        return string.Join('.', labels);
    }

    private static (IPAddress Address, int Ttl) Parse(string host, byte[] bytes)
    {
        if (bytes.Length is 0 or > MaxResponse) throw new InvalidDataException();
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 6, AllowDuplicateProperties = false });
        var root = json.RootElement;
        var question = root.GetProperty("Question");
        var answers = root.GetProperty("Answer");
        if (root.GetProperty("Status").GetInt32() != 0 || root.GetProperty("TC").GetBoolean() ||
            question.GetArrayLength() != 1 || question[0].GetProperty("type").GetInt32() != 1 ||
            Normalize(question[0].GetProperty("name").GetString()!) != host ||
            answers.GetArrayLength() is < 1 or > 64) throw new InvalidDataException();

        var aliases = new Dictionary<string, string>(StringComparer.Ordinal);
        string? owner = null;
        IPAddress? address = null;
        int ttl = 30;
        foreach (var row in answers.EnumerateArray())
        {
            string name = Normalize(row.GetProperty("name").GetString()!);
            string data = row.GetProperty("data").GetString()!;
            uint duration = row.GetProperty("TTL").GetUInt32();
            if (duration < ttl) ttl = (int)duration;
            if (row.GetProperty("type").GetInt32() == 5)
            {
                if (!aliases.TryAdd(name, Normalize(data)) || aliases.Count > 12) throw new InvalidDataException();
                continue;
            }
            if (row.GetProperty("type").GetInt32() != 1 || owner != null && owner != name ||
                !IPAddress.TryParse(data, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
                ip.ToString() != data || !GuardProtocol.PublicIp(ip))
                throw new InvalidDataException();
            owner = name;
            address ??= ip;
        }
        // Require one unbroken alias chain from the question to the A records.
        if (owner == null || aliases.ContainsKey(owner)) throw new InvalidDataException();
        while (aliases.Remove(host, out var next)) host = next;
        if (aliases.Count != 0 || host != owner || address == null) throw new InvalidDataException();
        return (address, ttl);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        lifetime.Cancel();
        client?.Dispose();
        Invalidate();
        lifetime.Dispose();
    }
}
