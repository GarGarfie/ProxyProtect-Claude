using System.Globalization;
using System.Net;
using System.Text.Json;

namespace RouteProtect.Core;

public enum RatingState { Unavailable, Pending, Ready, Limited }

public sealed record NodeRatings(RatingState State, string Prefix = "", string Origins = "",
    DateTimeOffset? CheckedAt = null)
{
    public static NodeRatings Empty { get; } = new(RatingState.Unavailable);
}

// One snapshot per observed exit. Guard renewals never wait for I/O or poll for updates.
internal sealed class ExitRouteLookup
{
    private readonly object sync = new();
    private IPAddress? current;
    private CancellationTokenSource? active;
    private Task<NodeRatings>? result;

    internal Task<NodeRatings> For(IPAddress ip, CancellationToken lifetime,
        Func<IPAddress, CancellationToken, Task<NodeRatings>> fetch)
    {
        if (lifetime.IsCancellationRequested || !GuardProtocol.PublicIp(ip))
            return Task.FromResult(NodeRatings.Empty);
        lock (sync)
        {
            if (ip.Equals(current)) return result!;
            active?.Cancel();
            active?.Dispose();
            active = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
            var token = active.Token;
            current = ip;
            return result = Task.Run(async () =>
            {
                try { return token.IsCancellationRequested ? NodeRatings.Empty : await fetch(ip, token); }
                catch { return NodeRatings.Empty; } // Optional route data cannot affect protection.
            });
        }
    }
}

// Shared across tunnels. Only the caller's pinned tunnel client can make requests.
internal sealed class NodeRatingClient(Func<DateTimeOffset>? utcNow = null)
{
    private readonly SemaphoreSlim gate = new(1);
    private readonly Dictionary<IPAddress, (NodeRatings Route, DateTimeOffset Until)> cache = new();
    private DateTimeOffset retryAt;
    private DateTimeOffset Now => utcNow?.Invoke() ?? DateTimeOffset.UtcNow;
    private static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(5);

    internal async Task<NodeRatings> LookupAsync(IPAddress ip, HttpClient client, CancellationToken token)
    {
        if (!GuardProtocol.PublicIp(ip) || token.IsCancellationRequested) return NodeRatings.Empty;
        try { await gate.WaitAsync(token).ConfigureAwait(false); }
        catch (OperationCanceledException) { return NodeRatings.Empty; }
        try
        {
            var now = Now;
            if (cache.TryGetValue(ip, out var entry) && entry.Until > now) return entry.Route;
            if (retryAt > now) return new(RatingState.Limited);

            NodeRatings result;
            try
            {
                string address = Uri.EscapeDataString(ip.ToString());
                using var response = await client.GetAsync(
                    $"https://stat.ripe.net/data/network-info/data.json?resource={address}", token).ConfigureAwait(false);
                if (token.IsCancellationRequested) return NodeRatings.Empty;
                var retry = response.Headers.RetryAfter;
                if (response.StatusCode == HttpStatusCode.TooManyRequests || (!response.IsSuccessStatusCode && retry != null))
                {
                    now = Now;
                    var until = retry?.Date ?? now + (retry?.Delta ?? TimeSpan.FromHours(1));
                    retryAt = until > now + Cooldown ? until : now + Cooldown;
                    return new(RatingState.Limited, CheckedAt: now);
                }
                result = response.StatusCode == HttpStatusCode.OK
                    ? Parse(ip, await response.Content.ReadAsStringAsync(token).ConfigureAwait(false))
                    : NodeRatings.Empty;
            }
            catch { result = NodeRatings.Empty; }

            if (token.IsCancellationRequested) return NodeRatings.Empty;
            now = Now;
            result = result with { CheckedAt = now };
            // RIPEstat network-info uses eight-hour RIS dumps.
            var ttl = result.State == RatingState.Ready ? TimeSpan.FromHours(8) : Cooldown;
            if (cache.Count >= 64 && !cache.ContainsKey(ip))
                cache.Remove(cache.MinBy(row => row.Value.Until).Key);
            cache[ip] = (result, now + ttl);
            return result;
        }
        finally { gate.Release(); }
    }

    private static NodeRatings Parse(IPAddress ip, string json)
    {
        using var document = JsonDocument.Parse(json, new() { MaxDepth = 16 });
        var root = document.RootElement;
        if (root.GetProperty("status").GetString() != "ok" ||
            root.GetProperty("status_code").GetInt32() != 200 ||
            root.GetProperty("data_call_name").GetString() != "network-info") return NodeRatings.Empty;

        var data = root.GetProperty("data");
        var prefix = data.GetProperty("prefix").GetString();
        if (prefix is not { Length: <= 49 } || prefix.Contains('%') ||
            !IPNetwork.TryParse(prefix, out var route) || route.PrefixLength == 0 ||
            route.BaseAddress.AddressFamily != ip.AddressFamily || !route.Contains(ip) ||
            !IPAddress.TryParse(prefix.AsSpan(0, prefix.IndexOf('/')), out var network) ||
            !network.Equals(route.BaseAddress) ||
            (!prefix.Contains(':') && prefix != route.ToString())) return NodeRatings.Empty;

        var asns = data.GetProperty("asns");
        if (asns.GetArrayLength() is < 1 or > 32) return NodeRatings.Empty;
        var origins = new SortedSet<uint>();
        foreach (var item in asns.EnumerateArray())
        {
            string? raw = item.ValueKind == JsonValueKind.String ? item.GetString() : item.GetRawText();
            // Exclude AS_TRANS, documentation, private and reserved AS numbers.
            if (raw is not { Length: <= 10 } || !raw.All(char.IsAsciiDigit) ||
                !uint.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var asn) ||
                asn is 0 or 23456 or (>= 64496 and <= 131071) or >= 4200000000)
                return NodeRatings.Empty;
            origins.Add(asn);
        }
        return new(RatingState.Ready, route.ToString(), string.Join(", ", origins.Select(n => $"AS{n}")));
    }
}
