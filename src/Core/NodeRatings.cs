using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RouteProtect.Core;

public enum RatingState { NotConfigured, Pending, Ready, Limited, Unauthorized, Unavailable }

public sealed record ProviderRating(RatingState State, int? Score = null, DateTimeOffset? CheckedAt = null,
    int? Reports = null, DateTimeOffset? LastReport = null);

public sealed record NodeRatings(ProviderRating Scamalytics, ProviderRating AbuseIpDb)
{
    public static NodeRatings Empty { get; } = new(new(RatingState.NotConfigured), new(RatingState.NotConfigured));
}

// Shared across tunnels. Only the caller's pinned tunnel client can make requests.
internal sealed class NodeRatingClient(Func<DateTimeOffset>? utcNow = null)
{
    private readonly Provider scam = new(true, utcNow);
    private readonly Provider abuse = new(false, utcNow);

    internal NodeRatings Get(IPAddress ip, RatingCredentials credentials) =>
        new(scam.Get(ip, credentials), abuse.Get(ip, credentials));

    internal Task EnsureAsync(IPAddress ip, RatingCredentials credentials, HttpClient client, CancellationToken token) =>
        Task.WhenAll(scam.EnsureAsync(ip, credentials, client, token), abuse.EnsureAsync(ip, credentials, client, token));

    private sealed class Provider(bool scamalytics, Func<DateTimeOffset>? utcNow)
    {
        private sealed record Entry(ProviderRating Rating, DateTimeOffset Until);
        private readonly SemaphoreSlim gate = new(1);
        // A null address represents account-wide throttling, never a successful score.
        private readonly Dictionary<(string Account, IPAddress? Ip), Entry> cache = new();
        private DateTimeOffset Now => utcNow?.Invoke() ?? DateTimeOffset.UtcNow;

        private string? Account(RatingCredentials credentials)
        {
            if (scamalytics ? !credentials.HasScamalytics : !credentials.HasAbuseIpDb) return null;
            string identity = scamalytics
                ? credentials.ScamalyticsUser + "\0" + credentials.ScamalyticsKey
                : credentials.AbuseIpDbKey;
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)));
        }

        private ProviderRating? Cached(string account, IPAddress ip)
        {
            var now = Now;
            lock (cache)
            {
                if (cache.TryGetValue((account, ip), out var specific) && specific.Until > now)
                    return specific.Rating;
                return cache.TryGetValue((account, null), out var global) && global.Until > now
                    ? global.Rating : null;
            }
        }

        internal ProviderRating Get(IPAddress ip, RatingCredentials credentials)
        {
            if (Account(credentials) is not { } account) return new(RatingState.NotConfigured);
            if (!GuardProtocol.PublicIp(ip)) return new(RatingState.Unavailable);
            return Cached(account, ip) ?? new(RatingState.Pending);
        }

        internal async Task EnsureAsync(IPAddress ip, RatingCredentials credentials, HttpClient client, CancellationToken token)
        {
            if (!GuardProtocol.PublicIp(ip) || Account(credentials) is not { } account ||
                Cached(account, ip) is not null) return;
            try { await gate.WaitAsync(token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            try
            {
                if (Cached(account, ip) is not null) return;
                ProviderRating result;
                DateTimeOffset retry = default;
                try
                {
                    using var request = CreateRequest(ip, credentials);
                    using var response = await client.SendAsync(request, token).ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode && response.Headers.RetryAfter is { } delay)
                        retry = delay.Date ?? Now + delay.Delta.GetValueOrDefault();
                    result = response.StatusCode switch
                    {
                        HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => new(RatingState.Unauthorized),
                        HttpStatusCode.TooManyRequests or HttpStatusCode.PaymentRequired => new(RatingState.Limited),
                        HttpStatusCode.OK => Parse(ip, await response.Content.ReadAsStringAsync(token).ConfigureAwait(false)),
                        _ => new(RatingState.Unavailable)
                    };
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { return; }
                catch
                {
                    // Exception messages and raw responses can include API keys or URLs.
                    result = new(RatingState.Unavailable);
                }
                if (token.IsCancellationRequested) return;
                var now = Now;
                var until = now + (result.State switch
                {
                    RatingState.Ready or RatingState.Unauthorized => TimeSpan.FromHours(24),
                    RatingState.Limited when retry <= now => TimeSpan.FromHours(1),
                    _ => TimeSpan.FromMinutes(5)
                });
                bool global = result.State is RatingState.Limited or RatingState.Unauthorized || retry > now;
                lock (cache)
                {
                    var key = (account, global ? null : ip);
                    if (cache.Count >= 64 && !cache.ContainsKey(key))
                        cache.Remove(cache.MinBy(row => row.Value.Until).Key);
                    cache[key] = new(result with { CheckedAt = now }, retry > until ? retry : until);
                }
            }
            finally { gate.Release(); }
        }

        private HttpRequestMessage CreateRequest(IPAddress ip, RatingCredentials credentials)
        {
            string address = Uri.EscapeDataString(ip.ToString());
            if (scamalytics && credentials.ScamalyticsUser is "." or "..") throw new InvalidDataException();
            string uri = scamalytics
                ? $"https://api12.scamalytics.com/v3/{Uri.EscapeDataString(credentials.ScamalyticsUser)}?key={Uri.EscapeDataString(credentials.ScamalyticsKey)}&ip={address}"
                : $"https://api.abuseipdb.com/api/v2/check?ipAddress={address}&maxAgeInDays=30";
            var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Accept.ParseAdd("application/json");
            if (!scamalytics) request.Headers.Add("Key", credentials.AbuseIpDbKey);
            return request;
        }

        private ProviderRating Parse(IPAddress ip, string json)
        {
            using var document = JsonDocument.Parse(json, new() { MaxDepth = 16 });
            var data = document.RootElement.GetProperty(scamalytics ? "scamalytics" : "data");
            if (scamalytics)
            {
                if (data.GetProperty("status").GetString() != "ok")
                {
                    string? error = data.GetProperty("error").GetString();
                    if (error?.StartsWith("Excess limit", StringComparison.OrdinalIgnoreCase) == true)
                        return new(RatingState.Limited);
                    if (error?.StartsWith("Unauthorized", StringComparison.OrdinalIgnoreCase) == true)
                        return new(RatingState.Unauthorized);
                    return new(RatingState.Unavailable);
                }
                if (data.GetProperty("mode").GetString() != "live") return new(RatingState.Unavailable);
            }
            if (!IPAddress.TryParse(data.GetProperty(scamalytics ? "ip" : "ipAddress").GetString(), out var returned)
                || !ip.Equals(returned)
                || !data.GetProperty(scamalytics ? "scamalytics_score" : "abuseConfidenceScore").TryGetInt32(out int score)
                || score is < 0 or > 100) return new(RatingState.Unavailable);
            if (scamalytics) return new(RatingState.Ready, score);
            int reports = data.GetProperty("totalReports").GetInt32();
            if (reports < 0) return new(RatingState.Unavailable);
            DateTimeOffset? last = data.TryGetProperty("lastReportedAt", out var stamp)
                && stamp.ValueKind == JsonValueKind.String && stamp.TryGetDateTimeOffset(out var time) ? time : null;
            return new(RatingState.Ready, score, Reports: reports, LastReport: last);
        }
    }
}
