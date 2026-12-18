using System.Net;
using System.Net.Http.Headers;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class NodeRatingCases
{
    private static void Check(bool value, string name)
    {
        if (!value) throw new InvalidOperationException("Node ratings: " + name);
    }

    public static async Task Run()
    {
        var now = DateTimeOffset.UnixEpoch.AddYears(55);
        var client = new NodeRatingClient(() => now);
        var keys = new RatingCredentials("fixture+user", "fixture&key", "fixture-abuse");
        var a = IPAddress.Parse("1.1.1.1");
        var b = IPAddress.Parse("8.8.8.8");
        using var handler = new Fixture();
        using var http = new HttpClient(handler);
        Task Lookup(IPAddress ip, RatingCredentials credentials) => client.EnsureAsync(ip, credentials, http, default);
        await Lookup(a, new());
        await Lookup(IPAddress.Loopback, keys);
        await client.EnsureAsync(a, keys, http, new CancellationToken(true));
        Check(client.Get(a, new()) == NodeRatings.Empty && handler.Count == 0,
            "no traffic without keys, for private IPs, or for a cancelled tunnel");

        var first = Lookup(a, keys);
        var concurrent = Lookup(a, keys);
        Check(client.Get(a, keys).Scamalytics.State == RatingState.Pending, "nonblocking cache read");
        handler.Resume.SetResult();
        await Task.WhenAll(first, concurrent);
        var ratings = client.Get(a, keys);
        Check(handler.Count == 2 && !handler.InvalidRequest && ratings.Scamalytics is { State: RatingState.Ready, Score: 100 }
            && ratings.Scamalytics.CheckedAt == now && ratings.AbuseIpDb is { State: RatingState.Ready, Score: 0,
                Reports: 2, LastReport: not null }, "independent scores, request formats and deduplication");
        Check(client.Get(b, keys).AbuseIpDb.State == RatingState.Pending, "scores are bound to the queried IP");
        Check(client.Get(a, keys with { ScamalyticsKey = "changed" }) is
            { Scamalytics.State: RatingState.Pending, AbuseIpDb.Score: 0 }, "key changes invalidate only that provider");
        now = now.AddHours(23);
        using (var otherTunnel = new HttpClient(handler, disposeHandler: false))
            await client.EnsureAsync(a, keys, otherTunnel, default);
        Check(handler.Count == 2 && client.Get(a, keys) == ratings, "cache survives a tunnel switch");

        now = now.AddHours(1);
        handler.ScamCode = HttpStatusCode.Unauthorized;
        handler.AbuseCode = HttpStatusCode.TooManyRequests;
        await Lookup(a, keys);
        now = now.AddMinutes(9);
        await Lookup(b, keys);
        Check(handler.Count == 4 && client.Get(b, keys) is
            { Scamalytics.State: RatingState.Unauthorized, AbuseIpDb.State: RatingState.Limited, AbuseIpDb.Score: null },
            "expired scores removed and service-level backoff applies across IP changes");
        now = now.AddMinutes(1);
        handler.ScamCode = handler.AbuseCode = HttpStatusCode.OK;
        await Lookup(a, keys);
        Check(handler.Count == 5 && client.Get(a, keys).AbuseIpDb.Score == 0, "retry after the requested interval");

        client = new(() => now);
        await Lookup(b, keys);
        Check(client.Get(b, keys) is { Scamalytics.State: RatingState.Unavailable, AbuseIpDb.State: RatingState.Unavailable },
            "mismatched provider IPs are never accepted");
        handler.Scam = """{"scamalytics":{"status":"ok","mode":"test","ip":"1.1.1.1","scamalytics_score":0}}""";
        handler.Abuse = """{"data":{"ipAddress":"1.1.1.1","abuseConfidenceScore":101,"totalReports":1}}""";
        await Lookup(a, keys);
        await Lookup(a, keys);
        Check(handler.Count == 9 && client.Get(a, keys) is
            { Scamalytics.State: RatingState.Unavailable, AbuseIpDb.State: RatingState.Unavailable },
            "reject test results and invalid scores, cool down after errors");

        var v6 = IPAddress.Parse("2606:4700:4700::1111");
        handler.Scam = """{"scamalytics":{"status":"error","error":"Excess limit: credits exhausted"}}""";
        handler.Abuse = """{"data":{"ipAddress":"2606:4700:4700:0:0:0:0:1111","abuseConfidenceScore":12,"totalReports":0,"lastReportedAt":null}}""";
        await Lookup(v6, keys);
        Check(handler.Count == 11 && client.Get(v6, keys) is
            { Scamalytics.State: RatingState.Limited, AbuseIpDb: { Score: 12, LastReport: null } },
            "HTTP 200 quota errors and equivalent IPv6 forms");
    }

    private sealed class Fixture : HttpMessageHandler
    {
        internal readonly TaskCompletionSource Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Count;
        internal bool InvalidRequest;
        internal HttpStatusCode ScamCode = HttpStatusCode.OK, AbuseCode = HttpStatusCode.OK;
        internal string Scam = """{"scamalytics":{"status":"ok","mode":"live","ip":"1.1.1.1","scamalytics_score":100}}""";
        internal string Abuse = """{"data":{"ipAddress":"1.1.1.1","abuseConfidenceScore":0,"totalReports":2,"lastReportedAt":"2024-12-30T00:00:00+00:00"}}""";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Interlocked.Increment(ref Count);
            var uri = request.RequestUri!;
            bool scam = uri.Host == "api12.scamalytics.com";
            if (uri.Scheme != "https" || request.Method != HttpMethod.Get ||
                (scam ? uri.AbsolutePath != "/v3/fixture%2Buser" || !uri.Query.StartsWith("?key=fixture%26key&ip=")
                    || request.Headers.Contains("Key")
                : uri.Host != "api.abuseipdb.com" || uri.AbsolutePath != "/api/v2/check" ||
                    !request.Headers.TryGetValues("Key", out var values) || values.Single() != "fixture-abuse"
                    || !uri.Query.StartsWith("?ipAddress=") || !uri.Query.EndsWith("&maxAgeInDays=30")))
                InvalidRequest = true;
            await Resume.Task.WaitAsync(token);
            var result = new HttpResponseMessage(scam ? ScamCode : AbuseCode) { Content = new StringContent(scam ? Scam : Abuse) };
            if (result.StatusCode == HttpStatusCode.TooManyRequests)
                result.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(10));
            return result;
        }
    }
}
