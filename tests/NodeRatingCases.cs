using System.Net;
using System.Net.Http.Headers;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class NodeRatingCases
{
    private static void Check(bool value, string name)
    {
        if (!value) throw new InvalidOperationException("RIPEstat: " + name);
    }

    private static string Response(string prefix, string asns) =>
        $$$"""{"status":"ok","status_code":200,"data_call_name":"network-info","data":{"prefix":"{{{prefix}}}","asns":{{{asns}}}}}""";

    public static async Task Run()
    {
        var now = DateTimeOffset.UnixEpoch.AddYears(55);
        var client = new NodeRatingClient(() => now);
        var a = IPAddress.Parse("1.1.1.1");
        var b = IPAddress.Parse("8.8.8.8");
        var v6 = IPAddress.Parse("2606:4700:4700::1111");
        using var handler = new Fixture();
        using var http = new HttpClient(handler) { MaxResponseContentBufferSize = 16384 };
        Task<NodeRatings> Lookup(IPAddress ip, CancellationToken token = default) => client.LookupAsync(ip, http, token);

        await Lookup(IPAddress.Loopback);
        await Lookup(IPAddress.Parse("192.168.0.1"));
        await Lookup(IPAddress.Parse("2001:db8::1"));
        await Lookup(a, new CancellationToken(true));
        Check(handler.Count == 0, "private, reserved and cancelled requests never leave the process");

        var first = Lookup(a);
        var concurrent = Lookup(a);
        Check(!first.IsCompleted && !concurrent.IsCompleted && handler.Count == 1, "serialize pending requests");
        handler.Resume.SetResult();
        var route = await first;
        Check(await concurrent == route && handler.Count == 1 && route == new NodeRatings(
            RatingState.Ready, "1.1.1.0/24", "AS13335, AS131072", now), "one lookup, multiple distinct origins");
        Check(handler.Url == "https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1" &&
            !handler.InvalidRequest, "HTTPS GET with only the exit address");
        now = now.AddHours(7);
        using (var other = new HttpClient(handler, disposeHandler: false))
            Check(await client.LookupAsync(a, other, default) == route && handler.Count == 1, "shared tunnel cache");

        Check((await Lookup(b)).State == RatingState.Unavailable, "unrelated prefix");
        handler.Json = Response("8.8.8.0/24", "[15169]");
        Check((await Lookup(b)).State == RatingState.Unavailable && handler.Count == 2, "cool down after errors");
        now = now.AddMinutes(5);
        Check((await Lookup(b)).Origins == "AS15169" && handler.Count == 3, "retry on a later visit");
        now = now.AddMinutes(55);
        handler.Code = HttpStatusCode.TooManyRequests;
        handler.Retry = new(TimeSpan.FromMinutes(10));
        Check((await Lookup(a)).State == RatingState.Limited && handler.Count == 4, "expired cache and rate limit");
        now = now.AddMinutes(9);
        Check((await Lookup(v6)).State == RatingState.Limited && (await Lookup(b)).Origins == "AS15169" &&
            handler.Count == 4, "global backoff preserves valid cached routes");
        now = now.AddMinutes(1);
        handler.Code = HttpStatusCode.OK;
        handler.Retry = null;
        handler.Json = Response("2606:4700:4700::/48", """["13335"]""");
        Check(await Lookup(v6) == new NodeRatings(RatingState.Ready, "2606:4700:4700::/48", "AS13335", now)
            && handler.Url.EndsWith("?resource=2606%3A4700%3A4700%3A%3A1111"), "IPv6 and Retry-After");

        foreach (var json in new[]
        {
            "{}", "{", new string('x', 16385),
            Response("1.1.1.0/24", "[123]").Replace("\"ok\"", "\"maintenance\""),
            Response("1.1.1.0/24", "[123]").Replace("200", "500"),
            Response("1.1.1.0/24", "[123]").Replace("network-info", "prefix-overview"),
            Response("0.0.0.0/0", "[123]"), Response("1.1.1.1/24", "[123]"),
            Response("1.1.256/24", "[123]"), Response("1.1.1.0/24", "[23456]"),
            Response("1.1.1.0/33", "[123]"), Response("2606:4700::/32", "[123]"),
            Response("1.1.1.0/24", "[]"), Response("1.1.1.0/24", "[123,0]"),
            Response("1.1.1.0/24", """["1\n2"]"""), Response("1.1.1.0/24", "[64512]"),
            Response("1.1.1.0/24", "[4200000000]"), Response("1.1.1.0/24", "[4294967296]")
        })
        {
            client = new(() => now);
            handler.Json = json;
            Check(await Lookup(a) is { State: RatingState.Unavailable, Prefix: "", Origins: "" },
                "reject invalid response, CIDR or ASN");
        }

        client = new(() => now);
        handler.Json = Response("1.1.1.0/24", "[13335]");
        int initialCount = handler.Count;
        for (int i = 1; i <= 65; ++i)
        {
            await Lookup(IPAddress.Parse($"1.1.1.{i}"));
            now = now.AddSeconds(1);
        }
        await Lookup(a);
        Check(handler.Count == initialCount + 66, "bounded history evicts the oldest of 65 routes");

        using var lifetime = new CancellationTokenSource();
        var snapshot = new ExitRouteLookup();
        using var delayed = new Fixture();
        using var tunnel = new HttpClient(delayed);
        client = new(() => now);
        Task<NodeRatings> Read(IPAddress ip) => snapshot.For(ip, lifetime.Token,
            (address, token) => client.LookupAsync(address, tunnel, token));
        var reads = new Task<NodeRatings>[16];
        Parallel.For(0, reads.Length, i => reads[i] = Read(b));
        var old = reads[0];
        Check(reads.All(t => ReferenceEquals(old, t)), "concurrent renewals share a single request");
        await delayed.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        var next = Read(a);
        Check(await old.WaitAsync(TimeSpan.FromSeconds(3)) == NodeRatings.Empty,
            "switching exits cancels pending work without caching an error");
        delayed.Resume.SetResult();
        Check((await next).Origins == route.Origins, "new exit has an independent result");
        now = now.AddDays(1);
        Check(ReferenceEquals(next, Read(a)) && delayed.Count == 2, "unchanged exit never polls, even after expiry");
        lifetime.Cancel();
        Check(await Read(a) == NodeRatings.Empty, "revoked tunnel cannot reuse its result");
    }

    private sealed class Fixture : HttpMessageHandler
    {
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Count;
        internal string Url = "";
        internal bool InvalidRequest;
        internal HttpStatusCode Code = HttpStatusCode.OK;
        internal RetryConditionHeaderValue? Retry;
        internal string Json = Response("1.1.1.0/24", """["13335",131072,"13335"]""");

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Interlocked.Increment(ref Count);
            Url = request.RequestUri!.AbsoluteUri;
            InvalidRequest |= request.Method != HttpMethod.Get || request.Content != null ||
                request.Headers.Authorization != null || request.Headers.Contains("Key");
            Started.TrySetResult();
            await Resume.Task.WaitAsync(token);
            var response = new HttpResponseMessage(Code) { Content = new StringContent(Json) };
            response.Headers.RetryAfter = Retry;
            return response;
        }
    }
}
