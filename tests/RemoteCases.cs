using System.Net;
using System.Text;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class RemoteCases
{
    private static void Assert(bool value, string scenario)
    {
        if (!value) throw new InvalidOperationException("Remote checks: " + scenario);
    }

    public static async Task Run()
    {
        using var tunnel = new Tunnel(32000);
        foreach (string id in new[] { "12", "13", "16", "17", "18", "22" })
            Assert((await RemoteChecks.Run(id, tunnel, default)).Level == "未知", "no worker must skip " + id);
        try
        {
            await RemoteChecks.Run("18", tunnel, new CancellationToken(true));
            throw new InvalidOperationException("Ignored caller cancellation");
        }
        catch (OperationCanceledException) { }
        var tls = Tunnel.TlsOptions();
        Assert(tls.RemoteCertificateValidationCallback == null && tls.CertificateChainPolicy!.DisableCertificateDownloads,
            "TLS checks or AIA policy changed");

        using var handler = new Fixture();
        using var client = new HttpClient(handler) { MaxResponseContentBufferSize = 16384 };
        var cache = new RemoteChecks.ExitDetails();
        Task<Finding> Check(string id) => RemoteChecks.Inspect(id, client, cache, default);
        var equal = await Check("12");
        Assert(equal.Level == "通过" && equal.Detail.Contains("目标站 IPv4 1.1.1.1，通用查询 IPv4 1.1.1.1"), "full exit addresses");
        handler.Trace = "ip=1.1.1.2\n";
        var mismatch = await Check("12");
        Assert(mismatch.Level == "提醒" && mismatch.Detail.Contains("目标站 IPv4 1.1.1.2，通用查询 IPv4 1.1.1.1"),
            "different addresses in the same subnet");
        handler.Trace = "ip=2606:4700:4700::1111\n";
        var mixed = await Check("12");
        Assert(mixed.Level == "未知" && mixed.Detail.Contains("IPv6 2606:4700:4700::1111") &&
            mixed.Detail.Contains("IPv4 1.1.1.1"), "mixed address families");
        handler.Ip = "2606:4700:4700::1111";
        var v6 = await Check("12");
        Assert(v6.Level == "通过" && v6.Detail.Contains(handler.Ip), "full IPv6 address");
        handler.Ip = "127.0.0.1";
        try
        {
            await Check("13");
            throw new InvalidOperationException("Private address accepted");
        }
        catch (InvalidDataException) { }
        Assert(handler.Posts == 0, "private address forwarded");
        handler.Ip = "1.1.1.1";
        var net = await Check("13");
        Assert(net.Detail.Contains("AS13335") && net.Detail.Contains("Sydney") && net.Detail.Contains("托管")
            && !net.Detail.Contains("secret") && net.Detail.Contains(handler.Ip), "IP and allowed provider fields");
        var rep = await Check("22");
        Assert(handler.Posts == 1 && rep.Level == "信息" && rep.Detail.Contains("托管 是")
            && rep.Detail.Contains("Tor 否") && rep.Detail.Contains("3 次") && rep.Detail.Contains(handler.Ip), "shared query");
        handler.Ip = "8.8.8.8";
        handler.Profile = """{"network":{},"detections":{}}""";
        Assert((await Check("22")).Level == "未知" && handler.Posts == 2, "stale profile or false negative");
        handler.Ip = "1.1.1.1";
        Assert((await Check("13")).Level == "未知" && handler.Posts == 3, "must recheck after exit change");
        foreach (var (status, expected) in new[] { (403, "拒绝"), (429, "频率"), (502, "网关"), (302, "未跟随") })
        {
            handler.Code = status;
            var result = await Check("17");
            Assert(result.Level == "提醒" && result.Detail.Contains(expected), "HTTP " + status);
        }
        handler.Code = 200;
        Assert((await Check("17")).Level == "通过", "HEAD success");
        handler.Challenge = true;
        Assert((await Check("17")).Detail.Contains("验证"), "challenge response");
        Assert((await Check("18")).Level == "提醒", "official outage");
        handler.Status = """{"status":{"indicator":"other"}}""";
        Assert((await Check("18")).Level == "未知", "unrecognized status");
        handler.Status = new string('a', 16385);
        try
        {
            await Check("18");
            throw new InvalidOperationException("Unbounded content");
        }
        catch (HttpRequestException) { }

        await RemoteChecks.ReadConnect(new MemoryStream("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray()), default);
        foreach (string invalid in new[] { "HTTP/1.1 407 Authentication Required\r\n\r\n",
                 "HTTP/1.1 200 OK\r\n\r\nextra", new string('a', 8192) })
        {
            try
            {
                await RemoteChecks.ReadConnect(new MemoryStream(Encoding.ASCII.GetBytes(invalid)), default);
                throw new InvalidOperationException("Invalid CONNECT accepted");
            }
            catch (InvalidDataException) { }
        }
    }

    // These tests must never open a socket, even if a URL changes.
    private sealed class Fixture : HttpMessageHandler
    {
        public string Ip = "1.1.1.1", Trace = "h=claude.ai\nip=1.1.1.1\n";
        public int Code = 200, Posts;
        public bool Challenge;
        public string Status = """{"page":{"updated_at":"2026-12-13T02:00:00Z"},"status":{"indicator":"major"}}""";
        public string Profile = """
            {"network":{"asn":"AS13335","provider":"https://secret.example","type":"Hosting"},
             "location":{"city":"Sydney","country":"Australia"},
             "detections":{"hosting":true,"proxy":false,"tor":false},"attack_history":{"login_attempt":1,"registration_attempt":2}}
            """;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Assert(request.Headers.Authorization == null && !request.Headers.Contains("Cookie"), "credential in request");
            string body;
            switch (request.RequestUri?.AbsoluteUri)
            {
                case "https://api.country.is/": body = "{\"ip\":\"" + Ip + "\"}"; break;
                case "https://claude.ai/cdn-cgi/trace": body = Trace; break;
                case "https://status.claude.com/api/v2/status.json": body = Status; break;
                case "https://proxycheck.io/v3/":
                    Assert(request.Method == HttpMethod.Post && await request.Content!.ReadAsStringAsync(token) == "ips=" + Ip,
                        "unexpected data sent to reputation service");
                    Posts++;
                    body = "{\"status\":\"ok\",\"" + Ip + "\":" + Profile + "}";
                    break;
                case "https://claude.ai/":
                    Assert(request.Method == HttpMethod.Head, "not HEAD");
                    var response = new HttpResponseMessage((HttpStatusCode)Code);
                    if (Challenge) response.Headers.Add("cf-mitigated", "challenge");
                    return response;
                default: throw new InvalidOperationException("Unexpected destination");
            }
            return new(HttpStatusCode.OK) { Content = new StringContent(body) };
        }
    }
}
