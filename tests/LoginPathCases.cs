using System.Net;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class LoginPathCases
{
    private const string Primary = "icanhazip.com", Secondary = "api.ipify.org";

    private static void Check(bool passed, string reason)
    {
        if (!passed) throw new InvalidOperationException("Login path: " + reason);
    }

    private static HttpResponseMessage Reply(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body) };

    private sealed class Fixture : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public Func<string, HttpResponseMessage> Answer = _ => Reply("1.1.1.1\n");
        public Task? Hold;
        public bool Current = true;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var uri = request.RequestUri!;
            Check(request.Method == HttpMethod.Get && uri.Scheme == "https" && uri.Port == 443 &&
                uri.Host is Primary or Secondary && uri.PathAndQuery == "/" && uri.UserInfo == "" &&
                !request.Headers.Any() && request.Content is null, "unexpected request data or destination");
            Requests.Add(uri.Host);
            if (Hold is not null) await Hold.WaitAsync(token);
            return Answer(uri.Host);
        }
    }

    internal static async Task Run()
    {
        var live = new Dashboard(GuardState.Protected, "", "test", "A", "1.1.1.1", "AU", DateTime.Now,
            true, true, true, true) { TunnelPort = 32124, NodeKey = "a", RouteKey = "v1" };
        var snapshot = new LoginPathReport(new("1.1.1.1", 10808, ""), new("1.1.1.1", 32124, ""), true, DateTimeOffset.Now);
        Check(snapshot.MatchesRecordedExit("1.1.1.1") == true && snapshot.MatchesRecordedExit("8.8.8.8") == false &&
            snapshot.MatchesRecordedExit("2606:4700:4700::1111") is null && snapshot.MatchesRecordedExit("") is null,
            "a matching service pair does not imply the same recorded exit");
        Check(live.SameLoginRouteAs(live with { CheckedAt = DateTime.Now, Connection = "changed" }), "refresh lost a valid route");
        foreach (var other in new[] { live with { State = GuardState.Blocked }, live with { State = GuardState.Audit },
            live with { Ip = "" }, live with { Ip = "8.8.8.8" }, live with { NodeKey = "b" },
            live with { RouteKey = "v2" }, live with { TunnelPort = 32125 }, live with { ProcessOk = false },
            live with { RulesOk = false }, live with { TunnelOk = false }, live with { NetworkGeneration = 1 } })
            Check(!live.SameLoginRouteAs(other), "stale route after a guard or node change");
        foreach (int port in new[] { -1, 0, 29999, 46001, 65536 })
        {
            var invalid = await LoginPathCheck.RunAsync(port, default);
            Check(invalid.SameExit is null && invalid.SystemPath.Port is null && invalid.DedicatedPath.Ip is null,
                "out-of-range tunnel must skip all requests");
        }
        const string proxy = "127.0.0.1:7890";
        Check(LoginPathCheck.SystemIssue(true, proxy, null) is not null &&
            LoginPathCheck.SystemIssue(false, null, null) is not null, "automatic proxy or direct path");
        Check(LoginPathCheck.SystemIssue(false, proxy, "<local>;127.*;10.*;[::1];*.lan;notclaude.ai") is null,
            "unrelated proxy exceptions");
        foreach (string entry in new[] { "*", "*.ai", "*.claude.ai", "API.ANTHROPIC.COM:443", "auth.claude.com",
                     "https://claude.ai:443/", "c?au*e.*", "foo,*.ipify.org", "icanhazip.com" })
            Check(LoginPathCheck.SystemIssue(false, proxy, "localhost;" + entry) is not null, "missed bypass " + entry);
        using (var handler = LoginPathCheck.Handler(7890, 123))
        {
            var uri = new Uri("https://icanhazip.com/");
            Check(handler.UseProxy && handler.Proxy?.GetProxy(uri)?.AbsoluteUri == "http://127.0.0.1:7890/" &&
                !handler.Proxy.IsBypassed(uri) && !handler.AllowAutoRedirect && !handler.UseCookies &&
                handler.ConnectCallback is not null && handler.Credentials is null && handler.Proxy.Credentials is null &&
                handler.ActivityHeadersPropagator is null && handler.SslOptions.RemoteCertificateValidationCallback is null &&
                handler.SslOptions.CertificateChainPolicy?.DisableCertificateDownloads == true, "pinned transport settings");
        }

        var a = new Fixture();
        var b = new Fixture();
        using var systemClient = LoginPathCheck.Client(a);
        using var dedicatedClient = LoginPathCheck.Client(b);
        var system = new LoginPathCheck.Route(7890, systemClient, () => a.Current);
        var dedicated = new LoginPathCheck.Route(34567, dedicatedClient, () => b.Current);
        Task<LoginPathReport> Inspect(CancellationToken token = default) =>
            LoginPathCheck.Inspect(dedicated, system, null, token);

        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        a.Hold = b.Hold = gate.Task;
        var pair = Inspect();
        Check(!pair.IsCompleted && a.Requests.SequenceEqual([Primary]) && b.Requests.SequenceEqual([Primary]),
            "requests should run concurrently");
        gate.SetResult();
        var report = await pair;
        Check(report.SameExit == true && report.SystemPath is { Ip: "1.1.1.1", Port: 7890, Source: Primary } &&
            report.DedicatedPath is { Ip: "1.1.1.1", Port: 34567, Source: Primary } && report.CheckedAt != default &&
            a.Requests.Count == 1 && b.Requests.Count == 1, "same public exit");
        a.Hold = b.Hold = null;
        b.Answer = _ => Reply("1.1.1.2");
        Check((await Inspect()).SameExit == false, "different IPs in a single subnet");
        a.Answer = _ => Reply("2606:4700:4700:0:0:0:0:1111");
        b.Answer = _ => Reply("2606:4700:4700::1111");
        Check((await Inspect()).SameExit == true, "normalized IPv6");
        b.Answer = _ => Reply("1.1.1.1");
        Check((await Inspect()).SameExit is null, "mixed address families");

        a.Requests.Clear();
        b.Requests.Clear();
        a.Answer = host => host == Primary ? Reply("1.1.1.1", HttpStatusCode.Redirect) : Reply("8.8.8.8");
        b.Answer = host => Reply(host == Primary ? "1.1.1.1" : "8.8.8.8");
        report = await Inspect();
        Check(report.SameExit == true && report.SystemPath.Source == Secondary && report.DedicatedPath.Source == Secondary &&
            a.Requests.SequenceEqual([Primary, Secondary]) && b.Requests.SequenceEqual(a.Requests),
            "redirect or failure must retry both routes against the fallback");
        b.Answer = host => host == Primary ? Reply("8.8.8.8") : throw new HttpRequestException("do-not-leak");
        report = await Inspect();
        Check(report.SameExit is null && report.SystemPath.Ip is null && report.DedicatedPath.Ip == "8.8.8.8",
            "incomplete pairs must not be combined");

        b.Answer = _ => Reply("8.8.8.8");
        foreach (string invalid in new[] { "127.0.0.1", "192.168.1.1", "198.18.0.1", "203.0.113.3", "8.8.8",
                     "134744072", "8.8.8.8\n1.1.1.1", "fe80::1", "::ffff:8.8.8.8", "2606:4700::1%1",
                     "[2606:4700::1]", "8.8.8.8" + new string(' ', 80), "<html>do-not-leak</html>" })
        {
            a.Answer = _ => Reply(invalid);
            report = await Inspect();
            Check(report.SystemPath.Ip is null && report.SameExit is null && !report.ToString().Contains("do-not-leak"),
                "unsafe or malformed service body");
        }
        a.Answer = _ => throw new HttpRequestException("do-not-leak");
        b.Answer = _ => throw new TaskCanceledException();
        report = await Inspect();
        Check(report.SameExit is null && !report.ToString().Contains("do-not-leak"), "timeout or unsafe exception text");

        b.Answer = _ => Reply("1.1.1.1");
        a.Requests.Clear();
        report = await LoginPathCheck.Inspect(dedicated, null, "skipped", default);
        Check(a.Requests.Count == 0 && report.SystemPath.Status == "skipped" && report.SameExit is null &&
            report.DedicatedPath.Ip == "1.1.1.1", "no direct fallback when system path unavailable");
        a.Answer = _ => { a.Current = false; return Reply("1.1.1.1"); };
        report = await Inspect();
        Check(report.SameExit is null && report.SystemPath.Ip is null, "stale system proxy result");
        a.Current = true;
        a.Answer = _ => Reply("1.1.1.1");
        b.Answer = _ => { b.Current = false; return Reply("1.1.1.1"); };
        report = await Inspect();
        Check(report.SystemPath.Ip is null && report.DedicatedPath.Ip is null, "stale tunnel result");

        b.Current = true;
        using var cancel = new CancellationTokenSource();
        a.Hold = b.Hold = new TaskCompletionSource().Task;
        a.Requests.Clear();
        b.Requests.Clear();
        var pending = Inspect(cancel.Token);
        cancel.Cancel();
        try { await pending; throw new InvalidOperationException("Ignored cancellation"); }
        catch (OperationCanceledException) { }
        Check(a.Requests.Count == 1 && b.Requests.Count == 1, "retry after cancellation");
    }
}
