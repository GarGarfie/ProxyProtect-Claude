using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class LiveRouteCases
{
    internal static async Task RunAsync()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException("Live probe: " + reason);
        }

        var live = new ChannelInfo(true, "Protected", 33001, "never-emit-secret",
            ChannelId: "never-emit-lease", RouteTestReady: true);
        Check(LiveRouteTest.SameLease(live, live), "valid lease");
        foreach (var bad in new[]
        {
            live with { Ready = false }, live with { State = "Audit" }, live with { State = "Blocked" },
            live with { Port = 0 }, live with { Port = 46001 }, live with { ChannelId = null },
            live with { ChannelId = " " }, live with { RouteTestReady = false }
        })
        {
            Check(!LiveRouteTest.SameLease(bad, bad) && !LiveRouteTest.SameLease(live, bad), "unsafe lease");
            int calls = 0;
            var report = await LiveRouteTest.RunAsync(default, () => { ++calls; return Task.FromResult(bad); });
            Check(!report.Passed && calls == 1 && !JsonSerializer.Serialize(report).Contains("never-emit"),
                "invalid channel must fail before starting a helper");
        }
        Check(!LiveRouteTest.SameLease(live, live with { ChannelId = "next" }) &&
            !LiveRouteTest.SameLease(live, live with { Port = 33002 }), "renewal mixup");
        try
        {
            await LiveRouteTest.RunAsync(new CancellationToken(true), () => throw new InvalidOperationException());
            throw new InvalidOperationException("Cancellation ignored");
        }
        catch (OperationCanceledException) { }

        Check(LiveRouteTest.ValidResponse("HTTP/1.1 200 OK"u8) &&
            LiveRouteTest.ValidResponse("HTTP/1.1 301 Moved"u8) &&
            !LiveRouteTest.ValidResponse("HTTP/1.1 500 Error"u8) &&
            !LiveRouteTest.ValidResponse("HTTP/1.1 2AC OK"u8) &&
            !LiveRouteTest.ValidResponse("HTTP/1.1 20"u8), "HTTPS reply");
        using var config = JsonDocument.Parse(LiveRouteTest.ChildConfig(33111, 33112, 33113));
        var input = config.RootElement.GetProperty("inbounds")[0];
        var routes = config.RootElement.GetProperty("route").GetProperty("rules");
        Check(input.GetProperty("listen").GetString() == "127.0.0.1" &&
            input.GetProperty("override_address").GetString() == "127.0.0.1" &&
            input.GetProperty("override_port").GetInt32() == 33112 &&
            routes[0].GetProperty("source_port")[0].GetInt32() == 33113 &&
            routes[0].GetProperty("process_path")[0].GetString() == Environment.ProcessPath &&
            routes[1].GetProperty("action").GetString() == "reject", "unrestricted relay");
        Check(!TrafficMonitor.VerifiedRouteTestFlow(33112, 33113, Environment.ProcessId),
            "controller authorized as child");

        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        int queries = 0;
        using var listener = ManagedRouteSelfTest.Reserve();
        using var relay = new DesktopIngressRelay(0, ManagedRouteSelfTest.Port(listener), () => true, _ => true,
            (_, _) => { Interlocked.Increment(ref queries); throw new IOException(); }, "cloudflare-dns.com");
        relay.Activate();
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, relay.Port, limit.Token);
        using var tls = new SslStream(client.GetStream());
        try
        {
            var options = Tunnel.TlsOptions();
            options.TargetHost = "wrong-host.invalid";
            await tls.AuthenticateAsClientAsync(options, limit.Token);
            throw new InvalidOperationException("Non-test target accepted");
        }
        catch (Exception e) when (e is IOException or AuthenticationException) { }
        Check(!limit.IsCancellationRequested && queries == 0 && !listener.Pending(), "wrong host reached DNS");
        Console.WriteLine("PASS live route opt-in guard, fixed test host, rejected leases and response checks (offline)");
    }
}
