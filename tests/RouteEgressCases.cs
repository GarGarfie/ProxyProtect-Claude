using System.Net;
using RouteProtect.Core;
using static RouteProtect.Core.TrafficMonitor;
using Source = RouteProtect.Core.RouteEgress.Source;

namespace RouteProtect.Tests;

internal static class RouteEgressCases
{
    internal static void Run()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException("Route egress: " + reason);
        }
        var v4 = new Connection(Role.Claude, 5, IPAddress.Parse("192.0.2.15"), 50012, IPAddress.Parse("203.0.113.4"), 443);
        var v6 = new Connection(Role.Claude, 5, IPAddress.Parse("2001:db8::10"), 50013, IPAddress.Parse("2001:db8::20"), 443);
        var local = v4 with { Local = IPAddress.Loopback, Remote = IPAddress.Loopback, RemotePort = 34711 };
        var peer = local with { Owner = Role.Worker, LocalPort = local.RemotePort, RemotePort = local.LocalPort };
        var vpn4 = new Source(v4.Local, 33, 900);
        var vpn6 = new Source(v6.Local, 33, 900);
        Source[] sources = [vpn4, vpn6];
        RouteEgressObservation Sample(Connection[] rows, ulong target = 900, Source[]? interfaces = null,
            Func<IPAddress, int>? predict = null, bool worker = true) =>
            RouteEgress.Evaluate(rows, target, () => interfaces ?? sources, predict ?? (_ => 33),
                port => worker && port == local.RemotePort);

        Check(RouteEgress.Observe([], 0).Code == "unverified", "no registration must not imply that Desktop is idle");
        Check(Sample([v4 with { State = 3 }, v6 with { Owner = Role.ClaudeCode }, peer]).Code == "idle",
            "ignore SYN, CLI and worker");
        Check(Sample([local, peer]).Code == "dedicated_only", "owned listener and exact reverse socket");
        Check(Sample([local, peer], worker: false).Code == "loopback_only" &&
            Sample([local, peer with { RemotePort = 44888 }]).Code == "loopback_only" &&
            Sample([local, peer, local with { RemotePort = 44444 }]).Code == "loopback_only",
            "unverified or mixed loopback is not a dedicated-only path");
        Check(Sample([v4 with { RemotePort = 8443 }, local]).Code == "other_tcp", "ignore other destination ports");
        var both = Sample([v4, v6, local, peer]);
        Check(both is { Code: "source_match", IPv4Source: "source_match", IPv6Source: "source_match",
            IPv4Count: 1, IPv6Count: 1 }, "unique sources by address family");
        Check(Sample([v6], target: 0) is { Code: "no_target", IPv4Source: "not_observed", IPv6Source: "no_target" },
            "no implicit VPN interface");
        Check(RouteEgress.Evaluate([v4, v6], 900, () => sources, _ => 33, _ => false, expectedV6Luid: 0)
            is { Code: "no_target", IPv4Source: "source_match", IPv6Source: "no_target" } &&
            RouteEgress.Evaluate([v4, v6], 0, () => sources, _ => 33, _ => false, expectedV6Luid: 900)
            is { Code: "no_target", IPv4Source: "no_target", IPv6Source: "source_match" },
            "single-family RAS evidence cannot validate both families");
        Check(Sample([v4, v6], interfaces: [vpn4, vpn6 with { Luid = 901, Index = 34 }]) is
            { Code: "source_mismatch", IPv4Source: "source_match", IPv6Source: "source_mismatch" },
            "different IPv6 interface");
        Check(Sample([v4], interfaces: [vpn4, vpn4 with { Index = 34, Luid = 901 }]).Code == "unverified" &&
            Sample([v4, v6], interfaces: [vpn4]).Code == "unverified" &&
            Sample([v4], interfaces: [vpn4, new(v4.Remote, 20, 222)]).Code == "unverified",
            "ambiguous, missing or same-host addresses");
        Check(Sample([v4 with { Local = v4.Local.MapToIPv6(), Remote = v4.Remote.MapToIPv6() }],
            interfaces: [vpn4 with { Address = v4.Local.MapToIPv6() }]).Code == "unverified", "IPv4-mapped address");
        Check(RouteEgress.Evaluate([v4], 900, () => throw new IOException("secret"),
            _ => 33, _ => true) is { Code: "unverified", IPv4Count: 1 }, "source snapshot failure");
        int predictions = 0;
        Sample(Enumerable.Range(1, 80).Select(i => v4 with { Remote = IPAddress.Parse($"203.0.113.{i}") }).ToArray(),
            predict: _ => { predictions++; return 33; });
        Check(predictions == 64 && Sample(Enumerable.Repeat(v4, 1025).ToArray()).Code == "unverified",
            "collection limits");
        var saved = L10n.Current;
        try
        {
            foreach (var language in new[] { AppLanguage.Zh, AppLanguage.En, AppLanguage.Ru })
            {
                L10n.SetLanguage(language);
                var aligned = Sample([v4]);
                var different = Sample([v4], predict: _ => 34);
                var missing = Sample([v4], predict: _ => throw new IOException("secret"));
                Check(different.Code == "source_match" && missing.Code == "source_match" &&
                    aligned.Detail != different.Detail && missing.Detail != different.Detail &&
                    !missing.Detail.Contains("secret") && !aligned.Detail.Contains(v4.Local.ToString()) &&
                    !aligned.Detail.Contains(v4.Remote.ToString()) && !aligned.Detail.Contains("900"),
                    "source attribution separate from routing prediction with redacted output");
            }
        }
        finally { L10n.SetLanguage(saved); }
        Console.WriteLine("PASS Desktop TCP source attribution, route predictions, limits and redaction (offline)");
    }
}
