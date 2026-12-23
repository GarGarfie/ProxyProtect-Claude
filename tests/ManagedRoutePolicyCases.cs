using System.Net;
using System.Net.Sockets;
using RouteProtect.Service;
using static RouteProtect.Service.ManagedRoutePolicy;
using static RouteProtect.Service.WfpNative;
using static RouteProtect.Service.WfpPolicy;

namespace RouteProtect.Tests;

internal static class ManagedRoutePolicyCases
{
    internal static void Run()
    {
        static void Check(bool ok, string problem)
        {
            if (!ok) throw new InvalidOperationException("Offline managed route policy: " + problem);
        }
        static bool Is(Rule rule, byte id) =>
            rule.Terms.Any(t => t.Field == AppId && t.Bytes is [var value] && value == id);
        static void Closed(Rule[] rules) =>
            Check(rules.Length > 0 && rules.All(r => r.IsPersistent && !r.Allow), "unexpected exception");

        // These are address literals for rule encoding only. No traffic is generated.
        var route = new Route(212, 0x12345678ABCDEFUL, "8.8.8.8", 8443, "tcp");
        DesktopIdentity[] apps = [new([1], [[4]], true), new([2], [[5]], true), new([3], [], false)];
        ManagedRoutePolicy Scope(Route endpoint, DesktopIdentity[]? list = null, byte worker = 6, byte cli = 7) =>
            new(endpoint, [worker], list ?? apps, [[8], [9]], [[cli]]);
        const long start = 10000;
        static FamilyProof Family(ManagedRoutePolicy policy, AddressFamily family) =>
            new(policy, start, family, true, true, true);
        Proof Verified(ManagedRoutePolicy policy, Route? endpoint = null) =>
            new(new(policy, start, (endpoint ?? route).WorkerPid, (endpoint ?? route).TunnelLuid,
                true, true, true, true),
                Family(policy, AddressFamily.InterNetwork), Family(policy, AddressFamily.InterNetworkV6));
        var scope = Scope(route);
        var proof = Verified(scope);
        var service = proof.Service!;
        var ipv4 = proof.IPv4!;
        var ipv6 = proof.IPv6!;
        var baseline = scope.Model(null, start);
        Closed(baseline);
        Check(baseline.Length == 36 && baseline.Count(r => r.Terms.Single().Field == PackageId) == 8,
            "missing dual-family, helper or worker denies");
        static void OnlyFamily(Rule[] rules, Guid layer)
        {
            var grants = rules.Where(r => r.Allow).ToArray();
            Check(grants.Length == 3 && grants.All(r => r.Layer == layer) &&
                grants.Count(r => Is(r, 1) || Is(r, 2)) == 2 && grants.Count(r => Is(r, 6)) == 1,
                "unverified address family permitted");
        }
        OnlyFamily(scope.Model(proof with { IPv6 = null }, start), Connect4);
        OnlyFamily(scope.Model(proof with { IPv6 = ipv4 }, start), Connect4);
        OnlyFamily(scope.Model(proof with { IPv6 = ipv6 with { VerifiedAtMs = start - 5000 } }, start), Connect4);
        OnlyFamily(scope.Model(proof with { IPv6 = ipv6 with { NoDirectFallback = false } }, start), Connect4);
        OnlyFamily(scope.Model(proof with { IPv6 = ipv6 with { Scope = Scope(route) } }, start), Connect4);
        var live = scope.Model(proof, start + 4999);
        Check(live.Where(r => !r.Allow).Select(r => r.Key).SequenceEqual(baseline.Select(r => r.Key)),
            "baseline changed on activation");
        var permits = live.Where(r => r.Allow).ToArray();
        Check(permits.Length == 5 && permits.All(r => !r.IsPersistent && !r.IsBootTime &&
            r.Terms.Length == 4 && r.Terms.Contains(new Term(Protocol, Uint8Type, 6))), "broad or extra permit");
        var node = permits.Single(r => Is(r, 6));
        Check(node.Layer == Connect4 && node.Terms.Contains(new Term(RemotePort, Uint16Type, 8443)) &&
            node.Terms.Contains(new Term(RemoteAddress, Uint32Type, 0x08080808)), "worker endpoint");
        foreach (byte app in new byte[] { 1, 2 })
        foreach (var layer in new[] { Connect4, Connect6 })
        {
            var allowed = permits.Single(r => r.Layer == layer && Is(r, app));
            Check(allowed.Terms.Contains(new Term(RemotePort, Uint16Type, 443)) &&
                allowed.Terms.Contains(new Term(LocalInterface, Uint64Type, Long: route.TunnelLuid)),
                "Desktop not pinned to HTTPS and tunnel");
        }

        var v6 = route with { NodeIp = "2606:4700:4700::1111", Transport = "udp" };
        var next = Scope(v6);
        Closed(next.Model(proof, start));
        var v6Proof = Verified(next, v6);
        Closed(next.Model(v6Proof with { IPv6 = null }, start));
        var v6Rules = next.Model(v6Proof with { IPv4 = null }, start);
        OnlyFamily(v6Rules, Connect6);
        var udp = v6Rules.Single(r => r.Allow && Is(r, 6));
        Check(udp.Layer == Connect6 && udp.Terms.Contains(new Term(Protocol, Uint8Type, 17)) &&
            udp.Terms.Contains(new Term(RemotePort, Uint16Type, 8443)) &&
            udp.Terms.Single(t => t.Field == RemoteAddress).Bytes!.SequenceEqual(IPAddress.Parse(v6.NodeIp).GetAddressBytes()),
            "IPv6 UDP worker endpoint");

        Closed(scope.Model(proof, start - 1));
        Closed(scope.Model(proof, start + 5000));
        Closed(Scope(route).Model(proof, start));
        Closed(scope.Model(proof with { Service = null }, start));
        Closed(scope.Model(new Proof(service), start));
        Closed(scope.Model(proof with { IPv4 = null }, start));
        Closed(scope.Model(proof with { IPv4 = ipv6 }, start));
        foreach (var incomplete in new[]
        {
            service with { OwnedTunnel = false }, service with { PinnedNode = false },
            service with { IdentitiesVerified = false }, service with { BaselineVerified = false },
            service with { WorkerPid = 213 }, service with { TunnelLuid = 11 },
            service with { Scope = Scope(route) }, service with { VerifiedAtMs = -1 },
            service with { VerifiedAtMs = start - 5000 }, service with { VerifiedAtMs = start + 1 }
        }) Closed(scope.Model(proof with { Service = incomplete }, start));
        foreach (var incomplete in new[]
        {
            ipv4 with { PerAppRoute = false }, ipv4 with { IsolatedDns = false },
            ipv4 with { NoDirectFallback = false }, ipv4 with { Scope = Scope(route) },
            ipv4 with { VerifiedAtMs = -1 }, ipv4 with { VerifiedAtMs = start - 5000 },
            ipv4 with { VerifiedAtMs = start + 1 }
        }) Closed(scope.Model(proof with { IPv4 = incomplete }, start));
        foreach (var invalid in new[]
        {
            route with { WorkerPid = 4 }, route with { TunnelLuid = 0 },
            route with { NodeIp = "127.0.0.1" }, route with { NodeIp = "::ffff:8.8.8.8" },
            route with { NodeIp = "10.0.0.1" }, route with { NodeIp = "::1" }, route with { NodeIp = "DIRECT" },
            route with { Port = 0 }, route with { Port = 65536 }, route with { Transport = "icmp" }
        })
        {
            var rejected = Scope(invalid);
            Closed(rejected.Model(Verified(rejected, invalid), start));
        }
        foreach (var conflict in new[]
        {
            Scope(route, worker: 1), Scope(route, cli: 2), Scope(route, worker: 7),
            Scope(route, [new([1], [[1]], true)]), Scope(route, [new([1], [], false)])
        }) Closed(conflict.Model(Verified(conflict), start));

        apps[0].Id[0] = 99;
        node.Terms.Single(t => t.Field == AppId).Bytes![0] = 99;
        Check(scope.Model(proof, start).All(r => !Is(r, 99)), "mutable proof identity");
        scope.Revoke();
        Closed(scope.Model(proof, start));
        Closed(scope.Model(Verified(scope), start));
        Console.WriteLine("PASS managed route WFP policy, dual Desktop, pinned worker, per-family and service proofs, revocation (offline)");
    }
}
