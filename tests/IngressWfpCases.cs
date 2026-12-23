using RouteProtect.Core;
using RouteProtect.Service;
using static RouteProtect.Service.WfpNative;
using static RouteProtect.Service.WfpPolicy;

namespace RouteProtect.Tests;

internal static class IngressWfpCases
{
    internal static void Run()
    {
        static void Check(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }
        static void Reject(Action build)
        {
            try { build(); }
            catch (ArgumentException) { return; }
            throw new InvalidOperationException("An invalid Desktop ingress was authorized");
        }
        const int http = 41000, ingress = 23000, clientPid = 7123;
        var prepare = new Request("Prepare", http, "1.1.1.1", 443, DesktopIngressPort: ingress);
        var legacy = prepare with { DesktopIngressPort = 0 };
        Check(GuardProtocol.IngressPort(30000) == 12000 && GuardProtocol.IngressPort(46000) == 28000 &&
            GuardProtocol.IngressPort(29999) == 0 && GuardProtocol.IngressPort(46001) == 0,
            "Ingress range must be disjoint from HTTP");
        Check(GuardService.AllowsDesktopIngress(legacy, false, false, true, 0) &&
            GuardService.AllowsDesktopIngress(prepare, true, true, false, 1) &&
            GuardService.AllowsDesktopIngress(prepare, true, true, false, 2) &&
            !GuardService.AllowsDesktopIngress(prepare, false, true, false, 1) &&
            !GuardService.AllowsDesktopIngress(prepare, true, false, false, 1) &&
            !GuardService.AllowsDesktopIngress(prepare, true, true, true, 1) &&
            !GuardService.AllowsDesktopIngress(prepare, true, true, false, 0),
            "Only approved signed Desktop identities may request the optional ingress");
        foreach (var invalid in new[] {
            prepare with { UpstreamMode = "loopback" }, prepare with { UpstreamMode = "interface" },
            prepare with { InterfaceLuid = 1 }, prepare with { DesktopIngressPort = ingress + 1 },
            prepare with { LocalPort = 29999 }, prepare with { DesktopIngressPort = -1 }
        })
            Check(!GuardService.AllowsDesktopIngress(invalid, true, true, false, 1), "Invalid ingress request");

        foreach (string op in new[] { "Enable", "Renew" })
        {
            var next = new Request(op, DesktopIngressPort: ingress);
            var old = new Request(op);
            static int Owner(int port) => port == ingress ? clientPid : 0;
            Check(GuardService.IngressMatches(prepare, next, clientPid, Owner, id => id == clientPid) &&
                !GuardService.IngressMatches(prepare, next, clientPid, _ => 0, _ => true) &&
                !GuardService.IngressMatches(prepare, next, clientPid + 1, Owner, _ => true) &&
                !GuardService.IngressMatches(prepare, next, clientPid, Owner, _ => false) &&
                !GuardService.IngressMatches(prepare, old, clientPid, Owner, _ => true) &&
                !GuardService.IngressMatches(legacy, next, clientPid, Owner, _ => true) &&
                GuardService.IngressMatches(legacy, old, clientPid, _ => throw new InvalidOperationException(), _ => false),
                "Relay identity or mode changed during " + op);
        }

        byte[] desktop = [1], store = [2], worker = [3], relay = [4], helper = [5], oldApp = [6], code = [7], other = [8];
        var policy = new WfpPolicy(desktop, [[11], [12]], worker, [helper], [code], [code],
            [new DesktopIdentity(store, [], true), new DesktopIdentity(oldApp, [], false)]);
        ThirdPartyIdentity[] thirdParty = [new("other", other)];
        Rule[] Lease(bool enabled, int port = ingress) =>
            policy.Exceptions(http, [prepare.Host], 443, enabled, thirdParty: thirdParty,
                desktopIngressPort: port, ingressId: port == 0 ? null : relay);
        static bool Is(Rule r, byte[] id) =>
            r.Terms.Any(t => t.Field == AppId && t.Bytes is not null && t.Bytes.AsSpan().SequenceEqual(id));
        static bool Has(Rule r, Guid field, uint value) =>
            r.Terms.Any(t => t.Field == field && t.Number == value && t.Match == 0);
        static bool Loopback(Rule r, uint target) => r.Layer == Connect4 && Has(r, RemotePort, target) &&
            Has(r, Protocol, 6) && Has(r, RemoteAddress, 0x7F000001);
        var staged = Lease(false);
        var active = Lease(true);
        foreach (var rules in new[] { staged, active })
        {
            Check(rules.All(r => !r.IsPersistent && !r.IsBootTime), "Ingress rules must expire with their lease");
            foreach (var layer in new[] { Bind4, Bind6, Accept4, Accept6 })
                Check(rules.Any(r => r.Layer == layer && !r.Allow && Has(r, LocalPort, ingress) &&
                    Has(r, Protocol, 6) && r.Terms.Length == 2), "Missing TCP listener reservation");
            var listeners = rules.Where(r => r.Allow && Has(r, LocalPort, ingress)).ToArray();
            Check(listeners.Length == 2 && listeners.All(r => Is(r, relay) && Has(r, Protocol, 6) &&
                Has(r, LocalAddress, 0x7F000001)) && listeners.Any(r => r.Layer == Bind4) &&
                listeners.Any(r => r.Layer == Accept4 && Has(r, RemoteAddress, 0x7F000001)),
                "Only the installed UI may bind and accept on loopback");
            Check(rules.Any(r => !r.Allow && Loopback(r, ingress) && r.Terms.Length == 3) &&
                rules.Count(r => r.Allow && Is(r, relay)) == 2 &&
                rules.Any(r => r.Allow && Is(r, worker) && r.Layer == Connect4 && Has(r, RemotePort, 443) &&
                    Has(r, RemoteAddress, 0x01010101) && Has(r, Protocol, 6)),
                "Relay must not add egress or allow other local clients");
        }
        Check(!staged.Any(r => r.Allow && (Loopback(r, ingress) || Loopback(r, http))),
            "Staging must not grant clients access");
        var standard = Lease(true, 0);
        Check(!standard.Any(r => Is(r, relay) || Has(r, LocalPort, ingress) || Has(r, RemotePort, ingress)),
            "Legacy mode must not reserve or authorize an ingress");
        foreach (var id in new[] { desktop, store, code, other })
        {
            var target = id == desktop || id == store ? (uint)ingress : http;
            Check(Loopback(active.Single(r => r.Allow && Is(r, id)), target) &&
                Loopback(standard.Single(r => r.Allow && Is(r, id)), http),
                "Desktop and CLI/third-party endpoints must remain separate");
        }
        Check(!active.Any(r => r.Allow && (Is(r, helper) || Is(r, oldApp) || r.Terms.Any(t => t.Field == PackageId))) &&
            active.Count(r => r.Allow && Loopback(r, ingress)) == 2, "Unexpected Desktop permission");
        foreach (var bad in new byte[][] { [], desktop, store, worker, helper, oldApp, code, other })
            Reject(() => policy.Exceptions(http, [prepare.Host], 443, true, thirdParty: thirdParty,
                desktopIngressPort: ingress, ingressId: bad));
        Reject(() => Lease(true, ingress + 1));
        Reject(() => policy.Exceptions(http, [prepare.Host], 443, true, desktopIngressPort: ingress));
        Reject(() => policy.Exceptions(http, ["10.0.0.2"], 443, true, desktopIngressPort: ingress, ingressId: relay));
        Reject(() => policy.Exceptions(http, [prepare.Host, "1.0.0.1"], 443, true,
            desktopIngressPort: ingress, ingressId: relay));
        Reject(() => policy.Exceptions(http, [prepare.Host], 443, true, upstreamMode: "loopback",
            desktopIngressPort: ingress, ingressId: relay));
    }
}
