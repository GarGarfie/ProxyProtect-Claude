using System.Net;
using System.Net.Sockets;
using RouteProtect.Core;
using static RouteProtect.Service.WfpNative;
using static RouteProtect.Service.WfpPolicy;

namespace RouteProtect.Service;

// Offline model only. No IPC, BFE installation or switch from the shipping policy.
// Construct a fresh scope for every change of route, worker, interface or app identity.
internal sealed class ManagedRoutePolicy
{
    internal sealed record Route(int WorkerPid, ulong TunnelLuid, string NodeIp, int Port, string Transport);
    // Fixtures for offline policy tests only. A UI preflight or a successful
    // on-link exchange cannot supply the service's identity and rule evidence.
    internal sealed record ServiceProof(ManagedRoutePolicy Scope, long VerifiedAtMs, int WorkerPid,
        ulong TunnelLuid, bool IdentitiesVerified, bool BaselineVerified, bool PinnedNode, bool OwnedTunnel);
    internal sealed record FamilyProof(ManagedRoutePolicy Scope, long VerifiedAtMs, AddressFamily Family,
        bool PerAppRoute, bool IsolatedDns, bool NoDirectFallback);
    internal sealed record Proof(ServiceProof? Service, FamilyProof? IPv4 = null, FamilyProof? IPv6 = null);

    private readonly Route route;
    private readonly byte[] worker;
    private readonly DesktopIdentity[] desktops;
    private readonly byte[][] sids, cli;
    private readonly bool distinct;
    private bool revoked;

    internal ManagedRoutePolicy(Route route, byte[] worker, DesktopIdentity[] desktops, byte[][] packageSids, byte[][] cli)
    {
        // The proof is bound to this immutable identity snapshot, not an adapter name.
        static byte[][] Copy(byte[][] ids) => ids.Select(id => id.ToArray()).ToArray();
        this.route = route;
        this.worker = [.. worker];
        this.desktops = desktops.Select(d => new DesktopIdentity([.. d.Id], Copy(d.Helpers), d.Allow)).ToArray();
        this.sids = Copy(packageSids);
        this.cli = Copy(cli);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        distinct = desktops.Select(d => d.Id).Concat(desktops.SelectMany(d => d.Helpers))
            .Concat(cli).Append(worker).All(id => id.Length != 0 && ids.Add(Convert.ToHexString(id)));
    }

    internal void Revoke() => revoked = true;

    internal Rule[] Model(Proof? proof, long nowMs)
    {
        var policy = new WfpPolicy([], sids, worker, [], cli, [], desktops);
        var denies = policy.Baseline();
        bool Fresh(long at) => at >= 0 && nowMs >= at && nowMs - at < 5000;
        bool Verified(FamilyProof? evidence, AddressFamily family) =>
            evidence is { PerAppRoute: true, IsolatedDns: true, NoDirectFallback: true } &&
            evidence.Scope == this && evidence.Family == family && Fresh(evidence.VerifiedAtMs);
        if (revoked || !distinct || !desktops.Any(d => d.Allow) ||
            proof?.Service is not { IdentitiesVerified: true, BaselineVerified: true, PinnedNode: true,
                OwnedTunnel: true } service ||
            service.Scope != this || !Fresh(service.VerifiedAtMs) ||
            service.WorkerPid != route.WorkerPid || service.TunnelLuid != route.TunnelLuid ||
            route.WorkerPid <= 4 || route.TunnelLuid == 0 || route.Port is < 1 or > 65535 ||
            route.Transport is not ("tcp" or "udp") ||
            !IPAddress.TryParse(route.NodeIp, out var ip) || !GuardProtocol.PublicIp(ip) ||
            !ip.ToString().Equals(route.NodeIp, StringComparison.OrdinalIgnoreCase))
            return Snapshot(denies);

        bool v4 = Verified(proof.IPv4, AddressFamily.InterNetwork);
        bool v6 = Verified(proof.IPv6, AddressFamily.InterNetworkV6);
        // Even the worker cannot use an unverified family. An IPv4 tunnel
        // sample alone never authorizes an IPv6 worker or Desktop connection.
        if (!(ip.AddressFamily == AddressFamily.InterNetwork ? v4 : v6)) return Snapshot(denies);

        // Reuse the exact pinned endpoint encoder. Its legacy listener argument only
        // generates bind/accept rules, none of which may enter this model.
        var upstream = policy.Exceptions(30000, [ip.ToString()], route.Port, allowClaude: false,
            allowClaudeCode: false, upstreamMode: "direct", upstreamProtocol: route.Transport)
            .Single(rule => rule.Allow && (rule.Layer == Connect4 || rule.Layer == Connect6));

        // LocalInterface constrains the local address's interface. It cannot assign
        // a route or establish the actual outgoing hop. Both require independent proof.
        var rules = new List<Rule>(denies) { upstream };
        foreach (var desktop in desktops.Where(d => d.Allow))
        {
            void Allow(Guid layer) => rules.Add(new Rule(Guid.NewGuid(), layer, false, true, [
                new(AppId, BlobType, Bytes: desktop.Id),
                new(Protocol, Uint8Type, 6),
                new(RemotePort, Uint16Type, 443),
                new(LocalInterface, Uint64Type, Long: route.TunnelLuid)
            ]));
            if (v4) Allow(Connect4);
            if (v6) Allow(Connect6);
        }
        return Snapshot(rules);
    }

    // Rules expose byte arrays. Never let an observer change a subsequent decision.
    private static Rule[] Snapshot(IEnumerable<Rule> rules) => rules.Select(rule => rule with
    {
        Terms = rule.Terms.Select(t => t with { Bytes = t.Bytes?.ToArray() }).ToArray()
    }).ToArray();
}
