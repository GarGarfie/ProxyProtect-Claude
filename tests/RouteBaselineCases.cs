using RouteProtect.Service;
using static RouteProtect.Service.WfpNative;
using static RouteProtect.Service.WfpPolicy;

namespace RouteProtect.Tests;

internal static class RouteBaselineCases
{
    internal static void Run()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException($"Route baseline: {reason}");
        }

        byte[] direct = [1], store = [2], older = [3], worker = [4];
        byte[][] mains = [direct, store, older];
        var policy = new WfpPolicy(direct, [[5], [6]], worker, [], [], [],
            [new(store, [], true), new(older, [], false)]);
        var rules = new WfpGuard.ActiveRules(policy.Baseline(), policy.BootBaseline(),
            ThirdPartyBaseline([new("Orca", [7])], true), policy.Exceptions(34567, ["203.0.113.15"], 443, true));
        Check(rules.CoversDesktops(mains), "both channels and the blocked older path");
        Check(!rules.CoversDesktops([]) && !rules.CoversDesktops([[]]) &&
            !rules.CoversDesktops([[5]]) && !rules.CoversDesktops([[8]]), "absent path or package-only evidence");
        foreach (var id in mains)
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
        {
            var deny = rules.Baseline.Single(r => r.Layer == layer && r.Terms[0].Bytes == id);
            var partial = rules with { Baseline = rules.Baseline.Where(r => r != deny).ToArray() };
            Check(!partial.CoversDesktops(mains), "missing path deny");
            foreach (var bad in new[] { deny with { Allow = true }, deny with { IsPersistent = false },
                deny with { Terms = [deny.Terms[0] with { Match = NotEqual }] },
                deny with { Terms = [deny.Terms[0], new(Protocol, Uint8Type, 6)] } })
                Check(!(partial with { Baseline = [.. partial.Baseline, bad] }).CoversDesktops(mains),
                    "weakened path deny");
        }
        Check(rules.Matches(_ => true, _ => true, _ => true), "complete policy");
        foreach (var key in new[] { SublayerKey, BootSublayerKey, ThirdPartySublayerKey })
            Check(!rules.Matches(k => k != key, _ => true, _ => true), "missing sublayer");
        foreach (var missing in rules.Baseline.Concat(rules.Boot!).Concat(rules.ThirdParty))
            Check(!rules.Matches(_ => true, r => r != missing, _ => true), "missing permanent filter");
        foreach (var missing in rules.Exceptions)
            Check(!rules.Matches(_ => true, _ => true, r => r != missing), "missing lease filter");
        var blocked = rules with { Boot = null, ThirdParty = [], Exceptions = [] };
        Check(blocked.Matches(k => k == SublayerKey, _ => true, _ => false), "blocked without a lease");
        Check(rules != (rules with { Exceptions = [.. rules.Exceptions] }) &&
            rules != (rules with { Baseline = [.. rules.Baseline] }), "superseded snapshot");
        Console.WriteLine("PASS route baseline scope, dual-stack denies, active rule readback model and stale snapshot");
    }
}
