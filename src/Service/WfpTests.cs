using System.Net;
using static RouteProtect.Service.WfpNative;
using static RouteProtect.Service.WfpPolicy;

namespace RouteProtect.Service;

// Permission-free checks. Neither opening a BFE session nor editing policy is
// necessary. Integration tests on an isolated Windows VM are still required.
public static class WfpTests
{
    public static void Run()
    {
        CheckLayout();
        byte[] app = [1], sid = [2], worker = [3], helper = [4];
        var policy = new WfpPolicy(app, sid, worker, [helper]);
        var denies = policy.Baseline();
        var staging = policy.Exceptions(34567, ["203.0.113.15", "2001:db8::2"], 443, false);
        var live = policy.Exceptions(34567, ["203.0.113.15", "2001:db8::2"], 443, true);
        static void Assert(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException($"WFP policy test failed: {reason}");
        }
        Assert(denies.Length == 16 && denies.All(r => r.IsPersistent && !r.Allow), "baseline");
        Assert(denies.Select(r => r.Key).Distinct().Count() == denies.Length &&
            denies.Select(r => r.Key).SequenceEqual(policy.Baseline().Select(r => r.Key)), "stable filter keys");
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
        foreach (var subject in new[] { app, sid, worker, helper })
            Assert(denies.Any(r => r.Layer == layer && r.Terms.Length == 1 &&
                r.Terms[0].Field == (subject == sid ? PackageId : AppId) && r.Terms[0].Bytes == subject),
                "missing IPv4/IPv6 subject deny");
        var upgrade = new WfpPolicy([5], sid, worker, [helper]).Baseline();
        Assert(denies.Select(r => r.Key).Except(upgrade.Select(r => r.Key)).Count() == 4, "versioned image path");
        Assert(staging.All(r => r.Terms.All(t => t.Bytes != app && t.Bytes != sid)), "Claude allowed before probe");
        Assert(live.All(r => !r.IsPersistent && r.Terms.Contains(new Term(Protocol, Uint8Type, 6)) &&
            r.Terms.Select(t => t.Field).Distinct().Count() == r.Terms.Length), "exception lifetime or protocol");
        var claude = live.Single(r => r.Terms.Any(t => t.Bytes == app));
        Assert(claude.Allow && claude.Layer == Connect4 && claude.Weight > denies[0].Weight &&
            claude.Terms.Contains(new Term(RemoteAddress, Uint32Type, 0x7F000001)) &&
            claude.Terms.Contains(new Term(RemotePort, Uint16Type, 34567)), "Claude loopback restriction");
        var upstream = live.Where(r => r.Allow && (r.Layer == Connect4 || r.Layer == Connect6) && r != claude).ToArray();
        Assert(upstream.Length == 2 && upstream.All(r =>
            r.Terms.Contains(new Term(AppId, BlobType, Bytes: worker)) &&
            r.Terms.Contains(new Term(RemotePort, Uint16Type, 443))), "worker upstream restriction");
        Assert(upstream.Single(r => r.Layer == Connect4).Terms.Contains(new Term(RemoteAddress, Uint32Type, 0xCB00710F)),
            "IPv4 host byte order");
        Assert(upstream.Single(r => r.Layer == Connect6).Terms.Any(t =>
            t.Field == RemoteAddress && t.Type == Array16 && t.Bytes!.SequenceEqual(IPAddress.Parse("2001:db8::2").GetAddressBytes())),
            "IPv6 network byte order");
        foreach (var layer in new[] { Bind4, Bind6, Accept4, Accept6 })
            Assert(live.Any(r => r.Layer == layer && !r.Allow && r.Terms.Length == 2 &&
                r.Terms.Contains(new Term(LocalPort, Uint16Type, 34567))), "listener takeover");
        foreach (var raw in new[] { "localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "fe80::1", "224.0.0.1" })
        {
            try { policy.Exceptions(34567, [raw], 443, true); }
            catch (ArgumentException) { continue; }
            throw new InvalidOperationException("WFP policy accepted an invalid upstream.");
        }

        if (OperatingSystem.IsWindows())
        {
            // Exercise the two read-only native identity conversions.
            var identity = ApplicationId(Environment.ProcessPath!);
            Assert(identity.Length > 2 && identity.Length % 2 == 0, "native app ID");
            var package = PackageSid("Example.RouteProtect_8wekyb3d8bbwe");
            Assert(package.Length == 8 + 4 * package[1] && package[0] == 1, "native package SID");
        }
    }
}
