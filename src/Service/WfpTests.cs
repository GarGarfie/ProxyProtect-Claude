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

        byte[] codeValid = [6], codeInvalid = [7];
        var codePolicy = new WfpPolicy(app, sid, worker, [helper], [codeValid, codeInvalid], [codeValid]);
        var codeDenies = codePolicy.Baseline();
        Assert(codeDenies.Length == 24 && codeDenies.All(r => r.IsPersistent && !r.Allow), "claude code baseline");
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
        foreach (var subject in new[] { codeValid, codeInvalid })
            Assert(codeDenies.Any(r => r.Layer == layer && r.Terms.Length == 1 &&
                r.Terms[0].Field == AppId && r.Terms[0].Bytes == subject), "missing claude code deny");
        var codeStaging = codePolicy.Exceptions(34567, ["203.0.113.15"], 443, allowClaude: false, allowClaudeCode: true);
        Assert(codeStaging.All(r => r.Terms.All(t => t.Bytes != app && t.Bytes != codeValid && t.Bytes != codeInvalid)),
            "claude code allowed before probe");
        var codeLive = codePolicy.Exceptions(34567, ["203.0.113.15"], 443, allowClaude: true, allowClaudeCode: true);
        var codePermit = codeLive.Single(r => r.Terms.Any(t => t.Bytes == codeValid));
        Assert(codePermit.Allow && codePermit.Layer == Connect4 && codePermit.Weight > codeDenies[0].Weight &&
            codePermit.Terms.Contains(new Term(Protocol, Uint8Type, 6)) &&
            codePermit.Terms.Contains(new Term(RemoteAddress, Uint32Type, 0x7F000001)) &&
            codePermit.Terms.Contains(new Term(RemotePort, Uint16Type, 34567)), "claude code loopback permit");
        Assert(codeLive.All(r => r.Terms.All(t => t.Bytes != codeInvalid)), "invalid claude code received permit");
        var codeDisabled = codePolicy.Exceptions(34567, ["203.0.113.15"], 443, allowClaude: true, allowClaudeCode: false);
        Assert(codeDisabled.Any(r => r.Terms.Any(t => t.Bytes == app)) &&
            codeDisabled.All(r => r.Terms.All(t => t.Bytes != codeValid && t.Bytes != codeInvalid)),
            "claude code permitted when allowClaudeCode is false");

        // Direct UDP mode (e.g. Hysteria2 / TUIC)
        var udpLive = codePolicy.Exceptions(34567, ["203.0.113.15", "2001:db8::2"], 443, true, true, "direct", "udp");
        var udpUpstreams = udpLive.Where(r => r.Allow && (r.Layer == Connect4 || r.Layer == Connect6) &&
            r.Terms.Any(t => t.Bytes == worker)).ToArray();
        Assert(udpUpstreams.Length == 2 && udpUpstreams.All(r =>
            r.Terms.Contains(new Term(Protocol, Uint8Type, 17)) &&
            r.Terms.Contains(new Term(RemotePort, Uint16Type, 443))), "direct UDP upstream rules");
        try { codePolicy.Exceptions(34567, ["203.0.113.15"], 443, true, true, "direct", "icmp"); throw new InvalidOperationException("bad proto"); }
        catch (ArgumentException) { }

        // Loopback local proxy mode (Tier 2)
        var loopLive = codePolicy.Exceptions(34567, ["127.0.0.1"], 10808, true, true, "loopback", "tcp");
        var loopUpstreams = loopLive.Where(r => r.Allow && (r.Layer == Connect4 || r.Layer == Connect6) &&
            r.Terms.Any(t => t.Bytes == worker)).ToArray();
        Assert(loopUpstreams.Length == 1 && loopUpstreams[0].Layer == Connect4 &&
            loopUpstreams[0].Terms.Contains(new Term(Protocol, Uint8Type, 6)) &&
            loopUpstreams[0].Terms.Contains(new Term(RemoteAddress, Uint32Type, 0x7F000001)) &&
            loopUpstreams[0].Terms.Contains(new Term(RemotePort, Uint16Type, 10808)), "loopback worker permit");
        Assert(loopLive.Any(r => r.Allow && r.Terms.Any(t => t.Bytes == app)) &&
            loopLive.Any(r => r.Allow && r.Terms.Any(t => t.Bytes == codeValid)), "loopback claude permits");
        foreach (var bad in new (int Port, string Proto)[] { (34567, "tcp"), (0, "tcp"), (10808, "udp") })
        {
            try { codePolicy.Exceptions(34567, ["127.0.0.1"], bad.Port, true, true, "loopback", bad.Proto); throw new InvalidOperationException("bad loopback"); }
            catch (ArgumentException) { }
        }

        // Virtual VPN interface LUID mode (Tier 3)
        const ulong sampleLuid = 0x0006008003000001UL;
        var ifaceLive = codePolicy.Exceptions(34567, [], 0, true, true, "interface", "tcp", sampleLuid);
        var ifaceUpstreams = ifaceLive.Where(r => r.Allow && (r.Layer == Connect4 || r.Layer == Connect6) &&
            r.Terms.Any(t => t.Bytes == worker)).ToArray();
        Assert(ifaceUpstreams.Length == 2 &&
            ifaceUpstreams.Any(r => r.Layer == Connect4) && ifaceUpstreams.Any(r => r.Layer == Connect6) &&
            ifaceUpstreams.All(r =>
                r.Terms.Contains(new Term(Protocol, Uint8Type, 6)) &&
                r.Terms.Contains(new Term(LocalInterface, Uint64Type, Long: sampleLuid)) &&
                r.Terms.All(t => t.Field != RemoteAddress)), "interface LUID worker permits");
        foreach (var bad in new (ulong Luid, string Proto)[] { (0UL, "tcp"), (sampleLuid, "udp") })
        {
            try { codePolicy.Exceptions(34567, [], 0, true, true, "interface", bad.Proto, bad.Luid); throw new InvalidOperationException("bad interface"); }
            catch (ArgumentException) { }
        }
        try { codePolicy.Exceptions(34567, ["203.0.113.15"], 443, true, true, "bogus"); throw new InvalidOperationException("bad mode"); }
        catch (ArgumentException) { }

        if (OperatingSystem.IsWindows())
        {
            Assert(!IsVirtualInterfaceUp(0), "zero LUID accepted");
            var loopRow = new IfRow2 { InterfaceIndex = 1 };
            if (GetIfEntry2(ref loopRow) == 0 && loopRow.InterfaceLuid != 0)
            {
                Assert(loopRow.Type == 24 && loopRow.AccessType == 1, "MIB_IF_ROW2 loopback offsets");
                Assert(!IsVirtualInterfaceUp(loopRow.InterfaceLuid), "loopback LUID accepted as virtual VPN interface");
            }
        }

        // Backward-compatible Request JSON deserialization defaults
        var legacy = System.Text.Json.JsonSerializer.Deserialize<RouteProtect.Core.Request>(
            """{"Op":"Prepare","LocalPort":34567,"Host":"203.0.113.15","UpstreamPort":443}""")!;
        Assert(legacy.UpstreamMode == "direct" && legacy.UpstreamProtocol == "tcp" && legacy.InterfaceLuid == 0,
            "legacy request defaults");

        var tempPkg = Directory.CreateTempSubdirectory("routeprotect-pkg-");
        try
        {
            string pkgRoot = Path.Combine(tempPkg.FullName, "Claude_5.0.0.0_x64__pzs8sxrjxfjjc");
            string mainExe = Path.Combine(pkgRoot, "app", "Claude.exe");
            string appSibling = Path.Combine(pkgRoot, "app", "sibling-helper.exe");
            string rootHelper = Path.Combine(pkgRoot, "root-helper.exe");
            string resHelper = Path.Combine(pkgRoot, "app", "resources", "cowork-svc.exe");
            string nestedHelper = Path.Combine(pkgRoot, "app", "resources", "mcp", "server.exe");
            foreach (var f in new[] { mainExe, appSibling, rootHelper, resHelper, nestedHelper, Path.Combine(pkgRoot, "AppxManifest.xml") })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(f)!);
                File.WriteAllBytes(f, [1]);
            }
            var foundHelpers = WfpGuard.DiscoverPackageHelpers(mainExe);
            Assert(foundHelpers.Length == 4 &&
                foundHelpers.All(p => !p.Equals(mainExe, StringComparison.OrdinalIgnoreCase)) &&
                foundHelpers.Contains(appSibling, StringComparer.OrdinalIgnoreCase) &&
                foundHelpers.Contains(rootHelper, StringComparer.OrdinalIgnoreCase) &&
                foundHelpers.Contains(resHelper, StringComparer.OrdinalIgnoreCase) &&
                foundHelpers.Contains(nestedHelper, StringComparer.OrdinalIgnoreCase),
                "full MSIX package helper discovery");
        }
        finally { tempPkg.Delete(recursive: true); }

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
