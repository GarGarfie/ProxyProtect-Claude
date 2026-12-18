using System.Net;
using RouteProtect.Core;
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
        var policy = new WfpPolicy(app, [sid], worker, [helper]);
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
        var upgrade = new WfpPolicy([5], [sid], worker, [helper]).Baseline();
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
        var codePolicy = new WfpPolicy(app, [sid], worker, [helper], [codeValid, codeInvalid], [codeValid]);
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

        TestThirdParty(codePolicy, Assert);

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
        Assert(legacy.UpstreamMode == "direct" && legacy.UpstreamProtocol == "tcp" &&
            legacy.InterfaceLuid == 0 && !legacy.BootGuard && legacy.ThirdPartyApps == null,
            "legacy request defaults");

        // Boot-time rules (BootBaseline) and non-MSIX empty packageSid
        var bootRules = codePolicy.BootBaseline();
        Assert(bootRules.Length == 20 &&
            bootRules.All(r => r.IsBootTime && !r.IsPersistent && !r.Allow && r.Sublayer == BootSublayerKey &&
                r.Terms.Length == 1 && r.Terms[0].Field == AppId) &&
            !bootRules.Select(r => r.Key).Intersect(codeDenies.Select(r => r.Key)).Any() &&
            bootRules.Select(r => r.Key).SequenceEqual(codePolicy.BootBaseline().Select(r => r.Key)),
            "boot-time baseline rules");
        var nonMsixPolicy = new WfpPolicy(app, [], worker, [helper], [codeValid], [codeValid]);
        var nonMsixDenies = nonMsixPolicy.Baseline();
        Assert(nonMsixDenies.Length == 16 && nonMsixDenies.All(r => r.Terms.All(t => t.Field == AppId)),
            "non-MSIX empty packageSid baseline");
        var nonMsixLive = nonMsixPolicy.Exceptions(34567, ["203.0.113.15"], 443, true, true);
        Assert(nonMsixLive.Any(r => r.Allow && r.Terms.Any(t => t.Bytes == app)) &&
            nonMsixLive.Any(r => r.Allow && r.Terms.Any(t => t.Bytes == codeValid)),
            "non-MSIX exceptions");

        // WfpEvents attribution, privacy classification, non-owned discard & 128-entry ring buffer
        TestWfpEvents(Assert);

        // IPC Reply with 8 WfpDropEvents fits cleanly under 4096 bytes
        var maxDrops = Enumerable.Range(1, WfpEvents.MaxIpcEvents)
            .Select(i => new WfpDropEvent(1765770000000L + i, "Claude Desktop", "TCP", "公网 IPv4", 443, "禁止直连外网"))
            .ToArray();
        var eventsReply = new Reply(true, "Events", TotalDrops: 144, RecentDrops: maxDrops, BootGuardActive: true, EventsSubscribed: true);
        using (var ms = new MemoryStream())
        {
            GuardProtocol.Write(ms, eventsReply, default).GetAwaiter().GetResult();
            Assert(ms.Length < 4096, "8-event Reply exceeded IPC frame limit");
            ms.Position = 0;
            var decoded = GuardProtocol.Read<Reply>(ms, default).GetAwaiter().GetResult();
            Assert(decoded.Ok && decoded.Code == "Events" && decoded.TotalDrops == 144 &&
                decoded.BootGuardActive && decoded.EventsSubscribed && decoded.RecentDrops is { Length: 8 },
                "events Reply IPC round-trip");
        }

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

            // Non-MSIX Squirrel install (AnthropicClaude\app-1.2.3\Claude.exe + Update.exe)
            string sqRoot = Path.Combine(tempPkg.FullName, "AnthropicClaude");
            string sqUpdate = Path.Combine(sqRoot, "Update.exe");
            string sqMain = Path.Combine(sqRoot, "app-1.2.3", "Claude.exe");
            string sqCowork = Path.Combine(sqRoot, "app-1.2.3", "resources", "cowork-svc.exe");
            string sqNative = Path.Combine(sqRoot, "app-1.2.3", "chrome-native-host.exe");
            foreach (var f in new[] { sqUpdate, sqMain, sqCowork, sqNative })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(f)!);
                File.WriteAllBytes(f, [1]);
            }
            var sqHelpers = WfpGuard.DiscoverPackageHelpers(sqMain);
            Assert(sqHelpers.Length == 3 &&
                sqHelpers.Contains(sqUpdate, StringComparer.OrdinalIgnoreCase) &&
                sqHelpers.Contains(sqCowork, StringComparer.OrdinalIgnoreCase) &&
                sqHelpers.Contains(sqNative, StringComparer.OrdinalIgnoreCase),
                "non-MSIX Squirrel helper discovery including Update.exe");

            // Non-MSIX standalone install
            string standaloneMain = Path.Combine(tempPkg.FullName, "StandaloneClaude", "Claude.exe");
            string standaloneHelper = Path.Combine(tempPkg.FullName, "StandaloneClaude", "helper.exe");
            foreach (var f in new[] { standaloneMain, standaloneHelper })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(f)!);
                File.WriteAllBytes(f, [1]);
            }
            var standaloneHelpers = WfpGuard.DiscoverPackageHelpers(standaloneMain);
            Assert(standaloneHelpers.Length == 1 &&
                standaloneHelpers[0].Equals(standaloneHelper, StringComparison.OrdinalIgnoreCase),
                "non-MSIX standalone helper discovery");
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

    private static void TestThirdParty(WfpPolicy policy, Action<bool, string> assert)
    {
        var selection = ThirdPartyPlan.Normalize(["windsurf", "orca", "orca"]);
        assert(selection.SequenceEqual(["orca", "windsurf"]), "optional app normalization");
        foreach (string invalid in new[] { "node", "claude", @"C:\Windows\notepad.exe", "" })
        {
            try { ThirdPartyPlan.Normalize([invalid]); throw new InvalidOperationException("accepted arbitrary IPC subject"); }
            catch (InvalidDataException) { }
        }
        ThirdPartyApp[] catalog = [
            new("orca", "Orca", [@"D:\Orca\Orca.exe", @"D:\Orca\tools\Orca.exe"], @"D:\Orca\Orca.exe"),
            new("cursor", "Cursor", [@"D:\Cursor\Cursor.exe"], @"D:\Cursor\Cursor.exe")
        ];
        var scope = ThirdPartyPlan.Create(selection, catalog);
        var harness = ThirdPartyPlan.Create(ThirdPartyPlan.Normalize(["hermes", "goose", "opencode"]), [
            new("hermes", "Hermes Agent", [@"C:\Shared\python.exe"], "", SharedRuntime: true),
            new("goose", "Goose CLI", [@"D:\User\.local\bin\goose.exe"], @"D:\User\.local\bin\goose.exe"),
            new("opencode", "OpenCode CLI", [@"D:\User\.opencode\bin\opencode.exe"], @"D:\User\.opencode\bin\opencode.exe")
        ]);
        assert(harness.Paths.Length == 2 && harness.Covered.SequenceEqual(["goose", "opencode"]) &&
            !harness.Paths.Any(p => p.EndsWith("python.exe")), "no machine-wide shared interpreter rules");
        var previous = ThirdPartyPlan.Create(["hermes"], [
            new("hermes", "Hermes Agent", [@"C:\Hermes\tools\python.exe"], @"C:\Hermes\tools\python.exe")
        ]);
        var gap = ThirdPartyPlan.Create(["hermes"], []);
        var retained = gap.RetainDuringUpdate(previous, _ => true);
        assert(retained.Covered.Length == 0 && retained.Paths.SequenceEqual(previous.Paths) &&
            gap.RetainDuringUpdate(previous, _ => false).Paths.Length == 0 &&
            ThirdPartyPlan.Create([], []).RetainDuringUpdate(previous, _ => true).Paths.Length == 0,
            "keep existing private host blocks during manifest replacement but honor user deselection");
        assert(scope.Selection.Length == 2 && scope.Covered.SequenceEqual(["orca"]) &&
            scope.Paths.SequenceEqual(catalog[0].Paths), "selected vs. discovered subjects");
        assert(ThirdPartyPlan.Create([], catalog).Paths.Length == 0 &&
            ThirdPartyPlan.Create(selection, [catalog[0] with { Truncated = true }]).Covered.Length == 0,
            "deselected or incomplete discovery reported as covered");

        ThirdPartyIdentity[] ids = [new("Orca", [200]), new("Orca", [201])];
        var blocks = ThirdPartyBaseline(ids, false);
        var boot = ThirdPartyBaseline(ids, true);
        assert(blocks.Length == 8 && blocks.All(r => !r.Allow && r.IsPersistent && !r.IsBootTime &&
            r.SubjectLabel == "Orca" && r.Sublayer == ThirdPartySublayerKey), "optional persistent policy");
        assert(boot.Length == 16 && boot.Select(r => r.Key).Distinct().Count() == 16 &&
            boot.Count(r => r.IsBootTime && !r.IsPersistent) == 8 &&
            !boot.Select(r => r.Key).Intersect(policy.Baseline().Select(r => r.Key)).Any(),
            "optional boot denies or sublayer isolation");
        foreach (var id in ids)
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
            assert(blocks.Any(r => r.Layer == layer && r.Terms.Length == 1 &&
                r.Terms[0] == new Term(AppId, BlobType, Bytes: id.Id)), "optional v4/v6 block missing");
        assert(ThirdPartyBaseline([], true).Length == 0 &&
            blocks.Select(r => r.Key).Except(ThirdPartyBaseline([ids[0]], false).Select(r => r.Key)).Count() == 4,
            "optional application deselection");
        var staged = policy.Exceptions(34567, ["127.0.0.1"], 10808, false, true, "loopback", thirdParty: ids);
        assert(staged.All(r => r.Sublayer != ThirdPartySublayerKey), "optional application released before probe");
        var enabled = policy.Exceptions(34567, ["203.0.113.1"], 443, true, false, thirdParty: ids);
        var permits = enabled.Where(r => r.Sublayer == ThirdPartySublayerKey).ToArray();
        assert(permits.Length == 2 && ids.All(id => permits.Any(r => r.Layer == Connect4 && r.Allow &&
            !r.IsPersistent && !r.IsBootTime && r.Weight > blocks[0].Weight && r.Terms.Length == 4 &&
            r.Terms.Contains(new Term(AppId, BlobType, Bytes: id.Id)) &&
            r.Terms.Contains(new Term(Protocol, Uint8Type, 6)) &&
            r.Terms.Contains(new Term(RemoteAddress, Uint32Type, 0x7F000001)) &&
            r.Terms.Contains(new Term(RemotePort, Uint16Type, 34567)))), "independent optional loopback-only lease");
    }

    private static unsafe void TestWfpEvents(Action<bool, string> assert)
    {
        using var events = new WfpEvents();
        events.RegisterFilter(1001UL, "Claude Desktop", "禁止直连外网");
        events.RegisterFilter(1002UL, "Claude Code", "禁止直连外网");

        var drop = new NetEventClassifyDrop2 { FilterId = 9999UL };
        var ev = new NetEvent5
        {
            Header = new NetEventHeader3
            {
                Flags = NetEventFlagIpProtocolSet | NetEventFlagRemoteAddrSet | NetEventFlagRemotePortSet | NetEventFlagIpVersionSet,
                IpVersion = IpVersionV4,
                IpProtocol = 6,
                RemoteAddrV4 = 0x01010101u, // 1.1.1.1 host byte order
                RemotePort = 443
            },
            Type = NetEventTypeClassifyDrop,
            Payload = (nint)(&drop)
        };

        // Unowned filter ID discarded
        events.HandleEvent(&ev);
        assert(events.TotalDrops == 0, "unowned WFP filter drop was recorded");

        // Non-drop type discarded
        drop.FilterId = 1001UL;
        ev.Type = 6; // CLASSIFY_ALLOW
        events.HandleEvent(&ev);
        assert(events.TotalDrops == 0, "non-drop WFP event was recorded");

        // Public IPv4 TCP drop
        ev.Type = NetEventTypeClassifyDrop;
        events.HandleEvent(&ev);
        var s1 = events.Snapshot(8);
        assert(s1.Total == 1 && s1.Recent.Length == 1 &&
            s1.Recent[0] is { Subject: "Claude Desktop", Protocol: "TCP", RemoteKind: "公网 IPv4", RemotePort: 443, Reason: "禁止直连外网" } &&
            !s1.Recent[0].ToString().Contains("1.1.1.1"),
            "public IPv4 TCP drop attribution or privacy");

        // Public IPv6 UDP drop
        drop.FilterId = 1002UL;
        ev.Header.IpVersion = IpVersionV6;
        ev.Header.IpProtocol = 17;
        var v6Bytes = IPAddress.Parse("2606:4700:4700::1111").GetAddressBytes();
        for (int i = 0; i < 16; ++i) ev.Header.RemoteAddrV6[i] = v6Bytes[i];
        events.HandleEvent(&ev);
        var s2 = events.Snapshot(8);
        assert(s2.Total == 2 && s2.Recent[0] is { Subject: "Claude Code", Protocol: "UDP", RemoteKind: "公网 IPv6", RemotePort: 443 },
            "public IPv6 UDP drop attribution");

        // Loopback & LAN classification
        ev.Header.IpVersion = IpVersionV4;
        ev.Header.IpProtocol = 6;
        ev.Header.RemoteAddrV4 = 0x7F000001u; // 127.0.0.1
        events.HandleEvent(&ev);
        assert(events.Snapshot(1).Recent[0].RemoteKind == "本机回环", "loopback remote classification");

        ev.Header.RemoteAddrV4 = 0xC0A8010Au; // 192.168.1.10
        events.HandleEvent(&ev);
        assert(events.Snapshot(1).Recent[0].RemoteKind == "局域网", "LAN remote classification");

        // Ring buffer cap (128 internal, 8 IPC)
        for (int i = 0; i < 140; ++i)
        {
            ev.Header.RemotePort = (ushort)(1000 + i);
            events.HandleEvent(&ev);
        }
        var ipcSnap = events.Snapshot(16);
        var fullSnap = events.SnapshotInternal(200);
        assert(ipcSnap.Total == 144 && ipcSnap.Recent.Length == WfpEvents.MaxIpcEvents &&
            ipcSnap.Recent[0].RemotePort == 1139 && fullSnap.Recent.Length == WfpEvents.Capacity &&
            fullSnap.Recent[^1].RemotePort == 1012,
            "WfpEvents ring buffer overflow and IPC cap");

        // v1.1.6: Scoped BFE net-event template invariants (no global FwpmEngineSetOption0, no wildcard EnumTemplate=0)
        assert(typeof(WfpNative).GetMethod("FwpmEngineSetOption0",
            System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public) is null,
            "FwpmEngineSetOption0 must never be imported or called");
        events.SyncSubscription(null);
        assert(!events.Subscribed && events.SubscribedAppIdCount == 0, "null AppId list must never subscribe wildcard");
        events.SyncSubscription([[], []]);
        assert(!events.Subscribed && events.SubscribedAppIdCount == 0, "empty AppId blobs must never subscribe wildcard");
        var norm = WfpEvents.NormalizeAppIds([[9, 1], [], [2, 3], [9, 1], [1, 0]]);
        assert(norm.Count == 3 &&
            norm[0].SequenceEqual(new byte[] { 1, 0 }) &&
            norm[1].SequenceEqual(new byte[] { 2, 3 }) &&
            norm[2].SequenceEqual(new byte[] { 9, 1 }),
            "WfpEvents.NormalizeAppIds deduplication or canonical sort failed");
        var capped = WfpEvents.NormalizeAppIds(Enumerable.Range(1, 40).Select(i => new byte[] { (byte)i }).ToArray());
        assert(capped.Count == WfpEvents.MaxSubscriptionAppIds, "WfpEvents.NormalizeAppIds cap at 32 failed");
    }
}
