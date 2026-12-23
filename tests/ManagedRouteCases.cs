using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class ManagedRouteCases
{
    private static readonly string Direct = Path.Combine(GuardProtocol.WindowsAppsRoot,
        "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc", "app", "Claude.exe");
    private static readonly string Store = Path.Combine(GuardProtocol.WindowsAppsRoot,
        "AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t", "app", "Claude.exe");
    private static readonly IPAddress Address = IPAddress.Parse("1.1.1.1");

    private static ProxySnapshot Node(string mode = "direct", string revision = "one") => new()
    {
        Mode = "Rule", Node = "private-label", Port = 10808, ApiPort = 9090, Revision = revision,
        UpstreamMode = mode, UpstreamOwnerPid = 901,
        Outbound = new JsonObject
        {
            ["type"] = "shadowsocks", ["server"] = Address.ToString(), ["server_port"] = 50443,
            ["method"] = "aes-128-gcm", ["network"] = "tcp", ["password"] = "synthetic-local-secret"
        }
    };

    private static void Assert(bool ok, string context)
    {
        if (!ok) throw new InvalidOperationException($"Managed route: {context}");
    }

    internal static async Task Run()
    {
        await LiveRouteCases.RunAsync();
        var snapshot = Node();
        string original = snapshot.Outbound.ToJsonString();
        var plan = ManagedRoutePlan.Create(snapshot, Address, [Direct, Store]);
        var tun = plan["inbounds"]!.AsArray().Single()!.AsObject();
        var routes = plan["route"]!["rules"]!.AsArray();
        Assert(tun.Text("type") == "tun" && tun["auto_route"]!.GetValue<bool>() == false &&
            tun["strict_route"]!.GetValue<bool>() == false && tun.Text("dns_mode") == "disabled" &&
            !tun.ContainsKey("listen") && !plan.ContainsKey("dns"), "unexpected host integration");
        Assert(plan["outbounds"]!.AsArray().Count == 1 && routes.Count == 2 &&
            routes[0]!["process_path"]!.AsArray().Count == 2 && routes[1]!["action"]!.ToString() == "reject" &&
            snapshot.Outbound.ToJsonString() == original, "unexpected broad or mutable plan");

        void Reject(ProxySnapshot s, string path)
        {
            try { ManagedRoutePlan.Create(s, Address, [path]); }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("Untrusted route accepted");
        }
        Reject(Node("loopback"), Direct);
        Reject(Node("interface"), Direct);
        Reject(Node(), @"C:\Other\Claude.exe");
        Reject(Node(), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AnthropicClaude", "app-1.2.3", "unexpected", "Claude.exe"));
        var udp = Node();
        udp.Outbound["network"] = "udp";
        Reject(udp, Direct);
        try
        {
            ManagedRoutePlan.Create(Node(), Address, [Direct, Direct.Replace("19.39161", "19.39162")]);
            throw new InvalidOperationException("Two versions of one Desktop family accepted");
        }
        catch (InvalidDataException) { }
        foreach (string k in new[] { "detour", "bind_interface", "server_ports", "domain_resolver", "routing_mark",
            "inet4_bind_address", "inet6_bind_address", "fallback_network_type", "connect_timeout" })
        {
            var node = Node();
            node.Outbound[k] = "unexpected";
            Reject(node, Store);
        }
        foreach (var address in new[] { "127.0.0.1", "8.8.8.8", "::1", "bad name" })
        {
            var bad = Node();
            bad.Outbound["server"] = address;
            Reject(bad, Direct);
        }
        var domain = Node();
        domain.Outbound["server"] = "fixture.invalid";
        int queries = 0;
        Task<ManagedRouteReport> DomainProbe(Func<string, IPAddress?> cache) =>
            ManagedRouteCheck.Inspect(new(), () => [Store], (_, _) => Task.FromResult(domain),
                (candidate, _) => Task.FromResult(candidate["outbounds"]![0]!["server"]!.ToString() == Address.ToString()),
                default, cache);
        var fromCache = await DomainProbe(_ => Address);
        Assert(fromCache is { SyntaxAccepted: true, PlanValidated: false, AddressSource: "cache", NodeCheck: "syntax_only" }
            && !fromCache.CanActivate && fromCache.MissingEvidence.Contains("node_plan") &&
            !(await DomainProbe(_ => null)).SyntaxAccepted && !(await DomainProbe(_ => IPAddress.Loopback)).SyntaxAccepted &&
            !(await DomainProbe(_ => ++queries == 1 ? Address : IPAddress.Parse("8.8.8.8"))).SyntaxAccepted, "DNS cache scope");
        var syntax = await ManagedRouteCheck.Inspect(new(), () => [Store], (_, _) => Task.FromResult(domain),
            (candidate, _) => Task.FromResult(candidate["outbounds"]![0]!["server"]!.ToString() == "192.0.2.1"),
            default, _ => null);
        Assert(syntax.SyntaxAccepted && !syntax.PlanValidated && !syntax.CanActivate, "missing IP authorized a plan");
        var retained = await ManagedRouteCheck.Inspect(new(), () => [Store], (_, _) => Task.FromResult(domain),
            (candidate, _) => Task.FromResult(candidate["outbounds"]![0]!["server"]!.ToString() == Address.ToString()),
            default, _ => throw new IOException(), _ => Address);
        Assert(retained.PlanValidated && retained.CurrentChannelEndpointVerified && retained.AddressSource == "current_lease" &&
            !retained.CanActivate && !fromCache.CurrentChannelEndpointVerified && !syntax.CurrentChannelEndpointVerified,
            "current endpoint not reused or cache mistaken for a lease");
        int leases = 0;
        var changed = await ManagedRouteCheck.Inspect(new(), () => [Store], (_, _) => Task.FromResult(domain),
            (candidate, _) => Task.FromResult(true), default, _ => null, _ => ++leases == 1 ? Address : null);
        Assert(!changed.SyntaxAccepted && !changed.PlanValidated && !changed.CurrentChannelEndpointVerified &&
            !changed.CanActivate && !changed.Summary.Equals(retained.Summary), "lost lease retained");
        await VerifyProfileEvidence(domain);
        var direct = Node();
        direct.Outbound["type"] = "direct";
        Reject(direct, Direct);

        int read = 0;
        Task<ManagedRouteReport> Check(Func<int, ProxySnapshot> source, bool valid = true) =>
            ManagedRouteCheck.Inspect(new(), () => [Direct, Store],
                (_, _) => Task.FromResult(source(++read)), (_, _) => Task.FromResult(valid), default);
        var result = await Check(_ => Node());
        RouteEgressObservation Evidence(string image) =>
            image == Direct ? new("dedicated_only", "fixture") : new("idle", "fixture");
        var channels = ManagedRouteCheck.ObserveChannels([Store, Direct], Evidence);
        Assert(channels.Direct.Code == "dedicated_only" && channels.Store.Code == "idle", "cross-channel attribution");
        Assert(ManagedRouteCheck.ObserveChannels([Direct], Evidence).Store.Code == "not_installed" &&
            ManagedRouteCheck.ObserveChannels([Store], Evidence).Direct.Code == "not_installed" &&
            ManagedRouteCheck.ObserveChannels([Store, Store], Evidence).Store.Code == "unverified",
            "missing and ambiguous channel evidence must not count as real traffic");
        string report = JsonSerializer.Serialize(result);
        Assert(read == 2 && result.PlanValidated && !result.CurrentChannelEndpointVerified && !result.CanActivate &&
            !report.Contains("synthetic-local-secret") &&
            !report.Contains("private-label") && !report.Contains("WindowsApps") && !report.Contains("1.1.1.1"), "report or activation");
        read = 0;
        Assert(!(await Check(i => Node(revision: i.ToString()))).PlanValidated, "stale revision");
        read = 0;
        Assert((await Check(i =>
        {
            var swapped = Node();
            if (i == 2) swapped.Outbound["server_port"] = 60001;
            return swapped;
        })).NodeCheck == "changed", "endpoint swap under the same revision");
        Assert((await Check(_ => Node(), false)).NodeCheck == "engine_rejected", "invalid worker");
        var candidate = await ManagedRouteCheck.Inspect(new(), () => [Store], (_, _) => Task.FromResult(Node()),
            (_, _) => Task.FromResult(true), default, provider: (_, _) => Task.FromResult(new ProviderObservation("candidate", "fixture")));
        Assert(candidate.PlanValidated && candidate.WindowsProfile == "candidate" && !candidate.CanActivate &&
            candidate.MissingEvidence.Contains("live_app_route") && !candidate.MissingEvidence.Contains("app_profile"),
            "VPN metadata cannot prove an active route");
        await VerifyDesktopScopeChanges();
        var dashboard = new Dashboard(GuardState.Protected, "", "", "", "", "", null, true, true, true, true)
            { ChannelId = "a", RouteKey = "r", TunnelPid = 77, NetworkGeneration = 3, TunnelPort = 30001 };
        Assert(dashboard.SameSystemRouteAs(dashboard with { CheckedAt = DateTime.UtcNow }) &&
            !dashboard.SameSystemRouteAs(dashboard with { ChannelId = "b" }) &&
            !dashboard.SameSystemRouteAs(dashboard with { RouteKey = "rr" }) &&
            !dashboard.SameSystemRouteAs(dashboard with { TunnelPid = 88 }) &&
            !dashboard.SameSystemRouteAs(dashboard with { NetworkGeneration = 4 }) &&
            !dashboard.SameSystemRouteAs(dashboard with { InstalledDesktopVersion = "other" }), "stale dashboard");

        Assert(!(await Check(_ => direct)).PlanValidated, "DIRECT route");
        Assert(!JsonSerializer.Serialize(await Check(_ => throw new IOException("synthetic-local-secret"))).Contains("synthetic-local-secret"),
            "adapter details leaked");
        Console.WriteLine("PASS system route preflight, exact desktop identities, no implicit fallback, stale plan and report privacy");
    }

    private static async Task VerifyProfileEvidence(ProxySnapshot domain)
    {
        string[] paths = [Store];
        var exact = new System.Xml.Linq.XElement("VPNProfile", RouteInspection.Compile(paths),
            new System.Xml.Linq.XElement("NativeProfile", new System.Xml.Linq.XElement("Servers", "private-gateway.invalid"),
                new System.Xml.Linq.XElement("RoutingPolicyType", "SplitTunnel"))).ToString();
        var broad = exact.Replace("<Protocol>6</Protocol>", "");
        RouteInspectionResult Read(params string[] xml) => RouteInspection.Inspect(paths, () => xml, default);
        var none = Read();
        var denied = RouteInspection.Inspect(paths, () => throw new UnauthorizedAccessException(), default);
        async Task<ManagedRouteReport> Check(RouteInspectionResult user, RouteInspectionResult device)
        {
            var merged = RouteProtect.Service.RouteInspectionReader.Combine(user, device) with { BaselineVerified = true };
            return await ManagedRouteCheck.Inspect(new(), () => paths, (_, _) => Task.FromResult(domain),
                (_, _) => Task.FromResult(true), default, _ => null, _ => Address,
                (_, _) => Task.FromResult(WindowsRouteProvider.FromService(paths, merged)));
        }

        var single = await Check(Read(exact), none);
        Assert(single.ExactAppFiltersVerified && single.CandidateProfiles == 1 &&
            !single.MissingEvidence.Contains("exact_app_filters") && !single.CanActivate, "sole candidate");
        var overlap = await Check(Read(exact), Read(exact.Replace("443", "1-65535")));
        Assert(overlap is { ConflictingProfiles: 1, ExactProfiles: 1, ExactAppFiltersVerified: false } &&
            overlap.MissingEvidence.Contains("exact_app_filters") && overlap.Summary != single.Summary,
            "one strict and one overlapping profile passed");
        var unrelated = await Check(Read(exact), Read(exact.Replace(Store, "other-app")));
        Assert(unrelated is { ConflictingProfiles: 0, ExactAppFiltersVerified: true, CanActivate: false },
            "unrelated VPN disabled exact match");
        foreach (var mixed in new[] { await Check(Read(exact, broad), none), await Check(Read(broad), Read(exact)) })
            Assert(mixed is { CandidateProfiles: 2, ExactProfiles: 1, ExactAppFiltersVerified: false,
                CurrentChannelEndpointVerified: true, CurrentBaselineVerified: true, CanActivate: false } &&
                mixed.MissingEvidence.Contains("exact_app_filters") && mixed.Summary != single.Summary,
                "broad candidate hid an ambiguity");
        var empty = await Check(none, none);
        var unreadable = await Check(denied, denied);
        Assert(empty.Summary != unreadable.Summary && empty.Summary != single.Summary &&
            empty.CurrentChannelEndpointVerified && unreadable.CurrentChannelEndpointVerified &&
            !empty.ExactAppFiltersVerified && !unreadable.ExactAppFiltersVerified &&
            !empty.CanActivate && !unreadable.CanActivate, "VPN configuration and active lease must remain independent");
    }

    private static async Task VerifyDesktopScopeChanges()
    {
        var verified = new ProviderObservation("candidate", "previous-service-success")
        {
            Source = "service",
            Result = new("candidate", RouteInspection.Scope([Direct]), "candidate", "no_profiles",
                Profiles: 1, Candidates: 1, ExactProfiles: 1, ExpectedFilters: 1, BaselineVerified: true,
                ConflictingProfiles: 0)
        };
        async Task<ManagedRouteReport> Probe(Func<string[]> finalPaths, bool failRead = false)
        {
            int reads = 0;
            var result = await ManagedRouteCheck.Inspect(new(), () => reads < 2 ? [Direct] : finalPaths(),
                async (_, _) =>
                {
                    await Task.Yield();
                    if (++reads == 2 && failRead) throw new IOException("private-node-details");
                    return Node();
                }, (_, _) => Task.FromResult(true), default, provider: (_, _) => Task.FromResult(verified));
            Assert(reads == 2, "final Desktop check must follow the second node read");
            return result;
        }

        var stable = await Probe(() => [Direct]);
        const ulong luid = 1234567897654;
        var connected = verified with { Result = verified.Result! with
            { NativeVpnConnection = "connected", NativeVpnInterface = "ipv4", NativeVpnInterfaceLuid = luid,
                ConnectionGeneration = Guid.NewGuid() } };
        Assert(ManagedRouteCheck.NativeTargets(connected) == (luid, 0UL) &&
            ManagedRouteCheck.NativeTargets(connected with { Source = "caller" }) == default &&
            ManagedRouteCheck.NativeTargets(connected with { Result = connected.Result! with { ConnectionGeneration = default } }) == default &&
            ManagedRouteCheck.NativeTargets(connected with { Result = connected.Result! with { NativeVpnInterface = "ipv6" } }) == (0UL, luid) &&
            ManagedRouteCheck.NativeTargets(connected with { Result = connected.Result! with { Candidates = 2 } }) == default &&
            ManagedRouteCheck.NativeTargets(connected with { Result = connected.Result! with { ConflictingProfiles = 1 } }) == default &&
            ManagedRouteCheck.NativeTargets(connected with { Result = connected.Result! with { ConflictingProfiles = null } }) == default &&
            ManagedRouteCheck.NativeTargets(connected with { Result = connected.Result! with { NativeVpnConnection = "changed" } }) == default,
            "untrusted or wrong-family interface");
        foreach (var change in new[] { "none", "adapter", "session" })
        {
            int calls = 0;
            var latest = change switch
            {
                "adapter" => connected.Result! with { NativeVpnInterfaceLuid = luid + 1 },
                "session" => connected.Result! with { ConnectionGeneration = Guid.NewGuid() },
                _ => connected.Result!
            };
            var sample = await ManagedRouteCheck.Inspect(new(), () => [Direct], (_, _) => Task.FromResult(Node()),
                (_, _) => Task.FromResult(true), default, provider: (_, _) => Task.FromResult(++calls == 1
                    ? connected : connected with { Result = latest }));
            var wire = JsonSerializer.Serialize(sample);
            Assert(calls == 2 && !sample.CanActivate && !wire.Contains(luid.ToString()) &&
                !wire.Contains(connected.Result!.ConnectionGeneration.ToString()),
                "interface must be rechecked and kept out of reports");
            Assert(change != "none" ? sample is { WindowsProfile: "stale", NativeVpnInterface: "not_checked", PlanValidated: false }
                : sample is { NativeVpnInterface: "ipv4", PlanValidated: true } && !sample.MissingEvidence.Contains("vpn_interface"),
                "interface changed during node check");
        }
        Assert(stable.PlanValidated && stable.CurrentBaselineVerified && stable.ExactProfiles == 1 &&
            stable.Details.Contains(verified.Detail), "stable Desktop lost service evidence");
        foreach (var stale in new[]
        {
            await Probe(() => [Store]),
            await Probe(() => throw new IOException("private-desktop-path")),
            await Probe(() => [], failRead: true)
        })
        {
            Assert(stale is { WindowsProfile: "stale", NodeCheck: "changed", RuleSource: "none",
                UserRules: "not_checked", DeviceRules: "not_checked", CurrentBaselineVerified: false,
                ExpectedAppFilters: 0, ExactProfiles: 0, DesktopTraffic: "not_checked",
                DirectDesktopTraffic: "not_checked", StoreDesktopTraffic: "not_checked",
                IPv4Tcp443: 0, IPv6Tcp443: 0, IPv4Source: "not_observed", IPv6Source: "not_observed",
                SyntaxAccepted: false, PlanValidated: false, CanActivate: false, AddressSource: "none" } &&
                stale.MissingEvidence.Contains("current_wfp_baseline") && stale.Details.Length == 1 &&
                !stable.Details.Contains(stale.Details[0]) && !stale.Details[0].Contains("private-"),
                "changed or unreadable Desktop retained evidence or disclosed private details");
        }
    }

    internal static async Task EngineCheck(string worker)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var plan = ManagedRoutePlan.Create(Node(), Address, [Direct, Store]);
        var restricted = JsonNode.Parse(LiveRouteTest.ChildConfig(33123, 33125, 49992))!.AsObject();
        Assert(await ManagedRouteCheck.CheckEngine(worker, restricted, timeout.Token),
            "test engine rejected fixed local relay configuration");
        Assert(await ManagedRouteCheck.CheckEngine(worker, plan, timeout.Token), "pinned engine rejected TUN plan");
        plan["inbounds"]![0]!["type"] = "not-a-real-inbound";
        Assert(!await ManagedRouteCheck.CheckEngine(worker, plan, timeout.Token), "engine accepted a bad plan");
        Console.WriteLine("PASS real sing-box TUN config validation (no adapter created)");
    }
}
