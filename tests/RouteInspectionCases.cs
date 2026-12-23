using System.Buffers.Binary;
using System.Net;
using System.Text.Json;
using System.Xml.Linq;
using RouteProtect.Core;
using RouteProtect.Service;
using static RouteProtect.Service.NativeVpnInterface;

namespace RouteProtect.Tests;

internal static class RouteInspectionCases
{
    internal static void Run()
    {
        static void Check(bool ok, string name)
        {
            if (!ok) throw new InvalidOperationException($"Route inspection: {name}");
        }
        string direct = Path.Combine(GuardProtocol.WindowsAppsRoot, "Claude_19.39161.7.0_x64__pzs8sxrjxfjjc", "app", "Claude.exe");
        string store = Path.Combine(GuardProtocol.WindowsAppsRoot, "AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t", "app", "Claude.exe");
        string[] paths = [direct, store];
        var filters = RouteInspection.Compile(paths);
        Check(filters.Length == 2 && filters.All(f => f.Name == "TrafficFilter" &&
            f.Element("Protocol")?.Value == "6" && f.Element("RemotePortRanges")?.Value == "443" &&
            f.Element("RoutingPolicyType")?.Value == "ForceTunnel" && f.Element("Direction")?.Value == "Outbound") &&
            filters.Select(f => f.Element("App")!.Element("Id")!.Value).SequenceEqual(paths), "filter scopes");
        Check(RouteInspection.Compile([direct, direct]).Length == 0 && RouteInspection.Compile([direct, "bad"]).Length == 0,
            "duplicate or foreign identity");
        var profile = new XElement("VPNProfile", filters,
            new XElement("NativeProfile", new XElement("Servers", "private-server.invalid"), new XElement("RoutingPolicyType", "SplitTunnel")));
        RouteInspectionResult Read(params string[] rows) => RouteInspection.Inspect(paths, () => rows, default);
        string xml = profile.ToString();
        var one = Read(xml);
        var none = Read();
        Check(one.ExactProfiles == 1 && one.Candidates == 1 && none.Code == "no_profiles", "strict policy");
        Check(Read(xml.Replace(store, GuardProtocol.StoreFamily)) is { Candidates: 1, ExactProfiles: 0 }, "family too broad");
        Check(Read(xml.Replace("<Protocol>6</Protocol>", "")) is { Candidates: 1, ExactProfiles: 0 }, "any protocol");
        Check(Read(xml.Replace("<Direction>Outbound</Direction>", "<Direction>Outbound</Direction><Direction>Outbound</Direction>")).Code == "rule_mismatch", "duplicate direction");
        Check(Read(xml, "<broken>") is { Code: "unreadable", Candidates: 0, ExactProfiles: 0 }, "partial XML cannot validate");
        Check(Read(Enumerable.Repeat(xml, 256).ToArray()) is { Profiles: 256, ExactProfiles: 256 },
            "last allowed profile was skipped");
        Check(Read(Enumerable.Repeat(xml, 257).ToArray()).Code == "unreadable", "bounded results");
        var denied = RouteInspection.Inspect(paths, () => throw new UnauthorizedAccessException("hidden"), default);
        Check(RouteInspectionReader.Combine(none, none).Code == "no_profiles", "both empty");
        Check(RouteInspectionReader.Combine(one, denied) is { Code: "partial", DeviceStatus: "access_denied" }, "denied device");
        Check(RouteInspectionReader.Combine(denied, none) is { Code: "partial", UserStatus: "access_denied" }, "denied user");
        Check(RouteInspectionReader.Combine(denied, denied).Code == "access_denied", "both denied");
        Check(RouteInspectionReader.Combine(one, none with { DesktopScope = "" }).Code == "stale", "mismatched paths");
        var service = RouteInspectionReader.Combine(one, none) with { BaselineVerified = true };
        var slow = service with { Code = "timeout", UserStatus = "timeout", DeviceStatus = "timeout" };
        Check(WindowsRouteProvider.FromService(paths, slow).Result == slow, "WMI timeout hid WFP readback");
        var view = WindowsRouteProvider.FromService([store, direct], service);
        Check(view.Result == service && view.Code == "candidate" && view.Source == "service", "service response");
        Check(WindowsRouteProvider.FromService([direct], service) is { Code: "stale", Result: null }, "stale service");
        var report = new ManagedRouteReport("", [], true) { RuleSource = "service", WindowsProfile = view.Code,
            UserRules = service.UserStatus, DeviceRules = service.DeviceStatus, CandidateProfiles = service.Candidates,
            ConflictingProfiles = service.ConflictingProfiles, ExpectedAppFilters = 2, ExactProfiles = 1,
            CurrentBaselineVerified = true };
        Check(!report.CanActivate && report.MissingEvidence.Contains("live_app_route") &&
            !report.MissingEvidence.Contains("exact_app_filters") &&
            (report with { ExactProfiles = 2 }).MissingEvidence.Contains("exact_app_filters"), "no implicit routing");
        Check(report.ExactAppFiltersVerified && (report with { DeviceRules = "candidate", UserRules = "rule_mismatch" })
            .ExactAppFiltersVerified, "either scoped partition can contain the sole exact candidate");
        foreach (var inconsistent in new[]
        {
            report with { RuleSource = "caller" }, report with { DeviceRules = "timeout" },
            report with { UserRules = "no_profiles" }, report with { DeviceRules = "candidate" },
            report with { CandidateProfiles = 2 }, report with { CandidateProfiles = 0 },
            report with { ConflictingProfiles = null }, report with { ConflictingProfiles = 1 },
            report with { ExactProfiles = 0 }, report with { ExpectedAppFilters = 0 },
            report with { WindowsProfile = "partial" }, report with { ExpectedAppFilters = 3 }
        })
        {
            var mixed = inconsistent with { NativeVpnConnection = "connected", NativeVpnInterface = "dual_stack" };
            Check(!mixed.ExactAppFiltersVerified && mixed.MissingEvidence.Contains("exact_app_filters") &&
                mixed.MissingEvidence.Contains("active_vpn_connection") && mixed.MissingEvidence.Contains("vpn_interface") &&
                !mixed.CanActivate, "partial, conflicting or untrusted profile produced positive evidence");
        }
        Check(NativeVpnConnection.LayoutValid, "RAS x64 layout");
        var named = RouteInspection.InspectRows(paths, () => [(xml, "private-label%20test")], default, out var name);
        Check(name == "private-label%20test" && named.ExactProfiles == 1, "profile association");
        var partialProfile = new XElement(profile);
        partialProfile.Elements("TrafficFilter").Last().Remove();
        var partialXml = partialProfile.ToString();
        var overlap = RouteInspection.InspectRows(paths, () => [(xml, "wanted"), (partialXml, "partial")],
            default, out var selected);
        Check(selected == null && overlap is { Candidates: 1, ExactProfiles: 1, ConflictingProfiles: 1 } &&
            RouteInspectionReader.Combine(one, Read(partialXml)).ConflictingProfiles == 1 &&
            RouteInspectionReader.Combine(one, denied).ConflictingProfiles == null,
            "partial profile competes with an exact profile across and within partitions");
        Check(Read(partialXml.Replace(direct, GuardProtocol.Family)).ConflictingProfiles == 1 &&
            Read(partialXml.Replace("443", "80,440-450")).ConflictingProfiles == 1 &&
            Read(partialXml.Replace("443", "invalid")).ConflictingProfiles == 1 &&
            Read(partialXml.Replace("<Protocol>6</Protocol>", "<Protocol>17</Protocol>")).ConflictingProfiles == 0 &&
            Read(partialXml.Replace("443", "80,444-465")).ConflictingProfiles == 0 &&
            Read(partialXml.Replace("Outbound", "Inbound")).ConflictingProfiles == 0 &&
            Read(partialXml.Replace(direct, "other-app")).ConflictingProfiles == 0,
            "unrelated VPN and conflicting traffic selection");
        var duplicate = RouteInspection.InspectRows(paths, () => [(xml, "first"), (xml, "other")], default, out var ambiguous);
        Check(ambiguous == null && NativeVpnConnection.Inspect(duplicate, ambiguous, default) == "ambiguous",
            "ambiguous name");
        var broken = RouteInspection.InspectRows(paths, () => [(xml, "first"), (null, "other")], default, out var invalid);
        Check(invalid == null && NativeVpnConnection.Inspect(broken, invalid, default) == "not_checked",
            "partial result retained profile name");
        var active = new NativeVpnConnection.Session(10, Guid.NewGuid(), Guid.NewGuid());
        var observations = 0;
        NativeVpnConnection.Session[] Find(string label, CancellationToken ct)
        {
            observations++;
            return label == "private-label test" ? [active] : [];
        }
        string Status(RouteInspectionResult r, string? key) => NativeVpnConnection.Inspect(r, key, default, Find, _ => true);
        Check(Status(none, null) == "no_profile" && Status(slow, name) == "not_checked" &&
            Status(named, "x%2520y") == "unavailable" && Status(named, null) == "unavailable" &&
            Status(named with { ExactProfiles = 0 }, name) == "no_exact_match" && observations == 0,
            "RAS read without a single complete profile");
        Check(Status(named, name) == "connected" && observations == 2 && Status(named, "other") == "not_visible",
            "RAS name and stable session");
        int calls = 0;
        Check(NativeVpnConnection.Inspect(named, name, default, Find, _ => false) == "inactive" &&
            NativeVpnConnection.Inspect(named, name, default, (_, _) => [active, active], _ => true) == "ambiguous" &&
            NativeVpnConnection.Inspect(named, name, default, (_, _) => throw new IOException("private-hidden"), _ => true) == "unavailable" &&
            NativeVpnConnection.Inspect(named, name, default, (_, _) => ++calls == 1 ? [active] :
                [active with { Correlation = Guid.NewGuid() }], _ => true) == "changed", "RAS race or stale handle");
        var visible = report with { NativeVpnConnection = "connected" };
        Check(!visible.CanActivate && visible.MissingEvidence.Contains("provider_identity") &&
            visible.MissingEvidence.Contains("live_app_route") && !visible.MissingEvidence.Contains("active_vpn_connection") &&
            report.MissingEvidence.Contains("active_vpn_connection"), "connection is not routing evidence");
        var wire = JsonSerializer.Serialize(service) + JsonSerializer.Serialize(view) + JsonSerializer.Serialize(report) +
            JsonSerializer.Serialize(named) + JsonSerializer.Serialize(visible);
        Check(!new[] { "Claude.exe", "WindowsApps", "private-server", "ProfileXML", "pzs8sxrjxfjjc", "hidden" }.Any(wire.Contains), "private data");
        Check(!wire.Contains("private-label"), "profile name leaked");
        CheckInterfaces(named, active);
        Console.WriteLine("PASS service VPNv2 partitions, RAS projection to interface, stale identities, no activation");
    }

    private static void CheckInterfaces(RouteInspectionResult named, NativeVpnConnection.Session active)
    {
        static void Check(bool ok, string name)
        {
            if (!ok) throw new InvalidOperationException($"RAS interface: {name}");
        }
        Check(NativeVpnInterface.LayoutValid, "Windows x64 layout");
        var v4 = IPAddress.Parse("10.7.0.3");
        var v6 = IPAddress.Parse("fd01:7::3");
        var blob = new byte[108];
        BinaryPrimitives.WriteUInt32LittleEndian(blob, 4);
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(4), 2);
        v4.GetAddressBytes().CopyTo(blob, 12);
        IPAddress.Parse("10.7.0.1").GetAddressBytes().CopyTo(blob, 16);
        v6.GetAddressBytes().CopyTo(blob, 24);
        var dual = Decode(blob);
        Check(dual == new Projection(2, v4, v6), "IKEv2 local addresses in network order");
        blob[8] = 1;
        var six = Decode(blob);
        Check(six == new Projection(2, null, v6), "failed IPv4 negotiation");
        blob[8] = 0;
        blob[20] = 1;
        Check(Decode(blob) == new Projection(2, v4, null), "failed IPv6 negotiation");
        blob[20] = 0;
        blob[4] = 1;
        var four = Decode(blob);
        Check(four == new Projection(1, v4, null), "PPP identifier is not a full address");
        blob[8] = 1;
        Check(Match(Decode(blob), [], (_, _) => true).Binding == new Binding("unsupported"),
            "PPP without IPv4");
        blob[4] = 3;
        Check(Decode(blob) == new Projection(3, null, null), "unknown protocol");
        foreach (var invalid in new[] { new byte[108], blob[..107] })
        {
            try { Decode(invalid); throw new InvalidOperationException("Malformed RAS projection accepted"); }
            catch (InvalidDataException) { }
        }
        const ulong id = 0x1700000000ABCD;
        var a = new AddressRow(v4, id, 7, true);
        var b = new AddressRow(v6, id, 7, true);
        static bool Up(ulong luid, int index) => luid == id && index == 7;
        var sample = Match(dual, [a, b], Up);
        Check(Match(four, [a], Up).Binding == new Binding("ipv4", id) &&
            Match(six, [b], Up).Binding == new Binding("ipv6", id) &&
            sample.Binding == new Binding("dual_stack", id), "family scope");
        Check(Match(dual, [a], Up).Binding == new Binding("not_found") &&
            Match(dual, [a, b with { Luid = 8 }], Up).Binding == new Binding("ambiguous") &&
            Match(dual, [a, b with { Index = 8 }], Up).Binding == new Binding("ambiguous") &&
            Match(four, [a, a with { Usable = false }], Up).Binding == new Binding("ambiguous") &&
            Match(four, [a with { Usable = false }], Up).Binding == new Binding("unavailable") &&
            Match(four, [a with { Luid = 0 }], (_, _) => true).Binding.Luid == 0 &&
            Match(four, [a], (_, _) => false).Binding.Luid == 0, "incomplete or ambiguous interface");
        foreach (var ip in new[] { "127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "::", "::1", "fe80::1", "::ffff:10.7.0.3" })
        {
            var address = IPAddress.Parse(ip);
            var projection = ip.Contains(':') ? new Projection(2, null, address) : new Projection(2, address, null);
            Check(Match(projection, [a with { Address = address }], Up).Binding.Luid == 0, "invalid local address");
        }
        int reads = 0;
        Check(Confirm(() => ++reads == 1 ? sample : sample with { Index = 8 }, default) == new Binding("changed"),
            "interface changed during inspection");
        using var cancellation = new CancellationTokenSource();
        try
        {
            Confirm(() => { cancellation.Cancel(); return sample; }, cancellation.Token);
            throw new InvalidOperationException("Cancelled check retained a match");
        }
        catch (OperationCanceledException) { }

        RouteInspectionResult Probe(Func<nint, CancellationToken, Binding> inspect) =>
            NativeVpnConnection.InspectWithInterface(named, "private-label", default,
                (_, _) => [active], _ => true, inspect);
        var good = Probe((h, _) => h == active.Handle ? sample.Binding : throw new IOException());
        var repeated = Probe((_, _) => sample.Binding);
        var reopened = NativeVpnConnection.InspectWithInterface(named, "private-label", default,
            (_, _) => [active with { Correlation = Guid.Parse("13e380f6-a767-4ea8-be7e-21b42bed24fa") }],
            _ => true, (_, _) => sample.Binding);
        Check(good.ConnectionGeneration != Guid.Empty && repeated.ConnectionGeneration == good.ConnectionGeneration &&
            reopened.ConnectionGeneration != good.ConnectionGeneration, "reconnected VPN retained the old generation");
        Check(good is { NativeVpnConnection: "connected", NativeVpnInterface: "dual_stack", NativeVpnInterfaceLuid: id },
            "bound result");
        Check(Probe((_, _) => throw new IOException("private-error")) is
            { NativeVpnConnection: "connected", NativeVpnInterface: "unavailable", NativeVpnInterfaceLuid: 0 } &&
            Probe((_, _) => new("unknown", id)).NativeVpnInterfaceLuid == 0, "invalid projection changed RAS status");
        int pass = 0;
        var changed = NativeVpnConnection.InspectWithInterface(named, "private-label", default,
            (_, _) => ++pass == 1 ? [active] : [], _ => true, (_, _) => sample.Binding);
        Check(changed is { NativeVpnConnection: "changed", NativeVpnInterface: "not_checked", NativeVpnInterfaceLuid: 0 },
            "stale RAS handle retained a match");
        var wire = JsonSerializer.Serialize(good);
        Check(!wire.Contains("private-label") && !wire.Contains(v4.ToString()) && !wire.Contains(v6.ToString()) &&
            !wire.Contains(active.Correlation.ToString()), "private details leaked");
    }
}
