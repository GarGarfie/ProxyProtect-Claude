using System.Net;
using System.Runtime.InteropServices;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class WindowsRouteProviderCases
{
    private static readonly string Direct = Path.Combine(GuardProtocol.WindowsAppsRoot,
        "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc", "app", "Claude.exe");
    private static readonly string Store = Path.Combine(GuardProtocol.WindowsAppsRoot,
        "AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t", "app", "Claude.exe");

    private static string Profile(string filters, string policy = "SplitTunnel") =>
        $"<VPNProfile><ProfileName>private-label</ProfileName>{filters}<NativeProfile>" +
        $"<Servers>private-gateway.invalid</Servers><RoutingPolicyType>{policy}</RoutingPolicyType>" +
        "<Authentication><UserMethod>Certificate</UserMethod></Authentication></NativeProfile></VPNProfile>";

    private static string Rule(string id, string options = "", string type = "", string policy = "ForceTunnel") =>
        $"<TrafficFilter><App><Id>{id}</Id>{type}</App>{options}<RoutingPolicyType>{policy}</RoutingPolicyType></TrafficFilter>";

    private static void Expect(string code, ProviderObservation result)
    {
        if (result.Code != code || string.IsNullOrWhiteSpace(result.Detail) ||
            new[] { "WindowsApps", "pzs8sxrjxfjjc", "fnn82j28hfe8t", "private-", "Claude.exe" }
                .Any(value => result.Detail.Contains(value, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"VPNv2 inspection expected {code}, got {result.Code} or unsafe details.");
    }

    internal static void Run()
    {
        static ProviderObservation Read(string[] paths, params string?[] data) =>
            WindowsRouteProvider.Inspect(paths, () => data, default);
        string file = Rule(Direct);
        string store = Rule(GuardProtocol.StoreFamily);
        string both = Profile(file + store);
        Expect("no_profiles", Read([Direct]));
        Expect("candidate", Read([Direct], Profile(file)));
        Expect("candidate", Read([Store], Profile(store)));
        Expect("candidate", Read([Direct, Store], WebUtility.HtmlEncode(both)));
        var conflict = Read([Direct], Profile(file), Profile(file + Rule("another-app")));
        Expect("candidate", conflict);
        if (conflict.Result?.ConflictingProfiles != 1)
            throw new InvalidOperationException("Mixed profile was not counted as an overlapping scope.");
        var saved = L10n.Current;
        try
        {
            foreach (var language in new[] { AppLanguage.Zh, AppLanguage.En, AppLanguage.Ru })
            {
                L10n.SetLanguage(language);
                var report = new ManagedRouteReport("inactive", [], true)
                {
                    RuleSource = "service", WindowsProfile = "no_profiles", NodeCheck = "validated",
                    SyntaxAccepted = true, AddressSource = "current_lease"
                };
                string empty = WindowsRouteProvider.Summary(report);
                string denied = WindowsRouteProvider.Summary(report with { WindowsProfile = "access_denied" });
                string ambiguous = WindowsRouteProvider.Summary(report with { WindowsProfile = "candidate", CandidateProfiles = 2 });
                string overlap = WindowsRouteProvider.Summary(report with { WindowsProfile = "candidate", ConflictingProfiles = 1 });
                string warning = WindowsRouteProvider.Summary(report with { WindowsProfile = "partial" });
                string cached = WindowsRouteProvider.Summary(report with { AddressSource = "cache" });
                if (new[] { empty, denied, ambiguous, overlap, warning, cached }.Distinct().Count() != 6 ||
                    empty == report.Summary || !empty.StartsWith(cached, StringComparison.Ordinal))
                    throw new InvalidOperationException("Indistinguishable preflight summaries for " + language);
            }
        }
        finally { L10n.SetLanguage(saved); }
        Expect("candidate", Read([Direct, Store], Profile(Rule(GuardProtocol.Family,
            "<Protocol>6</Protocol><RemotePortRanges>443</RemotePortRanges>", "<Type>PackageFamilyName</Type>") +
            Rule(Store.ToLowerInvariant(), "<Direction>Outbound</Direction>", "<Type>FilePath</Type>"))));
        Expect("rule_mismatch", Read([Direct, Store], Profile(file), Profile(store)));
        Expect("rule_mismatch", Read([Direct], both));
        Expect("rule_mismatch", Read([Store], Profile(file)));
        Expect("rule_mismatch", Read([], Profile(file)));
        Expect("rule_mismatch", Read([@"C:\Other\Claude.exe"], Profile(Rule(@"C:\Other\Claude.exe"))));
        foreach (string bad in new[]
        {
            Profile(""), Profile(file, "ForceTunnel"), Profile(file, ""),
            Profile(file.Replace("TrafficFilter", "AppTrigger")), Profile(Rule("SYSTEM")),
            Profile(Rule("*")), Profile(Rule("Claude.exe")), Profile(Rule(Direct + "*")),
            Profile(Rule(Direct.Replace("19.39161", "19.39162"))),
            Profile(file + Rule("SYSTEM")), Profile(file + Rule("another-app")),
            Profile(file + "<TrafficFilter><RoutingPolicyType>ForceTunnel</RoutingPolicyType></TrafficFilter>"),
            Profile(Rule(Direct, policy: "SplitTunnel")), Profile(Rule(Direct, policy: "")),
            Profile(Rule(Direct, "<Direction>Inbound</Direction>")), Profile(Rule(Direct, "<Protocol>17</Protocol>")),
            Profile(Rule(Direct, "<RemotePortRanges>80</RemotePortRanges>")),
            Profile(Rule(Direct, type: "<Type>PackageFamilyName</Type>")),
            Profile(Rule(GuardProtocol.Family, type: "<Type>FilePath</Type>")),
            Profile(file.Replace("</Id>", "</Id><Id>SYSTEM</Id>")),
            Profile(file.Replace("</App>", "</App><App><Id>SYSTEM</Id></App>")),
            Profile(file.Replace("</TrafficFilter>", "<RoutingPolicyType>SplitTunnel</RoutingPolicyType></TrafficFilter>")),
            Profile("<LockDown>true</LockDown>" + file), Profile("<Route><PrefixSize>0</PrefixSize></Route>" + file),
            Profile(file).Replace("NativeProfile", "PluginProfile")
        }) Expect("rule_mismatch", Read([Direct], bad));

        foreach (string? invalid in new string?[] { null, "", "<VPNProfile>", "<other/>", new string('X', 524289),
            "<!DOCTYPE VPNProfile [<!ENTITY e SYSTEM 'file:///private-file'>]><VPNProfile>&e;</VPNProfile>" })
            Expect("unreadable", Read([Direct, Store], both, invalid));
        static ProviderObservation Failed(Exception e) => WindowsRouteProvider.Inspect([Direct], () => throw e, default);
        Expect("unsupported", Failed(new COMException("private-provider", unchecked((int)0x80041010))));
        Expect("access_denied", Failed(new COMException("private-profile", unchecked((int)0x80041003))));
        Expect("access_denied", Failed(new COMException("private-profile", unchecked((int)0x80070005))));
        Expect("access_denied", Failed(new UnauthorizedAccessException("private-error")));
        Expect("timeout", Failed(new TimeoutException("private-error")));
        Expect("timeout", Failed(new COMException("private-error", unchecked((int)0x80041069))));
        Expect("timeout", Failed(new COMException("private-error", unchecked((int)0x80041088))));
        Expect("unavailable", Failed(new IOException("private-error")));
        try
        {
            WindowsRouteProvider.Inspect([Direct], () => [Profile(file)], new CancellationToken(true));
            throw new InvalidOperationException("Cancelled VPNv2 inspection returned a result.");
        }
        catch (OperationCanceledException) { }
        Console.WriteLine("PASS read-only Windows VPNv2 profile scope, exact traffic filters, permissions and redaction");
    }
}
