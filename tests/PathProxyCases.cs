using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class PathProxyCases
{
    internal static void Run()
    {
        static void Check(bool value, string message)
        {
            if (!value) throw new InvalidOperationException("Desktop proxy evidence: " + message);
        }

        static string Desktop(string name) => Path.Combine(GuardProtocol.WindowsAppsRoot, name, "app", "Claude.exe");
        string direct = Desktop("Claude_19.39161.1.0_x64__pzs8sxrjxfjjc");
        string store = Desktop("AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t");
        const string plain = "\"C:\\Program Files\\Claude.exe\" --disable-quic";
        const string proxy = "Claude.exe --proxy-server=http://127.0.0.1:34567";
        const string child = "Claude.exe --type=renderer --proxy-server=http://127.0.0.1:34567";

        DesktopProxyEvidence Inspect((string? Path, string? Line)[] apps, Func<bool?>? policy = null,
            bool available = true, int worker = 0, int inlet = 0)
        {
            var rows = apps.Select((_, i) => (100 + i, 0, "Claude.exe")).ToArray();
            return ProcessHygiene.InspectDesktopProxy([direct, store],
                () => new(rows, new Dictionary<int, string>(), 0, available),
                pid => apps[pid - 100].Path, pid => apps[pid - 100].Line, policy ?? (() => false), worker, inlet);
        }

        Check(Inspect([], available: false) == DesktopProxyEvidence.Unknown, "table unavailable");
        Check(Inspect([], () => true) == DesktopProxyEvidence.NotRunning, "policy alone cannot imply a running app");
        Check(Inspect([(@"C:\tools\claude.exe", proxy)]) == DesktopProxyEvidence.NotRunning, "CLI is not Desktop");
        Check(Inspect([(store, child)]) == DesktopProxyEvidence.Unknown, "orphaned child");
        Check(Inspect([(store.ToLowerInvariant(), plain), (store, child)]) == DesktopProxyEvidence.NoVisibleConfig,
            "case-insensitive Store path and ignored renderer arguments");
        Check(Inspect([(direct, plain), (store, proxy)]) == DesktopProxyEvidence.Flags, "second instance configured");
        Check(Inspect([(store, proxy)], () => true) == DesktopProxyEvidence.FlagsAndPolicy, "flags and policy");
        Check(Inspect([(direct, proxy), (store, null)]) == DesktopProxyEvidence.Unknown, "unreadable second instance");
        Check(Inspect([(null, plain)]) == DesktopProxyEvidence.Unknown, "unreadable image");
        Check(Inspect([(direct.Replace(".1.0_", ".0.0_"), plain)]) == DesktopProxyEvidence.Unknown, "stale version");
        Check(Inspect([(direct, plain)], () => null) == DesktopProxyEvidence.Unknown, "unreadable policy");
        Check(Inspect([(store, proxy)], () => throw new UnauthorizedAccessException()) == DesktopProxyEvidence.Unknown,
            "read failure is not silently ignored");
        foreach (string args in new[] { "--proxy-server \"http://localhost:34567\"", "--PROXY-PAC-URL=x",
            "--proxy-auto-detect", "--proxy-bypass-list=localhost", "--no-proxy-server" })
            Check(Inspect([(direct, plain + " " + args)]) == DesktopProxyEvidence.Flags, "proxy switch");
        Check(Inspect([(direct, plain + " --proxy-server-extra=x -- --proxy-server=x")]) ==
            DesktopProxyEvidence.NoVisibleConfig, "argument boundaries");
        Check(Inspect([(direct, proxy + " -- --type=renderer")]) == DesktopProxyEvidence.Flags,
            "child switch after argument terminator must not hide a root process");

        foreach (string name in new[] { "egressProxyUrl", "egressProxyPacUrl" })
        {
            object? Read(string key) => key == name ? "https://proxy.example" : null;
            Check(Inspect([(direct, plain)], () => DesktopProxyPolicy.HasProxyConfiguration(Read, _ => null)) ==
                DesktopProxyEvidence.Policy, "external user policy");
            Check(Inspect([(store, plain)], () => DesktopProxyPolicy.HasProxyConfiguration(_ => null, Read)) ==
                DesktopProxyEvidence.Policy, "machine policy");
        }
        Check(DesktopProxyPolicy.HasProxyConfiguration(_ => "  ", _ => null) == false, "empty policy");
        Check(DesktopProxyPolicy.HasProxyConfiguration(_ => "https://proxy.example", _ => 42) is null,
            "unexpected registry value type");

        const int port = 34567;
        int expected = GuardProtocol.IngressPort(port);
        string Mapped(int p) => "Claude.exe " + ClaudePackage.DesktopActivationArguments(
            ClaudePackage.DesktopArguments(p, GuardProtocol.IngressPort(p)));
        string correct = Mapped(port);
        DesktopProxyEvidence WithEntry(params (string?, string?)[] entries) =>
            Inspect(entries, worker: port, inlet: expected);
        Check(WithEntry((direct, correct), (store, correct), (direct, child)) == DesktopProxyEvidence.HostMapping &&
            WithEntry((store, Mapped(port + 1))) == DesktopProxyEvidence.EndpointMismatch &&
            WithEntry((direct, correct), (store, plain)) == DesktopProxyEvidence.EndpointMismatch &&
            WithEntry((direct, correct + " --host-resolver-rules=wrong")) == DesktopProxyEvidence.EndpointMismatch &&
            WithEntry((direct, proxy)) == DesktopProxyEvidence.EndpointMismatch &&
            WithEntry((direct, plain), (store, null)) == DesktopProxyEvidence.Unknown,
            "current endpoint must cover every readable main instance");
        var settings = new Settings { SyncDesktopProxyPolicy = true };
        string owned = $"http://127.0.0.1:{port}";
        var observed = new DesktopPolicyObservation("A", port, [direct, store], 1, Environment.TickCount64);
        var active = new Dashboard(GuardState.Protected, "", "", "", "", "", DateTime.Now, true, true, true, true)
        {
            ChannelId = "A", TunnelPort = port, DesktopPolicyActive = true, PolicyObservation = observed
        };
        ProcessHygiene.ProcessSnapshot Root(int pid, string path, string? command = "Claude.exe") =>
            new(pid, 50, path, command, DateTime.UnixEpoch);
        HygieneReport Audit(params ProcessHygiene.ProcessSnapshot[] rows) =>
            ProcessHygiene.AuditSnapshot(rows, direct, port);
        HygieneReport Policy(HygieneReport raw, Dashboard? state = null, Settings? options = null,
            bool matches = true, string channel = "A") =>
            ProcessHygiene.WithPolicy(raw, options ?? settings, state ?? active, channel,
                p => matches && DesktopProxyPolicy.MatchesCurrentPort(p, owned, null, owned, 0));
        var external = Audit(Root(100, direct));
        Check(!external.AllProtected && Policy(external).AllProtected &&
            Policy(external).Summary.Contains($"127.0.0.1:{port}") &&
            Policy(Audit(Root(101, store))).AllProtected, "ordinary direct and Store launches with observed policy path");
        Check(Policy(external, active with { ProtectedConnectionObserved = true,
            PolicyObservation = observed with { Established = 0 } }) is { AllProtected: false, PolicyPending: true },
            "CLI-only connection cannot attest Desktop, keep an unverified result");
        foreach (var wrong in new[] {
            active with { State = GuardState.Audit }, active with { RulesOk = false },
            active with { ProcessOk = false }, active with { TunnelOk = false },
            active with { DesktopPolicyActive = false }, active with { ChannelId = "B" },
            active with { TunnelPort = port + 1 }, active with { DesktopIngressPort = 16567 },
            active with { PolicyObservation = null },
            active with { PolicyObservation = observed with { Paths = [store] } },
            active with { PolicyObservation = observed with { Tick = observed.Tick - 5000 } } })
            Check(Policy(external, wrong) == external, "scope or current guard evidence missing");
        Check(Policy(external, matches: false) == external &&
            !DesktopProxyPolicy.MatchesCurrentPort(port, owned, null, null, 0) &&
            !DesktopProxyPolicy.MatchesCurrentPort(port, owned, "https://proxy.example/pac", owned, 0) &&
            !DesktopProxyPolicy.MatchesCurrentPort(port, owned, 123, owned, 0) &&
            !DesktopProxyPolicy.MatchesCurrentPort(port, owned, null, owned, 1) &&
            !DesktopProxyPolicy.MatchesCurrentPort(port + 1, owned, null, owned, 0), "stale or external policy");
        Check(Policy(external, options: new Settings()) == external &&
            Policy(external, options: settings with { DesktopIngress = true }) == external &&
            Policy(external, channel: "B") == external, "disabled policy, dedicated ingress or expired channel");
        foreach (string? command in new[] { proxy, "Claude.exe --no-proxy-server", "Claude.exe --host-rules=x",
            "Claude.exe --PROXY-pac-url=x", "Claude.exe --proxy-auto-detect", "Claude.exe --enable-quic", null })
            Check(!Policy(Audit(Root(100, direct, command))).AllProtected, "conflicting or missing command");
        Check(!Policy(Audit(Root(100, direct), Root(101, store))).AllProtected &&
            !Policy(Audit(Root(100, direct), Root(101, direct))).AllProtected, "multiple roots");
    }
}
