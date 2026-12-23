using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using RouteProtect.Core;
using RouteProtect.Service;
using RouteProtect.Tests;

if (args is ["--controller-stability"])
{
    if (!await ControllerStability.RunAsync()) Environment.ExitCode = 1;
    return;
}
if (args is ["--stability-regression"])
{
    WfpTests.Run();
    await NetworkPathCases.Run();
    await RecoveryCases.Run();
    await ControllerStability.CheckSlowOperationsAsync();
    Console.WriteLine("PASS launch concurrency, full renewal, failure and recovery checks");
    return;
}
if (args is ["--isolation-regression"])
{
    foreach (var locale in new[] { AppLanguage.En, AppLanguage.Ru, AppLanguage.Zh, AppLanguage.En })
    {
        L10n.SetLanguage(locale);
        var clock = Stopwatch.StartNew();
        var check = await IsolationCheck.Run(default, ex => Console.Error.WriteLine(ex));
        Console.WriteLine($"{locale} {clock.ElapsedMilliseconds}ms {check.Level} {check.Detail}");
        if (check.Level != "通过") Environment.ExitCode = 1;
    }
    return;
}
if (args is ["--test-update-cache"])
{
    UpdateCacheCases.Run();
    return;
}
if (args is ["--test-update-cache-package", var archiveForCache])
{
    UpdateCacheCases.TestRelease(archiveForCache);
    return;
}
if (args is ["--check-event-subscriptions"] or ["--observe-local-isolation"])
{
    // Short lived and scoped exclusively to installed product images. Never
    // set global audit options or install any filter. Return status by exit code.
    using var events = new WfpEvents();
    var testImage = WfpNative.ApplicationId(GuardProtocol.RouteTestWorker);
    events.SyncSubscription([testImage, WfpNative.ApplicationId(GuardProtocol.Worker)]);
    bool registered = events.Subscribed && events.SubscribedAppIdCount == 2;
    Console.WriteLine($"Two test subscriptions: {registered}, status=0x{events.LastSubscriptionError:X8}");
    if (!registered) Environment.ExitCode = events.LastSubscriptionError != 0
        ? unchecked((int)events.LastSubscriptionError) : 1;
    else if (args[0] == "--observe-local-isolation")
    {
        // Consume only matching test-image outbound deny IDs. A missing event
        // is inconclusive even when the sockets behaved as expected.
        using var reader = new WfpNative.Engine(false);
        foreach (var rule in WfpPolicy.RouteTestBaseline(testImage))
        {
            if (rule.Layer != WfpNative.Connect4 && rule.Layer != WfpNative.Connect6) continue;
            if (!WfpGuard.Exists(reader, rule, out ulong id) || id == 0)
            {
                Environment.ExitCode = 4001;
                return;
            }
            events.RegisterFilter(id, "route-test", "loopback test");
        }
        var started = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        bool observed = false;
        for (int n = 0; n < 80 && !observed; ++n)
        {
            await Task.Delay(200);
            observed = events.Snapshot().Recent.Any(e => e.TimestampMs >= started &&
                e.Subject == "route-test" && e.Protocol == "TCP" && e.RemoteKind == "本机回环");
        }
        if (!observed) Environment.ExitCode = 4002;
    }
    events.Unsubscribe();
    Console.WriteLine($"Unsubscribe status=0x{events.LastUnsubscribeError:X8}");
    if (events.LastUnsubscribeError != 0 || events.Subscribed) Environment.ExitCode = 4003;
    return;
}
if (args is ["--installed-loopback-isolation", var fixtureImage])
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(34));
    var token = deadline.Token;
    string fixturePath = Path.GetFullPath(fixtureImage);
    if (fixturePath.Equals(GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase) ||
        fixturePath.Equals(GuardProtocol.RouteTestWorker, StringComparison.OrdinalIgnoreCase))
        throw new InvalidDataException("Use the local build fixture as the control.");
    using var fixture = await LiveRouteTest.PinAsync(fixturePath, token);
    using var test = await LiveRouteTest.PinAsync(GuardProtocol.RouteTestWorker, token);
    List<string> notes = [];
    await LocalRouteIsolation.CheckAsync(fixturePath, false, notes, token);
    Console.WriteLine("PASS isolated fixture can reach the local control targets.");
    await LocalRouteIsolation.VerifyAsync(GuardProtocol.RouteTestWorker, notes, token);
    foreach (string note in notes) Console.WriteLine(note);
    Console.WriteLine("PASS installed restricted test image and ordinary process loopback comparison.");
    return;
}
if (args is ["--native-vpn-reader-check"])
{
    if (!NativeVpnConnection.LayoutValid ||
        NativeVpnConnection.Find("RouteProtect.Tests." + Guid.NewGuid().ToString("N"), default).Length != 0)
        throw new InvalidOperationException("Unexpected RAS result.");
    if (!NativeVpnInterface.LayoutValid) throw new InvalidOperationException("Unexpected unicast table layout.");
    var loopbackProjection = new NativeVpnInterface.Projection(2, IPAddress.Loopback, IPAddress.IPv6Loopback);
    var loopbackRows = NativeVpnInterface.ReadRows(loopbackProjection, default);
    if (!loopbackRows.Any(r => r.Address.Equals(IPAddress.Loopback)))
        throw new InvalidOperationException("No IPv4 loopback address in the Windows unicast table.");
    foreach (var localRow in loopbackRows)
    {
        var byIndex = new WfpNative.IfRow2 { InterfaceIndex = localRow.Index };
        string? alias = NetworkChecks.ReadInterfaceName(localRow.Luid);
        if (alias == null || !NetworkChecks.MatchesInterfaceName(localRow.Luid, alias, NetworkChecks.ReadInterfaceName) ||
            NetworkChecks.MatchesInterfaceName(localRow.Luid, alias + "-other", NetworkChecks.ReadInterfaceName))
            throw new InvalidOperationException("Interface alias mismatch.");
        if (!IPAddress.IsLoopback(localRow.Address) || localRow.Index <= 0 || localRow.Luid == 0 ||
            WfpNative.GetIfEntry2(ref byIndex) != 0 || byIndex.Type != 24 ||
            byIndex.InterfaceLuid != localRow.Luid || WfpNative.IsVirtualInterfaceUp(localRow.Luid))
            throw new InvalidOperationException("Loopback interface identity mismatch.");
    }
    if (NativeVpnInterface.Match(loopbackProjection, loopbackRows, (_, _) => true).Binding.Luid != 0)
        throw new InvalidOperationException("Loopback mistaken for a VPN interface.");
    Console.WriteLine("PASS Windows RAS enumeration, absent profile, real unicast table and loopback LUID rejection (read-only).");
    return;
}
if (args is ["--inspection-pipe-cold", var inspectionSid])
{
    await RouteInspectionPipeCases.CheckColdPipeAsync(new SecurityIdentifier(inspectionSid));
    return;
}
if (args is ["--ingress-live-check", var installedPort] && int.TryParse(installedPort, out int livePort))
{
    await IngressLiveCheck.Run(livePort);
    return;
}
if (args is ["--managed-route-tests", var testWorker])
{
    ManagedRoutePolicyCases.Run();
    ManagedWfpEncodingCases.CheckEncoding();
    WindowsRouteProviderCases.Run();
    RouteInspectionCases.Run();
    await RunIngressTests();
    RouteEgressCases.Run();
    RouteBaselineCases.Run();
    await RouteInspectionPipeCases.RunAsync();
    await ManagedRouteCases.Run();
    await ManagedRouteCases.EngineCheck(Path.GetFullPath(testWorker));
    await WorkerCases.RunAsync(testWorker);
    return;
}
if (args.Length > 0 && args[0].StartsWith("--managed-", StringComparison.Ordinal))
{
    Console.Error.WriteLine("Expected --managed-route-tests <worker>.");
    Environment.ExitCode = 2;
    return;
}
if (args is ["--verify-assets", var packageDirectory])
{
    ReleaseAssets.Verify(packageDirectory);
    return;
}

static void Check(bool pass, string name)
{
    if (!pass) throw new InvalidOperationException(name);
}
static async Task TestExitDuringBlockRefresh()
{
    var dir = Directory.CreateTempSubdirectory("ppc-exit-block-");
    try
    {
        var store = new Storage(dir.FullName);
        store.Save(new Settings { BlockOnExit = true }, true);
        var guard = new SimulatedGuard();
        using var session = new Session(guard, new SimulatedEnvironment());
        using var controller = new DesktopController(store, session: session);
        bool initialCanCancel = true;
        guard.BlockResponse = token =>
        {
            initialCanCancel = token.CanBeCanceled;
            return Task.FromResult(new Reply(true, "Ready", "current", true));
        };
        var initial = await session.Halt("establish persistent protection", true);
        Check(!initialCanCancel && initial.State == GuardState.Manual,
            "initial Block must finish re-arming the service before shutdown can cancel a refresh");
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<Reply>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool cancelled = false;
        guard.BlockResponse = async token =>
        {
            started.TrySetResult();
            try { return await response.Task.WaitAsync(token); }
            catch (OperationCanceledException) { cancelled = true; throw; }
        };
        Task check = controller.CheckAsync();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var timer = Stopwatch.StartNew();
        controller.Dispose();
        timer.Stop();
        response.TrySetResult(new Reply(true, "Ready", "current", true));
        await check.WaitAsync(TimeSpan.FromSeconds(3));
        Check(cancelled && timer.ElapsedMilliseconds < 1500 && !guard.Connected && guard.ReleaseAttempts == 0 && guard.BlockCalls == 2,
            $"exit waited for Block refresh: {timer.ElapsedMilliseconds} ms, cancelled={cancelled}, blocks={guard.BlockCalls}, releases={guard.ReleaseAttempts}");
        Console.WriteLine($"PASS exit during outstanding Block refresh ({timer.ElapsedMilliseconds} ms), no Release");
    }
    finally { dir.Delete(recursive: true); }
}

L10n.SetLanguage(AppLanguage.Zh);
await TestExitDuringBlockRefresh();
WfpTests.Run();
Console.WriteLine("PASS native WFP ABI, rule identities, port reservation and exact exceptions (offline)");
ClaudeCodeCases.Run();
Console.WriteLine("PASS Claude Code discovery, offline Anthropic signature checks, extra paths and protocol");
ThirdPartyCatalogCases.Run();
HermesDiscoveryCases.Run();
NativeHarnessCases.Run();
ThirdPartyMonitorCases.Run();
ThirdPartyCases.Run();
Console.WriteLine("PASS desktop apps and Hermes, OpenCode, Goose host detection, observations and proxy launch options");
UpdateCases.Run();
Console.WriteLine("PASS SemVer comparison, GitHub release parsing, SHA-256 verification and Zip-Slip defense");
UpgradeCases.Run();
CoworkStorageCases.Run();
CoworkHistoryCases.Run();
CoworkCases.Run();
Console.WriteLine("PASS Cowork direct and Store services, dual installs, VM identity, storage, history and TCP ownership");
ServiceSignatureCases.Run();
await StoreDesktopCases.Run();
Console.WriteLine("PASS Microsoft Store Desktop identity, dual installations, update and scope revocation (simulated)");
Console.WriteLine("PASS Claude Code service signature recovery and revocation");
Console.WriteLine("PASS ExitPolicy, STUN RFC 5389 probe, ProcessHygiene, ProtectedBrowser and CliIntegration");
await ClaudeExitCases.Run();
Console.WriteLine("PASS scoped Claude exit, confirmation snapshot and graceful shutdown (simulated)");
AdapterCases.Run();
Console.WriteLine("PASS v2rayN and Mihomo selections, DIRECT and ambiguous nodes, unsafe config, system proxy");
await TrafficCases.Run();
Console.WriteLine("PASS process IPv4/IPv6 snapshots, stale streams and Windows event evidence");
await RecoveryCases.Run();
GuardLeaseCases.Run();
await LoopbackDrainCases.Run();
Console.WriteLine("PASS retired tunnel peer checks, PID and address mismatch, live self-connection exclusion");
Console.WriteLine("PASS activation concurrency, live observations, renewal failures and guard lease expiry");
Console.WriteLine("PASS periodic HTTPS recheck, automatic TCP drain recovery and stable blocked-state launch audit");
await RemoteCases.Run();
Console.WriteLine("PASS offline fixtures for address families, service status, latency, reputation and refusal");
await NodeRatingCases.Run();
Console.WriteLine("PASS RIPEstat prefix, ASN, cache and per-exit isolation (offline fixtures)");
await LoginPathCases.Run();
Console.WriteLine("PASS login routes, paired exit checks and cancellation (offline fixtures)");
PathProxyCases.Run();
ManagedRoutePolicyCases.Run();
ManagedWfpEncodingCases.CheckEncoding();
WindowsRouteProviderCases.Run();
RouteInspectionCases.Run();
await RunIngressTests();
RouteEgressCases.Run();
RouteBaselineCases.Run();
await RouteInspectionPipeCases.RunAsync();
await ManagedRouteCases.Run();

static async Task RunIngressTests()
{
    IngressWfpCases.Run();
    IngressMonitorCases.Run();
    await IngressDnsCases.RunAsync();
    await DesktopIngressCases.RunAsync();
    await RunIngressLeaseTests();
    Console.WriteLine("Desktop ingress policy, DNS, TLS relay and recovery passed.");
}

static async Task RunIngressLeaseTests()
{
    var options = new Settings { DesktopIngress = true, SyncDesktopProxyPolicy = false };
    Check(!new Settings().DesktopIngress, "Desktop ingress must be explicit");
    foreach (var noAck in new[] { "Prepare", "Enable", "Renew", "DNS", "policy", "" })
    {
        var guard = new SimulatedGuard { SkipIngressAck = noAck };
        var env = new SimulatedEnvironment { IngressDnsOk = noAck != "DNS", PolicyClear = noAck != "policy" };
        using var session = new Session(guard, env);
        Task<Dashboard> Tick(bool manual = false) => session.Step(options, manual, true, true, _ => { }, default);
        await Tick();
        var result = await Tick();
        if (noAck is "Prepare" or "Enable" or "DNS" or "policy")
        {
            Check(!session.Live && !guard.Enabled && result.DesktopIngressPort == 0 &&
                (noAck == "Enable" || guard.EnableCalls == 0), "Unsafe admission: " + noAck);
            continue;
        }
        int port = GuardProtocol.IngressPort(env.LastPort);
        Check(port > 0 && result.DesktopIngressPort == port && session.Live && guard.Enabled &&
            guard.LastPrepare?.DesktopIngressPort == port && LocalPorts.Owner(port) == Environment.ProcessId,
            "Dedicated route not live: " + result.State);
        var next = await Tick();
        if (noAck == "Renew")
        {
            Check(!session.Live && !guard.Enabled && next.DesktopIngressPort == 0, "Stale route survived Renew");
            continue;
        }
        Check(guard.RenewCalls > 0 && next.DesktopIngressPort == port && env.LastIngressSample == port,
            "Missing Desktop route sample");
        session.PrepareLaunch(() => true, out var launch);
        Check(launch != null, "Routed launch unavailable");
        launch!();
        Check(env.RoutedPort == port, "Launcher used HTTP worker instead of TLS ingress");
        session.NotifyNetworkChanged("test");
        Check(!session.Live && LocalPorts.IsFree(port), "Network change left route open");
        await Tick();
        Check(!guard.Enabled, "Route was not revoked on network change");
        env.Running = true;
        for (int i = 0; i < 3 && !session.Live; ++i) await Tick();
        Check(session.Live && session.DesktopIngressPort == port, "Could not restore port while Desktop was open");
        bool expired = false;
        try { launch(); } catch (OperationCanceledException) { expired = true; }
        Check(expired, "Old launcher reused new route");
        await Tick(true);
        Check(!session.Live && !guard.Enabled && LocalPorts.IsFree(port), "Manual block left ingress open");
    }
    Console.WriteLine("PASS ingress session admission, policy, probe failures, lease, relaunch and network change (simulated service)");
}
await NetworkPathCases.Run();
await DiagnosticCases.Run();
Console.WriteLine("PASS diagnostic levels, closed channel, local fault simulation, reporting, history and expiry");
foreach (var ip in new[] { "::", "::1", "::ffff:1.1.1.1", "fc00::1", "fe80::1", "0.0.0.0", "127.0.0.2", "192.168.1.1", "172.21.1.1", "169.254.169.254", "100.64.0.1", "198.18.1.1", "224.0.0.1" })
    Check(!GuardProtocol.PublicIp(IPAddress.Parse(ip)), "private or synthetic endpoint allowed");
using (var data = new MemoryStream())
{
    var message = new Request("Prepare", 33000, "1.1.1.1", 443);
    await GuardProtocol.Write(data, message, default);
    data.Position = 0;
    Check(await GuardProtocol.Read<Request>(data, default) == message, "failed protocol round trip");
    using var oversized = new MemoryStream([1, 16, 0, 0]);
    try { await GuardProtocol.Read<Request>(oversized, default); throw new Exception("oversized request"); }
    catch (InvalidDataException) { }
}
Console.WriteLine("PASS private endpoint rejection and bounded IPC framing");
var pipeName = "RouteProtect.Test." + Guid.NewGuid().ToString("N");
// Keep WindowsIdentity out of the entry method's JIT dependencies so the
// --inspection-pipe-cold child starts without System.Security.Claims loaded.
static PipeSecurity TestPipeSecurity()
{
    using var identity = WindowsIdentity.GetCurrent();
    var security = new PipeSecurity();
    security.AddAccessRule(new PipeAccessRule(identity.User!,
        PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
    return security;
}
var acl = TestPipeSecurity();
using (var localServer = NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, 1,
           PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 8192, 8192, acl))
using (var timeout = new CancellationTokenSource(3000))
{
    var accepting = localServer.WaitForConnectionAsync(timeout.Token);
    using var client = WindowsGuard.OpenVerifiedPipe(pipeName, (uint)Environment.ProcessId);
    await accepting;
    await GuardProtocol.Write(client, new Request("Block"), timeout.Token);
    Check((await GuardProtocol.Read<Request>(localServer, timeout.Token)).Op == "Block", "pipe connect");
    await GuardProtocol.Write(localServer, new Reply(true, "test"), timeout.Token);
    Check((await GuardProtocol.Read<Reply>(client, timeout.Token)).Ok, "pipe reply");
}
Console.WriteLine("PASS local named-pipe ACL, PID verification and round trip");
{
    var simulated = new SimulatedGuard();
    using var guarded = new Session(simulated, new SimulatedEnvironment());
    var preferences = new Settings { ThirdPartyApps = "orca", ProtectClaudeCode = false };
    async Task<Dashboard> AppTick(bool manual = false) =>
        await guarded.Step(preferences, manual, true, true, _ => { }, default);
    var starting = await AppTick();
    Check(starting.State == GuardState.Switching && starting.ThirdPartyApps is ["orca"] && !simulated.Enabled,
        "app rules must be installed before checking the tunnel");
    var ready = await AppTick();
    Check(ready.State == GuardState.Protected && ready.ThirdPartyApps is ["orca"] &&
        simulated.LastPrepare is { ProtectClaudeCode: false }, "app selection independent of CLI access");
    Check((await AppTick(true)) is { State: GuardState.Manual, ThirdPartyApps: ["orca"] } && !simulated.Enabled,
        "manual block retains app scope");
    simulated.LostAppRules = true;
    await guarded.QueryEventsAsync(default);
    Check(guarded.WithCurrentAppScope(ready).ThirdPartyApps is [],
        "lost application rules invalidate stale dashboard badges on event refresh");
    preferences = preferences with { ThirdPartyApps = "" };
    Check((await AppTick(true)).ThirdPartyApps is [] && simulated.SelectedApps is [],
        "explicit deselection reaches the service even under manual block");
    string cli = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "PpcTestNoFile", "claude.exe");
    preferences = preferences with { ClaudeCodePaths = cli };
    Check((await AppTick(true)).State == GuardState.Manual &&
        simulated.LastBlock?.ExtraClaudeCodePaths is [var configuredCli] && configuredCli == cli,
        "manual blocking must update the service with new custom CLI paths");
    preferences = preferences with { ClaudeCodePaths = "" };
    Check((await AppTick(true)).State == GuardState.Manual && simulated.LastBlock?.ExtraClaudeCodePaths is [],
        "manual blocking must clear removed custom CLI paths");
}
var runtime = new SimulatedEnvironment();
var channel = new SimulatedGuard();
using var session = new Session(channel, runtime);
async Task<GuardState> Tick(bool manual = false)
{
    var result = await session.Step(new(), manual, true, true, _ => { }, default);
    Check((result.State is GuardState.Protected or GuardState.Audit) == channel.Enabled, "state drift");
    Check(result.State == GuardState.Unknown || result.RulesOk, "overstated protection");
    return result.State;
}
Check(await Tick() == GuardState.Switching && !channel.Enabled, "startup must be closed");
Check(await Tick() == GuardState.Protected && channel.Enabled, "two samples");
runtime.SampleAvailable = false;
Check(await Tick() == GuardState.Blocked && !channel.Enabled && !runtime.Worker!.Healthy, "missing live TCP evidence allowed");
runtime.SampleAvailable = true;
runtime.UnsafeSample = true;
Check(await Tick() == GuardState.Blocked && !channel.Enabled, "lingering TCP before Prepare");
runtime.UnsafeSample = false;
Check(await Tick() == GuardState.Protected, "recovery after stale TCP");
runtime.UnsafeSample = true;
Check(await Tick() == GuardState.Blocked && !channel.Enabled, "unexpected live TCP did not revoke");
runtime.UnsafeSample = false;
Check(await Tick() == GuardState.Protected, "recovery after unexpected TCP");
var old = runtime.Worker;
runtime.Node = "B";
Check(await Tick() == GuardState.Switching && !channel.Enabled && !old!.Healthy, "old tunnel survived");
runtime.Node = "C";
Check(await Tick() == GuardState.Switching && !channel.Enabled, "unstable revision");
Check(await Tick() == GuardState.Protected && runtime.Worker!.Node == "C", "last selection");
runtime.Direct = true;
Check(await Tick() == GuardState.Blocked && !channel.Enabled, "DIRECT did not revoke");
runtime.Direct = false;
Check(await Tick() == GuardState.Switching && await Tick() == GuardState.Protected, "automatic recovery");
Check(await Tick(true) == GuardState.Manual && await Tick(true) == GuardState.Manual && !channel.Enabled, "manual auto-resumed");
Check(await Tick() == GuardState.Switching && await Tick() == GuardState.Protected, "manual resume");
runtime.Package = "updated";
Check(await Tick() == GuardState.Unknown && !channel.Enabled, "updated package");
runtime.Package = "current";
channel.Available = false;
Check(await Tick() == GuardState.Unknown && !channel.Enabled, "missing service");
var unavailable = await session.Step(new(), false, true, false, _ => { }, default);
Check(unavailable is { State: GuardState.Unknown, RulesOk: false, TunnelOk: false } &&
    unavailable.Reason.Contains("保护服务") && !unavailable.Reason.Contains("Claude 版本"),
    "a detected proxy with no guard connection must point to the service, not a Claude version mismatch");
channel.Available = true;
channel.Mode = "Unverified";
Check(await Tick() == GuardState.Blocked && !channel.Enabled, "unverified app opened");
channel.Mode = "Audit";
Check(await Tick() == GuardState.Blocked, "pending approval cached until service restart");
channel.Dispose();
Check(await Tick() == GuardState.Switching && await Tick() == GuardState.Audit, "lab must never be green");
runtime.Worker!.Dispose();
Check(await Tick() == GuardState.Blocked && !channel.Enabled, "lost worker");
runtime.Flapping = true;
Check(await Tick() == GuardState.Blocked && !channel.Enabled, "late selection changed");
{
    var exitEnv = new SimulatedEnvironment();
    var exitGuard = new SimulatedGuard();
    var querySettings = new Settings { QueryIp = true };
    Queue<(string Ip, string Country)> lookups = new([("1.1.1.1", "US"), ("", ""), ("8.8.8.8", "JP")]);
    exitEnv.NextLookup = () => lookups.Dequeue();
    using var exitSession = new Session(exitGuard, exitEnv);
    var s1 = await exitSession.Step(querySettings, false, true, true, _ => { }, default);
    Check(s1.State == GuardState.Switching, "exit test startup");
    var s2 = await exitSession.Step(querySettings, false, true, true, _ => { }, default);
    Check(s2.State == GuardState.Protected && s2.Ip == "1.1.1.1" && s2.Country == "US", "initial exit lookup");
    var s3 = await exitSession.Step(querySettings, false, true, true, _ => { }, default);
    Check(s3.State == GuardState.Protected && s3.LastKnownExit == ("1.1.1.1", "US") &&
        s3.Ip == "" && s3.Country == "" && s3.Ratings == NodeRatings.Empty,
        "a failed non-strict refresh must retain only a historical exit, without current scores");
    var s4 = await exitSession.Step(querySettings, false, true, true, _ => { }, default);
    Check(s4.State == GuardState.Protected && s4.Ip == "8.8.8.8" && s4.Country == "JP" && s4.LastKnownExit is null,
        "subsequent valid lookup did not update lastExit");
    Check(lookups.Count == 0, "expected all lookups consumed");
    exitEnv.Node = "B";
    var s5 = await exitSession.Step(querySettings, false, true, true, _ => { }, default);
    Check(s5.State == GuardState.Switching && s5.Ip == "" && s5.Country == "", "node switch did not clear lastExit");
}
{
    int first = Session.PickPort();
    Check(first is >= 30000 and <= 46000, "picked port out of range");
    using var blocker = new TcpListener(IPAddress.Loopback, first) { ExclusiveAddressUse = true };
    blocker.Start();
    Check(!Session.CanBind(first), "occupied port reported bindable");
    int second = Session.PickPort();
    Check(second is >= 30000 and <= 46000 && second != first, "PickPort returned occupied or out-of-range port");

    var portEnv = new SimulatedEnvironment();
    var portGuard = new SimulatedGuard();
    using var portSession = new Session(portGuard, portEnv);
    int initialPort = portSession.View().Port;
    Check(initialPort is >= 30000 and <= 46000, "initial session port out of range");
    using var occupy = new TcpListener(IPAddress.Loopback, initialPort) { ExclusiveAddressUse = true };
    occupy.Start();
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "port test startup");
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected, "port test connect");
    int reassigned = portSession.View().Port;
    Check(reassigned is >= 30000 and <= 46000 && reassigned != initialPort && portEnv.LastPort == reassigned, "session did not avoid occupied port");

    portEnv.Running = true;
    portEnv.Node = "B";
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "port stability switch");
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected, "port stability reconnect");
    Check(portSession.View().Port == reassigned && portEnv.LastPort == reassigned, "port changed while Claude was running");

    portEnv.Running = false;
    portEnv.CodeRunning = true;
    portEnv.Node = "D";
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "code port stability switch");
    var codeStable = await portSession.Step(new(), false, true, true, _ => { }, default);
    Check(codeStable.State == GuardState.Protected && codeStable.ClaudeCodeRunning &&
        codeStable.TunnelPort == reassigned && portSession.View().Port == reassigned && portEnv.LastPort == reassigned,
        "port changed while Claude Code was running");

    portEnv.CodeRunning = false;
    portEnv.FailStartOnce = true;
    portEnv.Node = "C";
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "repick switch");
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Blocked, "simulated worker start failure");
    Check((await portSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected, "repick recovery");
    int repicked = portSession.View().Port;
    Check(repicked is >= 30000 and <= 46000 && repicked != reassigned && portEnv.LastPort == repicked, "did not repick port after worker start failure");
}
{
    int fixedPort = Session.PickPort();
    var fixedEnv = new SimulatedEnvironment();
    var fixedGuard = new SimulatedGuard { ClaudeCodeAllowed = 2, ClaudeCodeInvalid = 1 };
    using var fixedSession = new Session(fixedGuard, fixedEnv);
    var pinnedSettings = new Settings { FixedPort = fixedPort, ProtectClaudeCode = true };
    Check((await fixedSession.Step(pinnedSettings, false, true, true, _ => { }, default)).State == GuardState.Switching, "fixed port startup");
    var pinned = await fixedSession.Step(pinnedSettings, false, true, true, _ => { }, default);
    Check(pinned.State == GuardState.Protected && pinned.TunnelPort == fixedPort &&
        fixedSession.View().Port == fixedPort && fixedEnv.LastPort == fixedPort &&
        pinned.ClaudeCodeAllowed == 2 && pinned.ClaudeCodeInvalid == 1 &&
        fixedGuard.LastPrepare is { LocalPort: var pp, ProtectClaudeCode: true } && pp == fixedPort,
        "fixed port was not honored");

    await fixedSession.Halt("test");
    using var occupyFixed = new TcpListener(IPAddress.Loopback, fixedPort) { ExclusiveAddressUse = true };
    occupyFixed.Start();
    Check((await fixedSession.Step(pinnedSettings, false, true, true, _ => { }, default)).State == GuardState.Switching, "occupied fixed port re-observe");
    var blockedFixed = await fixedSession.Step(pinnedSettings, false, true, true, _ => { }, default);
    Check(blockedFixed.State == GuardState.Blocked && !fixedGuard.Enabled &&
        blockedFixed.Reason.Contains(fixedPort.ToString()) && fixedSession.View().Port == fixedPort,
        "occupied fixed port must fail closed without switching port");

    var invalidFixed = await fixedSession.Step(new Settings { FixedPort = 80 }, false, true, true, _ => { }, default);
    Check(invalidFixed.State == GuardState.Blocked && !fixedGuard.Enabled, "invalid fixed port allowed");
}
{
    var defaults = new Settings();
    Check(defaults.BlockOnExit && defaults.QueryIp, "BlockOnExit and QueryIp should default to true");
    var legacy = JsonSerializer.Deserialize<Settings>("""{"Client":"v2rayN","RetentionDays":7}""")!;
    Check(legacy.BlockOnExit && legacy.QueryIp, "legacy settings JSON without BlockOnExit/QueryIp should default to true");
    var disabledRoundTrip = JsonSerializer.Deserialize<Settings>(JsonSerializer.Serialize(new Settings { BlockOnExit = false }))!;
    Check(!disabledRoundTrip.BlockOnExit, "BlockOnExit=false round-trip failed");

    var relEnv = new SimulatedEnvironment { ServiceOnline = true };
    var relGuard = new SimulatedGuard();
    using var relSession = new Session(relGuard, relEnv);
    Check((await relSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "release test startup");
    Check((await relSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected && relGuard.Enabled, "release test connect");
    var activeWorker = relEnv.Worker!;
    var released = await relSession.ReleaseAsync(default);
    Check(released is { Ok: true, ServiceUnavailable: false } && !activeWorker.Healthy &&
        relGuard.LastOp == "Release" && !relGuard.Connected && !relGuard.Enabled,
        "ReleaseAsync must close tunnel and send Release");

    var offlineEnv = new SimulatedEnvironment { ServiceOnline = false, AbsentOrDisabled = true };
    var offlineGuard = new SimulatedGuard();
    using var offlineSession = new Session(offlineGuard, offlineEnv);
    var offlineRel = await offlineSession.ReleaseAsync(default);
    Check(offlineRel is { Ok: true, ServiceUnavailable: true } && offlineGuard.LastOp == "",
        "ReleaseAsync with no installation or intentionally disabled service should skip release");
    offlineEnv.AbsentOrDisabled = false;
    var stopped = await offlineSession.ReleaseAsync(default);
    Check(stopped is { Ok: false, ServiceUnavailable: true } && offlineGuard.LastOp == "",
        "an installed but stopped service cannot confirm removal of persistent rules");

    var failEnv = new SimulatedEnvironment { ServiceOnline = true };
    var failGuard = new SimulatedGuard { Available = false };
    using var failSession = new Session(failGuard, failEnv);
    var failRel = await failSession.ReleaseAsync(default);
    Check(failRel is { Ok: false, ServiceUnavailable: false },
        "ReleaseAsync when service fails must return Ok=false");
}
{
    // Direct UDP node (Hysteria2) session transition
    var udpEnv = new SimulatedEnvironment
    {
        SnapshotFactory = node => new ProxySnapshot
        {
            Node = node, Mode = "Rule", ApiPort = 1, Port = 2, Revision = "udp-" + node,
            UpstreamMode = "direct", UpstreamProtocol = "udp",
            Outbound = new JsonObject
            {
                ["type"] = "hysteria2", ["server"] = "1.1.1.1", ["server_port"] = 443,
                ["password"] = "fixture", ["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = "example.com" }
            }
        }
    };
    var udpGuard = new SimulatedGuard();
    using var udpSession = new Session(udpGuard, udpEnv);
    Check((await udpSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "udp startup");
    var udpOk = await udpSession.Step(new(), false, true, true, _ => { }, default);
    Check(udpOk.State == GuardState.Protected && udpGuard.Enabled && udpEnv.RouteCalls > 0 &&
        udpGuard.LastPrepare is { UpstreamMode: "direct", UpstreamProtocol: "udp", Host: "1.1.1.1", UpstreamPort: 443 } &&
        udpSession.View() is { UpstreamMode: "direct", UpstreamProtocol: "udp" },
        "direct UDP session transition failed");

    // Loopback (LocalProxy) session transition, auto-port collision avoidance, fixed-port conflict, and upstream drop
    var loopGuard = new SimulatedGuard();
    var loopEnv = new SimulatedEnvironment();
    using var loopSession = new Session(loopGuard, loopEnv);
    int collidingPort = loopSession.View().Port;
    loopEnv.SnapshotFactory = node => new ProxySnapshot
    {
        Node = "HTTP · 127.0.0.1:" + collidingPort, Mode = "指定端口", Port = collidingPort, ApiPort = 0,
        Revision = "loop-" + node, UpstreamMode = "loopback", UpstreamProtocol = "tcp", UpstreamOwnerPid = 999,
        Outbound = new JsonObject { ["type"] = "http", ["server"] = "127.0.0.1", ["server_port"] = collidingPort }
    };
    var loopSettings = new Settings { Client = "LocalProxy", ProxyEndpoint = $"127.0.0.1:{collidingPort}" };
    Check((await loopSession.Step(loopSettings, false, true, true, _ => { }, default)).State == GuardState.Switching, "loopback startup");
    var loopReady = await loopSession.Step(loopSettings, false, true, true, _ => { }, default);
    Check(loopReady.State == GuardState.Protected && loopGuard.Enabled && loopEnv.RouteCalls == 0 &&
        loopEnv.LastPort != collidingPort &&
        loopGuard.LastPrepare is { UpstreamMode: "loopback", UpstreamProtocol: "tcp", Host: "127.0.0.1", UpstreamPort: var lp, LocalPort: var localP } &&
        lp == collidingPort && localP == loopEnv.LastPort &&
        loopEnv.LastUpstreamMode == "loopback" &&
        loopSession.View() is { UpstreamMode: "loopback", RemotePort: var vrp } && vrp == collidingPort,
        "loopback session failed or did not avoid colliding port");
    // Renew succeeds without calling Route
    Check((await loopSession.Step(loopSettings, false, true, true, _ => { }, default)).State == GuardState.Protected &&
        loopEnv.RouteCalls == 0, "loopback renew failed");
    // Upstream drop fails closed immediately
    loopEnv.VerifyFailure = "本机代理监听进程已退出或发生变化。";
    var loopDrop = await loopSession.Step(loopSettings, false, true, true, _ => { }, default);
    Check(loopDrop.State == GuardState.Blocked && !loopGuard.Enabled && !loopEnv.Worker!.Healthy,
        "loopback upstream drop did not fail closed");
    // Fixed port colliding with upstream proxy fails closed
    loopEnv.VerifyFailure = null;
    var collideFixedSettings = loopSettings with { FixedPort = collidingPort };
    Check((await loopSession.Step(collideFixedSettings, false, true, true, _ => { }, default)).State == GuardState.Switching,
        "loopback fixed collision re-observe");
    var collideBlocked = await loopSession.Step(collideFixedSettings, false, true, true, _ => { }, default);
    Check(collideBlocked.State == GuardState.Blocked && !loopGuard.Enabled &&
        collideBlocked.Reason.Contains("不能与上级本地代理端口相同"),
        "loopback colliding fixed port was not rejected");

    // Interface (VpnInterface) session transition and fail-closed on VPN drop
    const ulong sampleLuid = 0x0006008003000099UL;
    var vpnGuard = new SimulatedGuard();
    var vpnEnv = new SimulatedEnvironment
    {
        SnapshotFactory = node => new ProxySnapshot
        {
            Node = "VPN 网卡 · WireGuard", Mode = "VPN 网卡", Port = 0, ApiPort = 0, Revision = "vpn-" + node,
            UpstreamMode = "interface", UpstreamProtocol = "tcp", InterfaceLuid = sampleLuid,
            AdapterName = "WireGuard", WorkerLocalIps = ["10.8.0.2", "fd00::2"],
            Outbound = new JsonObject { ["type"] = "direct", ["bind_interface"] = "WireGuard" }
        }
    };
    using var vpnSession = new Session(vpnGuard, vpnEnv);
    var vpnSettings = new Settings { Client = "VpnInterface", VpnAdapter = "WireGuard" };
    Check((await vpnSession.Step(vpnSettings, false, true, true, _ => { }, default)).State == GuardState.Switching, "vpn startup");
    var vpnReady = await vpnSession.Step(vpnSettings, false, true, true, _ => { }, default);
    Check(vpnReady.State == GuardState.Protected && vpnGuard.Enabled && vpnEnv.RouteCalls == 0 &&
        vpnGuard.LastPrepare is { UpstreamMode: "interface", UpstreamProtocol: "tcp", Host: "", UpstreamPort: 0, InterfaceLuid: sampleLuid } &&
        vpnEnv.LastUpstreamMode == "interface" &&
        vpnEnv.LastWorkerLocalIps is { Count: 2 } ips && ips.Contains(IPAddress.Parse("10.8.0.2")) &&
        vpnSession.View() is { UpstreamMode: "interface", AdapterName: "WireGuard", WorkerLocalIps.Length: 2 },
        "interface session transition failed");
    Check((await vpnSession.Step(vpnSettings, false, true, true, _ => { }, default)).State == GuardState.Protected &&
        vpnEnv.RouteCalls == 0, "interface renew failed");
    vpnEnv.VerifyFailure = "所选 VPN 虚拟网卡已断开或不可用。";
    var vpnDrop = await vpnSession.Step(vpnSettings, false, true, true, _ => { }, default);
    Check(vpnDrop.State == GuardState.Blocked && !vpnGuard.Enabled && !vpnEnv.Worker!.Healthy,
        "interface drop did not fail closed");

    // Hard Exit Policy Auto-Cut (unsupported country, country allowlist, locked CIDR, and matching pass)
    async Task<Dashboard> RunExitPolicyScenario(Settings policySettings, (string Ip, string Country) exitInfo)
    {
        var g = new SimulatedGuard();
        var e = new SimulatedEnvironment { NextLookup = () => exitInfo };
        using var s = new Session(g, e);
        Check((await s.Step(policySettings, false, true, true, _ => { }, default)).State == GuardState.Switching, "policy startup");
        var res = await s.Step(policySettings, false, true, true, _ => { }, default);
        if (res.State == GuardState.Blocked)
            Check(!g.Enabled && g.EnableCalls == 0 && !e.Worker!.Healthy, "auto-cut must block before Enable and stop worker");
        return res;
    }
    var cnCut = await RunExitPolicyScenario(new Settings { AutoBlockUnsafeExit = true }, ("203.0.113.10", "CN"));
    Check(cnCut.State == GuardState.Blocked && cnCut.Reason.Contains("出口风控已自动熔断"), "CN exit was not auto-cut");
    var deCut = await RunExitPolicyScenario(new Settings { AutoBlockUnsafeExit = true, AllowedCountries = "US, JP" }, ("203.0.113.10", "DE"));
    Check(deCut.State == GuardState.Blocked && deCut.Reason.Contains("出口风控已自动熔断"), "non-allowlisted exit was not auto-cut");
    var ipCut = await RunExitPolicyScenario(new Settings { AutoBlockUnsafeExit = true, LockedExitIp = "203.0.113.0/24" }, ("198.51.100.5", "US"));
    Check(ipCut.State == GuardState.Blocked && ipCut.Reason.Contains("出口风控已自动熔断"), "CIDR mismatch was not auto-cut");
    var usPass = await RunExitPolicyScenario(
        new Settings { AutoBlockUnsafeExit = true, AllowedCountries = "US, JP", LockedExitIp = "203.0.113.0/24" },
        ("203.0.113.42", "US"));
    Check(usPass.State == GuardState.Protected, "matching allowed exit was falsely auto-cut");

    foreach (var failure in new[] { "empty", "region", "fault", "cancel" })
    {
        var guard = new SimulatedGuard();
        var env = new SimulatedEnvironment { NextLookup = () => ("1.1.1.1", "US") };
        var strict = new Settings { AutoBlockUnsafeExit = true, AllowedCountries = "US", LockedExitIp = "1.1.1.1" };
        using var strictSession = new Session(guard, env);
        async Task<Dashboard> StepStrict(bool manualCheck = false) =>
            await strictSession.Step(strict, false, true, manualCheck, _ => { }, default);
        Check((await StepStrict()).State == GuardState.Switching && (await StepStrict()).State == GuardState.Protected,
            "strict recheck startup");
        var pending = new TaskCompletionSource<(string, string)>();
        env.Worker!.PendingLookup = pending.Task;
        Check((await StepStrict(true)).State == GuardState.Protected && guard.Enabled, "pending lookup blocked prematurely");
        if (failure == "fault") pending.SetException(new IOException("lookup failed"));
        else if (failure == "cancel") pending.SetCanceled();
        else pending.SetResult(failure == "empty" ? ("", "") : ("1.1.1.1", "XX"));
        var cut = await StepStrict();
        Check(cut.State == GuardState.Blocked && cut.Issue == GuardIssue.ExitPolicy && !guard.Enabled && cut.Ip == "",
            $"strict refresh reused a previously allowed exit after {failure}");
        Check((await StepStrict()).State == GuardState.Blocked && guard.EnableCalls == 1,
            "regular monitoring must not clear the policy block");
    }
    // Always-on exit lookup even with default Settings (QueryIp=true by default)
    {
        var gAuto = new SimulatedGuard();
        var eAuto = new SimulatedEnvironment { NextLookup = () => ("1.1.1.1", "US") };
        using var sAuto = new Session(gAuto, eAuto);
        Check((await sAuto.Step(new Settings(), false, true, false, _ => { }, default)).State == GuardState.Switching, "auto lookup startup");
        var liveAuto = await sAuto.Step(new Settings(), false, true, false, _ => { }, default);
        Check(liveAuto.State == GuardState.Protected && liveAuto.Ip == "1.1.1.1" && liveAuto.Country == "US",
            "Session must automatically look up exit IP/country when tunnel becomes live");
    }

    // BootGuard + Events IPC metadata propagation in Session
    var bootGuard = new SimulatedGuard
    {
        SimulatedDrops = 5,
        SimulatedEvents = [new WfpDropEvent(1765770000000L, "Claude Desktop", "TCP", "公网 IPv4", 443, "禁止直连外网")],
        SimulatedEventsSubscribed = true
    };
    var bootEnv = new SimulatedEnvironment();
    using var bootSession = new Session(bootGuard, bootEnv);
    var bootSettings = new Settings { BootGuard = true };
    Check((await bootSession.Step(bootSettings, false, true, true, _ => { }, default)).State == GuardState.Switching, "boot startup");
    var bootReady = await bootSession.Step(bootSettings, false, true, true, _ => { }, default);
    Check(bootReady.State == GuardState.Protected && bootReady.BootGuardActive &&
        bootReady.EventsSubscribed && bootReady.BlockedDropsTotal == 5 &&
        bootGuard.LastPrepare is { BootGuard: true },
        "BootGuard or Events metadata not propagated");
    var queried = await bootSession.QueryEventsAsync(default);
    Check(queried.Total == 5 && queried.Recent.Length == 1 && queried.Subscribed && queried.BootGuard,
        "Session.QueryEventsAsync failed");

    // Network-change instant pause on AutoBlockUnsafeExit (zero 30s blind spot, re-verifies before Enable)
    {
        var netGuard = new SimulatedGuard();
        var netEnv = new SimulatedEnvironment { NextLookup = () => ("203.0.113.10", "US") };
        using var netSession = new Session(netGuard, netEnv);
        var strictUs = new Settings { AutoBlockUnsafeExit = true, AllowedCountries = "US" };
        Check((await netSession.Step(strictUs, false, true, false, _ => { }, default)).State == GuardState.Switching, "net-change startup");
        Check((await netSession.Step(strictUs, false, true, false, _ => { }, default)).State == GuardState.Protected && netGuard.EnableCalls == 1,
            "net-change initial protected");
        // Same proxy revision, Wi-Fi switched and exit shifted to CN
        netEnv.NextLookup = () => ("203.0.113.99", "CN");
        netSession.NotifyNetworkChanged("无线网络状态变化");
        var paused = await netSession.Step(strictUs, false, true, false, _ => { }, default);
        Check(paused.State == GuardState.Switching && !netGuard.Enabled && paused.Reason.Contains("无线网络状态变化"),
            "network change with AutoBlockUnsafeExit did not immediately Deny and re-verify");
        var recut = await netSession.Step(strictUs, false, true, false, _ => { }, default);
        Check(recut.State == GuardState.Blocked && !netGuard.Enabled && netGuard.EnableCalls == 1 &&
            recut.Reason.Contains("出口风控已自动熔断"),
            "network change re-verification did not block disallowed exit before Enable");
    }

    // Network-change in direct mode without AutoBlockUnsafeExit keeps tunnel and immediately forces fresh Probe + Lookup
    {
        var dirGuard = new SimulatedGuard();
        int lookupCount = 0;
        var dirEnv = new SimulatedEnvironment { NextLookup = () => { lookupCount++; return ("203.0.113.20", "US"); } };
        using var dirSession = new Session(dirGuard, dirEnv);
        var queryOnly = new Settings { QueryIp = true, AutoBlockUnsafeExit = false };
        Check((await dirSession.Step(queryOnly, false, true, false, _ => { }, default)).State == GuardState.Switching, "direct net startup");
        Check((await dirSession.Step(queryOnly, false, true, false, _ => { }, default)).State == GuardState.Protected, "direct net protected");
        int probesBefore = dirEnv.Worker!.ProbeCalls;
        int lookupsBefore = lookupCount;
        dirSession.NotifyNetworkChanged("网络地址变化");
        var stillProtected = await dirSession.Step(queryOnly, false, true, false, _ => { }, default);
        Check(stillProtected.State == GuardState.Protected && dirGuard.Enabled &&
            dirEnv.Worker!.ProbeCalls == probesBefore + 1 && lookupCount == lookupsBefore + 1,
            "direct mode network change did not force immediate Probe + Lookup without tearing down tunnel");
    }

    // HTTP 403 exit ban: auto-cut when AutoBlockUnsafeExit=true, clear Alert warning when false
    {
        var g403Cut = new SimulatedGuard();
        var e403Cut = new SimulatedEnvironment { NextStatusCode = 403, NextLookup = () => ("203.0.113.50", "US") };
        using var s403Cut = new Session(g403Cut, e403Cut);
        var autoCutSettings = new Settings { AutoBlockUnsafeExit = true };
        Check((await s403Cut.Step(autoCutSettings, false, true, false, _ => { }, default)).State == GuardState.Switching, "403 cut startup");
        var blocked403 = await s403Cut.Step(autoCutSettings, false, true, false, _ => { }, default);
        Check(blocked403.State == GuardState.Blocked && g403Cut.EnableCalls == 0 &&
            blocked403.Reason.Contains("出口风控已自动熔断") && blocked403.Reason.Contains("HTTP 403"),
            "HTTP 403 did not auto-cut before Enable");

        var g403Warn = new SimulatedGuard();
        var e403Warn = new SimulatedEnvironment
        {
            NextStatusCode = 403,
            NextLookup = () => ("203.0.113.50", "US"),
            NextMitmWarning = "检测到可疑 TLS 证书签发者（Charles）。",
            NextAsn = "AS64512",
            NextOrg = "Example ISP"
        };
        using var s403Warn = new Session(g403Warn, e403Warn);
        var warnSettings = new Settings { AutoBlockUnsafeExit = false };
        Check((await s403Warn.Step(warnSettings, false, true, false, _ => { }, default)).State == GuardState.Switching, "403 warn startup");
        var warned403 = await s403Warn.Step(warnSettings, false, true, false, _ => { }, default);
        Check(warned403.State == GuardState.Protected && warned403.Alert.Contains("HTTP 403") &&
            warned403.MitmWarning.Contains("Charles") &&
            warned403.Ip == "203.0.113.50" && warned403.Asn == 64512 && warned403.AsnOrg == "Example ISP",
            "HTTP 403 warning, MitmWarning, or Asn/AsnOrg not exposed on Dashboard");
    }

    // Official DesktopProxyPolicy sync via injectable callbacks (never touches real HKCU)
    {
        int applyCount = 0, restoreCount = 0, lastAppliedPort = 0;
        var polGuard = new SimulatedGuard();
        var polEnv = new SimulatedEnvironment();
        using var polSession = new Session(polGuard, polEnv,
            p => { applyCount++; lastAppliedPort = p; return (true, false, "ok"); },
            () => restoreCount++, matchesDesktopPolicy: p => p == lastAppliedPort);
        var syncOn = new Settings { SyncDesktopProxyPolicy = true };
        Check((await polSession.Step(syncOn, false, true, false, _ => { }, default)).State == GuardState.Switching, "policy sync startup");
        var polReady = await polSession.Step(syncOn, false, true, false, _ => { }, default);
        Check(polReady.State == GuardState.Protected && polReady.DesktopPolicyActive &&
            applyCount == 1 && lastAppliedPort == polReady.TunnelPort && restoreCount == 0,
            "DesktopProxyPolicy not applied on Enable");
        // Renew tick must not re-apply for same port
        var polRenew = await polSession.Step(syncOn, false, true, false, _ => { }, default);
        Check(polRenew.State == GuardState.Protected && polRenew.DesktopPolicyActive && applyCount == 1 && restoreCount == 0,
            "DesktopProxyPolicy re-applied unnecessarily on Renew");
        // Turning SyncDesktopProxyPolicy off restores immediately
        var polOff = await polSession.Step(syncOn with { SyncDesktopProxyPolicy = false }, false, true, false, _ => { }, default);
        Check(polOff.State == GuardState.Protected && !polOff.DesktopPolicyActive && restoreCount == 1,
            "DesktopProxyPolicy not restored when disabled");
        // Re-enable and halt must restore on Deny
        var polReOn = await polSession.Step(syncOn, false, true, false, _ => { }, default);
        Check(polReOn.DesktopPolicyActive && applyCount == 2, "DesktopProxyPolicy not re-applied");
        await polSession.Halt("test halt");
        Check(restoreCount == 2, "DesktopProxyPolicy not restored on Halt/Deny");
    }

    // Periodic background Probe() tolerates 1 transient failure, resets on success, and fails closed on 2 consecutive failures
    {
        var probeGuard = new SimulatedGuard();
        Queue<bool> probes = new([true, false, true, false, false]);
        var probeEnv = new SimulatedEnvironment { NextProbe = () => probes.Dequeue() };
        using var probeSession = new Session(probeGuard, probeEnv);
        Check((await probeSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "probe retry startup");
        Check((await probeSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected && probeGuard.Enabled,
            "probe retry initial protected");
        // Starts 1st periodic probe (returns false)
        Check((await probeSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected,
            "1st periodic probe launch");
        // Consumes 1st failure (tolerated!) and launches recovery probe (returns true)
        Check((await probeSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected && probeGuard.Enabled,
            "single transient periodic probe failure must not tear down tunnel");
        // Consumes recovery true (resets counter to 0) and launches next probe (returns false)
        Check((await probeSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected && probeGuard.Enabled,
            "periodic probe recovery failed");
        // Consumes 1st failure after reset (tolerated!) and launches 2nd consecutive failure probe (returns false)
        Check((await probeSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected && probeGuard.Enabled,
            "failure counter did not reset after recovery");
        // Consumes 2nd consecutive failure -> must fail closed to Blocked!
        var failedProbe = await probeSession.Step(new(), false, true, true, _ => { }, default);
        Check(failedProbe.State == GuardState.Blocked && !probeGuard.Enabled && probes.Count == 0 &&
            failedProbe.Reason.Contains("连通性检测失败"),
            "2 consecutive periodic probe failures must fail closed");
    }

    // a) Session.ReleaseAsync retries once on stale-pipe drop, does not retry when disconnected or service stopped
    {
        var staleGuard = new SimulatedGuard { FailReleaseCount = 1 };
        var staleEnv = new SimulatedEnvironment { ServiceOnline = true };
        using var staleSession = new Session(staleGuard, staleEnv);
        Check((await staleSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "stale release startup");
        Check((await staleSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected && staleGuard.Connected,
            "stale release expected connected guard");
        var rel = await staleSession.ReleaseAsync(default);
        Check(rel.Ok && !rel.ServiceUnavailable && staleGuard.ReleaseAttempts == 2,
            "Session.ReleaseAsync should retry once when pre-existing connected pipe drops mid-Release");

        // When pipe was NOT previously connected, ReleaseAsync must not do a redundant outer retry
        var freshGuard = new SimulatedGuard { FailReleaseCount = 1 };
        var freshEnv = new SimulatedEnvironment { ServiceOnline = true };
        using var freshSession = new Session(freshGuard, freshEnv);
        Check(!freshGuard.Connected, "fresh guard should start disconnected");
        var freshRel = await freshSession.ReleaseAsync(default);
        Check(!freshRel.Ok && freshGuard.ReleaseAttempts == 1,
            "Session.ReleaseAsync should not outer-retry when pipe was not previously connected");

        // When service is stopped after stale drop, must not retry
        var stoppedGuard = new SimulatedGuard { FailReleaseCount = 1 };
        var stoppedEnv = new SimulatedEnvironment { ServiceOnline = true };
        using var stoppedSession = new Session(stoppedGuard, stoppedEnv);
        Check((await stoppedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "stopped release startup");
        stoppedEnv.ServiceOnline = false;
        var stoppedRel = await stoppedSession.ReleaseAsync(default);
        Check(!stoppedRel.Ok && stoppedGuard.ReleaseAttempts == 1,
            "Session.ReleaseAsync should not retry when service is no longer running");
    }

    // b) WindowsGuard.ConnectWithRetryAsync retries transient Win32 2/231 and fails fast on 5 / PID mismatch / stopped service
    {
        int attempts = 0;
        var errors = new Queue<int>([2, 231, 2]);
        var opened = await WindowsGuard.ConnectWithRetryAsync(
            () => (true, 4242u),
            pid =>
            {
                attempts++;
                Check(pid == 4242u, "expected verified SCM PID");
                return errors.Count > 0 ? ((string?)null, errors.Dequeue()) : ("pipe-ok", 0);
            },
            default,
            maxWaitMs: 1500,
            retryDelayMs: 10);
        Check(opened == "pipe-ok" && attempts == 4, "ConnectWithRetryAsync did not recover from transient Win32 2/231");

        // ERROR_ACCESS_DENIED (5) must fail fast on attempt 1
        int deniedAttempts = 0;
        bool deniedThrew = false;
        try
        {
            await WindowsGuard.ConnectWithRetryAsync<string>(
                () => (true, 4242u),
                _ => { deniedAttempts++; return (null, 5); },
                default,
                maxWaitMs: 1500,
                retryDelayMs: 10);
        }
        catch (IOException) { deniedThrew = true; }
        Check(deniedThrew && deniedAttempts == 1, "ConnectWithRetryAsync must fail fast on ERROR_ACCESS_DENIED (5)");

        // PID verification failure (Win32Error == 0, stream == null) must fail fast on attempt 1
        int pidMismatchAttempts = 0;
        bool pidMismatchThrew = false;
        try
        {
            await WindowsGuard.ConnectWithRetryAsync<string>(
                () => (true, 4242u),
                _ => { pidMismatchAttempts++; return (null, 0); },
                default,
                maxWaitMs: 1500,
                retryDelayMs: 10);
        }
        catch (IOException) { pidMismatchThrew = true; }
        Check(pidMismatchThrew && pidMismatchAttempts == 1, "ConnectWithRetryAsync must fail fast on PID verification mismatch");

        // Stopped service must fail fast on attempt 1 without touching pipe
        int stoppedQueryCount = 0, stoppedOpenCount = 0;
        bool stoppedThrew = false;
        try
        {
            await WindowsGuard.ConnectWithRetryAsync<string>(
                () => { stoppedQueryCount++; return (false, 0u); },
                _ => { stoppedOpenCount++; return ("never", 0); },
                default,
                maxWaitMs: 1500,
                retryDelayMs: 10);
        }
        catch (IOException) { stoppedThrew = true; }
        Check(stoppedThrew && stoppedQueryCount == 1 && stoppedOpenCount == 0,
            "ConnectWithRetryAsync must fail fast when service is stopped");
    }

    // c) DesktopController ReleaseOnExitAsync graceful drain, slow-check Interrupt fallback, and failure recovery
    {
        var drainDir = Directory.CreateTempSubdirectory("rp-exit-drain-");
        try
        {
            // Case 1: Fast in-flight Check(false) drains cleanly without cancelling or disposing live pipe
            {
                var sub = Directory.CreateDirectory(Path.Combine(drainDir.FullName, "fast"));
                var s = new Storage(sub.FullName);
                s.Save(new Settings(), false);
                var g = new SimulatedGuard();
                int reads = 0;
                bool fastCancelled = false;
                var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var e = new SimulatedEnvironment
                {
                    AsyncRead = async (node, ct) =>
                    {
                        int n = Interlocked.Increment(ref reads);
                        if (n == 4)
                        {
                            entered.TrySetResult();
                            try { await Task.Delay(120, ct); }
                            catch (OperationCanceledException) { fastCancelled = true; throw; }
                        }
                        return new ProxySnapshot
                        {
                            Node = node, Mode = "Rule", ApiPort = 1, Port = 2, Revision = node,
                            Outbound = new JsonObject { ["type"] = "shadowsocks", ["server"] = "1.1.1.1", ["server_port"] = 443 }
                        };
                    }
                };
                using var sess = new Session(g, e);
                using var ctrl = new DesktopController(s, session: sess);
                ctrl.Start();
                await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var res = await ctrl.ReleaseOnExitAsync();
                Check(res.Ok && !fastCancelled && g.ReleaseSawConnected && g.DisposeCountBeforeRelease == 0 && g.ReleaseAttempts == 1,
                    $"fast drain failed: ok={res.Ok} cancelled={fastCancelled} sawConn={g.ReleaseSawConnected} dispBefore={g.DisposeCountBeforeRelease} attempts={g.ReleaseAttempts}");
            }

            // Case 2: Slow/hung in-flight Check(false) falls back to Interrupt() after 800ms drain and releases cleanly
            {
                var sub = Directory.CreateDirectory(Path.Combine(drainDir.FullName, "slow"));
                var s = new Storage(sub.FullName);
                s.Save(new Settings(), false);
                var g = new SimulatedGuard();
                int reads = 0;
                bool slowCancelled = false;
                var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var e = new SimulatedEnvironment
                {
                    AsyncRead = async (node, ct) =>
                    {
                        int n = Interlocked.Increment(ref reads);
                        if (n == 4)
                        {
                            entered.TrySetResult();
                            try { await Task.Delay(TimeSpan.FromSeconds(5), ct); }
                            catch (OperationCanceledException) { slowCancelled = true; throw; }
                        }
                        return new ProxySnapshot
                        {
                            Node = node, Mode = "Rule", ApiPort = 1, Port = 2, Revision = node,
                            Outbound = new JsonObject { ["type"] = "shadowsocks", ["server"] = "1.1.1.1", ["server_port"] = 443 }
                        };
                    }
                };
                using var sess = new Session(g, e);
                using var ctrl = new DesktopController(s, session: sess);
                ctrl.Start();
                await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var sw = Stopwatch.StartNew();
                var res = await ctrl.ReleaseOnExitAsync();
                sw.Stop();
                Check(res.Ok && slowCancelled && sw.ElapsedMilliseconds >= 650 && sw.ElapsedMilliseconds < 4000 && g.ReleaseAttempts == 1,
                    $"slow drain fallback failed: ok={res.Ok} cancelled={slowCancelled} elapsed={sw.ElapsedMilliseconds}ms attempts={g.ReleaseAttempts}");
            }

            // Case 3: Failed ReleaseAsync resets releasing=0 and resumes Watch() monitoring cleanly
            {
                var sub = Directory.CreateDirectory(Path.Combine(drainDir.FullName, "recover"));
                var s = new Storage(sub.FullName);
                s.Save(new Settings(), false);
                var g = new SimulatedGuard { FailReleaseCount = 10 };
                int reads = 0;
                var firstProtected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var resumedRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                int failMarker = 0;
                var e = new SimulatedEnvironment
                {
                    AsyncRead = (node, _) =>
                    {
                        int n = Interlocked.Increment(ref reads);
                        int marker = Volatile.Read(ref failMarker);
                        if (marker > 0 && n > marker) resumedRead.TrySetResult();
                        return Task.FromResult(new ProxySnapshot
                        {
                            Node = node, Mode = "Rule", ApiPort = 1, Port = 2, Revision = node,
                            Outbound = new JsonObject { ["type"] = "shadowsocks", ["server"] = "1.1.1.1", ["server_port"] = 443 }
                        });
                    }
                };
                using var sess = new Session(g, e);
                using var ctrl = new DesktopController(s, session: sess);
                ctrl.Changed += d => { if (d.State == GuardState.Protected) firstProtected.TrySetResult(); };
                ctrl.Start();
                await firstProtected.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var failedRes = await ctrl.ReleaseOnExitAsync();
                Check(!failedRes.Ok, "expected failed release when guard rejects Release");
                Volatile.Write(ref failMarker, Volatile.Read(ref reads));
                await resumedRead.Task.WaitAsync(TimeSpan.FromSeconds(3));
                g.FailReleaseCount = 0;
                var retryRes = await ctrl.ReleaseOnExitAsync();
                Check(retryRes.Ok, "expected subsequent ReleaseOnExitAsync to succeed after recovery");
            }
        }
        finally
        {
            try { drainDir.Delete(recursive: true); } catch { }
        }
    }
    Console.WriteLine("PASS exit release retry, WindowsGuard pipe-open retry, and DesktopController drain/recovery");

    // Feature 2: Desktop-optional pre-protection, WfpPolicy empty claude, GuardService.EvaluateReleaseMode,
    // Session seamless auto-adoption + fail-closed unverified, TrafficMonitor.Scope & LocalChecks.Compatibility
    {
        // (a) WfpPolicy with empty claude ([]) denies PackageSid, worker, claudeCodeDeny and permits ONLY claudeCodeAllow on Enable
        byte[] sid = [2], worker = [3], codeValid = [6], codeInvalid = [7];
        var emptyPolicy = new WfpPolicy([], sid, worker, [], [codeValid, codeInvalid], [codeValid]);
        var emptyDenies = emptyPolicy.Baseline();
        Check(emptyDenies.Length == 16 &&
            emptyDenies.All(r => r.IsPersistent && !r.Allow && r.Terms.Length == 1 && r.Terms[0].Bytes!.Length > 0),
            "empty-desktop WfpPolicy baseline count/persistence");
        foreach (var layer in new[] { WfpNative.Connect4, WfpNative.Connect6, WfpNative.Accept4, WfpNative.Accept6 })
        {
            Check(emptyDenies.Any(r => r.Layer == layer && r.Terms[0].Field == WfpNative.PackageId && r.Terms[0].Bytes == sid),
                "empty-desktop baseline missing PackageSid deny");
            Check(emptyDenies.Any(r => r.Layer == layer && r.Terms[0].Field == WfpNative.AppId && r.Terms[0].Bytes == worker),
                "empty-desktop baseline missing worker deny");
            Check(emptyDenies.Any(r => r.Layer == layer && r.Terms[0].Field == WfpNative.AppId && r.Terms[0].Bytes == codeValid),
                "empty-desktop baseline missing valid Claude Code deny");
            Check(emptyDenies.Any(r => r.Layer == layer && r.Terms[0].Field == WfpNative.AppId && r.Terms[0].Bytes == codeInvalid),
                "empty-desktop baseline missing invalid Claude Code deny");
        }
        var emptyBoot = emptyPolicy.BootBaseline();
        Check(emptyBoot.Length == 12 &&
            emptyBoot.All(r => r.IsBootTime && !r.IsPersistent && !r.Allow &&
                r.Terms.Length == 1 && r.Terms[0].Field == WfpNative.AppId && r.Terms[0].Bytes!.Length > 0),
            "empty-desktop boot baseline");
        var emptyStaging = emptyPolicy.Exceptions(34567, ["203.0.113.15"], 443, allowClaude: false, allowClaudeCode: true);
        Check(emptyStaging.All(r => r.Terms.All(t => t.Bytes != codeValid && t.Bytes != codeInvalid &&
            (t.Type != WfpNative.BlobType || t.Bytes!.Length > 0))),
            "empty-desktop staging leaked permits or empty AppId");
        var emptyLive = emptyPolicy.Exceptions(34567, ["203.0.113.15"], 443, allowClaude: true, allowClaudeCode: true);
        Check(emptyLive.All(r => r.Terms.All(t => t.Type != WfpNative.BlobType || t.Bytes!.Length > 0)),
            "empty-desktop live exceptions contained empty AppId blob");
        var emptyLivePermits = emptyLive.Where(r => r.Allow && (r.Layer == WfpNative.Connect4 || r.Layer == WfpNative.Connect6)).ToArray();
        var workerOutbound = emptyLivePermits.Where(r => r.Terms.Any(t => t.Bytes == worker)).ToArray();
        var nonWorkerPermits = emptyLivePermits.Where(r => r.Terms.All(t => t.Bytes != worker)).ToArray();
        Check(workerOutbound.Length == 1 && nonWorkerPermits.Length == 1 &&
            nonWorkerPermits[0].Layer == WfpNative.Connect4 &&
            nonWorkerPermits[0].Weight > emptyDenies[0].Weight &&
            nonWorkerPermits[0].Terms.Any(t => t.Field == WfpNative.AppId && t.Bytes == codeValid) &&
            nonWorkerPermits[0].Terms.Contains(new WfpPolicy.Term(WfpNative.RemoteAddress, WfpNative.Uint32Type, 0x7F000001)) &&
            nonWorkerPermits[0].Terms.Contains(new WfpPolicy.Term(WfpNative.RemotePort, WfpNative.Uint16Type, 34567)),
            "empty-desktop Enable must permit ONLY claudeCodeAllow to loopback port");
        Check(emptyLive.All(r => r.Terms.All(t => t.Bytes != codeInvalid)),
            "empty-desktop invalid Claude Code received permit");
        var emptyNoCode = emptyPolicy.Exceptions(34567, ["203.0.113.15"], 443, allowClaude: true, allowClaudeCode: false);
        Check(emptyNoCode.All(r => r.Terms.All(t => t.Bytes != codeValid && t.Bytes != codeInvalid &&
            (t.Type != WfpNative.BlobType || t.Bytes!.Length > 0))),
            "empty-desktop with allowClaudeCode=false must not permit Claude Code");

        // (b) GuardService.EvaluateReleaseMode matrix
        const string sampleHash = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        const string sampleDesktop = @"C:\Program Files\WindowsApps\Claude_2.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe";
        string ThrowHash(string _) => throw new InvalidOperationException("hash should not be called");
        bool ThrowSig(string _) => throw new InvalidOperationException("sig should not be called");
        Check(!GuardService.NeedsSignedAdoption(sampleDesktop, sampleDesktop, false) &&
              GuardService.NeedsSignedAdoption(sampleDesktop, sampleDesktop, true) &&
              GuardService.NeedsSignedAdoption("previous", sampleDesktop, false) &&
              !GuardService.NeedsSignedAdoption(sampleDesktop, "", true),
            "stale signed package must retry adoption only with a rediscovered executable");

        Check(GuardService.EvaluateReleaseMode("signed", false, "", ThrowHash, ThrowSig) == (true, false, true),
            "signed + empty appPath must approve pre-protection");
        Check(GuardService.EvaluateReleaseMode("signed", true, "", ThrowHash, ThrowSig) == (false, false, true),
            "signed + stale + empty appPath must fail closed");
        Check(GuardService.EvaluateReleaseMode("signed", false, sampleDesktop, ThrowHash, _ => true) == (true, false, true),
            "signed + valid signature must approve");
        Check(GuardService.EvaluateReleaseMode("signed", false, sampleDesktop, ThrowHash, _ => false) == (false, false, true),
            "signed + invalid signature must block");
        Check(GuardService.EvaluateReleaseMode("signed", true, sampleDesktop, ThrowHash, ThrowSig) == (false, false, true),
            "signed + stale + desktop must block");
        Check(GuardService.EvaluateReleaseMode("verified:" + sampleHash, false, sampleDesktop, _ => sampleHash, ThrowSig) == (true, false, false),
            "verified:<hash> match must approve");
        Check(GuardService.EvaluateReleaseMode("verified:" + sampleHash, false, sampleDesktop, _ => "0000", ThrowSig) == (false, false, false),
            "verified:<hash> mismatch must block");
        Check(GuardService.EvaluateReleaseMode("verified:" + sampleHash, false, "", ThrowHash, ThrowSig) == (false, false, false),
            "verified:<hash> empty appPath must block");
        Check(GuardService.EvaluateReleaseMode("verified:" + sampleHash, true, sampleDesktop, ThrowHash, ThrowSig) == (false, false, false),
            "verified:<hash> stale must block");
        Check(GuardService.EvaluateReleaseMode("verified:", false, sampleDesktop, _ => "", ThrowSig) == (false, false, false),
            "verified: empty expected hash must block");
        Check(GuardService.EvaluateReleaseMode("test:" + sampleHash, false, sampleDesktop, _ => sampleHash, ThrowSig) == (false, true, false),
            "test:<hash> match must enter Audit");
        Check(GuardService.EvaluateReleaseMode("test:" + sampleHash, false, sampleDesktop, _ => "0000", ThrowSig) == (false, false, false),
            "test:<hash> mismatch must block");
        Check(GuardService.EvaluateReleaseMode("test:" + sampleHash, false, "", ThrowHash, ThrowSig) == (false, false, false),
            "test:<hash> empty appPath must block");
        Check(GuardService.EvaluateReleaseMode("test:" + sampleHash, true, sampleDesktop, ThrowHash, ThrowSig) == (false, false, false),
            "test:<hash> stale must block");
        Check(GuardService.EvaluateReleaseMode("pending", false, sampleDesktop, ThrowHash, ThrowSig) == (false, false, false),
            "pending with desktop must block");
        Check(GuardService.EvaluateReleaseMode("pending", false, "", ThrowHash, ThrowSig) == (false, false, false),
            "pending empty appPath must block");
        Check(GuardService.EvaluateReleaseMode("unknown-mode", false, sampleDesktop, ThrowHash, ThrowSig) == (false, false, false),
            "unknown release.mode must block");

        // (c) Session desktop-absent -> Protected (ClaudeInstalled=false), seamless auto-adoption -> Protected (ClaudeInstalled=true),
        //     friendly Launch message, uninstall fallback, and fail-closed on unverified signature/mode
        {
            var preEnv = new SimulatedEnvironment { Package = "" };
            var preGuard = new SimulatedGuard { ClaudePath = "", Mode = "Ready" };
            using var preSession = new Session(preGuard, preEnv);

            var p1 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p1.State == GuardState.Switching && !p1.ClaudeInstalled && !preGuard.Enabled,
                "desktop-absent startup must be Switching with ClaudeInstalled=false");
            var p2 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p2.State == GuardState.Protected && !p2.ClaudeInstalled && preGuard.Enabled && preSession.Live,
                "desktop-absent must reach Protected with ClaudeInstalled=false");
            string launchMsg = preSession.PrepareLaunch(() => true, out var activation);
            Check(activation is null, "desktop-absent returned a launch operation");
            Check(launchMsg.Contains("尚未检测到已安装的 Claude Desktop"),
                "Session.Launch without Desktop must return clear pre-protection guidance");

            // Simulate Claude Desktop installed and auto-adopted by GuardService
            preEnv.Package = sampleDesktop;
            preGuard.ClaudePath = sampleDesktop;
            var p3 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p3.State == GuardState.Switching && p3.ClaudeInstalled && !preGuard.Enabled,
                "seamless Desktop auto-adoption must transition cleanly to Switching without flashing Unknown");
            var p4 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p4.State == GuardState.Protected && p4.ClaudeInstalled && preGuard.Enabled,
                "seamless Desktop auto-adoption must reach Protected with ClaudeInstalled=true");

            // Simulate Desktop uninstalled in signed mode -> cleanly returns to pre-protection
            preEnv.Package = null;
            preGuard.ClaudePath = "";
            var p5 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p5.State == GuardState.Switching && !p5.ClaudeInstalled && !preGuard.Enabled,
                "Desktop uninstall in signed mode must transition cleanly to Switching");
            var p6 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p6.State == GuardState.Protected && !p6.ClaudeInstalled && preGuard.Enabled,
                "Desktop uninstall in signed mode must return to Protected with ClaudeInstalled=false");

            // Fail-closed when newly installed Desktop fails signature/verification (service reports Unverified)
            preEnv.Package = sampleDesktop;
            preGuard.ClaudePath = sampleDesktop;
            preGuard.Mode = "Unverified";
            var p7 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p7.State == GuardState.Blocked && p7.Issue == GuardIssue.AppVerification && p7.ClaudeInstalled && !preGuard.Enabled,
                "unverified newly installed Desktop must fail closed to Blocked");

            // Fail-closed when service has NOT adopted Desktop (strict mode mismatch)
            preGuard.ClaudePath = "";
            preGuard.Mode = "Ready";
            var p8 = await preSession.Step(new(), false, true, true, _ => { }, default);
            Check(p8.State == GuardState.Unknown && !preGuard.Enabled,
                "unadopted Desktop mismatch must fail closed to Unknown");
        }

        // (d) TrafficMonitor.Scope with claudePath="" classifies MSIX Claude as Role.Helper (unsafe/blocked)
        //     + Capture allowEmptyClaudePath + LocalChecks.Compatibility desktop-absent informational pass
        {
            const string validCodePath = @"C:\Users\tester\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe";
            const string invalidCodePath = @"C:\Users\tester\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe";
            var emptyScope = new TrafficMonitor.Scope("", 123, [validCodePath], [invalidCodePath]);
            Check(emptyScope.Classify(sampleDesktop, 18) == TrafficMonitor.Role.Helper,
                "empty claudePath Scope must classify MSIX Claude.exe as Role.Helper");
            Check(emptyScope.Classify(@"C:\Program Files\WindowsApps\Claude_2.0.0.0_x64__pzs8sxrjxfjjc\app\resources\helper.exe", 19) == TrafficMonitor.Role.Helper,
                "empty claudePath Scope must classify MSIX helpers as Role.Helper");
            Check(emptyScope.Classify(validCodePath, 20) == TrafficMonitor.Role.ClaudeCode,
                "empty claudePath Scope must still classify verified Claude Code");
            Check(emptyScope.Classify(invalidCodePath, 21) == TrafficMonitor.Role.Helper,
                "empty claudePath Scope must classify invalid Claude Code as Role.Helper");
            Check(emptyScope.Classify(GuardProtocol.Worker, 123) == TrafficMonitor.Role.Worker &&
                emptyScope.Classify(GuardProtocol.Worker, 124) == TrafficMonitor.Role.OldWorker,
                "empty claudePath Scope must classify worker vs old worker");
            Check(emptyScope.Classify(@"C:\test\Claude.exe", 22) == TrafficMonitor.Role.Other,
                "empty claudePath Scope must ignore unrelated binaries");

            var helperConn = new TrafficMonitor.Connection(
                emptyScope.Classify(sampleDesktop, 18), 5, IPAddress.Loopback, 32120, IPAddress.Loopback, 34567);
            Check(TrafficMonitor.Evaluate([helperConn], 123, 34567, IPAddress.Parse("203.0.113.15"), 443).Unsafe,
                "MSIX Claude classified as Helper while claudePath is empty must be Unsafe");
            Check(TrafficMonitor.Capture("", 0, 0, null, 0, allowEmptyClaudePath: true).Available,
                "Capture with allowEmptyClaudePath=true must succeed when claudePath is empty");
            Check(!TrafficMonitor.Capture("", 0, 0, null, 0).Available,
                "Capture with default allowEmptyClaudePath=false must stay closed for empty claudePath");

            using var mockProxy = new TcpListener(IPAddress.Loopback, 0);
            mockProxy.Start();
            int mockPort = ((IPEndPoint)mockProxy.LocalEndpoint).Port;
            var dummySnap = new ProxySnapshot
            {
                Mode = "指定端口", Node = $"HTTP · 127.0.0.1:{mockPort}", Port = mockPort, ApiPort = 0, Revision = "rev",
                UpstreamMode = "loopback", UpstreamProtocol = "tcp", UpstreamOwnerPid = Environment.ProcessId,
                Outbound = new JsonObject { ["type"] = "http", ["server"] = "127.0.0.1", ["server_port"] = mockPort }
            };
            var preSettings = new Settings { Client = "LocalProxy", ProxyEndpoint = $"127.0.0.1:{mockPort}" };
            var preDash = new Dashboard(GuardState.Protected, "ok", "指定端口", "node", "", "", DateTime.Now, true, true, true, false)
            {
                ClaudeInstalled = false
            };
            var compatOk = LocalChecks.Compatibility(preSettings, dummySnap, "", "", preDash, []);
            Check(compatOk.Level == "通过" && compatOk.Detail.Contains("尚未安装 Claude Desktop"),
                "Check 08 must report desktop-absent pre-protection cleanly when RulesOk && ProcessOk");
            var unconfirmedDash = new Dashboard(GuardState.Unknown, "err", "", "", "", "", DateTime.Now, false, false, false, false)
            {
                ClaudeInstalled = false
            };
            var compatErr = LocalChecks.Compatibility(preSettings, dummySnap, "", "", unconfirmedDash, []);
            Check(compatErr.Level == "异常" && compatErr.Detail.Contains("未识别受支持的 Claude 软件包"),
                "Check 08 must still report anomaly when RulesOk is false and Desktop is absent");
            var noRules = LocalChecks.Compatibility(preSettings, dummySnap, "", "",
                unconfirmedDash with { Issue = GuardIssue.ServiceDisabled },
                [new(@"C:\example\claude.exe", false, "custom", "", "")]);
            Check(noRules.Detail.Contains("未通过签名校验") && !noRules.Detail.Contains("已阻断"),
                "a local signature scan cannot confirm a service block");
        }
        Console.WriteLine("PASS desktop-optional pre-protection, WfpPolicy empty claude, signed release mode, auto-adoption and empty-scope classification");
    }

    // v1.1.3 P0 hotfix: anti-flap progressive backoff on pre-tunnel (VerifyRoute/Prepare) and post-tunnel (Probe) failures
    {
        // (1) Pre-tunnel VerifyRoute failure on same rev: zero Switching flaps during backoff and silent retries,
        //     progressive 5s -> 10s -> 15s (capped) backoff, real failure reason preserved, immediate switch to working node
        long now = 100_000;
        var routeGuard = new SimulatedGuard();
        var routeEnv = new SimulatedEnvironment { RouteFailure = "路由表校验失败（模拟）" };
        using var routeSession = new Session(routeGuard, routeEnv, clock: () => now);
        List<GuardState> emitted = [];
        void CaptureUpdate(Dashboard d) => emitted.Add(d.State);

        var r0 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(r0.State == GuardState.Switching && !routeGuard.Enabled, "pre-tunnel flap test startup");
        emitted.Clear();

        // Failure #1 (pre-tunnel, tunnel is null) -> Blocked + 5s backoff
        var r1 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(r1.State == GuardState.Blocked && r1.Reason == "路由表校验失败（模拟）" && routeEnv.RouteCalls == 1 && routeEnv.Worker is null,
            "pre-tunnel failure #1 expected Blocked with real reason before tunnel creation");
        emitted.Clear();

        // 8 background ticks (every 500ms, total 4000ms < 5000ms): MUST stay strictly Blocked with 0 Switching and 0 Route retries
        for (int i = 0; i < 8; i++)
        {
            now += 500;
            var tick = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
            Check(tick.State == GuardState.Blocked && tick.Reason == "路由表校验失败（模拟）" && !routeGuard.Enabled,
                $"backoff tick {i} flapped or lost real failure reason: {tick.State} / {tick.Reason}");
        }
        Check(emitted.Count == 0 && routeEnv.RouteCalls == 1,
            "backoff ticks must emit ZERO Switching updates and make ZERO retry calls");

        // Advance to 5000ms: silent retry #1 (Attempt 2) -> fails -> 15s backoff, ZERO Switching emitted via update callback
        now += 1000;
        var retry1 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(retry1.State == GuardState.Blocked && retry1.Reason == "路由表校验失败（模拟）" &&
            routeEnv.RouteCalls == 2 && !emitted.Contains(GuardState.Switching),
            "silent retry #1 on same failing rev must emit ZERO Switching flaps");
        emitted.Clear();

        // At +14500ms (still inside 15s backoff): zero retry, zero Switching
        now += 14500;
        var midBackoff15 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(midBackoff15.State == GuardState.Blocked && routeEnv.RouteCalls == 2 && emitted.Count == 0,
            "15s progressive backoff was not honored");

        // At +15000ms: silent retry #2 (Attempt 3) -> fails -> PAUSES auto-retry (long.MaxValue) with localized hint
        now += 500;
        var retry2 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(retry2.State == GuardState.Blocked && routeEnv.RouteCalls == 3 && !emitted.Contains(GuardState.Switching) &&
            retry2.Reason.StartsWith("路由表校验失败（模拟）", StringComparison.Ordinal) &&
            retry2.Reason.Contains("已暂停自动重试", StringComparison.Ordinal),
            $"3rd consecutive failure must pause auto-retry with hint: {retry2.Reason}");
        emitted.Clear();

        // Advance +60s, +300s (5 min), and +3600s (1 hour): auto-retry stays PAUSED (ZERO retry calls, ZERO Switching, stable Reason)
        foreach (long jumpMs in new[] { 60_000L, 300_000L, 3_600_000L })
        {
            now += jumpMs;
            var pausedTick = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
            Check(pausedTick.State == GuardState.Blocked && routeEnv.RouteCalls == 3 &&
                emitted.Count == 0 && pausedTick.Reason == retry2.Reason,
                $"paused auto-retry must make ZERO calls after +{jumpMs}ms");
        }

        // Network change (netChanged) immediately clears pause and grants a fresh 3-attempt cycle (no clock advance!)
        routeSession.NotifyNetworkChanged("模拟网卡切换");
        var netRetry1 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(netRetry1.State == GuardState.Blocked && routeEnv.RouteCalls == 4 &&
            netRetry1.Reason == "路由表校验失败（模拟）" && emitted.Contains(GuardState.Switching),
            "netChanged must immediately clear pause and retry with fresh 3-attempt budget");
        emitted.Clear();
        now += 5000;
        Check((await routeSession.Step(new(), false, true, false, CaptureUpdate, default)).State == GuardState.Blocked &&
            routeEnv.RouteCalls == 5, "fresh cycle attempt 2 at +5s");
        now += 15000;
        var rePaused = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(rePaused.State == GuardState.Blocked && routeEnv.RouteCalls == 6 &&
            rePaused.Reason.Contains("已暂停自动重试", StringComparison.Ordinal),
            "fresh cycle attempt 3 at +15s must re-enter paused state");
        emitted.Clear();

        // Explicit Quick Check (selfTest=true) immediately clears pause even with no clock advance
        var selfRetry = await routeSession.Step(new(), false, true, true, CaptureUpdate, default);
        Check(selfRetry.State == GuardState.Blocked && routeEnv.RouteCalls == 7 &&
            selfRetry.Reason == "路由表校验失败（模拟）" && emitted.Contains(GuardState.Switching),
            "selfTest must immediately clear paused auto-retry");
        now += 5000;
        _ = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        now += 15000;
        var pausedAgain = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(routeEnv.RouteCalls == 9 && pausedAgain.Reason.Contains("已暂停自动重试", StringComparison.Ordinal),
            "re-pause after selfTest cycle");
        emitted.Clear();

        // Switching to a different working node while paused clears pause immediately (no clock advance!)
        routeEnv.RouteFailure = null;
        routeEnv.Node = "B";
        var switched = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(switched.State == GuardState.Switching && !routeGuard.Enabled,
            "node switch during backoff must clear backoff and enter Switching");
        var connected = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(connected.State == GuardState.Protected && routeGuard.Enabled,
            "node switch after backoff must connect immediately on next tick");

        // (2) Pre-tunnel Prepare failure on same rev: zero Switching flaps during backoff
        long prepNow = 200_000;
        var prepGuard = new SimulatedGuard { FailPrepare = true };
        var prepEnv = new SimulatedEnvironment();
        using var prepSession = new Session(prepGuard, prepEnv, clock: () => prepNow);
        List<GuardState> prepEmitted = [];
        Check((await prepSession.Step(new(), false, true, false, d => prepEmitted.Add(d.State), default)).State == GuardState.Switching, "prepare flap startup");
        prepEmitted.Clear();
        var prepFail = await prepSession.Step(new(), false, true, false, d => prepEmitted.Add(d.State), default);
        Check(prepFail.State == GuardState.Blocked && prepEnv.Worker is null, "Prepare failure must block before tunnel");
        prepEmitted.Clear();
        for (int i = 0; i < 6; i++)
        {
            prepNow += 500;
            var b = await prepSession.Step(new(), false, true, false, d => prepEmitted.Add(d.State), default);
            Check(b.State == GuardState.Blocked && !prepEmitted.Contains(GuardState.Switching),
                "Prepare failure flapped back to Switching during backoff");
        }
        prepGuard.FailPrepare = false;
        var prepSelfTest = await prepSession.Step(new(), false, true, true, _ => { }, default);
        Check(prepSelfTest.State == GuardState.Protected && prepGuard.Enabled,
            "explicit selfTest after Prepare recovery must bypass backoff and reach Protected");

        // (3) Post-tunnel Probe failure on same rev: zero Switching flaps in backoff or silent retries,
        //     and immediate recovery on selfTest=true when proxy recovers
        long probeNow = 300_000;
        bool probePasses = false;
        var probeFailGuard = new SimulatedGuard();
        var probeFailEnv = new SimulatedEnvironment { NextProbe = () => probePasses };
        using var probeFailSession = new Session(probeFailGuard, probeFailEnv, clock: () => probeNow);
        List<GuardState> probeEmitted = [];
        Check((await probeFailSession.Step(new(), false, true, false, d => probeEmitted.Add(d.State), default)).State == GuardState.Switching, "probe flap startup");
        probeEmitted.Clear();

        var pf1 = await probeFailSession.Step(new(), false, true, false, d => probeEmitted.Add(d.State), default);
        Check(pf1.State == GuardState.Blocked && pf1.Reason.Contains("HTTPS 连通性检测") && !probeFailGuard.Enabled,
            "post-tunnel Probe failure must return Blocked with HTTPS reason");
        var firstFailedWorker = probeFailEnv.Worker;
        probeEmitted.Clear();

        for (int i = 0; i < 8; i++)
        {
            probeNow += 500;
            var pb = await probeFailSession.Step(new(), false, true, false, d => probeEmitted.Add(d.State), default);
            Check(pb.State == GuardState.Blocked && pb.Reason == pf1.Reason &&
                ReferenceEquals(probeFailEnv.Worker, firstFailedWorker) && !probeEmitted.Contains(GuardState.Switching),
                "post-tunnel Probe backoff flapped or recreated tunnel early");
        }

        // Silent retry at +5s: recreates tunnel, fails Probe again -> still ZERO Switching emitted via update
        probeNow += 1000;
        var pf2 = await probeFailSession.Step(new(), false, true, false, d => probeEmitted.Add(d.State), default);
        Check(pf2.State == GuardState.Blocked && !ReferenceEquals(probeFailEnv.Worker, firstFailedWorker) &&
            !probeEmitted.Contains(GuardState.Switching),
            "silent post-tunnel retry on same failing rev must emit ZERO Switching flaps");

        // Proxy recovers while inside 10s backoff -> selfTest=true clears backoff immediately and reaches Protected
        probePasses = true;
        probeNow += 500;
        var pfRecover = await probeFailSession.Step(new(), false, true, true, _ => { }, default);
        Check(pfRecover.State == GuardState.Protected && probeFailGuard.Enabled,
            "selfTest=true after post-tunnel recovery must immediately reach Protected");

        // (4) Session.Close clears previousPid when ITunnel.Exited == true, and retains it when Exited == false
        {
            var exitedGuard = new SimulatedGuard();
            var exitedEnv = new SimulatedEnvironment { MarkExitedOnDispose = true };
            using var exitedSession = new Session(exitedGuard, exitedEnv);
            Check((await exitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "exited tunnel startup");
            Check((await exitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected, "exited tunnel connect");
            Check(exitedSession.View().Pid == 123, "expected live tunnel PID 123");
            await exitedSession.Halt("test");
            Check(exitedSession.View().Pid == 0, "Session.Close must clear previousPid when ITunnel.Exited == true");
            Check((await exitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "exited tunnel restart observe");
            exitedEnv.LastSamplePid = -1;
            exitedEnv.UnsafeSample = true; // stop right at VerifyConnections(true) so we inspect closing Sample PID
            Check((await exitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Blocked &&
                exitedEnv.LastSamplePid == 0, "closing VerifyConnections should receive previousPid == 0 after confirmed tunnel exit");

            var unexitedGuard = new SimulatedGuard();
            var unexitedEnv = new SimulatedEnvironment { MarkExitedOnDispose = false };
            using var unexitedSession = new Session(unexitedGuard, unexitedEnv);
            Check((await unexitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "unexited tunnel startup");
            Check((await unexitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Protected, "unexited tunnel connect");
            await unexitedSession.Halt("test");
            Check(unexitedSession.View().Pid == 123, "Session.Close must retain previousPid when ITunnel.Exited == false");
            Check((await unexitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Switching, "unexited tunnel restart observe");
            unexitedEnv.LastSamplePid = -1;
            unexitedEnv.UnsafeSample = true;
            Check((await unexitedSession.Step(new(), false, true, true, _ => { }, default)).State == GuardState.Blocked &&
                unexitedEnv.LastSamplePid == 123, "closing VerifyConnections must still check previousPid when tunnel exit is unconfirmed");
        }

        Console.WriteLine("PASS anti-flap progressive failure backoff (pre-tunnel VerifyRoute/Prepare, post-tunnel Probe, silent retry and instant recovery)");
    }
}
Console.WriteLine("PASS real session state machine with simulated service, rapid changes, recovery, manual, upgrade and lab gates");
var temp = Directory.CreateTempSubdirectory("routeprotect-tests-");
try
{
    var store = new Storage(temp.FullName);
    Check(!store.Configured, "unexpected settings");
    foreach (var clientType in new[] { "v2rayN", "Mihomo", "SingBox", "LocalProxy", "VpnInterface" })
    {
        var sampleSet = new Settings
        {
            Client = clientType,
            ProxyEndpoint = clientType == "LocalProxy" ? "127.0.0.1:7890" : "",
            ProxyProtocol = clientType == "LocalProxy" ? "socks" : "http",
            VpnAdapter = clientType == "VpnInterface" ? "WireGuard" : ""
        };
        store.Save(sampleSet, false);
        var loaded = store.Load();
        Check(!loaded.Manual && loaded.Settings.Client == clientType &&
            loaded.Settings.ProxyEndpoint == sampleSet.ProxyEndpoint &&
            loaded.Settings.ProxyProtocol == sampleSet.ProxyProtocol &&
            loaded.Settings.VpnAdapter == sampleSet.VpnAdapter,
            "Storage round-trip failed for client " + clientType);
    }
    File.WriteAllText(Path.Combine(temp.FullName, "settings.json"),
        """{"Settings":{"Client":"Mihomo","ConfigPath":"","Controller":"","Group":"","QueryIp":false,"ProxyEndpoint":null,"ProxyProtocol":"bogus","VpnAdapter":null,"AllowedCountries":null,"LockedExitIp":null},"Manual":false}""");
    var legacyLoaded = store.Load();
    Check(!legacyLoaded.Manual && legacyLoaded.Settings.Client == "Mihomo" &&
        legacyLoaded.Settings.QueryIp &&
        legacyLoaded.Settings.ProxyEndpoint == "" && legacyLoaded.Settings.ProxyProtocol == "http" &&
        legacyLoaded.Settings.VpnAdapter == "" && !legacyLoaded.Settings.BootGuard &&
        !legacyLoaded.Settings.AutoBlockUnsafeExit && legacyLoaded.Settings.AllowedCountries == "" &&
        legacyLoaded.Settings.LockedExitIp == "", "legacy/null settings coalescing or QueryIp upgrade failed");
    store.Save(new Settings { Group = "fixture-secret" }, true);
    Check(store.Load().Manual, "manual pause not persisted");
    store.Append(GuardState.Manual, "manual");
    var csv = Path.Combine(temp.FullName, "export.csv");
    store.Export(csv);
    Check(store.Read().Count == 1 && !File.ReadAllText(csv).Contains("fixture-secret"), "export leaked configuration");
    File.WriteAllText(Path.Combine(temp.FullName, "settings.json"), "{");
    Check(store.Load().Manual, "corrupt state should require resume");

    // Legacy CC-RouteProtect -> ProxyProtect-Claude settings.json one-time auto-migration
    {
        var migRoot = Directory.CreateTempSubdirectory("ppc-migration-test-");
        try
        {
            string legacyDir = Path.Combine(migRoot.FullName, "legacy");
            string targetDir = Path.Combine(migRoot.FullName, "target");
            Directory.CreateDirectory(legacyDir);
            File.WriteAllText(Path.Combine(legacyDir, "settings.json"),
                """{"Settings":{"Client":"Mihomo","ConfigPath":"","Controller":"","Group":"ProxyGroup","FixedPort":35123,"QueryIp":false,"RetentionDays":7},"Manual":false}""");
            Check(Storage.MigrateLegacySettings(targetDir, legacyDir), "legacy settings migration did not run");
            var migratedStore = new Storage(targetDir);
            var migrated = migratedStore.Load();
            Check(migratedStore.Configured && !migrated.Manual &&
                migrated.Settings.Client == "Mihomo" && migrated.Settings.Group == "ProxyGroup" &&
                migrated.Settings.FixedPort == 35123 && migrated.Settings.QueryIp,
                "migrated settings mismatch or QueryIp not normalized");
            // Never overwrite existing target settings on subsequent startups
            migratedStore.Save(migrated.Settings with { Client = "SingBox" }, false);
            Check(!Storage.MigrateLegacySettings(targetDir, legacyDir) && migratedStore.Load().Settings.Client == "SingBox",
                "migration overwrote existing target settings");
            // Corrupt legacy file is safely skipped
            string badLegacyDir = Path.Combine(migRoot.FullName, "bad-legacy");
            string badTargetDir = Path.Combine(migRoot.FullName, "bad-target");
            Directory.CreateDirectory(badLegacyDir);
            File.WriteAllText(Path.Combine(badLegacyDir, "settings.json"), "{broken");
            Check(!Storage.MigrateLegacySettings(badTargetDir, badLegacyDir) &&
                !File.Exists(Path.Combine(badTargetDir, "settings.json")),
                "corrupt legacy settings should not be migrated");
        }
        finally { migRoot.Delete(recursive: true); }
    }
    if (!Directory.Exists(GuardProtocol.Home))
    {
        using var controller = new DesktopController(store);
        var started = new TaskCompletionSource<Dashboard>(TaskCreationOptions.RunContinuationsAsynchronously);
        controller.Changed += status => started.TrySetResult(status);
        controller.Start();
        var initial = await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Check(initial.State == GuardState.Unknown && !initial.RulesOk && !initial.TunnelOk, "unavailable service was trusted");
        await controller.BlockAsync();
        Check(controller.Current.State == GuardState.Unknown && store.Load().Manual, "manual request was reported as confirmed");
        await controller.SaveAsync(new Settings { ConfigPath = "https://example.org/config.json" });
        Check(store.Load().Settings.ConfigPath == "", "invalid remote path saved");
        Console.WriteLine("PASS desktop controller startup and no false success without service");
    }
}
finally
{
    foreach (var file in temp.EnumerateFiles()) file.Delete();
    temp.Delete();
}
Console.WriteLine("PASS local preferences, corrupt preferences and history export without credentials");
{
    var root = Directory.CreateTempSubdirectory("ppc-mcp-port-");
    try
    {
        var settingsStore = new Storage(root.FullName);
        settingsStore.Save(new Settings { FixedPort = 34567 }, true);
        bool managed = true;
        using var controller = new DesktopController(settingsStore,
            session: new Session(new SimulatedGuard(), new SimulatedEnvironment()),
            hasManagedMcp: () => managed, syncMcpPort: _ => new(false, "MCP sync warning"));
        string blocked = await controller.SaveAsync(controller.Settings with { FixedPort = 0 });
        Check(blocked.Contains("MCP") && controller.Settings.FixedPort == 34567 &&
            settingsStore.Load().Settings.FixedPort == 34567, "cannot orphan active MCP settings on an automatic port");
        string warning = await controller.SaveAsync(controller.Settings with { FixedPort = 34568 });
        Check(warning.Contains("MCP sync warning") && controller.Settings.FixedPort == 34568,
            "a partial MCP port sync must not be silently reported as successful");
        managed = false;
        await controller.SaveAsync(controller.Settings with { FixedPort = 0 });
        Check(settingsStore.Load().Settings.FixedPort == 0, "restoring MCP settings must unlock automatic ports");
    }
    finally { root.Delete(recursive: true); }
    Console.WriteLine("PASS MCP managed port preferences and synchronization failure handling");
}
{
    foreach (bool enable in new[] { false, true })
    {
        var command = DesktopController.ServiceActionCommand(enable);
        Check(command.UseShellExecute && command.Verb == "runas" &&
            command.FileName == Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe") &&
            command.ArgumentList.SequenceEqual(new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", Path.Combine(GuardProtocol.Home, "ProxyProtect-Claude.Common.ps1"),
                "-ServiceAction", enable ? "Enable" : "Disable" }),
            "the service toggle may only invoke the dedicated action on the installed helper");
    }
    var disabledService = DesktopController.DisabledServiceStatus();
    Check(disabledService is { State: GuardState.Unknown, Issue: GuardIssue.ServiceDisabled,
        RulesOk: false, TunnelOk: false, ProcessOk: false }, "disabled service cannot report protection");
    Console.WriteLine("PASS guard service toggle does not launch an uninstaller and disabled protection is explicit");

    // v1.1.4 MSIX Win10 LocalSystem cold-chain signature fallback predicate & Session IdentityOk backoff
    {
        const int untrustedRoot = ClaudeCode.CertEUntrustedRoot; // 0x800B0109
        const int chainingErr = ClaudeCode.CertEChaining;        // 0x800B010A
        const int badDigest = unchecked((int)0x80096010);
        const int noSig = unchecked((int)0x800B0100);
        const int revoked = unchecked((int)0x800B010C);
        const int distrusted = unchecked((int)0x800B0111);

        // Normal trustStatus == 0 passes with Anthropic, PBC + Claude (or empty ProductName for CLI)
        Check(ClaudeCode.EvaluateTrustDecision(0, "Anthropic, PBC", "Claude", false).Valid,
            "normal trustStatus=0 with Anthropic, PBC + Claude must pass");
        Check(ClaudeCode.EvaluateTrustDecision(0, "Anthropic, PBC", "", false).Valid,
            "normal trustStatus=0 with empty ProductName (CLI) must pass");
        Check(!ClaudeCode.EvaluateTrustDecision(0, "Other Corp", "Claude", false).Valid,
            "wrong signer must fail even when trustStatus=0");

        // Cold-chain fallback ONLY accepts 0x800B0109 / 0x800B010A with Anthropic, PBC + ProductName containing Claude when enabled
        Check(ClaudeCode.EvaluateTrustDecision(untrustedRoot, "Anthropic, PBC", "Claude", true).Valid,
            "MSIX cold-chain fallback must accept 0x800B0109 for Anthropic, PBC + Claude");
        Check(ClaudeCode.EvaluateTrustDecision(chainingErr, "Anthropic, PBC", "Claude Desktop", true).Valid,
            "MSIX cold-chain fallback must accept 0x800B010A for Anthropic, PBC + Claude");
        Check(!ClaudeCode.EvaluateTrustDecision(untrustedRoot, "Anthropic, PBC", "Claude", false).Valid,
            "0x800B0109 MUST fail when allowMsixColdChainFallback is false");
        Check(!ClaudeCode.EvaluateTrustDecision(chainingErr, "Anthropic, PBC", "Claude", false).Valid,
            "0x800B010A MUST fail when allowMsixColdChainFallback is false");
        Check(!ClaudeCode.EvaluateTrustDecision(untrustedRoot, "Evil Signer", "Claude", true).Valid,
            "MSIX cold-chain fallback must reject wrong signer");
        Check(!ClaudeCode.EvaluateTrustDecision(untrustedRoot, "Anthropic, PBC", "", true).Valid,
            "MSIX cold-chain fallback must require non-empty Claude ProductName");
        Check(!ClaudeCode.EvaluateTrustDecision(untrustedRoot, "Anthropic, PBC", "OtherApp", true).Valid,
            "MSIX cold-chain fallback must reject non-Claude ProductName");
        foreach (int fatal in new[] { badDigest, noSig, revoked, distrusted })
            Check(!ClaudeCode.EvaluateTrustDecision(fatal, "Anthropic, PBC", "Claude", true).Valid,
                $"MSIX cold-chain fallback must strictly reject fatal WinVerifyTrust status 0x{fatal:X8}");

        // Session IdentityOk mismatch backoff avoids hammering Deny() twice per second
        long idNow = 500_000;
        var idGuard = new SimulatedGuard { ClaudePath = "" };
        const string nativeCode = @"C:\Users\test\.local\share\claude\versions\2.0.1.exe";
        var idEnv = new SimulatedEnvironment { Package = "", DiscoveredCode = [new(nativeCode, true, "native", "", "")] };
        using var idSession = new Session(idGuard, idEnv, clock: () => idNow);
        Check((await idSession.Step(new(), false, true, false, _ => { }, default)).State == GuardState.Switching, "id backoff startup");
        Check((await idSession.Step(new(), false, true, false, _ => { }, default)).State == GuardState.Protected && idGuard.Enabled, "id backoff protected");

        int blocksBefore = idGuard.BlockCalls;
        idEnv.Package = @"C:\Program Files\WindowsApps\Claude_2.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe";
        // First mismatch while enabled MUST immediately revoke via Deny()
        var m1 = await idSession.Step(new(), false, true, false, _ => { }, default);
        Check(m1.State == GuardState.Unknown && m1.Issue == GuardIssue.AppUpdate &&
            m1.InstalledDesktopVersion == "2.0.0.0" && m1.ServiceDesktopVersion == "" &&
            !idGuard.Enabled && idGuard.BlockCalls == blocksBefore + 1,
            "IdentityOk mismatch while enabled must immediately call Deny()");
        // Next 8 background 500ms ticks (total 4s < 5s) must NOT hammer Deny()
        for (int i = 0; i < 8; i++)
        {
            idNow += 500;
            var mk = await idSession.Step(new(), false, true, false, _ => { }, default);
            Check(mk.State == GuardState.Unknown && !idGuard.Enabled, "IdentityOk backoff tick must stay Unknown");
        }
        Check(idGuard.BlockCalls == blocksBefore + 1,
            $"IdentityOk mismatch hammered Deny() during backoff: expected {blocksBefore + 1}, got {idGuard.BlockCalls}");
        // At +5s, re-polls Deny() once; if service now adopted, recovers cleanly through Switching -> Protected!
        idNow += 1000;
        idGuard.ClaudePath = idEnv.Package;
        var mRecover = await idSession.Step(new(), false, true, false, _ => { }, default);
        Check(mRecover.State == GuardState.Switching && mRecover.ClaudeInstalled && idGuard.BlockCalls >= blocksBefore + 2,
            "IdentityOk backoff expiry must re-poll Deny() and seamlessly adopt");
        var mProtected = await idSession.Step(new(), false, true, false, _ => { }, default);
        Check(mProtected.State == GuardState.Protected && mProtected.ClaudeInstalled && idGuard.Enabled,
            "IdentityOk recovery must reach Protected after adoption");

        // An explicit recheck must bypass the poll cooldown, never the identity check.
        idEnv.Package = idEnv.Package!.Replace("2.0.0.0", "3.0.0.0");
        idEnv.RunningNativeCode = nativeCode;
        var changed = await idSession.Step(new(), false, true, false, _ => { }, default);
        Check(changed is { Issue: GuardIssue.AppUpdate, InstalledDesktopVersion: "3.0.0.0",
            ClaudeCodeRunning: true, ServiceDesktopVersion: "2.0.0.0" } && !idGuard.Enabled,
            "mismatch must expose both versions and a running Code session");
        idEnv.RunningNativeCode = null;
        var attempts = idGuard.BlockCalls;
        var retry = await idSession.Step(new(), false, true, true, _ => { }, default);
        Check(retry.Issue == GuardIssue.AppUpdate && !retry.ClaudeCodeRunning &&
            idGuard.BlockCalls == attempts + 1 && !idGuard.Enabled,
            "recheck after Code exits must update running state and stay closed on mismatch");
        idGuard.ClaudePath = idEnv.Package;
        var approved = await idSession.Step(new(), false, true, true, _ => { }, default);
        Check(approved.State == GuardState.Switching && !idGuard.Enabled &&
            (await idSession.Step(new(), false, true, false, _ => { }, default)).State == GuardState.Protected && idGuard.Enabled,
            "successful manual recheck must still verify tunnel before enabling");
    }
    Console.WriteLine("PASS MSIX cold-chain signature fallback predicate and Session IdentityOk mismatch backoff");

    // v1.1.5: Game/anti-cheat zero-OpenProcess scoping, prefer_ipv4 VPN DNS, exit location events, update progress
    {
        // (1) ProcessHygiene.BuildScopedProcessTree never opens handles to unrelated game/anti-cheat processes
        var desktopExe = @"C:\Program Files\WindowsApps\Claude_2.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe";
        var codeExe = @"C:\Tools\claude-cli.exe";
        var unrelatedOnly = new List<ProcessHygiene.RawProcessEntry>
        {
            new(1001, 4, "NBA2K25.exe"),
            new(1002, 1001, "EasyAntiCheat_EOS.exe"),
            new(1003, 4, "steam.exe"),
            new(1004, 4, "chrome.exe")
        };
        var queriedNoClaude = new List<int>();
        var emptyTree = ProcessHygiene.BuildScopedProcessTree(
            unrelatedOnly, desktopExe, [codeExe],
            pid => { queriedNoClaude.Add(pid); return null; },
            pid => { queriedNoClaude.Add(pid); return null; });
        Check(emptyTree.Count == 0 && queriedNoClaude.Count == 0,
            "BuildScopedProcessTree must return empty with ZERO resolver calls when no Claude process exists");

        var t0 = new DateTime(2026, 4, 1, 12, 0, 0, DateTimeKind.Utc);
        var mixedEntries = new List<ProcessHygiene.RawProcessEntry>(unrelatedOnly)
        {
            new(2000, 4, "Claude.exe"),
            new(2001, 2000, "node.exe"),
            new(2002, 2001, "python.exe"),
            new(2003, 2000, "reused-pid.exe"),
            new(3000, 4, "claude-cli.exe"),
            new(3001, 3000, "spoofed-child.exe")
        };
        var imageMap = new Dictionary<int, string>
        {
            [2000] = desktopExe,
            [2001] = @"C:\Program Files\nodejs\node.exe",
            [2002] = @"C:\Python312\python.exe",
            [2003] = @"C:\Temp\reused-pid.exe",
            [3000] = @"C:\Untrusted\claude-cli.exe",
            [3001] = @"C:\Untrusted\spoofed-child.exe"
        };
        var startMap = new Dictionary<int, DateTime>
        {
            [2000] = t0,
            [2001] = t0.AddSeconds(1),
            [2002] = t0.AddSeconds(2),
            [2003] = t0.AddSeconds(-10), // predates parent by > 2s -> PID reuse guard
            [3000] = t0,
            [3001] = t0.AddSeconds(1)
        };
        var queriedMixed = new HashSet<int>();
        var scopedTree = ProcessHygiene.BuildScopedProcessTree(
            mixedEntries, desktopExe, [codeExe],
            pid => { queriedMixed.Add(pid); return imageMap.TryGetValue(pid, out var p) ? p : null; },
            pid => { queriedMixed.Add(pid); return startMap.TryGetValue(pid, out var s) ? s : null; });
        var scopedPids = scopedTree.Select(n => n.Pid).OrderBy(x => x).ToArray();
        Check(scopedPids.SequenceEqual([2000, 2001, 2002]),
            $"BuildScopedProcessTree returned unexpected PIDs: [{string.Join(",", scopedPids)}]");
        foreach (int untouched in new[] { 1001, 1002, 1003, 1004, 3001 })
            Check(!queriedMixed.Contains(untouched),
                $"BuildScopedProcessTree must NOT call OpenProcess/resolver on unrelated/unverified PID {untouched}");

        // (1b) ProcessHygiene.BuildRelevantSnapshots skips non-Claude crashpad_handler & NEVER opens parent game/launcher processes
        var relImages = new Dictionary<int, string>
        {
            [4000] = @"C:\Program Files (x86)\Steam\steam.exe",
            [4001] = @"C:\Program Files (x86)\Steam\bin\crashpad_handler.exe",
            [4010] = @"C:\Program Files\2K\NBA2K25.exe",
            [4011] = @"C:\Program Files\2K\crashpad-handler.exe",
            [5000] = desktopExe,
            [5001] = @"C:\Program Files\WindowsApps\Claude_2.0.0.0_x64__pzs8sxrjxfjjc\app\chrome-native-host.exe"
        };
        var relStarts = new Dictionary<int, DateTime>
        {
            [4000] = t0, [4001] = t0, [4010] = t0, [4011] = t0, [5000] = t0, [5001] = t0.AddSeconds(1)
        };
        var relParents = new Dictionary<int, int>
        {
            [4001] = 4000, [4011] = 4010, [5000] = 900, [5001] = 5000
        };
        var relImageQueries = new HashSet<int>();
        var relDeepQueries = new HashSet<int>();
        var relevantSnaps = ProcessHygiene.BuildRelevantSnapshots(
            [
                (4000, "steam"),
                (4001, "crashpad_handler"),
                (4010, "NBA2K25"),
                (4011, "crashpad-handler"),
                (5000, "Claude"),
                (5001, "chrome-native-host")
            ],
            desktopExe,
            pid => { relImageQueries.Add(pid); return relImages.TryGetValue(pid, out var p) ? p : null; },
            pid => { relDeepQueries.Add(pid); return relStarts.TryGetValue(pid, out var s) ? s : null; },
            pid => { relDeepQueries.Add(pid); return ""; },
            pid => { relDeepQueries.Add(pid); return relParents.TryGetValue(pid, out var p) ? p : null; });
        var relevantPids = relevantSnaps.Select(s => s.Pid).OrderBy(x => x).ToArray();
        Check(relevantPids.SequenceEqual([5000, 5001]),
            $"BuildRelevantSnapshots must capture only verified Claude root/helpers: [{string.Join(",", relevantPids)}]");
        Check(!relImageQueries.Contains(4000) && !relImageQueries.Contains(4010) && !relImageQueries.Contains(900),
            "BuildRelevantSnapshots must NEVER open parent game/launcher/explorer processes");
        Check(!relDeepQueries.Contains(4000) && !relDeepQueries.Contains(4001) &&
              !relDeepQueries.Contains(4010) && !relDeepQueries.Contains(4011),
            "BuildRelevantSnapshots must NOT query start/cmdline/ppid on non-Claude crashpad_handler or its parent");

        // (3) VpnInterface sing-box DNS prefers IPv4
        var vpnSnap = new ProxySnapshot
        {
            Mode = "VPN",
            Node = "utun0",
            Port = 0,
            ApiPort = 0,
            Revision = "vpn-rev",
            Outbound = new JsonObject { ["type"] = "direct", ["bind_interface"] = "utun0" },
            UpstreamMode = "interface",
            AdapterName = "utun0"
        };
        var vpnCfg = Tunnel.Configuration(vpnSnap, null, 34567, "");
        Check(vpnCfg["dns"]?["strategy"]?.ToString() == "prefer_ipv4" &&
              vpnCfg["route"]?["default_domain_resolver"]?.ToString() == "doh-cf",
            "VpnInterface sing-box config must set dns.strategy = prefer_ipv4 with default_domain_resolver = doh-cf");

        // (4) Recent Events localized exit location & Storage country extraction compatibility
        try
        {
            L10n.SetLanguage(AppLanguage.Zh);
            Check(LocationFormatter.CityName("Ankara") == "安卡拉" &&
                  LocationFormatter.CityName("Izmir") == "伊兹密尔" &&
                  LocationFormatter.CityName("İzmir") == "伊兹密尔" &&
                  LocationFormatter.CityName("Antalya") == "安塔利亚" &&
                  LocationFormatter.CityName("Helsinki") == "赫尔辛基" &&
                  LocationFormatter.CityName("Prague") == "布拉格" &&
                  LocationFormatter.CityName("Moscow") == "莫斯科" &&
                  LocationFormatter.CityName("Nuremberg") == "纽伦堡" &&
                  LocationFormatter.CityName("Falkenstein") == "法尔肯施泰因",
                "LocationFormatter Zh city map missing expected entries");
            L10n.SetLanguage(AppLanguage.Ru);
            Check(LocationFormatter.CityName("Ankara") == "Анкара" &&
                  LocationFormatter.CityName("Helsinki") == "Хельсинки" &&
                  LocationFormatter.CityName("Prague") == "Прага" &&
                  LocationFormatter.CityName("Moscow") == "Москва",
                "LocationFormatter Ru city map missing expected entries");

            L10n.SetLanguage(AppLanguage.Zh);
            var trTracker = new ExitTracker();
            var trLogs = new List<(string Status, string Reason)>();
            var trDash = new Dashboard(GuardState.Protected, "ok", "Rule", "Node-TR", "1.1.1.1", "TR",
                DateTime.Now, true, true, true, false) { NodeKey = "node-tr", Location = "土耳其 · 安卡拉" };
            trTracker.Observe(trDash, (s, r) => trLogs.Add((s, r)));
            Check(trLogs.Count == 1 &&
                  trLogs[0].Status == "出口记录" &&
                  trLogs[0].Reason == "出口 1.1.1.1  TR  土耳其 · 安卡拉",
                $"ExitTracker localized exit event mismatch: {trLogs.FirstOrDefault().Reason}");
            Check(ExitTracker.RecordedIp(new LogEntry(DateTime.Now, trLogs[0].Status, trLogs[0].Reason)) == "1.1.1.1",
                "ExitTracker.RecordedIp must parse IP from localized exit record");

            Check(Storage.TryExtractCountryCode("出口 1.1.1.1  TR  土耳其 · 安卡拉") == "TR" &&
                  Storage.TryExtractCountryCode("出口 1.1.1.1  TR(土耳其)") == "TR" &&
                  Storage.TryExtractCountryCode("出口 1.1.1.1  TR（土耳其）") == "TR" &&
                  Storage.TryExtractCountryCode("出口 1.1.1.1  TR·土耳其") == "TR" &&
                  Storage.TryExtractCountryCode("Exit 1.1.1.1  US  United States · San Jose") == "US" &&
                  Storage.TryExtractCountryCode("出口 1.1.1.1  USA  United States") is null,
                "Storage.TryExtractCountryCode failed on expected country token formats");

            var exitStoreDir = Directory.CreateTempSubdirectory("rp-exitloc-test-");
            try
            {
                var exitStore = new Storage(exitStoreDir.FullName);
                exitStore.Append(trLogs[0].Status, trLogs[0].Reason);
                var countries = exitStore.RecentExitCountries(7);
                Check(countries.Count == 1 && countries[0].Country == "TR",
                    "Storage.RecentExitCountries failed to parse new localized exit record");
            }
            finally { try { exitStoreDir.Delete(recursive: true); } catch { } }

            // (5) UpdateProgress record & AppUpdater.FormatDownloadProgress in Zh/En/Ru
            var pIndet = new UpdateProgress("loading");
            var pDet = new UpdateProgress("downloading", 52.5);
            Check(pIndet.Percent is null && pDet.Percent == 52.5 && pDet.Status == "downloading",
                "UpdateProgress record fields mismatch");

            long total41 = (long)Math.Round(41.2 * 1024 * 1024);
            long recv21 = (long)Math.Round(21.4 * 1024 * 1024);
            double speedMb = 2.5 * 1024 * 1024;
            double speedKb = 512.0 * 1024;

            L10n.SetLanguage(AppLanguage.Zh);
            string zhMb = AppUpdater.FormatDownloadProgress(recv21, total41, speedMb);
            string zhKb = AppUpdater.FormatDownloadProgress(recv21, total41, speedKb);
            string zhUnk = AppUpdater.FormatDownloadProgress(recv21, null, speedMb);
            string zhZero = AppUpdater.FormatDownloadProgress(recv21, total41, 0);
            Check(zhMb.Contains("52%", StringComparison.Ordinal) &&
                  zhMb.Contains("21.4 / 41.2 MB", StringComparison.Ordinal) &&
                  zhMb.Contains("2.5 MB/s", StringComparison.Ordinal),
                $"Zh MB/s progress format mismatch: {zhMb}");
            Check(zhKb.Contains("512.0 KB/s", StringComparison.Ordinal),
                $"Zh KB/s progress format mismatch: {zhKb}");
            Check(zhUnk.Contains("21.4 MB", StringComparison.Ordinal) &&
                  zhUnk.Contains("2.5 MB/s", StringComparison.Ordinal) &&
                  !zhUnk.Contains('%'),
                $"Zh unknown-total progress format mismatch: {zhUnk}");
            Check(!zhZero.Contains("MB/s", StringComparison.Ordinal) && !zhZero.Contains("KB/s", StringComparison.Ordinal),
                $"Zh zero-speed progress should omit speed unit: {zhZero}");

            L10n.SetLanguage(AppLanguage.En);
            string enMb = AppUpdater.FormatDownloadProgress(recv21, total41, speedMb);
            Check(enMb.Contains("Downloading update (52%, 21.4 / 41.2 MB, 2.5 MB/s)", StringComparison.Ordinal),
                $"En MB/s progress format mismatch: {enMb}");

            L10n.SetLanguage(AppLanguage.Ru);
            string ruMb = AppUpdater.FormatDownloadProgress(recv21, total41, speedMb);
            Check(ruMb.Contains("Загрузка обновления (52%, 21.4 / 41.2 MB, 2.5 MB/s)", StringComparison.Ordinal),
                $"Ru MB/s progress format mismatch: {ruMb}");

            // (5b) DownloadSpeedEstimator: no 1ms initial/final burst spike; safe NaN/Infinity/negative handling
            var est = new AppUpdater.DownloadSpeedEstimator();
            Check(est.Sample(1, 81920, completed: false) == 0,
                "Initial 1ms buffered chunk must NOT produce a fake speed spike");
            double steady1 = est.Sample(200, 524288, completed: false); // 512 KB in 200ms = 2.5 MB/s
            Check(Math.Abs(steady1 - 2.5 * 1024 * 1024) < 1.0,
                $"Expected steady 2.5 MB/s after >=150ms window, got {steady1}");
            double steady2 = est.Sample(400, 1048576, completed: false); // +512 KB in 200ms = 2.5 MB/s
            Check(Math.Abs(steady2 - 2.5 * 1024 * 1024) < 1.0,
                $"Expected EMA steady 2.5 MB/s, got {steady2}");
            double finalSpike = est.Sample(401, 1130496, completed: true); // +80 KB in 1ms final chunk
            Check(Math.Abs(finalSpike - 2.5 * 1024 * 1024) < 1.0,
                $"Final 1ms completion chunk must NOT spike smoothed speed: {finalSpike}");

            var fastEst = new AppUpdater.DownloadSpeedEstimator();
            double fastDone = fastEst.Sample(80, 409600, completed: true); // 400 KiB in 80ms = 5,120,000 B/s
            Check(Math.Abs(fastDone - 5_120_000.0) < 1.0,
                $"Completed download >=50ms should compute overall speed, got {fastDone}");
            var tinyEst = new AppUpdater.DownloadSpeedEstimator();
            Check(tinyEst.Sample(10, 4096, completed: true) == 0,
                "Instant <50ms completed download should suppress noisy speed burst");

            L10n.SetLanguage(AppLanguage.En);
            foreach (double badBps in new[] { double.NaN, double.PositiveInfinity, double.NegativeInfinity, -1024.0 })
            {
                string badFmt = AppUpdater.FormatDownloadProgress(recv21, total41, badBps);
                Check(!badFmt.Contains("NaN", StringComparison.Ordinal) &&
                      !badFmt.Contains("Infinity", StringComparison.Ordinal) &&
                      !badFmt.Contains("MB/s", StringComparison.Ordinal) &&
                      !badFmt.Contains("KB/s", StringComparison.Ordinal),
                    $"Invalid bps ({badBps}) leaked into progress string: {badFmt}");
            }

            // (6) Node Suitability multi-factor evaluation & LocationFormatter.ResolveCountryCode
            Check(LocationFormatter.ResolveCountryCode("uk") == "GB" &&
                  LocationFormatter.ResolveCountryCode("us") == "US" &&
                  LocationFormatter.ResolveCountryCode("XX") == "" &&
                  LocationFormatter.ResolveCountryCode("T1") == "" &&
                  LocationFormatter.ResolveCountryCode(null, "Japan") == "JP" &&
                  LocationFormatter.ResolveCountryCode(null, "Türkiye") == "TR" &&
                  LocationFormatter.ResolveCountryCode(null, "United Kingdom") == "GB" &&
                  LocationFormatter.ResolveCountryCode("XX", "Germany") == "DE" &&
                  LocationFormatter.ResolveCountryCode("", "") == "",
                "LocationFormatter.ResolveCountryCode normalization mismatch");

            L10n.SetLanguage(AppLanguage.Zh);
            // Unknown (querying / missing IP or country)
            var sUnkIp = ExitPolicy.EvaluateSuitability("", "US", "", "", 0, "", null, "", false);
            var sUnkCc = ExitPolicy.EvaluateSuitability("1.1.1.1", "", "", "", 0, "", null, "", false);
            Check(sUnkIp.Level == NodeSuitabilityLevel.Unknown && sUnkIp.BadgeText == "正在评估节点…" &&
                  sUnkCc.Level == NodeSuitabilityLevel.Unknown && sUnkCc.DetailTooltip.Length > 0,
                $"Unknown suitability mismatch: {sUnkIp.BadgeText}");

            // Unsuitable (Red): unsupported region (Claude or RawGeo), 403, MITM, Tor/Compromised, abuse>=5 / risk>=85
            var sUnsupClaude = ExitPolicy.EvaluateSuitability("1.1.1.1", "HK", "AS3462", "ISP", 200, "", null, "", false);
            Check(sUnsupClaude.Level == NodeSuitabilityLevel.Unsuitable && sUnsupClaude.BadgeText == "不建议使用 · 地区受限",
                $"Unsupported claude country mismatch: {sUnsupClaude.BadgeText}");
            var sUnsupRawGeo = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "HK", NetworkType: "Residential", HasProfile: true), "", false);
            Check(sUnsupRawGeo.Level == NodeSuitabilityLevel.Unsuitable && sUnsupRawGeo.BadgeText == "不建议使用 · 地区受限",
                $"Unsupported RawGeo country (US vs HK) must be Unsuitable: {sUnsupRawGeo.BadgeText}");
            var s403 = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 403, "", null, "", false);
            Check(s403.Level == NodeSuitabilityLevel.Unsuitable && s403.BadgeText == "不建议使用 · 403 访问受限",
                $"HTTP 403 suitability mismatch: {s403.BadgeText}");
            var sMitm = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "Suspicious TLS", null, "", false);
            Check(sMitm.Level == NodeSuitabilityLevel.Unsuitable && sMitm.BadgeText == "不建议使用 · TLS 证书异常",
                $"MITM suitability mismatch: {sMitm.BadgeText}");
            var sTor = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", Tor: true, HasProfile: true), "", false);
            var sComp = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", Compromised: true, HasProfile: true), "", false);
            Check(sTor.Level == NodeSuitabilityLevel.Unsuitable && sTor.BadgeText == "不建议使用 · 高危风险 IP" &&
                  sComp.Level == NodeSuitabilityLevel.Unsuitable && sComp.BadgeText == "不建议使用 · 高危风险 IP",
                $"Tor/Compromised suitability mismatch: {sTor.BadgeText} / {sComp.BadgeText}");
            var sAbuse5 = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", AbuseCount: 5, HasProfile: true), "", false);
            var sRisk85 = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", RiskScore: 85, HasProfile: true), "", false);
            Check(sAbuse5.Level == NodeSuitabilityLevel.Unsuitable && sAbuse5.BadgeText == "不建议使用 · 滥用记录较多" &&
                  sRisk85.Level == NodeSuitabilityLevel.Unsuitable && sRisk85.BadgeText == "不建议使用 · 第三方风险分高" &&
                  !sRisk85.Factors[3].Detail.Contains("滥用记录"),
                $"High abuse/risk suitability mismatch: {sAbuse5.BadgeText} / {sRisk85.BadgeText}");

            // Caution (Amber): broadcast geo-mismatch, M247 high-risk DC, abuse 1..4 / risk 50..84 / scraper, proxy/vpn, unstable exit
            var sBroadcast = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "JP", NetworkType: "Residential", HasProfile: true), "", false);
            Check(sBroadcast.Level == NodeSuitabilityLevel.Caution && sBroadcast.BadgeText == "谨慎使用 · 广播/非原生 IP",
                $"Broadcast geo-mismatch suitability mismatch: {sBroadcast.BadgeText}");
            var sM247 = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS9009", "M247 Europe S.R.L.", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", NetworkType: "Hosting", Hosting: true, HasProfile: true), "", false);
            Check(sM247.Level == NodeSuitabilityLevel.Caution && sM247.BadgeText == "谨慎使用 · 共享机房",
                $"M247 high-risk DC suitability mismatch: {sM247.BadgeText}");
            var sAbuse2 = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS16509", "Amazon AWS", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", AbuseCount: 2, HasProfile: true), "", false);
            var sRisk60 = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS16509", "Amazon AWS", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", RiskScore: 60, HasProfile: true), "", false);
            var sScraper = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS16509", "Amazon AWS", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", Scraper: true, HasProfile: true), "", false);
            Check(sAbuse2.Level == NodeSuitabilityLevel.Caution && sAbuse2.BadgeText == "谨慎使用 · 纯净度存疑" &&
                  sRisk60.Level == NodeSuitabilityLevel.Caution && sRisk60.BadgeText == "谨慎使用 · 纯净度存疑" &&
                  sScraper.Level == NodeSuitabilityLevel.Caution && sScraper.BadgeText == "谨慎使用 · IP 爬虫标签" &&
                  sScraper.Factors[3].Detail.Contains("proxycheck.io") && !sScraper.Factors[3].Detail.Contains("风险分"),
                $"Mixed purity suitability mismatch: {sAbuse2.BadgeText}");
            var sVpn = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS16509", "Amazon AWS", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", Vpn: true, HasProfile: true), "", false);
            var sProxy = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS16509", "Amazon AWS", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", Proxy: true, HasProfile: true), "", false);
            Check(sVpn.Level == NodeSuitabilityLevel.Caution && sVpn.BadgeText == "谨慎使用 · VPN/代理标记" &&
                  sProxy.Level == NodeSuitabilityLevel.Caution && sProxy.BadgeText == "谨慎使用 · VPN/代理标记" &&
                  !sProxy.DetailTooltip.Contains("公开代理") && !sProxy.DetailTooltip.Contains("爬虫"),
                $"Flagged VPN/Proxy suitability mismatch: {sVpn.BadgeText}");
            var sUnstable = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", NetworkType: "Residential", HasProfile: true), "", true, "48h内切换5个IP");
            Check(sUnstable.Level == NodeSuitabilityLevel.Caution && sUnstable.BadgeText == "谨慎使用 · 出口频繁变动",
                $"Unstable exit suitability mismatch: {sUnstable.BadgeText}");
            Check(sUnstable.Factors.Count == 5 && sUnstable.Factors[4].Detail.Contains("48h内切换5个IP") &&
                  sUnstable.Factors.All(factor => sUnstable.DetailTooltip.Contains(factor.Detail)),
                "assessment details disagree with the instability badge");
            var flaggedExit = new ExitIntelSnapshot(Proxy: true, Scraper: true, RiskScore: 100, AbuseCount: 0, HasProfile: true);
            var maxRisk = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "", flaggedExit, "", false);
            string riskDetail = maxRisk.Factors[3].Detail;
            Check(maxRisk.Level == NodeSuitabilityLevel.Unsuitable && maxRisk.BadgeText == sRisk85.BadgeText &&
                  riskDetail.Contains("proxycheck.io") && riskDetail.Contains("出口 IP 标签「爬虫」「代理」") &&
                  riskDetail.Contains("IP 风险分 100/100（分数越高风险越大）") && riskDetail.Contains("滥用记录 0 次") &&
                  riskDetail.Contains("无法证明本机") && maxRisk.DetailTooltip.Contains(riskDetail),
                $"provider risk, labels or abuse history conflated: {maxRisk.DetailTooltip}");

            NodeSuitabilityReport TurkeySample(int status, string warning = "") =>
                ExitPolicy.EvaluateSuitability("198.51.100.42", "TR", "AS3462", "ISP", status, warning,
                    flaggedExit with { RawGeoCountryCode = "TR" }, "", false);
            var tr = TurkeySample(200);
            Check(tr.Factors[0].Tags.Select(t => t.Text).SequenceEqual(["土耳其 · 支持地区", "连通正常", "TLS 正常"]) &&
                  tr.Factors[0].Tags.All(t => t.Tone == AssessmentTone.Normal) && tr.Factors[1].Detail.Contains("土耳其"),
                "Supported country, connectivity and TLS must have separate localized normal indicators.");
            Check(tr.Factors[3].Tags.SequenceEqual([
                    new AssessmentTag("爬虫", AssessmentTone.Risk, "出口 IP 标签"),
                    new AssessmentTag("代理", AssessmentTone.Risk, "出口 IP 标签"),
                    new AssessmentTag("100 / 100", AssessmentTone.Risk, "IP 风险分"),
                    new AssessmentTag("0 次", AssessmentTone.Normal, "滥用记录")]),
                "Exit labels, risk score and abuse count must retain their own tones.");
            Check(TurkeySample(0).Factors[0].Tags.Skip(1).All(t => t.Tone == AssessmentTone.Neutral) &&
                  TurkeySample(403).Factors[0].Tags[1].Tone == AssessmentTone.Risk &&
                  TurkeySample(200, "certificate error").Factors[0].Tags[2].Tone == AssessmentTone.Risk,
                "Missing probes, HTTP rejection or TLS warning shown as successful.");

            // A missing third-party profile must not hide known warnings or imply the IP is safe.
            foreach (var (asn, org, profile) in new (string, string, ExitIntelSnapshot?)[]
            {
                ("AS3462", "Chunghwa Telecom", null),
                ("AS16509", "Amazon AWS", new ExitIntelSnapshot()),
                ("", "", null)
            })
            {
                var missing = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", asn, org, 200, "", profile, "", false);
                Check(missing.Level == NodeSuitabilityLevel.Unknown && missing.BadgeText == "IP 信誉未评估" &&
                      missing.Factors.Count == 5 && missing.Factors[3].Detail.Contains("IP 信誉查询"),
                    $"missing profile incorrectly graded or left pending: {missing.BadgeText}");
            }
            var noProfileWarning = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "", "", 200, "", null, "", true);
            var noProfileRisk = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "", "", 200, "",
                new ExitIntelSnapshot(RiskScore: 85), "", false);
            Check(noProfileWarning.BadgeText == sUnstable.BadgeText && noProfileRisk.BadgeText == sRisk85.BadgeText &&
                  noProfileRisk.Factors[3].Detail.Contains("85/100"),
                "missing profile suppressed known risk signals");

            // Optimal (Green): native residential, UK/GB equivalence, native business, wireless, fallback ISP
            var sNativeRes = ExitPolicy.EvaluateSuitability("1.1.1.1", "GB", "AS2856", "British Telecom", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "UK", NetworkType: "Residential", Hosting: false, AbuseCount: 0, HasProfile: true), "", false);
            Check(sNativeRes.Level == NodeSuitabilityLevel.Optimal && sNativeRes.BadgeText == "适合使用 · 原生住宅" &&
                  sNativeRes.EffectiveAsnTier == ExitPolicy.TierResidentialIsp &&
                  sNativeRes.DetailTooltip.Contains("①") && sNativeRes.DetailTooltip.Contains("⑤"),
                $"Native residential (GB/UK) suitability mismatch: {sNativeRes.BadgeText}");
            var sNativeBiz = ExitPolicy.EvaluateSuitability("1.1.1.1", "JP", "AS2516", "KDDI", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "JP", NetworkType: "Business", HasProfile: true), "", false);
            var sWireless = ExitPolicy.EvaluateSuitability("1.1.1.1", "JP", "AS9605", "NTT Docomo", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "JP", NetworkType: "Wireless", HasProfile: true), "", false);
            var sFallbackIsp = ExitPolicy.EvaluateSuitability("1.1.1.1", "TW", "AS3462", "Chunghwa Telecom", 200, "",
                new ExitIntelSnapshot(RiskScore: 10, HasProfile: true), "", false);
            Check(sNativeBiz.Level == NodeSuitabilityLevel.Optimal && sNativeBiz.BadgeText == "适合使用 · 原生商宽" &&
                  sWireless.Level == NodeSuitabilityLevel.Optimal && sWireless.BadgeText == "适合使用 · 原生移动网络" &&
                  sFallbackIsp.Level == NodeSuitabilityLevel.Optimal && sFallbackIsp.BadgeText == "适合使用 · 住宅/ISP",
                $"Optimal ISP variants mismatch: {sNativeBiz.BadgeText} / {sWireless.BadgeText} / {sFallbackIsp.BadgeText}");

            // Good (Teal): Hosting overriding unlisted/unknown ASN
            var sHostingOverride = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS49999", "Unknown Net Ltd", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", NetworkType: "Hosting", Hosting: true, AbuseCount: 0, HasProfile: true), "", false);
            Check(sHostingOverride.Level == NodeSuitabilityLevel.Good && sHostingOverride.BadgeText == "可以使用 · 纯净机房" &&
                  sHostingOverride.EffectiveAsnTier == ExitPolicy.TierCommercialDatacenter,
                $"Hosting override on unlisted ASN mismatch: {sHostingOverride.BadgeText} / {sHostingOverride.EffectiveAsnTier}");

            // En & Ru localization check
            L10n.SetLanguage(AppLanguage.En);
            var enRisk = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "", flaggedExit, "", false);
            Check(TurkeySample(200).Factors[0].Tags.First().Text == "Turkey · Supported", "English country name missing");
            Check(enRisk.BadgeText == "Not Recommended · High IP Risk Score" &&
                  enRisk.Factors[3].Detail.Contains("proxycheck.io") && enRisk.Factors[3].Detail.Contains("IP risk 100/100") &&
                  enRisk.Factors[3].Detail.Contains("Abuse reports — 0") && enRisk.Factors[3].Detail.Contains("this device"),
                $"En risk labels mismatch: {enRisk.DetailTooltip}");
            var enOpt = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS7922", "Comcast", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", NetworkType: "Residential", HasProfile: true), "", false);
            var enCau = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS7922", "Comcast", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "DE", NetworkType: "Residential", HasProfile: true), "", false);
            var enUns = ExitPolicy.EvaluateSuitability("1.1.1.1", "HK", "AS7922", "Comcast", 200, "", null, "", false);
            Check(enOpt.BadgeText == "Recommended · Native Residential" && enOpt.DetailTooltip.Contains("Claude Node Suitability:") &&
                  enCau.BadgeText == "Use with Caution · Non-Native / Broadcast" &&
                  enUns.BadgeText == "Not Recommended · Unsupported Region",
                $"En suitability localization mismatch: {enOpt.BadgeText} / {enCau.BadgeText} / {enUns.BadgeText}");

            L10n.SetLanguage(AppLanguage.Ru);
            var ruRisk = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS3462", "ISP", 200, "", flaggedExit, "", false);
            Check(TurkeySample(200).Factors[0].Tags.First().Text == "Турция · Поддерживается", "Russian country name missing");
            Check(ruRisk.BadgeText == "Не рекомендуется · Высокий балл риска IP" &&
                  ruRisk.Factors[3].Detail.Contains("proxycheck.io") && ruRisk.Factors[3].Detail.Contains("Риск IP 100/100") &&
                  ruRisk.Factors[3].Detail.Contains("Жалоб на IP — 0") && ruRisk.Factors[3].Detail.Contains("не доказывает"),
                $"Ru risk labels mismatch: {ruRisk.DetailTooltip}");
            var ruOpt = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS7922", "Comcast", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", NetworkType: "Residential", HasProfile: true), "", false);
            var ruGood = ExitPolicy.EvaluateSuitability("1.1.1.1", "US", "AS16509", "Amazon AWS", 200, "",
                new ExitIntelSnapshot(RawGeoCountryCode: "US", NetworkType: "Hosting", Hosting: true, HasProfile: true), "", false);
            Check(ruOpt.BadgeText == "Подходит · Нативный резидентный" && ruOpt.DetailTooltip.Contains("Оценка узла для Claude:") &&
                  ruGood.BadgeText == "Допустимо · Чистый ДЦ",
                $"Ru suitability localization mismatch: {ruOpt.BadgeText} / {ruGood.BadgeText}");
        }
        finally
        {
            L10n.SetLanguage(AppLanguage.Zh);
        }
    }
    Console.WriteLine("PASS v1.1.5 game/anti-cheat process scoping, prefer_ipv4 VPN DNS, localized exit events and update progress");

    // v1.1.6: handleless process information (NtQuerySystemInformation), full-frequency active-socket path cache, VpnInterface bind addresses
    {
        // NativeProcessInfo: handleless image path of this very process (zero OpenProcess)
        Check(NativeProcessInfo.TryGetImagePathHandleless(Environment.ProcessId, out var selfPath) && selfPath is not null &&
              string.Equals(Path.GetFullPath(selfPath), Path.GetFullPath(Environment.ProcessPath!), StringComparison.OrdinalIgnoreCase),
            $"NativeProcessInfo handleless self image mismatch: {selfPath}");
        Check(string.Equals(TrafficMonitor.Image(Environment.ProcessId), selfPath, StringComparison.OrdinalIgnoreCase),
            "TrafficMonitor.Image must resolve through the handleless path first");
        foreach (int badPid in new[] { 0, -1, 4, int.MaxValue })
            Check(!NativeProcessInfo.TryGetImagePathHandleless(badPid, out var badPath) && badPath is null,
                $"NativeProcessInfo must cleanly reject invalid PID {badPid}");
        NativeProcessInfo.TryGetImagePathHandleless(int.MaxValue, out _, out int absentStatus);
        Check(NativeProcessInfo.IsProcessAbsentStatus(absentStatus),
            $"Non-existent PID must yield an 'absent' NT status, got 0x{absentStatus:X8}");
        Check(TrafficMonitor.ImageWithError(int.MaxValue, out int absentErr) is null && absentErr == 87,
            "TrafficMonitor.ImageWithError must report ERROR_INVALID_PARAMETER for an exited/non-existent PID without OpenProcess");

        // NT device path -> DOS path conversion must match whole device prefixes only
        var driveMap = new (string Device, string Drive)[]
        {
            (@"\Device\HarddiskVolume3", "C:"),
            (@"\Device\HarddiskVolume30", "D:")
        };
        Check(NativeProcessInfo.ConvertNtDevicePath(@"\Device\HarddiskVolume3\foo\a.exe", driveMap) == @"C:\foo\a.exe" &&
              NativeProcessInfo.ConvertNtDevicePath(@"\Device\HarddiskVolume30\foo\a.exe", driveMap) == @"D:\foo\a.exe" &&
              NativeProcessInfo.ConvertNtDevicePath(@"\device\harddiskvolume3\Foo\a.exe", driveMap) == @"C:\Foo\a.exe",
            "NT device path conversion mismatch");
        Check(NativeProcessInfo.ConvertNtDevicePath(@"\Device\HarddiskVolume30\foo\a.exe",
                  [(@"\Device\HarddiskVolume3", "C:")]) is null &&
              NativeProcessInfo.ConvertNtDevicePath(@"\Device\HarddiskVolume3", driveMap) is null &&
              NativeProcessInfo.ConvertNtDevicePath(@"\Device\Mup\server\share\a.exe", driveMap) is null &&
              NativeProcessInfo.ConvertNtDevicePath(@"\??\C:\x\a.exe", driveMap) == @"C:\x\a.exe",
            "NT device path prefix boundary (Volume3 vs Volume30) mismatch");

        // ProcessTableCache (NtQuerySystemInformation class 5): TTL rules and live table
        var ttlSnap = new ProcessTableSnapshot([], new Dictionary<int, string>(), CapturedTickMs: 10_000, Available: true);
        Check(!ProcessTableCache.ShouldRefresh(ttlSnap, 10_900, forceIfOlderThanMinGap: true) &&
              !ProcessTableCache.ShouldRefresh(ttlSnap, 11_500, forceIfOlderThanMinGap: false) &&
              ProcessTableCache.ShouldRefresh(ttlSnap, 11_500, forceIfOlderThanMinGap: true) &&
              !ProcessTableCache.ShouldRefresh(ttlSnap, 12_900, forceIfOlderThanMinGap: false) &&
              ProcessTableCache.ShouldRefresh(ttlSnap, 13_000, forceIfOlderThanMinGap: false),
            "ProcessTableCache TTL (3000 ms) / min force gap (1000 ms) mismatch");
        ProcessTableCache.Invalidate();
        var liveSnap1 = ProcessTableCache.GetSnapshot();
        var liveSnap2 = ProcessTableCache.GetSnapshot();
        string selfExe = Path.GetFileName(Environment.ProcessPath!);
        var selfRow = liveSnap1.Rows.FirstOrDefault(r => r.Pid == Environment.ProcessId);
        Check(liveSnap1.Available && ReferenceEquals(liveSnap1, liveSnap2) &&
              selfRow.Pid == Environment.ProcessId && selfRow.ParentPid > 0 &&
              string.Equals(selfRow.ExeName, selfExe, StringComparison.OrdinalIgnoreCase) &&
              liveSnap1.NameByPid.TryGetValue(Environment.ProcessId, out var selfName) &&
              string.Equals(selfName, selfExe, StringComparison.OrdinalIgnoreCase) &&
              liveSnap1.Rows.All(r => r.Pid > 4),
            $"ProcessTableCache live snapshot mismatch: {selfRow}");
        Check(!ReferenceEquals(ProcessTableCache.GetFreshSnapshot(), liveSnap1),
            "ProcessTableCache.GetFreshSnapshot must always re-read the table");

        // TrafficMonitor active-socket PID path cache: eviction on socket close, worker always live, failures never cached
        var sockCache = new TrafficMonitor.ActiveSocketPathCache();
        int resolverCalls = 0;
        string? ResolveFake(int pid) { resolverCalls++; return $@"C:\apps\p{pid}-v{resolverCalls}.exe"; }
        var sockPass1 = sockCache.BeginPass();
        string? p100v1 = sockPass1.Resolve(100, false, ResolveFake);
        sockPass1.Resolve(200, false, ResolveFake);
        sockPass1.Commit();
        Check(resolverCalls == 2 && sockCache.Count == 2, "first pass must resolve each new socket PID exactly once");
        var sockPass2 = sockCache.BeginPass();
        string? p100v2 = sockPass2.Resolve(100, false, ResolveFake);
        sockPass2.Commit(); // PID 200 has no active socket anymore -> evicted
        Check(resolverCalls == 2 && p100v2 == p100v1 && sockCache.Count == 1,
            "cached socket PID must not be re-resolved and closed-socket PID must be evicted at commit");
        var sockPass3 = sockCache.BeginPass();
        string? p200v3 = sockPass3.Resolve(200, false, ResolveFake);
        sockPass3.Commit();
        Check(resolverCalls == 3 && p200v3 is not null && p200v3.EndsWith("-v3.exe", StringComparison.Ordinal),
            "recycled PID after socket close must be re-resolved (PID-reuse immunity)");
        for (int i = 0; i < 3; i++)
        {
            var workerPass = sockCache.BeginPass();
            workerPass.Resolve(300, alwaysLive: true, ResolveFake);
            workerPass.Commit();
        }
        Check(resolverCalls == 6 && sockCache.Count == 0, "worker PID must be resolved live on every pass and never cached");
        int failCalls = 0;
        for (int i = 0; i < 3; i++)
        {
            var failPass = sockCache.BeginPass();
            failPass.Resolve(400, false, _ => { failCalls++; return null; });
            failPass.Commit();
        }
        Check(failCalls == 3 && sockCache.Count == 0, "unresolved socket PID must never be cached");
        // The restricted-Claude fail-closed check never depends on the snapshot cache for absent exited PIDs
        Check(NativeProcessInfo.IsProcessAbsentStatus(NativeProcessInfo.StatusInvalidCid) &&
              NativeProcessInfo.IsProcessAbsentStatus(NativeProcessInfo.StatusInvalidParameter) &&
              NativeProcessInfo.IsProcessAbsentStatus(NativeProcessInfo.StatusNotFound) &&
              !NativeProcessInfo.IsProcessAbsentStatus(NativeProcessInfo.StatusInfoLengthMismatch) &&
              !NativeProcessInfo.IsProcessAbsentStatus(0),
            "NativeProcessInfo.IsProcessAbsentStatus mismatch");

        // Tunnel.Configuration VpnInterface explicit inet4_bind_address & inet6_bind_address
        var vpnBindSnap = new ProxySnapshot
        {
            Mode = "VPN",
            Node = "Tailscale",
            Port = 0,
            ApiPort = 0,
            Revision = "ts-rev",
            Outbound = new JsonObject { ["type"] = "direct", ["bind_interface"] = "Tailscale" },
            UpstreamMode = "interface",
            AdapterName = "Tailscale",
            WorkerLocalIps = ["127.0.0.1", "0.0.0.0", "100.64.0.2", "100.64.0.9", "fe80::1", "fd7a:115c:a1e0::2%14"]
        };
        var vpnBindCfg = Tunnel.Configuration(vpnBindSnap, null, 34567, "");
        var vpnProxy = vpnBindCfg["outbounds"]?[0]?.AsObject();
        Check(vpnProxy is not null &&
              vpnProxy["bind_interface"]?.ToString() == "Tailscale" &&
              vpnProxy["inet4_bind_address"]?.ToString() == "100.64.0.2" &&
              vpnProxy["inet6_bind_address"]?.ToString() == "fd7a:115c:a1e0::2",
            $"VpnInterface explicit bind addresses mismatch: {vpnProxy?.ToJsonString()}");

        var vpnV4OnlySnap = new ProxySnapshot
        {
            Mode = "VPN",
            Node = "Tailscale",
            Port = 0,
            ApiPort = 0,
            Revision = "ts-v4",
            Outbound = new JsonObject { ["type"] = "direct", ["bind_interface"] = "Tailscale" },
            UpstreamMode = "interface",
            AdapterName = "Tailscale",
            WorkerLocalIps = ["100.64.0.2", "fe80::abcd"]
        };
        var vpnV4OnlyProxy = Tunnel.Configuration(vpnV4OnlySnap, null, 34567, "")["outbounds"]?[0]?.AsObject();
        Check(vpnV4OnlyProxy is not null &&
              vpnV4OnlyProxy["inet4_bind_address"]?.ToString() == "100.64.0.2" &&
              !vpnV4OnlyProxy.ContainsKey("inet6_bind_address"),
            "VpnInterface IPv4-only + link-local IPv6 must omit inet6_bind_address");
    }
    Console.WriteLine("PASS v1.1.6 handleless NtQuerySystemInformation process info, active-socket path cache, paused 3-retry cap, scoped WFP event template and VPN bind addresses");
}
NotificationIconCases.Run();
Console.WriteLine("PASS notification icon ICO frames, desktop wiring and embedded PE manifest resources");
if (args.Contains("--live-read"))
{
    var settings = DiagnosticPipe.SavedSettings();
    var installed = ClaudePackage.CurrentDesktops();
    Check(installed.Length != 0, "expected installed Claude identity");
    var snapshot = await ProxyAdapter.ReadAsync(settings, default);
    NetworkChecks.Verify(settings, snapshot);
    var pathProbe = (await LocalChecks.Inspect(["31"], settings, Session.Unknown("read-only"),
        new ChannelView(0, 0, null, 0, null), null, default)).Single();
    Console.WriteLine($"Live #31 (standalone, no guard lease) {pathProbe.Level} {pathProbe.Detail}");
    Check(pathProbe.Level != "通过", "standalone probe claimed verified isolation");
    var cowork = ProcessHygiene.InspectCoworkVm(settings.Tun);
    var ws = CliIntegration.InspectWsl2(settings.Tun);
    Console.WriteLine($"Live probe: Direct={installed.Any(p => GuardProtocol.DesktopFamilyForPath(p) == GuardProtocol.Family)} " +
        $"Store={installed.Any(p => GuardProtocol.DesktopFamilyForPath(p) == GuardProtocol.StoreFamily)} " +
        $"Cowork={cowork.State} WSL2={ws.Installed} WSLUnknown={ws.Unknown}");
    foreach (var finding in TrafficAudit.Read(installed[0], 0, null, new TrafficSample(false, false, "", ""), desktopPaths: installed))
        Console.WriteLine($"Audit source {finding.Id} {finding.Source}");
    Console.WriteLine("PASS local read-only Claude package identity and proxy inspection (no remote requests)");
}
int engine = Array.IndexOf(args, "--engine");
if (engine >= 0)
{
    string path = Path.GetFullPath(args[engine + 1]);
    await ManagedRouteCases.EngineCheck(path);
    await WorkerCases.RunAsync(path);
    Console.WriteLine("PASS loopback HTTP CONNECT, encrypted upstream switch A/B/DIRECT/stop/restart, live stream closure and no direct fallback");
    using var child = Process.Start(new ProcessStartInfo(path, "run -c stdin")
    { CreateNoWindow = true, UseShellExecute = false, RedirectStandardInput = true, RedirectStandardError = true })!;
    try
    {
        using (WorkerJob.Attach(child)) Check(!child.HasExited, "worker quit unexpectedly");
        Check(child.WaitForExit(3000), "job close did not stop worker");
    }
    finally { if (!child.HasExited) child.Kill(); }
    Console.WriteLine("PASS worker termination on parent job handle closure");

    var vpnCheckSnap = new ProxySnapshot
    {
        Mode = "VPN",
        Node = "Tailscale",
        Port = 0,
        ApiPort = 0,
        Revision = "ts-check",
        Outbound = new JsonObject { ["type"] = "direct", ["bind_interface"] = "Tailscale" },
        UpstreamMode = "interface",
        AdapterName = "Tailscale",
        WorkerLocalIps = ["100.64.0.2", "fd7a:115c:a1e0::2"]
    };
    string tempCfg = Path.Combine(Path.GetTempPath(), $"rp-singbox-check-{Guid.NewGuid():N}.json");
    try
    {
        File.WriteAllText(tempCfg, Tunnel.Configuration(vpnCheckSnap, null, 34567, "").ToJsonString(),
            new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        using var checkProc = Process.Start(new ProcessStartInfo(path)
        {
            ArgumentList = { "check", "-c", tempCfg },
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        })!;
        string errText = await checkProc.StandardError.ReadToEndAsync();
        Check(checkProc.WaitForExit(5000) && checkProc.ExitCode == 0,
            $"sing-box check rejected VpnInterface config (exit={checkProc.ExitCode}): {errText}");
    }
    finally { try { if (File.Exists(tempCfg)) File.Delete(tempCfg); } catch { } }
    Console.WriteLine("PASS sing-box 1.14.9 check validation of VpnInterface config with prefer_ipv4 and explicit bind addresses");
}

sealed class SimulatedGuard : IGuardChannel
{
    public string? SkipIngressAck;
    public string[]? DesktopPaths;
    public Func<CancellationToken, Task<Reply>>? BlockResponse;
    public string Mode = "Ready";
    public string ClaudePath = "current";
    public bool Connected { get; private set; }
    public bool Enabled, Available = true, FailPrepare;
    public int ClaudeCodeAllowed, ClaudeCodeInvalid, EnableCalls, BlockCalls, RenewCalls;
    public Exception? RenewalFailure;
    public string[]? CoveredCodePaths;
    public long SimulatedDrops;
    public WfpDropEvent[] SimulatedEvents = [];
    public bool SimulatedEventsSubscribed;
    public bool BootGuardActive;
    public string LastOp = "";
    public Request? LastPrepare, LastBlock;
    public string[]? SelectedApps;
    public bool LostAppRules;
    public int ReleaseAttempts, FailReleaseCount, DisposeCalls, DisposeCountBeforeRelease;
    public bool ReleaseSawConnected;
    public Task<Reply> Send(Request req, CancellationToken token)
    {
        if (!Available) { Dispose(); throw new IOException(); }
        if (req.Op == "Release")
        {
            if (ReleaseAttempts == 0)
            {
                ReleaseSawConnected = Connected;
                DisposeCountBeforeRelease = DisposeCalls;
            }
            ReleaseAttempts++;
            if (FailReleaseCount > 0)
            {
                FailReleaseCount--;
                Dispose();
                throw new IOException("simulated stale pipe drop on Release");
            }
        }
        Connected = true;
        LastOp = req.Op;
        if (req.Op == "Renew")
        {
            RenewCalls++;
            if (RenewalFailure is { } failure) throw failure;
        }
        if (req.Op == "Events")
            return Task.FromResult(new Reply(true, "Events", TotalDrops: SimulatedDrops,
                RecentDrops: SimulatedEvents, BootGuardActive: BootGuardActive, EventsSubscribed: SimulatedEventsSubscribed,
                ThirdPartySelection: SelectedApps, ThirdPartyApps: LostAppRules ? [] : SelectedApps,
                DesktopPaths: DesktopPaths, CoveredCodePaths: CoveredCodePaths));
        if (req.Op is "Block" or "Release") Enabled = false;
        if (req.Op == "Block") { BlockCalls++; LastBlock = req; }
        if (req.Op == "Block" && BlockResponse != null) return BlockResponse(token);
        if (req.Op == "Block" && req.ThirdPartyApps is not null) SelectedApps = req.ThirdPartyApps;
        if (req.Op is "Block" or "Prepare") BootGuardActive = req.BootGuard;
        if (req.Op == "Prepare")
        {
            LastPrepare = req;
            if (FailPrepare) throw new IOException("simulated Prepare rejection");
        }
        if (req.Op == "Enable") { Enabled = true; EnableCalls++; }
        return Task.FromResult(new Reply(true, req.Op == "Release" ? "Released" : Mode, ClaudePath, Mode == "Ready",
            ClaudeCodeAllowed, ClaudeCodeInvalid, SimulatedDrops, null, BootGuardActive, SimulatedEventsSubscribed,
            ThirdPartyApps: SelectedApps, ThirdPartySelection: SelectedApps, DesktopPaths: DesktopPaths,
            CoveredCodePaths: CoveredCodePaths, DesktopIngressPort: req.Op == SkipIngressAck ? 0 : req.DesktopIngressPort));
    }
    public void Dispose() { DisposeCalls++; Enabled = false; Connected = false; }
}
sealed class SimulatedEnvironment : SessionEnvironment
{
    public int RoutedPort, LastIngressSample;
    public bool IngressDnsOk = true, PolicyClear = true;
    public override bool DesktopPolicyClear() => PolicyClear;
    public override Task<bool> ProbeIngress(int port, ITunnel worker, CancellationToken token) => Task.FromResult(IngressDnsOk);
    public override void LaunchRoutedDesktop(int port, int ingressPort, string path, Func<bool> current)
    {
        if (!current() || port != LastPort || path != Package) throw new InvalidOperationException();
        RoutedPort = ingressPort;
    }
    public Action<int, string, Func<bool>>? OnLaunch;
    public ProcessStartInfo? LastTerminal;
    public override void LaunchTerminal(ProcessStartInfo info) => LastTerminal = info;
    public Action? OnDiscover;
    public override void LaunchDesktop(int port, string path, Func<bool> current) =>
        (OnLaunch ?? throw new InvalidOperationException("Unexpected launch"))(port, path, current);
    public bool SampleAvailable = true, UnsafeSample;
    public TrafficSample? Traffic;
    public int LastSamplePid;
    public string LastUpstreamMode = "direct";
    public IReadOnlyCollection<IPAddress>? LastWorkerLocalIps;
    public override TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
        IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0)
    {
        LastSamplePid = pid;
        LastIngressSample = desktopIngressPort;
        LastUpstreamMode = upstreamMode;
        LastWorkerLocalIps = workerLocalIps;
        return Traffic ?? new(SampleAvailable, UnsafeSample, "未观测", "未观测");
    }
    public string? Package = "current";
    public string Node = "A";
    public string? VerifyFailure, RouteFailure;
    public bool Direct, Flapping, Running, CodeRunning, FailStartOnce, ServiceOnline = true, MarkExitedOnDispose;
    public int LastPort, RouteCalls;
    public Func<string, ProxySnapshot>? SnapshotFactory;
    public Func<string, CancellationToken, Task<ProxySnapshot>>? AsyncRead;
    public IReadOnlyList<ClaudeCodeBinary> DiscoveredCode = [];
    public Func<(string Ip, string Country)>? NextLookup;
    public Func<bool>? NextProbe;
    public int NextStatusCode = 200;
    public string NextMitmWarning = "";
    public string NextAsn = "";
    public string NextOrg = "";
    public SimulatedTunnel? Worker;
    public string[]? InstalledDesktops;
    public bool RegistrationUnavailable;
    public override string[] CurrentDesktops() => RegistrationUnavailable
        ? throw new InvalidDataException("simulated package registration change")
        : InstalledDesktops ?? (string.IsNullOrEmpty(Package) ? [] : [Package]);
    public override bool ClaudeRunning() => Running;
    public string? RunningNativeCode;
    public override bool ClaudeCodeRunning(IEnumerable<string>? extraPaths = null) =>
        CodeRunning || (RunningNativeCode is not null && extraPaths?.Contains(RunningNativeCode) == true);
    public override bool ServiceRunning() => ServiceOnline;
    public bool AbsentOrDisabled;
    public override bool ServiceAbsentOrDisabled() => AbsentOrDisabled;
    public override IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode(IEnumerable<string>? extraPaths = null)
    {
        OnDiscover?.Invoke();
        return DiscoveredCode;
    }
    public override Task<ProxySnapshot> Read(Settings settings, CancellationToken token)
    {
        if (Direct) throw new AdapterError("direct");
        if (Flapping && Worker?.Healthy == true) Node = "D";
        if (AsyncRead is not null) return AsyncRead(Node, token);
        if (SnapshotFactory is not null) return Task.FromResult(SnapshotFactory(Node));
        return Task.FromResult(new ProxySnapshot { Node = Node, Mode = "Rule", ApiPort = 1, Port = 2, Revision = Node,
            Outbound = new JsonObject { ["type"] = "shadowsocks", ["server"] = "1.1.1.1", ["server_port"] = 443 } });
    }
    public override string Verify(Settings settings, ProxySnapshot snapshot)
    {
        if (VerifyFailure is not null) throw new AdapterError(VerifyFailure);
        return snapshot.UpstreamMode == "interface" ? snapshot.AdapterName : "";
    }
    public override void Route(IPAddress address, string bind)
    {
        RouteCalls++;
        if (RouteFailure is not null) throw new AdapterError(RouteFailure);
    }
    public override ITunnel CreateTunnel(int port)
    {
        LastPort = port;
        bool fail = FailStartOnce;
        FailStartOnce = false;
        return Worker = new SimulatedTunnel(Node, fail, NextLookup, NextStatusCode, NextMitmWarning, NextProbe, NextAsn, NextOrg, MarkExitedOnDispose);
    }
}
sealed class SimulatedTunnel(string node, bool failStart = false, Func<(string Ip, string Country)>? lookup = null,
    int statusCode = 200, string mitmWarning = "", Func<bool>? probe = null, string asn = "", string org = "",
    bool markExitedOnDispose = false) : ITunnel
{
    public string Node => node;
    public int Pid => 123;
    public bool Healthy { get; private set; }
    public bool Exited { get; private set; }
    public int ProbeCalls { get; private set; }
    public string LastAsn => asn;
    public string LastOrg => org;
    public string MitmWarning => mitmWarning;
    public int LastClaudeStatusCode => statusCode;
    public Task Start(JsonObject config, CancellationToken token)
    {
        if (failStart) throw new AdapterError("worker start failed");
        Healthy = true;
        return Task.CompletedTask;
    }
    public int Confirmations { get; private set; }
    public ProbeResult Failure { get; set; } = ProbeResult.Transport;
    public Task<ProbeResult> Probe(CancellationToken token, bool confirm = false)
    {
        ProbeCalls++;
        if (confirm) Confirmations++;
        return Task.FromResult(Healthy && (probe is null || probe()) ? ProbeResult.Ok : Failure);
    }
    public Task<(string Ip, string Country)>? PendingLookup { get; set; }
    public Task<(string Ip, string Country)> Lookup() =>
        PendingLookup ?? Task.FromResult(lookup is not null ? lookup() : ("", ""));
    public void Dispose() { Healthy = false; if (markExitedOnDispose) Exited = true; }
}

static class NotificationIconCases
{
    private static readonly string[] IconNames = ["Protected", "Review", "Blocked"];
    private static readonly int[] ExpectedSizes = [16, 20, 24, 32, 40, 48, 56, 64, 72, 80, 96, 112, 128];
    private static readonly byte[] PngMagic = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    public static void Run()
    {
        string repoRoot = FindRepoRoot();
        string desktopDir = Path.Combine(repoRoot, "src", "Desktop");
        string iconDir = Path.Combine(desktopDir, "Artwork", "Notifications");
        var expectedHashes = new Dictionary<string, byte[]>(StringComparer.Ordinal);

        // (a) Verify all 3 ICO files exist, contain exact 13 PNG frames with valid PNG magic + matching IHDR dimensions
        foreach (string name in IconNames)
        {
            string icoPath = Path.Combine(iconDir, $"{name}.ico");
            Assert(File.Exists(icoPath), $"missing notification icon {icoPath}");
            byte[] data = File.ReadAllBytes(icoPath);
            Assert(data.Length >= 6, $"{name}.ico truncated header");
            ushort reserved = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(0, 2));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(2, 2));
            ushort count = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(4, 2));
            Assert(reserved == 0 && type == 1, $"{name}.ico invalid ICO header");
            Assert(count == ExpectedSizes.Length, $"{name}.ico expected {ExpectedSizes.Length} frames, got {count}");
            Assert(data.Length >= 6 + count * 16, $"{name}.ico truncated directory");

            var foundSizes = new HashSet<int>();
            for (int i = 0; i < count; i++)
            {
                int entry = 6 + i * 16;
                int dirW = data[entry] == 0 ? 256 : data[entry];
                int dirH = data[entry + 1] == 0 ? 256 : data[entry + 1];
                int frameSize = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(entry + 8, 4)));
                int frameOffset = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(entry + 12, 4)));
                Assert(frameSize >= 24 && frameOffset >= 6 + count * 16 && (long)frameOffset + frameSize <= data.Length,
                    $"{name}.ico frame {i} out of bounds");
                var frame = data.AsSpan(frameOffset, frameSize);
                Assert(frame[..8].SequenceEqual(PngMagic), $"{name}.ico frame {i} is not a PNG");
                Assert(frame[12] == (byte)'I' && frame[13] == (byte)'H' && frame[14] == (byte)'D' && frame[15] == (byte)'R',
                    $"{name}.ico frame {i} missing IHDR chunk");
                int ihdrW = checked((int)BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(16, 4)));
                int ihdrH = checked((int)BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(20, 4)));
                Assert(ihdrW == dirW && ihdrH == dirH && ihdrW == ihdrH,
                    $"{name}.ico frame {i} dimension mismatch dir={dirW}x{dirH} ihdr={ihdrW}x{ihdrH}");
                Assert(foundSizes.Add(ihdrW), $"{name}.ico duplicate frame size {ihdrW}");
            }
            Assert(foundSizes.SetEquals(ExpectedSizes),
                $"{name}.ico frame sizes mismatch: [{string.Join(",", foundSizes.Order())}]");
            expectedHashes[$"Notifications.{name}.ico"] = SHA256.HashData(data);
        }

        // (b) Verify Desktop.csproj embeds Artwork\Notifications\*.ico as Notifications.<Name>.ico
        string csproj = File.ReadAllText(Path.Combine(desktopDir, "Desktop.csproj"));
        Assert(csproj.Contains("EmbeddedResource", StringComparison.Ordinal) &&
            csproj.Contains(@"Artwork\Notifications\*.ico", StringComparison.Ordinal) &&
            csproj.Contains("Notifications.%(Filename)%(Extension)", StringComparison.Ordinal),
            "Desktop.csproj missing EmbeddedResource for Artwork\\Notifications\\*.ico");

        // (c) Verify MainWindow.xaml.cs has 0 raw _tray.ShowBalloonTip(, >= 5 _protectionTips.Show(, and calls _protectionTips.Dispose()
        string mainWindow = File.ReadAllText(Path.Combine(desktopDir, "MainWindow.xaml.cs"));
        int rawBalloonCount = Regex.Matches(mainWindow, @"_tray\.ShowBalloonTip\s*\(").Count;
        int customTipCount = Regex.Matches(mainWindow, @"_protectionTips\.Show\s*\(").Count;
        Assert(rawBalloonCount == 0, $"MainWindow.xaml.cs still has {rawBalloonCount} raw _tray.ShowBalloonTip( calls");
        Assert(customTipCount >= 5, $"MainWindow.xaml.cs expected >= 5 _protectionTips.Show( calls, found {customTipCount}");
        Assert(mainWindow.Contains("_protectionTips.Dispose()", StringComparison.Ordinal),
            "MainWindow.xaml.cs does not call _protectionTips.Dispose()");

        // (d) When compiled Desktop DLL exists, verify embedded PE manifest resources match source .ico SHA-256 hashes
        string? desktopDll = FindCompiledDesktopDll(desktopDir);
        if (desktopDll is not null)
        {
            using var peStream = File.OpenRead(desktopDll);
            using var peReader = new PEReader(peStream);
            Assert(peReader.HasMetadata && peReader.PEHeaders.CorHeader is not null, "Desktop DLL missing CLR metadata");
            var mdReader = peReader.GetMetadataReader();
            var resDir = peReader.PEHeaders.CorHeader!.ResourcesDirectory;
            Assert(resDir.RelativeVirtualAddress != 0 && resDir.Size > 0, "Desktop DLL has no CLR resources directory");
            var resSection = peReader.GetSectionData(resDir.RelativeVirtualAddress);

            var verified = new HashSet<string>(StringComparer.Ordinal);
            foreach (var handle in mdReader.ManifestResources)
            {
                var res = mdReader.GetManifestResource(handle);
                if (!res.Implementation.IsNil) continue;
                string resName = mdReader.GetString(res.Name);
                if (!expectedHashes.TryGetValue(resName, out byte[]? expectedHash)) continue;
                int offset = checked((int)res.Offset);
                Assert(offset >= 0 && offset + 4 <= resSection.Length, $"resource {resName} offset out of bounds");
                var reader = resSection.GetReader(offset, resSection.Length - offset);
                int length = reader.ReadInt32();
                Assert(length > 0 && offset + 4 + length <= resSection.Length, $"resource {resName} length out of bounds");
                byte[] payload = reader.ReadBytes(length);
                byte[] actualHash = SHA256.HashData(payload);
                Assert(actualHash.AsSpan().SequenceEqual(expectedHash), $"embedded resource {resName} SHA-256 mismatch");
                verified.Add(resName);
            }
            Assert(verified.Count == expectedHashes.Count,
                $"Desktop DLL missing embedded notification icons: expected {expectedHashes.Count}, verified {verified.Count}");
        }
    }

    private static string FindRepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "ProxyProtect-Claude.slnx")) &&
                File.Exists(Path.Combine(dir.FullName, "src", "Desktop", "Desktop.csproj")))
                return dir.FullName;
        }
        throw new InvalidOperationException($"Unable to locate repository root from {AppContext.BaseDirectory}");
    }

    private static string? FindCompiledDesktopDll(string desktopDir)
    {
        var baseDir = new DirectoryInfo(AppContext.BaseDirectory);
        string? activeConfig = baseDir.Parent?.Name;
        string[] configs = activeConfig is "Release" or "Debug"
            ? [activeConfig, activeConfig == "Release" ? "Debug" : "Release"]
            : ["Release", "Debug"];
        foreach (string cfg in configs)
        {
            string candidate = Path.Combine(desktopDir, "bin", cfg, "net10.0-windows", "ProxyProtect-Claude.dll");
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    private static void Assert(bool pass, string message)
    {
        if (!pass) throw new InvalidOperationException("NotificationIconCases: " + message);
    }
}
