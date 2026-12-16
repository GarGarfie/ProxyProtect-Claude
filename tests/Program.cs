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

static void Check(bool pass, string name)
{
    if (!pass) throw new InvalidOperationException(name);
}
L10n.SetLanguage(AppLanguage.Zh);
WfpTests.Run();
Console.WriteLine("PASS native WFP ABI, rule identities, port reservation and exact exceptions (offline)");
ClaudeCodeCases.Run();
Console.WriteLine("PASS Claude Code discovery, offline Anthropic signature checks, extra paths and protocol");
UpdateCases.Run();
Console.WriteLine("PASS SemVer comparison, GitHub release parsing, SHA-256 verification and Zip-Slip defense");
UpgradeCases.Run();
Console.WriteLine("PASS ExitPolicy, STUN RFC 5389 probe, ProcessHygiene, ProtectedBrowser and CliIntegration");
AdapterCases.Run();
Console.WriteLine("PASS v2rayN and Mihomo selections, DIRECT and ambiguous nodes, unsafe config, system proxy");
await TrafficCases.Run();
Console.WriteLine("PASS process IPv4/IPv6 snapshots, stale streams and Windows event evidence");
await RemoteCases.Run();
Console.WriteLine("PASS offline fixtures for address families, service status, latency, reputation and refusal");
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
var acl = new PipeSecurity();
acl.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!,
    PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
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
    Check(s3.State == GuardState.Protected && s3.Ip == "1.1.1.1" && s3.Country == "US", "transient empty lookup erased lastExit");
    var s4 = await exitSession.Step(querySettings, false, true, true, _ => { }, default);
    Check(s4.State == GuardState.Protected && s4.Ip == "8.8.8.8" && s4.Country == "JP", "subsequent valid lookup did not update lastExit");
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

    var offlineEnv = new SimulatedEnvironment { ServiceOnline = false };
    var offlineGuard = new SimulatedGuard();
    using var offlineSession = new Session(offlineGuard, offlineEnv);
    var offlineRel = await offlineSession.ReleaseAsync(default);
    Check(offlineRel is { Ok: true, ServiceUnavailable: true } && offlineGuard.LastOp == "",
        "ReleaseAsync without running service must report ServiceUnavailable");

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
            warned403.Asn == 64512 && warned403.AsnOrg == "Example ISP",
            "HTTP 403 warning, MitmWarning, or Asn/AsnOrg not exposed on Dashboard");
    }

    // Official DesktopProxyPolicy sync via injectable callbacks (never touches real HKCU)
    {
        int applyCount = 0, restoreCount = 0, lastAppliedPort = 0;
        var polGuard = new SimulatedGuard();
        var polEnv = new SimulatedEnvironment();
        using var polSession = new Session(polGuard, polEnv,
            p => { applyCount++; lastAppliedPort = p; return (true, false, "ok"); },
            () => restoreCount++);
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
            string launchMsg = preSession.Launch();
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
            Check(p7.State == GuardState.Blocked && p7.ClaudeInstalled && !preGuard.Enabled,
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

        // Advance to 5000ms: silent retry #1 -> fails -> 10s backoff, ZERO Switching emitted via update callback
        now += 1000;
        var retry1 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(retry1.State == GuardState.Blocked && retry1.Reason == "路由表校验失败（模拟）" &&
            routeEnv.RouteCalls == 2 && !emitted.Contains(GuardState.Switching),
            "silent retry #1 on same failing rev must emit ZERO Switching flaps");
        emitted.Clear();

        // At +5000ms (still inside 10s backoff): zero retry, zero Switching
        now += 5000;
        var midBackoff = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(midBackoff.State == GuardState.Blocked && routeEnv.RouteCalls == 2 && emitted.Count == 0,
            "10s progressive backoff was not honored");

        // At +10000ms: silent retry #2 -> fails -> 15s cap, ZERO Switching
        now += 5000;
        var retry2 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(retry2.State == GuardState.Blocked && routeEnv.RouteCalls == 3 && !emitted.Contains(GuardState.Switching),
            "silent retry #2 on same failing rev must emit ZERO Switching flaps");

        // At +14500ms (inside 15s cap): still Blocked, zero retry
        now += 14500;
        var nearCap = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(nearCap.State == GuardState.Blocked && routeEnv.RouteCalls == 3 && emitted.Count == 0,
            "15s progressive backoff cap was not honored");

        // At +15000ms: silent retry #3 -> fails -> remains capped at 15s
        now += 500;
        var retry3 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(retry3.State == GuardState.Blocked && routeEnv.RouteCalls == 4 && !emitted.Contains(GuardState.Switching),
            "silent retry #3 failed or flapped");
        now += 15000;
        var retry4 = await routeSession.Step(new(), false, true, false, CaptureUpdate, default);
        Check(retry4.State == GuardState.Blocked && routeEnv.RouteCalls == 5 && !emitted.Contains(GuardState.Switching),
            "backoff exceeded 15s cap");

        // Switching to a different working node during active 15s backoff clears backoff immediately (no clock advance!)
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
    // GUI Uninstall Service backend tests: BuildUninstallEncodedCommand & FindSetupUninstaller
    string expectedScript = Path.GetFullPath(Path.Combine(GuardProtocol.Home, "Uninstall.ps1"));
    string encoded = DesktopController.BuildUninstallEncodedCommand(
        4321,
        expectedScript,
        GuardProtocol.Worker,
        "Uninstall 'Done' $(whoami)",
        "User's settings & \u2019quotes\u2019 kept",
        "Err'Title");
    string decoded = System.Text.Encoding.Unicode.GetString(Convert.FromBase64String(encoded));
    Check(decoded.Contains("Set-Location -LiteralPath $env:SystemRoot", StringComparison.Ordinal) &&
        decoded.Contains("Wait-Process -Id 4321 -Timeout 10 -ErrorAction SilentlyContinue", StringComparison.Ordinal) &&
        decoded.Contains("sing-box.exe", StringComparison.Ordinal) &&
        decoded.Contains("Uninstall.ps1", StringComparison.Ordinal) &&
        decoded.Contains("System.Windows.Forms", StringComparison.Ordinal) &&
        decoded.Contains("Uninstall ''Done'' $(whoami)", StringComparison.Ordinal) &&
        decoded.Contains("User''s settings & ''quotes'' kept", StringComparison.Ordinal) &&
        decoded.Contains("Err''Title", StringComparison.Ordinal) &&
        !decoded.Contains('\u2019'),
        "BuildUninstallEncodedCommand payload or single-quote escaping mismatch");

    foreach (int badPid in new[] { 0, -1 })
    {
        bool threw = false;
        try { DesktopController.BuildUninstallEncodedCommand(badPid, expectedScript, GuardProtocol.Worker, "ok", "body", "err"); }
        catch (ArgumentOutOfRangeException) { threw = true; }
        Check(threw, $"BuildUninstallEncodedCommand accepted invalid PID {badPid}");
    }
    foreach (string badScript in new[] { "", @"Uninstall.ps1", @"C:\Temp\Uninstall.ps1", Path.Combine(GuardProtocol.Home, "evil.ps1") })
    {
        bool threw = false;
        try { DesktopController.BuildUninstallEncodedCommand(4321, badScript, GuardProtocol.Worker, "ok", "body", "err"); }
        catch (ArgumentException) { threw = true; }
        Check(threw, $"BuildUninstallEncodedCommand accepted untrusted script path '{badScript}'");
    }
    {
        bool threw = false;
        try { DesktopController.BuildUninstallEncodedCommand(4321, expectedScript, @"C:\Temp\sing-box.exe", "ok", "body", "err"); }
        catch (ArgumentException) { threw = true; }
        Check(threw, "BuildUninstallEncodedCommand accepted untrusted engine path");
    }

    var uninstTemp = Directory.CreateTempSubdirectory("rp-uninst-test-");
    try
    {
        Check(DesktopController.FindSetupUninstaller(uninstTemp.FullName) is null,
            "FindSetupUninstaller must return null when unins000.exe is absent");
        string setupDir = Path.Combine(uninstTemp.FullName, "ProxyProtect-Claude", "Setup");
        Directory.CreateDirectory(setupDir);
        string fakeUnins = Path.Combine(setupDir, "unins000.exe");
        File.WriteAllBytes(fakeUnins, [0x4D, 0x5A]);
        Check(string.Equals(DesktopController.FindSetupUninstaller(uninstTemp.FullName), Path.GetFullPath(fakeUnins), StringComparison.OrdinalIgnoreCase),
            "FindSetupUninstaller did not return exact safe unins000.exe path");
    }
    finally { try { uninstTemp.Delete(recursive: true); } catch { } }
    Console.WriteLine("PASS uninstall service backend: FindSetupUninstaller and safe Base64 PowerShell command builder");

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
        var idEnv = new SimulatedEnvironment { Package = "" };
        using var idSession = new Session(idGuard, idEnv, clock: () => idNow);
        Check((await idSession.Step(new(), false, true, false, _ => { }, default)).State == GuardState.Switching, "id backoff startup");
        Check((await idSession.Step(new(), false, true, false, _ => { }, default)).State == GuardState.Protected && idGuard.Enabled, "id backoff protected");

        int blocksBefore = idGuard.BlockCalls;
        idEnv.Package = @"C:\Program Files\WindowsApps\Claude_2.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe";
        // First mismatch while enabled MUST immediately revoke via Deny()
        var m1 = await idSession.Step(new(), false, true, false, _ => { }, default);
        Check(m1.State == GuardState.Unknown && !idGuard.Enabled && idGuard.BlockCalls == blocksBefore + 1,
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
    }
    Console.WriteLine("PASS MSIX cold-chain signature fallback predicate and Session IdentityOk mismatch backoff");
}
NotificationIconCases.Run();
Console.WriteLine("PASS notification icon ICO frames, desktop wiring and embedded PE manifest resources");
if (args.Contains("--live-read"))
{
    Check(ClaudePackage.Current() is not null, "expected installed MSIX identity");
    var snapshot = await ProxyAdapter.ReadAsync(new Settings(), default);
    NetworkChecks.Verify(new Settings(), snapshot);
    Console.WriteLine("PASS local read-only Claude package identity and proxy inspection (no remote requests)");
}
int engine = Array.IndexOf(args, "--engine");
if (engine >= 0)
{
    string path = Path.GetFullPath(args[engine + 1]);
    await WorkerCases.RunAsync(path);
    Console.WriteLine("PASS loopback HTTP CONNECT + encrypted upstream round trip, live stream closure and no direct fallback");
    using var child = Process.Start(new ProcessStartInfo(path, "run -c stdin")
    { CreateNoWindow = true, UseShellExecute = false, RedirectStandardInput = true, RedirectStandardError = true })!;
    try
    {
        using (WorkerJob.Attach(child)) Check(!child.HasExited, "worker quit unexpectedly");
        Check(child.WaitForExit(3000), "job close did not stop worker");
    }
    finally { if (!child.HasExited) child.Kill(); }
    Console.WriteLine("PASS worker termination on parent job handle closure");
}

sealed class SimulatedGuard : IGuardChannel
{
    public string Mode = "Ready";
    public string ClaudePath = "current";
    public bool Connected { get; private set; }
    public bool Enabled, Available = true, FailPrepare;
    public int ClaudeCodeAllowed, ClaudeCodeInvalid, EnableCalls, BlockCalls;
    public long SimulatedDrops;
    public WfpDropEvent[] SimulatedEvents = [];
    public bool SimulatedEventsSubscribed;
    public bool BootGuardActive;
    public string LastOp = "";
    public Request? LastPrepare;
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
        if (req.Op == "Events")
            return Task.FromResult(new Reply(true, "Events", TotalDrops: SimulatedDrops,
                RecentDrops: SimulatedEvents, BootGuardActive: BootGuardActive, EventsSubscribed: SimulatedEventsSubscribed));
        if (req.Op is "Block" or "Release") Enabled = false;
        if (req.Op == "Block") BlockCalls++;
        if (req.Op is "Block" or "Prepare") BootGuardActive = req.BootGuard;
        if (req.Op == "Prepare")
        {
            LastPrepare = req;
            if (FailPrepare) throw new IOException("simulated Prepare rejection");
        }
        if (req.Op == "Enable") { Enabled = true; EnableCalls++; }
        return Task.FromResult(new Reply(true, req.Op == "Release" ? "Released" : Mode, ClaudePath, Mode == "Ready",
            ClaudeCodeAllowed, ClaudeCodeInvalid, SimulatedDrops, null, BootGuardActive, SimulatedEventsSubscribed));
    }
    public void Dispose() { DisposeCalls++; Enabled = false; Connected = false; }
}
sealed class SimulatedEnvironment : SessionEnvironment
{
    public bool SampleAvailable = true, UnsafeSample;
    public int LastSamplePid;
    public string LastUpstreamMode = "direct";
    public IReadOnlyCollection<IPAddress>? LastWorkerLocalIps;
    public override TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort,
        IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
        string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null)
    {
        LastSamplePid = pid;
        LastUpstreamMode = upstreamMode;
        LastWorkerLocalIps = workerLocalIps;
        return new(SampleAvailable, UnsafeSample, "未观测", "未观测");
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
    public override string? CurrentPackage() => Package;
    public override bool ClaudeRunning() => Running;
    public override bool ClaudeCodeRunning(IEnumerable<string>? extraPaths = null) => CodeRunning;
    public override bool ServiceRunning() => ServiceOnline;
    public override IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode(IEnumerable<string>? extraPaths = null) => DiscoveredCode;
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
    public Task<bool> Probe(CancellationToken token) { ProbeCalls++; return Task.FromResult(Healthy && (probe is null || probe())); }
    public Task<(string Ip, string Country)> Lookup() =>
        Task.FromResult(lookup is not null ? lookup() : ("", ""));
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
