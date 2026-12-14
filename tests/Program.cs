using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Net;
using System.Text.Json.Nodes;
using RouteProtect.Core;
using RouteProtect.Service;
using RouteProtect.Tests;

static void Check(bool pass, string name)
{
    if (!pass) throw new InvalidOperationException(name);
}
WfpTests.Run();
Console.WriteLine("PASS native WFP ABI, rule identities, port reservation and exact exceptions (offline)");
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
Check(await Tick() == GuardState.Switching && await Tick() == GuardState.Blocked && !channel.Enabled, "lingering TCP before Prepare");
runtime.UnsafeSample = false;
Check(await Tick() == GuardState.Switching && await Tick() == GuardState.Protected, "recovery after stale TCP");
runtime.UnsafeSample = true;
Check(await Tick() == GuardState.Blocked && !channel.Enabled, "unexpected live TCP did not revoke");
runtime.UnsafeSample = false;
Check(await Tick() == GuardState.Switching && await Tick() == GuardState.Protected, "recovery after unexpected TCP");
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
Check(await Tick() == GuardState.Switching && await Tick() == GuardState.Blocked && !channel.Enabled, "late selection changed");
Console.WriteLine("PASS real session state machine with simulated service, rapid changes, recovery, manual, upgrade and lab gates");
var temp = Directory.CreateTempSubdirectory("routeprotect-tests-");
try
{
    var store = new Storage(temp.FullName);
    Check(!store.Configured, "unexpected settings");
    store.Save(new Settings { Group = "fixture-secret" }, true);
    Check(store.Load().Manual, "manual pause not persisted");
    store.Append(GuardState.Manual, "manual");
    var csv = Path.Combine(temp.FullName, "export.csv");
    store.Export(csv);
    Check(store.Read().Count == 1 && !File.ReadAllText(csv).Contains("fixture-secret"), "export leaked configuration");
    File.WriteAllText(Path.Combine(temp.FullName, "settings.json"), "{");
    Check(store.Load().Manual, "corrupt state should require resume");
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
    public bool Connected { get; private set; }
    public bool Enabled, Available = true;
    public Task<Reply> Send(Request req, CancellationToken token)
    {
        if (!Available) { Dispose(); throw new IOException(); }
        Connected = true;
        if (req.Op == "Block") Enabled = false;
        if (req.Op == "Enable") Enabled = true;
        return Task.FromResult(new Reply(true, Mode, "current", Mode == "Ready"));
    }
    public void Dispose() { Enabled = false; Connected = false; }
}
sealed class SimulatedEnvironment : SessionEnvironment
{
    public bool SampleAvailable = true, UnsafeSample;
    public override TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort)
        => new(SampleAvailable, UnsafeSample, "未观测", "未观测");
    public string Package = "current", Node = "A";
    public bool Direct, Flapping;
    public SimulatedTunnel? Worker;
    public override string CurrentPackage() => Package;
    public override Task<ProxySnapshot> Read(Settings settings, CancellationToken token)
    {
        if (Direct) throw new AdapterError("direct");
        if (Flapping && Worker?.Healthy == true) Node = "D";
        return Task.FromResult(new ProxySnapshot { Node = Node, Mode = "Rule", ApiPort = 1, Port = 2, Revision = Node,
            Outbound = new JsonObject { ["type"] = "shadowsocks", ["server"] = "1.1.1.1", ["server_port"] = 443 } });
    }
    public override string Verify(Settings settings, ProxySnapshot snapshot) => "";
    public override void Route(IPAddress address, string bind) { }
    public override ITunnel CreateTunnel(int port) => Worker = new SimulatedTunnel(Node);
}
sealed class SimulatedTunnel(string node) : ITunnel
{
    public string Node => node;
    public int Pid => 123;
    public bool Healthy { get; private set; }
    public Task Start(JsonObject config, CancellationToken token) { Healthy = true; return Task.CompletedTask; }
    public Task<bool> Probe(CancellationToken token) => Task.FromResult(Healthy);
    public Task<(string Ip, string Country)> Lookup() => throw new InvalidOperationException("IP query without consent");
    public void Dispose() => Healthy = false;
}
