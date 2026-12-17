using System.Net;
using System.Text.Json.Nodes;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class RecoveryCases
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    public static async Task Run()
    {
        Check(Tunnel.ClassifyProbeFailure(new TaskCanceledException()) == ProbeResult.Timeout &&
              Tunnel.ClassifyProbeFailure(new HttpRequestException(HttpRequestError.SecureConnectionError)) == ProbeResult.Tls &&
              Tunnel.ClassifyProbeFailure(new HttpRequestException("407", null, HttpStatusCode.ProxyAuthenticationRequired)) == ProbeResult.ProxyAuthentication &&
              Tunnel.ClassifyProbeFailure(new IOException()) == ProbeResult.Transport, "probe failures must keep distinct causes");
        await RecoverAfterDrain();
        await CheckRepeatedNetworkChanges();
        await CheckLaunchFlagsWhileBlocked();
    }

    private static async Task CheckRepeatedNetworkChanges()
    {
        var guard = new SimulatedGuard();
        int attempts = 0;
        var env = new SimulatedEnvironment { NextProbe = () => ++attempts == 1 };
        using var session = new Session(guard, env);
        Task<Dashboard> Step() => session.Step(new Settings(), false, true, false, _ => { }, default);
        await Step();
        Check((await Step()).State == GuardState.Protected, "initial connection failed");
        session.NotifyNetworkChanged("address change");
        await Step();
        session.NotifyNetworkChanged("address change");
        Check((await Step()).State == GuardState.Protected && env.Worker!.Confirmations == 1,
            "network change discarded a failed probe instead of confirming it");
        session.NotifyNetworkChanged("address change");
        Check((await Step()) is { State: GuardState.Blocked, Issue: GuardIssue.HttpsProbe } &&
              !guard.Enabled && attempts == 3, "repeated address changes masked consecutive HTTPS failures");
    }

    private static async Task RecoverAfterDrain()
    {
        long now = 0;
        var guard = new SimulatedGuard();
        var probes = new Queue<bool>([true, false, true, false, false, false, true]);
        var env = new SimulatedEnvironment
        {
            Running = true,
            MarkExitedOnDispose = true,
            NextProbe = () => probes.Dequeue(),
            SnapshotFactory = node => new ProxySnapshot
            {
                Node = node, Mode = "VPN", Port = 0, ApiPort = 0, Revision = node,
                UpstreamMode = "interface", InterfaceLuid = 123, AdapterName = "test-vpn",
                WorkerLocalIps = ["10.8.0.2"],
                Outbound = new JsonObject { ["type"] = "direct", ["bind_interface"] = "test-vpn" }
            }
        };
        var settings = new Settings { Client = "VpnInterface", VpnAdapter = "test-vpn" };
        using var session = new Session(guard, env, clock: () => now);
        var updates = new List<GuardState>();
        Task<Dashboard> Step(long advance = 0)
        {
            now += advance;
            return session.Step(settings, false, true, false, d => updates.Add(d.State), default);
        }

        Check((await Step()).State == GuardState.Switching, "startup must be closed");
        var ready = await Step();
        Check(ready.State == GuardState.Protected && ready.TunnelPort > 0, "VPN startup did not verify");
        var first = env.Worker!;
        first.Failure = ProbeResult.Timeout;
        updates.Clear();
        await Step(30000);
        await Step(500);
        await Step(4999);
        Check(first.ProbeCalls == 2 && guard.Enabled, "retry ran too early or a single timeout revoked the tunnel");
        await Step(1);
        Check((await Step(500)).State == GuardState.Protected && first.Confirmations == 1 && guard.EnableCalls == 1,
            "fresh HTTPS confirmation must recover a transient failure without replacing the worker");

        await Step(30000);
        await Step(500);
        first.Failure = ProbeResult.Transport;
        await Step(5000);
        var down = await Step(500);
        Check(down is { State: GuardState.Blocked, Issue: GuardIssue.HttpsProbe, TunnelPort: 0 } &&
              down.Reason.Contains("超时") && down.Reason.Contains("连接失败") && first.Confirmations == 2 &&
              !guard.Enabled && first.Exited, "two consecutive failures did not block with both causes");
        long downAt = now;
        int blocks = guard.BlockCalls;
        var prepare = guard.LastPrepare;

        // Old Claude streams must remain disallowed even on our former loopback port.
        foreach (int count in new[] { 4, 4, 2, 2, 2, 2 })
        {
            var rows = Enumerable.Range(0, count).Select(i => new TrafficMonitor.Connection(
                TrafficMonitor.Role.Claude, 5, IPAddress.Loopback, 51000 + i, IPAddress.Loopback, ready.TunnelPort));
            env.Traffic = TrafficMonitor.Evaluate(rows, 0, ready.TunnelPort, null, 0);
            var waiting = await Step(now == downAt ? 5000 : 1000);
            Check(waiting is { State: GuardState.Blocked, Issue: GuardIssue.PendingConnections, TunnelOk: false } &&
                  waiting.Reason.Contains($"已建立 {count}") && !waiting.Reason.Contains("暂停自动重试") &&
                  !guard.Enabled && blocks == guard.BlockCalls && ReferenceEquals(guard.LastPrepare, prepare) &&
                  ReferenceEquals(env.Worker, first) && session.DesktopLaunchPort == ready.TunnelPort,
                  "residual sockets consumed a retry, restarted the worker or were allowed through");
            Check((await Step()).Issue == GuardIssue.PendingConnections, "waiting reason changed between samples");
        }
        env.Traffic = null;
        var retry = await Step(1000);
        Check(retry is { State: GuardState.Blocked, Issue: GuardIssue.HttpsProbe } &&
              !retry.Reason.Contains("暂停自动重试") && !guard.Enabled && !ReferenceEquals(first, env.Worker),
              "first post-drain verification was skipped or consumed all retries");
        Check((await Step(14999)).Reason == retry.Reason && !guard.Enabled, "real failure backoff was not preserved");
        var recovered = await Step(1);
        Check(recovered is { State: GuardState.Protected, Issue: GuardIssue.None } &&
              recovered.TunnelPort == ready.TunnelPort && guard.EnableCalls == 2 && probes.Count == 0 && updates.Count == 0,
              "clean retry did not restore the original port silently after verification");
    }

    private static async Task CheckLaunchFlagsWhileBlocked()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-audit-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings(), false);
            var env = new SimulatedEnvironment { Running = true, UnsafeSample = true };
            var session = new Session(new SimulatedGuard(), env);
            int port = session.View().Port;
            const string exe = @"C:\Programs\Claude\Claude.exe";
            string flags = $"--proxy-server=http://127.0.0.1:{port} --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp";
            HygieneReport Audit(int expectedPort) => ProcessHygiene.AuditSnapshot(
                [new(1000, 500, exe, $"\"{exe}\" {flags}", DateTime.UnixEpoch)], exe, expectedPort);
            using var controller = new DesktopController(store, session: session, auditDesktop: Audit);
            await controller.CheckAsync();
            await controller.CheckAsync();
            Check(controller.Current is { State: GuardState.Blocked, TunnelPort: 0 } && !Audit(0).AllProtected,
                "blocked fixture did not reproduce the zero-port mismatch");
            foreach (bool valid in new[] { true, false, true })
            {
                env.UnsafeSample = true;
                flags = flags.Replace("--disable-quic", "").Trim();
                if (valid) flags += " --disable-quic";
                var report = controller.AuditDesktopHygiene();
                Check(report.AllProtected == valid, "explicit launch audit used an unavailable listener port");
                for (int i = 0; i < 3; i++)
                {
                    var live = controller.LiveStatus();
                    await controller.CheckAsync();
                    Check(live.HygieneSummary == report.Summary && controller.Current.HygieneAlert == (valid ? "" : report.Summary) &&
                          controller.Current.OrphanCount == 0 && controller.Current.TunnelPort == 0,
                          "alternating dashboard and live updates changed a blocked desktop launch warning");
                }
            }
        }
        finally { temp.Delete(true); }
    }
}
