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
        await CheckSlowDesktopLaunch();
        await CheckSlowAuxiliaryLaunch();
        await CheckSlowHistory();
        Check(NetworkChecks.MatchesInterfaceName(42, "本机 VPN", _ => "本机 vpn") &&
            !NetworkChecks.MatchesInterfaceName(0, "VPN", _ => "VPN") &&
            !NetworkChecks.MatchesInterfaceName(42, "VPN", _ => "other") &&
            !NetworkChecks.MatchesInterfaceName(42, "VPN", _ => null) &&
            !NetworkChecks.MatchesInterfaceName(42, "VPN", _ => throw new IOException()),
            "stale or unknown adapter name must not match a reused interface");
        await CheckRenewalFailures();
        await CheckCodeRebuild();
        await CheckInterruptedRead();
        CheckMaintenancePreflight();
        await CheckServiceChange();
    }

    private static void CheckMaintenancePreflight()
    {
        const string orca = @"C:\Programs\Orca\Orca.exe";
        const string old = @"C:\Orca\old\orca-sidecar.exe";
        ThirdPartyApp[] apps = [new("orca", "Orca", [orca], orca)];
        var snapshot = new ProcessTableSnapshot([(10, 0, "Orca.exe"), (11, 10, "orca-sidecar.exe")],
            new Dictionary<int, string>(), 10);
        string? CheckImages(string? mainImage, string? helperImage) =>
            DesktopController.MaintenanceAppIssue(apps, [old], snapshot, pid => pid == 10 ? mainImage : helperImage);
        Check(CheckImages(orca.ToLowerInvariant(), old)?.Contains("Orca") == true &&
            CheckImages(@"C:\Other\Orca.exe", old)?.Contains("orca-sidecar.exe") == true,
            "maintenance missed a selected app or an older protected helper");
        Check(CheckImages(@"C:\Other\Orca.exe", @"C:\Other\orca-sidecar.exe") is null,
            "same basename in an unrelated directory prevented maintenance");
        Check(CheckImages(null, null) is not null &&
            DesktopController.MaintenanceAppIssue(apps, [], snapshot with { Available = false, Rows = [] }, _ => null) is not null,
            "unavailable process identity was treated as a clear snapshot");
        Check(DesktopController.MaintenanceAppIssue([], [], snapshot, _ => throw new InvalidOperationException()) is null,
            "unselected apps should not prompt or trigger image inspection");
    }

    private static async Task CheckServiceChange()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-service-change-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings { BlockOnExit = false }, false);
            var guard = new SimulatedGuard();
            using var controller = new DesktopController(store, session: new Session(guard, new SimulatedEnvironment()));
            await controller.CheckAsync();
            await controller.CheckAsync();
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var cancelPrompt = new ManualResetEventSlim();
            var timeout = TimeSpan.FromSeconds(3);
            var consent = Task.Run(() => controller.ChangeServiceAsync(() =>
            {
                entered.TrySetResult();
                cancelPrompt.Wait(TimeSpan.FromSeconds(15));
                throw new System.ComponentModel.Win32Exception(1223);
            }, timeout));
            try
            {
                await entered.Task.WaitAsync(timeout);
                int renewals = guard.RenewCalls;
                await controller.CheckAsync().WaitAsync(timeout);
                Check(guard.Enabled && guard.RenewCalls > renewals && controller.ServiceActionPending &&
                    !consent.IsCompleted, "waiting for UAC must not pause protection renewal");
            }
            finally { cancelPrompt.Set(); }
            try { await consent; throw new InvalidOperationException("cancelled UAC was accepted"); }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { }
            Check(guard.Enabled && !controller.ServiceActionPending, "cancelling UAC disconnected the guard");

            var helper = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                await controller.ChangeServiceAsync(() => helper.Task, TimeSpan.FromMilliseconds(150)).WaitAsync(timeout);
                throw new InvalidOperationException("a stuck service helper reported success");
            }
            catch (OperationCanceledException) { }
            Check(controller.ServiceActionPending && !guard.Enabled, "lost track of an outstanding helper");
            bool started = false;
            try
            {
                await controller.ChangeServiceAsync(() => { started = true; return Task.FromResult(0); }, timeout);
            }
            catch (InvalidOperationException) { }
            Check(!started, "another helper started during service recovery");
            await controller.CheckAsync().WaitAsync(timeout);
            await controller.CheckAsync().WaitAsync(timeout);
            Check(guard.Enabled && !store.Load().Settings.BlockOnExit, "timeout prevented recovery or changed user preferences");
            helper.SetResult(1);
            using var deadline = new CancellationTokenSource(timeout);
            while (controller.ServiceActionPending) await Task.Delay(10, deadline.Token);
            Check(await controller.ChangeServiceAsync(() => Task.FromResult(12), timeout) == 12 &&
                guard.Enabled, "immediate app preflight rejection must preserve the channel");
            var repair = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            int disposals = guard.DisposeCalls;
            try
            {
                await controller.ChangeServiceAsync(() => repair.Task, TimeSpan.FromMilliseconds(150),
                    disconnect: false).WaitAsync(timeout);
                throw new InvalidOperationException("stalled recovery helper reported success");
            }
            catch (OperationCanceledException) { }
            Check(controller.ServiceActionPending && guard.DisposeCalls == disposals,
                "package recovery disconnected the existing guard or lost track of a late helper");
            repair.SetResult(3);
            while (controller.ServiceActionPending) await Task.Delay(10, deadline.Token);
            Check(await controller.ChangeServiceAsync(() => Task.FromResult(0), timeout, disconnect: false) == 0 &&
                !controller.ServiceActionPending, "recovery could not retry after a late helper ended");
        }
        finally { temp.Delete(recursive: true); }
    }

    private static async Task CheckSlowHistory()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-history-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings(), false);
            var history = new ProtectionHistory(store);
            var guard = new SimulatedGuard();
            var env = new SimulatedEnvironment();
            using var controller = new DesktopController(store, session: new Session(guard, env), journal: history);
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var release = new ManualResetEventSlim();
            var timeout = TimeSpan.FromSeconds(4);
            var delayed = history.Enqueue(() =>
            {
                entered.TrySetResult();
                release.Wait(TimeSpan.FromSeconds(12));
            });
            var before = DateTime.UtcNow;
            try
            {
                await entered.Task.WaitAsync(timeout);
                await controller.CheckAsync().WaitAsync(timeout);
                await controller.CheckAsync().WaitAsync(timeout);
                int renewals = guard.RenewCalls;
                for (int i = 0; i < 3; i++) await controller.CheckAsync().WaitAsync(timeout);
                Check(guard.Enabled && guard.RenewCalls >= renewals + 3 && !delayed.IsCompleted,
                    "slow history delayed renewals");
                await controller.BlockAsync().WaitAsync(timeout);
                Check(!guard.Enabled && !delayed.IsCompleted && !history.Pending.IsCompleted,
                    "manual block was serialized behind disk I/O");
            }
            finally { release.Set(); }
            await history.Pending.WaitAsync(timeout);
            var records = store.Read();
            Check(records.Count >= 3 && records.All(item => item.Time.ToUniversalTime() >= before),
                "queued history was not committed");
            _ = history.Enqueue(() => throw new IOException("simulated storage failure"));
            history.Append("old", "queued before clearing");
            controller.ClearHistory();
            Check(store.Read().Count == 0 && store.Recall() == null && history.Previous == null,
                "queued entries returned after clear");
            history.Append("new", "after clearing");
            await history.Pending.WaitAsync(timeout);
            Check(store.Read().Single().Status == "new", "failed write poisoned the queue");
        }
        finally { temp.Delete(recursive: true); }
    }

    private static async Task CheckSlowAuxiliaryLaunch()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-auxiliary-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings(), false);
            var guard = new SimulatedGuard();
            var env = new SimulatedEnvironment();
            using var controller = new DesktopController(store, session: new Session(guard, env));
            await controller.CheckAsync();
            await controller.CheckAsync();
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var finish = new ManualResetEventSlim();
            bool stale = false;
            var pending = controller.LaunchAuxiliaryAsync(null, (_, current) =>
            {
                if (current()) entered.TrySetResult();
                finish.Wait(TimeSpan.FromSeconds(12));
                stale = !current();
                return "stale-launch";
            });
            var timeout = TimeSpan.FromSeconds(3);
            try
            {
                await entered.Task.WaitAsync(timeout);
                int previous = guard.RenewCalls;
                await controller.LaunchAuxiliaryAsync(null, (_, _) => throw new InvalidOperationException("Duplicate"))
                    .WaitAsync(timeout);
                await controller.CheckAsync().WaitAsync(timeout);
                Check(guard.RenewCalls > previous && guard.Enabled && !pending.IsCompleted,
                    "auxiliary launch delayed guard renewal");
                await controller.BlockAsync().WaitAsync(timeout);
                Check(!guard.Enabled && controller.Current.State == GuardState.Manual && !pending.IsCompleted,
                    "auxiliary launch delayed manual block");
                await controller.ResumeAsync().WaitAsync(timeout);
                await controller.CheckAsync().WaitAsync(timeout);
            }
            finally { finish.Set(); await pending.WaitAsync(timeout); }
            Check(stale && await pending != "stale-launch", "old launch survived a replacement lease");
            Check(!ProtectedBrowser.Launch(34567, stillCurrent: () => false).Ok, "stale browser launch");
        }
        finally { temp.Delete(recursive: true); }
    }

    private static async Task CheckSlowDesktopLaunch()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-launch-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings(), false);
            var guard = new SimulatedGuard();
            var env = new SimulatedEnvironment();
            using var controller = new DesktopController(store, session: new Session(guard, env));
            await controller.CheckAsync();
            await controller.CheckAsync();
            int port = controller.Current.TunnelPort;
            Check(port > 0 && controller.Current.ProtectedConnectionObserved == false, "idle tunnel reported traffic");
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var finish = new ManualResetEventSlim();
            int calls = 0;
            bool stale = false;
            env.OnLaunch = (p, path, current) =>
            {
                Interlocked.Increment(ref calls);
                if (p == port && path == guard.ClaudePath && current()) entered.TrySetResult();
                finish.Wait(TimeSpan.FromSeconds(15));
                stale = !current();
            };
            var pending = controller.LaunchAsync();
            var timeout = TimeSpan.FromSeconds(3);
            try
            {
                await entered.Task.WaitAsync(timeout);
                await controller.LaunchAsync().WaitAsync(timeout);
                int before = guard.RenewCalls;
                env.Traffic = new(true, false, "one", "") { Observed = true };
                await controller.CheckAsync().WaitAsync(timeout);
                Check(guard.Enabled && guard.RenewCalls > before && !pending.IsCompleted &&
                      controller.Current.ProtectedConnectionObserved == true && calls == 1,
                      "Windows activation starved renewal, lost observations or accepted duplicate launch");
                await controller.BlockAsync().WaitAsync(timeout);
                Check(!guard.Enabled && controller.Current.ProtectedConnectionObserved is null,
                    "manual block delayed by activation or stale traffic retained");
                env.Traffic = null;
                await controller.ResumeAsync().WaitAsync(timeout);
                await controller.CheckAsync().WaitAsync(timeout);
                Check(guard.Enabled && controller.Current.TunnelPort == port,
                    "resume delayed by Windows activation");
            }
            finally { finish.Set(); await pending.WaitAsync(timeout); }
            Check(stale && !(await pending).Contains("已向 Windows"), "stale activation reported success after channel replacement");
        }
        finally { temp.Delete(true); }
    }

    private static async Task CheckCodeRebuild()
    {
        const string path = @"C:\QA\claude.exe";
        var temp = Directory.CreateTempSubdirectory("ppc-cli-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings { ProtectClaudeCode = true }, false);
            var guard = new SimulatedGuard { CoveredCodePaths = [path], ClaudeCodeAllowed = 1 };
            var env = new SimulatedEnvironment { DiscoveredCode = [new(path, true, "test", "1.0", "")] };
            using var session = new Session(guard, env);
            using var controller = new DesktopController(store, session: session);
            await controller.CheckAsync();
            await controller.CheckAsync();
            var first = controller.ChannelStatus();
            await controller.LaunchClaudeCodeAsync();
            Check(CliIntegration.CanLaunchCode(first, controller.ChannelStatus(), path) &&
                env.LastTerminal?.Environment["PPC_CLAUDE_EXE"] == path &&
                env.LastTerminal.ArgumentList.Contains("-NoProfile"), "verified GUI launch was refused or used a profile");
            env.LastTerminal = null;
            guard.CoveredCodePaths = [@"C:\Other\claude.exe"];
            await controller.LaunchClaudeCodeAsync();
            Check(env.LastTerminal == null, "an unrelated verified exe authorized an uncovered path");
            guard.CoveredCodePaths = [path];
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var finish = new ManualResetEventSlim();
            env.OnDiscover = () =>
            {
                entered.TrySetResult();
                finish.Wait(TimeSpan.FromSeconds(12));
            };
            var launch = controller.LaunchClaudeCodeAsync();
            var timeout = TimeSpan.FromSeconds(3);
            try
            {
                await entered.Task.WaitAsync(timeout);
                env.OnDiscover = null;
                await controller.BlockAsync().WaitAsync(timeout);
                Check(!controller.ChannelStatus().Ready, "manual block kept CLI ready");
                await controller.ResumeAsync().WaitAsync(timeout);
                await controller.CheckAsync().WaitAsync(timeout);
                var next = controller.ChannelStatus();
                Check(next.Ready && first.Port == next.Port && !CliIntegration.SameClaudeCodeChannel(first, next),
                    "same-port rebuild reused launch identity");
            }
            finally { finish.Set(); await launch.WaitAsync(timeout); }
            Check(env.LastTerminal == null, "terminal launched after a same-port reconnect during discovery");
            session.NotifyNetworkChanged("fixture");
            Check(!controller.ChannelStatus().Ready, "pending network change allowed a launch");
        }
        finally { temp.Delete(true); }
    }

    private static async Task CheckInterruptedRead()
    {
        var guard = new SimulatedGuard();
        var env = new SimulatedEnvironment();
        using var session = new Session(guard, env);
        Task<Dashboard> Step(CancellationToken token = default) =>
            session.Step(new Settings(), false, true, false, _ => { }, token);
        await Step();
        await Step();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        env.AsyncRead = async (_, token) =>
        {
            entered.SetResult();
            await Task.Delay(Timeout.Infinite, token);
            throw new InvalidOperationException();
        };
        using var cancel = new CancellationTokenSource();
        int blocks = guard.BlockCalls;
        var checking = Step(cancel.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
        cancel.Cancel();
        try { await checking; throw new InvalidOperationException("adapter read did not cancel"); }
        catch (OperationCanceledException) { }
        Check(guard.BlockCalls == blocks + 1 && !guard.Enabled && session.ChannelId is null,
            "adapter cancellation lost identity before the service could revoke the worker");
    }

    private static async Task CheckRenewalFailures()
    {
        foreach (Exception failure in new Exception[] { new EndOfStreamException(), new TaskCanceledException() })
        {
            var guard = new SimulatedGuard { RenewalFailure = failure };
            using var session = new Session(guard, new SimulatedEnvironment());
            Task<Dashboard> Step() => session.Step(new Settings(), false, true, false, _ => { }, default);
            await Step();
            Check((await Step()).State == GuardState.Protected, "renewal fixture failed");
            var failed = await Step();
            Check(failed.State == GuardState.Blocked && !guard.Enabled &&
                failed.Reason.Contains(failure is IOException ? "续约时连接中断" : "续约超时"),
                "failed renewal did not block and report the correct cause");
        }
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
