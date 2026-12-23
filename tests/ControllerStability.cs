using System.Diagnostics;
using System.Text.Json;
using RouteProtect.Core;

namespace RouteProtect.Tests;

// Explicit local-only exercise, outside the unattended regression suite.
// Do not emit node names, credentials, process IDs, paths, or raw errors.
internal static class ControllerStability
{
    // Hold two unrelated operations longer than the whole service lease.
    // No installed service, real browser or external process is used here.
    internal static async Task CheckSlowOperationsAsync()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-watch-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings(), false);
            var writer = new ProtectionHistory(store);
            var guard = new SimulatedGuard();
            using var controller = new DesktopController(store,
                session: new Session(guard, new SimulatedEnvironment()), journal: writer);
            await controller.CheckAsync();
            await controller.CheckAsync();
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var writing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var finish = new ManualResetEventSlim();
            var waiting = writer.Enqueue(() =>
            {
                writing.TrySetResult();
                finish.Wait(TimeSpan.FromSeconds(20));
            });
            var launch = controller.LaunchAuxiliaryAsync(null, (_, current) =>
            {
                if (current()) started.TrySetResult();
                finish.Wait(TimeSpan.FromSeconds(20));
                return "unexpected success";
            });
            try
            {
                await Task.WhenAll(started.Task, writing.Task).WaitAsync(TimeSpan.FromSeconds(4));
                var sw = Stopwatch.StartNew();
                long last = 0, longest = 0;
                int before = guard.RenewCalls;
                for (int i = 1; i <= 12; ++i)
                {
                    await Task.Delay((int)Math.Max(0, 500L * i - sw.ElapsedMilliseconds));
                    await controller.CheckAsync().WaitAsync(TimeSpan.FromSeconds(3));
                    long now = sw.ElapsedMilliseconds;
                    longest = Math.Max(longest, now - last);
                    last = now;
                    if (launch.IsCompleted || waiting.IsCompleted || !guard.Enabled ||
                        guard.RenewCalls != before + i || !controller.ChannelStatus().Ready || longest >= 4000)
                        throw new InvalidOperationException("History or launch blocked a verified renewal");
                }
                var blocked = Stopwatch.StartNew();
                await controller.BlockAsync().WaitAsync(TimeSpan.FromSeconds(3));
                if (guard.Enabled || launch.IsCompleted || waiting.IsCompleted) throw new InvalidOperationException();
                Console.WriteLine($"PASS {last} ms concurrent stalls, 12 renewals, longest check interval {longest} ms, manual block {blocked.ElapsedMilliseconds} ms (simulated service)");
            }
            finally
            {
                finish.Set();
                await Task.WhenAll(launch, writer.Pending).WaitAsync(TimeSpan.FromSeconds(6));
            }
            if (launch.Result == "unexpected success") throw new InvalidOperationException("Revoked launch reported success");
        }
        finally { temp.Delete(recursive: true); }
    }

    internal static async Task<bool> RunAsync()
    {
        var options = new Storage(readOnly: true).Load().Settings;
        if (options.Client != "v2rayN") throw new InvalidOperationException("Select v2rayN before this check.");
        const int attempts = 60;
        List<long> durations = [];
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        int failures = 0, changes = 0, apiSamples = 0;
        string? revision = null;
        for (int i = 0; i < attempts; i++)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                var snapshot = await ProxyAdapter.ReadAsync(options, deadline.Token);
                NetworkChecks.Verify(options, snapshot);
                if (snapshot.UpstreamOwnerPid <= 4 || snapshot.UpstreamStartedUtc == default ||
                    string.IsNullOrWhiteSpace(snapshot.Revision)) throw new InvalidDataException();
                if (snapshot.ApiPort > 0) apiSamples++;
                if (revision != null && snapshot.Revision != revision) changes++;
                revision = snapshot.Revision;
            }
            catch (Exception) when (!deadline.IsCancellationRequested) { failures++; }
            durations.Add(sw.ElapsedMilliseconds);
            if (i + 1 < attempts) await Task.Delay((int)Math.Max(0L, 500 - sw.ElapsedMilliseconds), deadline.Token);
        }
        long cold = durations[0];
        durations.Sort();
        bool passed = failures == 0 && changes == 0 && apiSamples == attempts;
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            Attempts = attempts, Failures = failures, Changes = changes, ApiSamples = apiSamples,
            ColdMs = cold, P50Ms = durations[29], P95Ms = durations[56], MaxMs = durations[^1], Passed = passed
        }));
        return passed;
    }
}
