using RouteProtect.Core;
using Target = RouteProtect.Core.ClaudeExitPlan.Target;

namespace RouteProtect.Tests;

internal static class ClaudeExitCases
{
    public static async Task Run()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException("Claude exit: " + reason);
        }

        string app = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            @"WindowsApps\Claude_1.2.3.4_x64__pzs8sxrjxfjjc\app\Claude.exe");
        const string cli = @"C:\Users\example\.local\bin\claude.exe";
        const string native = @"C:\Users\example\.local\share\claude\versions\2.0.1.exe";
        HashSet<string> candidates = new(StringComparer.OrdinalIgnoreCase) { native };
        bool Eligible(string path, bool sameOwner = true, bool sameSession = true) =>
            ClaudeExitPlan.Eligible(path, candidates, sameOwner, sameSession, (file, msix) =>
                file == app ? msix : !msix && (file == cli || file == native));
        Check(Eligible(app) && Eligible(cli) && Eligible(native), "Desktop, CLI and native versioned binary");
        Check(!Eligible(cli, false) && !Eligible(app, true, false), "other user and session excluded");
        Check(!Eligible(@"C:\tmp\claude.exe"), "unverified executable excluded");
        Check(ClaudeExitPlan.MayBeClaude(native, candidates) && !Eligible(native, sameSession: false),
            "a native instance from another session must be counted as skipped, never stopped");
        Check(ClaudeExitPlan.MayBeClaude(null, candidates) && !Eligible(""),
            "inaccessible versioned process blocks restart but cannot be terminated");
        Check(!ClaudeExitPlan.MayBeClaude(@"C:\tmp\2.0.1.exe", candidates),
            "unrelated executable sharing a native version number must not block restart");
        foreach (string file in new[] { "node.exe", "pwsh.exe", "Code.exe", "cowork-svc.exe", "2.0.1.exe", "claude-helper.exe" })
            Check(!ClaudeExitPlan.Eligible(@"C:\tmp\" + file, candidates, true, true, (_, _) =>
                throw new InvalidOperationException("unrelated binary reached signature check")), file);

        var now = DateTime.UtcNow;
        var main = new Target(100, now, app, true);
        var renderer = new Target(101, now, app, true);
        var code = new Target(102, now, cli, false);
        Check(ClaudeExitPlan.Covers([main, renderer, code], [code, main]) &&
              ClaudeExitPlan.Covers([main], []) && ClaudeExitPlan.Covers([], []),
            "instances already closed during download do not require fresh consent");
        Check(!ClaudeExitPlan.Covers([], [main]) && !ClaudeExitPlan.Covers([main], [main, renderer]) &&
              !ClaudeExitPlan.Covers([main], [main with { StartedUtc = now.AddTicks(1) }]) &&
              !ClaudeExitPlan.Covers([main], [main with { Path = cli }]),
            "new or recycled instances after download require fresh confirmation");
        var actions = new List<(int, bool)>();
        var waits = new List<int>();
        await ClaudeExitPlan.StopConfirmed([main, renderer, code], (target, force) =>
        {
            actions.Add((target.Pid, force));
            return target == main && !force;
        }, ms => { waits.Add(ms); return Task.CompletedTask; });
        Check(actions.SequenceEqual([(100, false), (101, false), (100, true), (101, true), (102, true)])
              && waits.SequenceEqual([2000]), "only confirmed PIDs, window close first, one shared grace period");
        Check(main != (main with { StartedUtc = now.AddTicks(1) }) && main != (main with { Path = cli }),
            "same PID with new start or image must not match original process");
        await ClaudeExitPlan.StopConfirmed([], (_, _) => throw new InvalidOperationException(),
            _ => throw new InvalidOperationException());

        // Ending Claude must not turn a process refresh into an explicit network
        // retry, even if the next probe would report a different, allowed exit.
        var temp = Directory.CreateTempSubdirectory("ppc-claude-exit-");
        try
        {
            var store = new Storage(temp.FullName);
            store.Save(new Settings { AutoBlockUnsafeExit = true, AllowedCountries = "US" }, false);
            var guard = new SimulatedGuard();
            var env = new SimulatedEnvironment { NextLookup = () => ("203.0.113.10", "DE") };
            var session = new Session(guard, env);
            using var controller = new DesktopController(store, session: session,
                auditDesktop: _ => new(false, true, 0, 0, ""));
            await controller.CheckAsync();
            await controller.CheckAsync();
            var first = env.Worker;
            Check(first is not null && controller.Current.Issue == GuardIssue.ExitPolicy, "exit policy must be latched");
            env.NextLookup = () => ("203.0.113.20", "US");
            controller.RefreshClaudeProcesses();
            var next = await session.Step(controller.Settings, false, true, false, _ => { }, default);
            Check(next.Issue == GuardIssue.ExitPolicy && ReferenceEquals(first, env.Worker) && guard.EnableCalls == 0,
                "process-only refresh must not reset the exit policy or start a new probe");
        }
        finally { temp.Delete(true); }
    }
}
