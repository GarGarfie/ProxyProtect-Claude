using RouteProtect.Core;
using RouteProtect.Service;

namespace RouteProtect.Tests;

internal static class StoreDesktopCases
{
    public static async Task Run()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException("Store Desktop: " + reason);
        }
        static string Exe(string name) => Path.Combine(GuardProtocol.WindowsAppsRoot, name, "app", "Claude.exe");
        const string directName = "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc";
        const string storeName = "AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t";
        string newerName = storeName.Replace(".4.0_", ".10.0_");
        string direct = Exe(directName), store = Exe(storeName), newer = Exe(newerName);
        string directNew = Exe(directName.Replace(".1.0_", ".4.0_"));
        Check(PendingDesktopUpdate.Detect(direct, directNew)?.ServiceName == "CoworkVMService" &&
            PendingDesktopUpdate.Detect(store, newer)?.ServiceName == "CoworkVMServiceStore" &&
            PendingDesktopUpdate.Detect(direct, newer) is null && PendingDesktopUpdate.Detect(newer, store) is null &&
            PendingDesktopUpdate.Detect(store, store) is null && PendingDesktopUpdate.Detect(null, newer) is null &&
            PendingDesktopUpdate.Detect(store, newer + ".bak") is null, "repair must require a newer package of the same family");
        string helper = Path.Combine(Path.GetDirectoryName(store)!, "resources", "Claude.exe");
        const string classic = @"C:\Users\sample\AppData\Local\AnthropicClaude\app-3.0.0\Claude.exe";
        Check(ClaudePackage.ActivationId(store.ToLowerInvariant()) == "AnthropicPBC.Claude_fnn82j28hfe8t!Claude" &&
            ClaudePackage.ActivationId(direct) == "Claude_pzs8sxrjxfjjc!Claude" &&
            Session.DesktopPackageVersion(store) == "19.39161.4.0", "activation and version");
        Check(ClaudePackage.IsDesktopImage(store) && ClaudePackage.IsMsixPath(helper) &&
            !ClaudePackage.IsDesktopImage(helper), "distinguish app and helper");
        Check(ClaudeExitPlan.Eligible(store, new HashSet<string>(), true, true, (_, msix) => msix),
            "graceful exit must recognize signed Store main executable");
        foreach (string path in new[] {
            Exe("Claude_19.39161.4.0_x64__fnn82j28hfe8t"), Exe("AnthropicPBC.Claude_19.39161.4.0_x64__pzs8sxrjxfjjc"),
            Exe(storeName.Replace("x64", "arm64")), Exe(storeName.Replace("19.", "99999.")),
            Exe(storeName.Replace("19.", "")), Exe("Fake" + storeName), helper, store + ".old",
            store.Replace(@"\app\", @"\other\..\app\"), store.Replace("WindowsApps", "MyWindowsApps"),
            store.Replace("WindowsApps", @"WindowsApps\staged"), store + ":payload" })
            Check(ClaudePackage.ActivationId(path) is null, "unexpected identity " + path);
        Check(ClaudePackage.ResolvePackage(GuardProtocol.StoreFamily, [storeName, newerName, directName], _ => true) == newer &&
            ClaudePackage.ResolvePackage(GuardProtocol.StoreFamily, [storeName, newerName], p => p == store) == store &&
            ClaudePackage.ResolvePackage(GuardProtocol.StoreFamily, [directName], _ => true) is null,
            "only current user's matching registrations, numeric versions and present files");

        var solo = GuardService.PlanDesktops("", [store], true, p => p == store, () => null);
        Check(solo.Valid && solo.Primary == store && solo.Deny.Length == 0 && solo.Scope.SequenceEqual([store]), "Store only");
        var dual = GuardService.PlanDesktops(store, [store, newer, direct], true, p => p != store, () => classic);
        Check(dual.Valid && dual.Primary == direct && dual.Allow.SequenceEqual([newer]) &&
            dual.Deny.ToHashSet().SetEquals([store, newer, classic]) && dual.Scope.SequenceEqual([direct, newer]),
            "protect both, retain old and classic blocks");
        var invalid = GuardService.PlanDesktops(direct, [store, newer, direct], true, p => p != newer, () => null);
        Check(!invalid.Valid && invalid.Allow.Length == 0 && invalid.Deny.Contains(newer) &&
            !invalid.Scope.Contains(store), "signature failure cannot promote a prior version");
        var pinned = GuardService.PlanDesktops(direct, [direct, store], false, _ => throw new Exception(), () => null);
        Check(pinned.Primary == direct && pinned.Deny.SequenceEqual([store]) && pinned.Allow.Length == 0,
            "manual pins cannot be transferred across packages");
        var ready = new Reply(true, "Ready", direct, true, DesktopPaths: dual.Scope);
        Check(Session.DesktopScopeMatches([newer], ready) && Session.DesktopScopeMatches([direct, newer], ready) &&
            !Session.DesktopScopeMatches([direct, store], ready) &&
            !Session.DesktopScopeMatches([direct, newer], ready with { DesktopPaths = null }) &&
            !Session.DesktopScopeMatches([store], new Reply(true, "Ready", store, true)), "service scope confirmation");

        long now = 100000;
        var guard = new SimulatedGuard { ClaudePath = store, DesktopPaths = [store] };
        var env = new SimulatedEnvironment { InstalledDesktops = [store] };
        using var session = new Session(guard, env, clock: () => now);
        Task<Dashboard> Step() => session.Step(new(), false, true, false, _ => { }, default);
        await Step();
        Check((await Step()) is { State: GuardState.Protected, StoreDesktopVerified: true, DirectDesktopVerified: false }
            && guard.Enabled, "signed Store client reaches protected state");
        env.InstalledDesktops = [direct, store];
        Check((await Step()).State == GuardState.Unknown && !guard.Enabled, "second package requires new scope");
        guard.ClaudePath = direct;
        guard.DesktopPaths = [direct, store];
        now += 6000;
        await Step();
        Check((await Step()) is { State: GuardState.Protected, StoreDesktopVerified: true, DirectDesktopVerified: true },
            "both packages verified");
        env.InstalledDesktops = [direct, newer];
        var blocked = await Step();
        Check(blocked.State == GuardState.Unknown && !guard.Enabled && blocked.InstalledDesktopVersion == "19.39161.10.0"
            && blocked.ServiceDesktopVersion == "19.39161.4.0", "Store-only update must break the old lease and report correct versions");
        guard.DesktopPaths = [direct, newer];
        now += 6000;
        await Step();
        Check((await Step()).State == GuardState.Protected && guard.Enabled, "renewed coverage after Store update");
        // Reproduce Windows deferring the user registration while the service sees a newer signed package.
        env.InstalledDesktops = [direct, store];
        var deferred = await Step();
        Check(!guard.Enabled && !session.Live && deferred is { Issue: GuardIssue.AppUpdate, TunnelOk: false,
            PendingUpdate.ServiceName: "CoworkVMServiceStore" }, "staged update keeps the tunnel closed");
        var command = DesktopController.FinishUpdateCommand(deferred.PendingUpdate!);
        Check(command.Verb == "runas" && command.ArgumentList.TakeLast(4).SequenceEqual(
            new[] { "-FinishDesktopUpdate", newerName, "-ExpectedPackage", storeName }) &&
            !command.ArgumentList.Contains("-ServiceAction"), "repair is separate from protection service controls");
        env.InstalledDesktops = [direct, newer];
        now += 6000;
        await Step();
        Check((await Step()) is { State: GuardState.Protected, PendingUpdate: null } && guard.Enabled,
            "resume only after registration catches up");
        var previous = await Step();
        await session.QueryEventsAsync(default);
        Check(session.Live && session.WithCurrentAppScope(previous).StoreDesktopVerified,
            "event polling must preserve the confirmed scope");
        guard.DesktopPaths = [direct];
        await session.QueryEventsAsync(default);
        Check(!guard.Enabled && !session.Live &&
            session.WithCurrentAppScope(previous) is { State: GuardState.Unknown, RulesOk: false, StoreDesktopVerified: false },
            "a service scope change during event polling must invalidate the previous green status");
        guard.DesktopPaths = [direct, newer];
        await Step();
        previous = await Step();
        Check(previous.State == GuardState.Protected, "reconnect after a scope change");
        guard.Available = false;
        await session.QueryEventsAsync(default);
        Check(!session.Live && session.WithCurrentAppScope(previous).State == GuardState.Unknown,
            "a disconnected event pipe must never preserve the old protected state");
        guard.Available = true;
        env.RegistrationUnavailable = true;
        Check((await session.Halt("manual", true)) is { State: GuardState.Unknown, RulesOk: false } && !guard.Enabled,
            "a registration change during manual blocking must not abort the action or report success");
    }
}
