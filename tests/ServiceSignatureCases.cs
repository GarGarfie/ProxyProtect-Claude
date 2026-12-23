using RouteProtect.Service;

namespace RouteProtect.Tests;

internal static class ServiceSignatureCases
{
    public static void Run()
    {
        const string retry = @"C:\Users\example\.local\bin\claude.exe";
        const string invalid = @"C:\Users\example\other\claude.exe";
        string[] paths = [retry, invalid];
        bool trustRecovered = false;
        bool Verify(string path) => trustRecovered && path == retry;

        // Same candidates on startup and on subsequent scans. Only the result from
        // the shared verifier changes when its transient-failure cache expires.
        var startup = GuardService.ClassifyClaudeCode(paths, Verify);
        if (!startup.Deny.SequenceEqual(paths) || startup.Allow.Count != 0)
            throw new InvalidOperationException("Unsigned Claude Code candidates need persistent blocks.");

        trustRecovered = true;
        var recovered = GuardService.ClassifyClaudeCode(paths, Verify);
        if (!recovered.Deny.SequenceEqual(paths) || !recovered.Allow.SequenceEqual([retry]))
            throw new InvalidOperationException("An unchanged Claude Code path must recover after a successful recheck.");

        trustRecovered = false;
        var revoked = GuardService.ClassifyClaudeCode(paths, Verify);
        if (!revoked.Deny.SequenceEqual(paths) || revoked.Allow.Count != 0)
            throw new InvalidOperationException("Failed re-verification must revoke the local tunnel exception.");

        var active = new GuardService.CodeScope(paths, [retry]);
        if (GuardService.CodeScope.NeedsUpdate(active, paths.Reverse(), [retry.ToUpperInvariant()]) ||
            !GuardService.CodeScope.NeedsUpdate(active, paths, []) ||
            !GuardService.CodeScope.NeedsUpdate(null, [], []) ||
            GuardService.CodeScope.NeedsUpdate(new([], []), [], []))
            throw new InvalidOperationException("Rearm must replace retained CLI permits even after an empty scan.");

        string pinned = new('A', 64);
        foreach (var mode in new[] { "test:" + pinned, "verified:" + pinned })
        {
            if (!GuardService.PinStillValid(mode, retry, _ => pinned) ||
                GuardService.PinStillValid(mode, retry, _ => new string('B', 64)) ||
                GuardService.PinStillValid(mode, retry, _ => throw new IOException()))
                throw new InvalidOperationException("A changed or unreadable binary cannot inherit a manual hash pin.");
        }
    }
}
