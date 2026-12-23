using RouteProtect.Service;

namespace RouteProtect.Tests;

internal static class GuardLeaseCases
{
    public static void Run()
    {
        const long start = 9_000_000_000L;
        var clock = new GuardService.LeaseClock();
        if (clock.RemainingMs(start) != 12000 || clock.TryComplete("Renew", start) ||
            !clock.TryComplete("Prepare", start) || clock.RemainingMs(start + 6000) != 12000)
            throw new InvalidOperationException("Preparation must not grant an active worker lease.");

        long enabled = start + 8000;
        if (!clock.TryComplete("Enable", enabled) || clock.RemainingMs(enabled) != 5000)
            throw new InvalidOperationException("Enable must start the five-second lease.");
        foreach (int elapsed in new[] { 50, 2500, 4900, 4999 })
        {
            if (!clock.TryComplete("Events", enabled + elapsed) ||
                clock.RemainingMs(enabled + elapsed) != 5000 - elapsed)
                throw new InvalidOperationException("Reading events extended the worker lease.");
        }
        if (clock.RemainingMs(enabled + 5000) != 0 ||
            clock.TryComplete("Renew", enabled + 5000) || clock.TryComplete("Events", enabled + 5100))
            throw new InvalidOperationException("Work completing at or after expiry must not revive a lease.");

        foreach (string revoke in new[] { "Block", "Release" })
        {
            clock = new GuardService.LeaseClock();
            if (!clock.TryComplete("Enable", start) || !clock.TryComplete("Renew", start + 4999) ||
                clock.RemainingMs(start + 5000) != 4999 || clock.RemainingMs(start + 9998) != 1)
                throw new InvalidOperationException("A valid renewal must replace the previous deadline.");
            if (!clock.TryComplete(revoke, start + 10000) || clock.RemainingMs(start + 10000) != 12000 ||
                clock.TryComplete("Renew", start + 10001))
                throw new InvalidOperationException($"{revoke} must allow a late acknowledgement without restoring access.");
        }
    }
}
