namespace RouteProtect.Core;

internal sealed record ProcessTableSnapshot(
    IReadOnlyList<(int Pid, int ParentPid, string ExeName)> Rows,
    IReadOnlyDictionary<int, string> NameByPid,
    long CapturedTickMs,
    bool Available = true);

// Shared read-only process table for UI / advisory helpers only. It is built from
// NtQuerySystemInformation(SystemProcessInformation): no CreateToolhelp32Snapshot,
// no process handles. The 500 ms real-time traffic path never depends on it.
internal static class ProcessTableCache
{
    internal const long NormalTtlMs = 3000;
    internal const long MinForceGapMs = 1000;

    private static readonly object Sync = new();
    private static ProcessTableSnapshot? latest;

    internal static void Invalidate()
    {
        lock (Sync) latest = null;
    }

    internal static bool ShouldRefresh(ProcessTableSnapshot? current, long nowMs, bool forceIfOlderThanMinGap)
    {
        if (current is null || !current.Available) return true;
        long age = nowMs - current.CapturedTickMs;
        if (age < 0 || age >= NormalTtlMs) return true;
        return forceIfOlderThanMinGap && age >= MinForceGapMs;
    }

    internal static ProcessTableSnapshot GetSnapshot(bool forceIfOlderThanMinGap = false)
    {
        long now = Environment.TickCount64;
        var fast = Volatile.Read(ref latest);
        if (!ShouldRefresh(fast, now, forceIfOlderThanMinGap))
            return fast!;

        lock (Sync)
        {
            now = Environment.TickCount64;
            if (!ShouldRefresh(latest, now, forceIfOlderThanMinGap))
                return latest!;
            return CaptureLocked(now);
        }
    }

    // Always re-reads the table (still handleless). Used when an unresolved socket owner is missing from the cache.
    internal static ProcessTableSnapshot GetFreshSnapshot()
    {
        lock (Sync) return CaptureLocked(Environment.TickCount64);
    }

    private static ProcessTableSnapshot CaptureLocked(long nowMs)
    {
        ProcessTableSnapshot captured;
        if (NativeProcessInfo.TryReadProcessTable(out var rows))
        {
            var map = new Dictionary<int, string>(rows.Count);
            foreach (var row in rows) map[row.Pid] = row.ExeName;
            captured = new(rows, map, nowMs, Available: true);
        }
        else
        {
            captured = new([], new Dictionary<int, string>(), nowMs, Available: false);
        }
        Volatile.Write(ref latest, captured);
        return captured;
    }
}
