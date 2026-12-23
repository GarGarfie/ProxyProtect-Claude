namespace RouteProtect.Core;

// Environment metadata and SQLite writes must not consume the five-second guard
// lease. Order them independently, including explicit clear and export barriers.
internal sealed class ProtectionHistory(Storage store)
{
    private readonly object sync = new();
    private Task tail = Task.CompletedTask;
    private int pending;
    private EnvironmentStamp? prior;

    internal Task Pending { get { lock (sync) return tail; } }
    internal EnvironmentStamp? Previous => Volatile.Read(ref prior);

    internal Task Enqueue(Action work, bool required = false)
    {
        lock (sync)
        {
            // A wedged disk must not grow the queue without bound. An explicit
            // clear must still run after already accepted records.
            if (!required && pending >= 500) return tail;
            ++pending;
            return tail = tail.ContinueWith(previous =>
            {
                _ = previous.Exception;
                try { work(); }
                catch when (!required) { /* Logging is best effort. */ }
                finally { lock (sync) --pending; }
            }, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        }
    }

    internal void Append(string status, string reason, Action? saved = null)
    {
        var time = DateTime.UtcNow;
        _ = Enqueue(() =>
        {
            store.Append(status, reason, time);
            saved?.Invoke();
        });
    }

    internal void Remember(string nodeKey, string mode, string node, Settings settings, Func<bool> stillCurrent)
    {
        var time = DateTime.UtcNow;
        _ = Enqueue(() =>
        {
            Volatile.Write(ref prior, null);
            if (!stillCurrent()) return;
            var previous = store.Recall();
            var stamp = EnvironmentStamp.Capture(nodeKey, mode, settings, node);
            if (!stillCurrent()) return;
            Volatile.Write(ref prior, previous);
            if (previous is { } before && before.Changes(stamp) is { Length: > 0 } changes)
                store.Append(
                    L10n.T("环境变化", "Env Changed", "Смена среды"),
                    L10n.T($"{changes}已变化，建议重新检测。", $"{changes} changed; re-verification recommended.",
                        $"Изменилось: {changes}; рекомендуется повторная проверка."), time);
            store.Remember(stamp);
        });
    }

    internal Task ClearAsync() => Enqueue(() =>
    {
        store.Clear();
        Volatile.Write(ref prior, null);
    }, required: true);

    internal void DrainOnExit()
    {
        try { Pending.Wait(500); } catch { }
    }
}
