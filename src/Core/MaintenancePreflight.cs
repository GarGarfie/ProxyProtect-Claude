namespace RouteProtect.Core;

public sealed partial class DesktopController
{
    // Check both sides of a pending selection change. A running older installation
    // can still have service rules even when discovery finds only its replacement.
    public void EnsureThirdPartyAppsClosed()
    {
        if (ServiceActionPending) throw new InvalidOperationException(ServiceChangeInProgress);
        var status = Current;
        var selected = ThirdPartyProtection.Selected(Settings, status)
            .Union(status.ThirdPartySelection ?? []).ToArray();
        var applied = status.ThirdPartyPaths ?? [];
        if (selected.Length == 0 && applied.Length == 0) return;
        IReadOnlyList<ThirdPartyApp> apps = selected.Length == 0 ? [] : ThirdPartyCatalog.Discover(selected: selected);
        var issue = MaintenanceAppIssue(apps, applied, ProcessTableCache.GetFreshSnapshot(),
            pid => NativeProcessInfo.TryGetImagePathHandleless(pid, out var path) ? path : null);
        if (issue is not null) throw new InvalidOperationException(issue);
    }

    internal static string? MaintenanceAppIssue(IReadOnlyList<ThirdPartyApp> apps, string[] applied,
        ProcessTableSnapshot snapshot, Func<int, string?> resolve)
    {
        var paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var app in apps.Where(a => !a.SharedRuntime))
            foreach (string path in app.Paths) paths[path] = app.Name;
        foreach (string path in applied) paths.TryAdd(path, Path.GetFileName(path));

        // Names are only a prefilter. Never mark an unrelated executable as a
        // selected app or attempt to close it on behalf of the user.
        bool unknown = !snapshot.Available;
        var names = paths.Keys.Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in snapshot.Rows)
        {
            if (!names.Contains(row.ExeName)) continue;
            string? image = resolve(row.Pid);
            if (string.IsNullOrEmpty(image)) unknown = true;
            else if (paths.TryGetValue(image, out var name)) running.Add(name);
        }
        if (running.Count > 0)
        {
            string list = string.Join(", ", running.Order());
            return L10n.T($"请先保存工作并完全退出受保护的应用（{list}），包括后台进程，然后重试。",
                $"Save your work and quit the protected apps ({list}), including background processes. Then retry.",
                $"Сохраните работу и закройте защищённые приложения ({list}), включая фоновые процессы. Повторите попытку.");
        }
        return unknown ? L10n.T("无法确认受保护的第三方应用是否已退出。请检查后台进程后重试。",
            "Could not verify that protected third-party apps have exited. Check background processes and retry.",
            "Не удалось проверить завершение защищённых сторонних приложений. Проверьте фоновые процессы и повторите попытку.") : null;
    }
}
