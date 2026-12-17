using RouteProtect.Core;

namespace RouteProtect.Service;

// The UI selects product IDs only. All image paths come from discovery in the
// service owner's profile, never from IPC, the current process or a user-supplied list.
internal sealed record ThirdPartyPlan(string[] Selection, ThirdPartyApp[] Apps, string[] Paths, string[] Covered)
{
    internal static string[] Normalize(string[] ids)
    {
        if (ids.Length > ThirdPartyCatalog.Ids.Count || ids.Any(id => !ThirdPartyCatalog.IsKnown(id)))
            throw new InvalidDataException("Unknown optional application selection.");
        return ThirdPartyCatalog.Ids.Where(id => ids.Contains(id, StringComparer.Ordinal)).ToArray();
    }

    internal static ThirdPartyPlan Discover(string[] selection, string? ownerProfile) =>
        Create(selection, selection.Length == 0 ? [] : ThirdPartyCatalog.Discover(ownerProfile ?? "", selection));

    // A package manager may temporarily remove facts.json or replace a launcher.
    // Keep existing local hosts restricted during that gap, but withdraw the
    // coverage confirmation. Explicit deselection always takes precedence.
    internal ThirdPartyPlan RetainDuringUpdate(ThirdPartyPlan? prior, Func<string, bool> stillLocal)
    {
        if (prior is null || Selection.Length == 0) return this;
        List<ThirdPartyApp>? retained = null;
        foreach (var previous in prior.Apps)
        {
            if (!ThirdPartyCatalog.IsHarness(previous.Id) || !Selection.Contains(previous.Id) ||
                Apps.Any(app => app.Id == previous.Id)) continue;
            var hosts = previous.Paths.Where(stillLocal).ToArray();
            if (hosts.Length == 0) continue;
            retained ??= [.. Apps];
            retained.Add(previous with { Paths = hosts, Truncated = true, MainPath = "", Arguments = null });
        }
        return retained == null ? this : Create(Selection, retained);
    }

    internal static ThirdPartyPlan Create(string[] selection, IReadOnlyList<ThirdPartyApp> discovered)
    {
        var apps = discovered.Where(app => !app.SharedRuntime && app.Paths.Length > 0 && selection.Contains(app.Id)).ToArray();
        var paths = apps.SelectMany(app => app.Paths).Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase).ToArray();
        if (paths.Length > ThirdPartyCatalog.Ids.Count * ThirdPartyCatalog.MaxPathsPerApp ||
            apps.Any(a => a.Paths.Length > ThirdPartyCatalog.MaxPathsPerApp) || paths.Any(path => path.Length > 260))
            throw new InvalidDataException("Unexpected optional application scope.");
        var covered = apps.Where(app => !app.Truncated).Select(app => app.Id).ToArray();
        return new(selection, apps, paths, covered);
    }
}
