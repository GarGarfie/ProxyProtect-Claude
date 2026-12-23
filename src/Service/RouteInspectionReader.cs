using System.Security.Principal;
using RouteProtect.Core;

namespace RouteProtect.Service;

internal static class RouteInspectionReader
{
    // A cancelled RPC can continue inside WMI. Permit one pair of calls, and
    // release the slot only when both actually finish, not when the pipe expires.
    private static readonly SemaphoreSlim Readers = new(1);

    internal static async Task<RouteInspectionResult> ReadAsync(string ownerSid, string[] approvedPaths, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem || string.IsNullOrWhiteSpace(ownerSid) ||
            new SecurityIdentifier(ownerSid).Value != ownerSid || approvedPaths.Length is < 1 or > 2)
            return new("unavailable");
        if (!Readers.Wait(0, token)) return new("busy");

        async Task<RouteInspectionResult> ReadBoth()
        {
            try
            {
                Task<(RouteInspectionResult Report, string? Instance)> Read(string? sid) => Task.Run(() =>
                {
                    var report = RouteInspection.InspectPartition(approvedPaths, sid, token, out string? instance);
                    return (report, instance);
                }, token);
                var partitions = await Task.WhenAll(Read(ownerSid), Read(null)).ConfigureAwait(false);
                var combined = Combine(partitions[0].Report, partitions[1].Report);
                if (combined.Code == "candidate" && combined.ConflictingProfiles is > 0)
                    return combined with { NativeVpnConnection = "ambiguous" };
                string? entry = partitions[0].Instance ?? partitions[1].Instance;
                return NativeVpnConnection.InspectWithInterface(combined, entry, token);
            }
            finally { Readers.Release(); }
        }
        return await ReadBoth().WaitAsync(token).ConfigureAwait(false);
    }

    internal static RouteInspectionResult Combine(RouteInspectionResult user, RouteInspectionResult device)
    {
        if (user.DesktopScope.Length == 0 || user.DesktopScope != device.DesktopScope ||
            user.ExpectedFilters != device.ExpectedFilters) return new("stale");
        static bool Complete(string code) => code is "no_profiles" or "rule_mismatch" or "candidate";
        int profiles = user.Profiles + device.Profiles, matches = user.Candidates + device.Candidates;
        // A successful device query cannot substitute for a missing user query.
        string code = !Complete(user.Code) || !Complete(device.Code)
            ? user.Code == device.Code ? user.Code : "partial"
            : profiles == 0 ? "no_profiles" : matches == 0 ? "rule_mismatch" : "candidate";
        return new(code, user.DesktopScope, user.Code, device.Code, profiles, matches,
            user.ExactProfiles + device.ExactProfiles, user.ExpectedFilters,
            ConflictingProfiles: user.ConflictingProfiles + device.ConflictingProfiles);
    }
}
