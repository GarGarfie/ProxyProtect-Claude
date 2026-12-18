namespace RouteProtect.Core;

internal readonly record struct CoworkService(CoworkServiceState State, int Pid = 0);

// These are independent SCM registrations, even when both belong to the same Windows user.
internal readonly record struct CoworkServices(CoworkService Direct, CoworkService Store)
{
    internal static CoworkServices Read(Func<string, CoworkService> query) =>
        new(query("CoworkVMService"), query("CoworkVMServiceStore"));

    internal CoworkServiceState State =>
        Has(CoworkServiceState.Running) ? CoworkServiceState.Running :
        Has(CoworkServiceState.Unknown) ? CoworkServiceState.Unknown :
        Has(CoworkServiceState.Stopped) ? CoworkServiceState.Stopped : CoworkServiceState.Missing;

    private bool Has(CoworkServiceState state) => Direct.State == state || Store.State == state;

    // Discard observations for a service that restarted during the TCP snapshot.
    internal CoworkServices Recheck(CoworkServices after) =>
        new(Direct == after.Direct ? Direct : default, Store == after.Store ? Store : default);

    internal (long? Memory, int? PublicTcp) Measure(IReadOnlyDictionary<int, string> names,
        IReadOnlyList<ProcessHygiene.TcpEndpointRow> rows, bool tcpComplete, Func<int, long?> readMemory)
    {
        if (State != CoworkServiceState.Running) return (null, null);
        bool known = !Has(CoworkServiceState.Unknown);
        long? memory = 0;
        int tcp = 0;
        var seen = new HashSet<int>();
        foreach (var service in new[] { Direct, Store })
        {
            if (service.State != CoworkServiceState.Running || !seen.Add(service.Pid)) continue;
            if (service.Pid <= 4 || !names.TryGetValue(service.Pid, out var name) ||
                !name.Equals("cowork-svc.exe", StringComparison.OrdinalIgnoreCase))
            {
                known = false;
                continue;
            }
            memory += readMemory(service.Pid);
            tcp += ProcessHygiene.CountCoworkConnections(service.Pid, rows, tcpComplete) ?? 0;
        }
        // A positive observation is actionable. Partial coverage cannot establish zero connections.
        return (known ? memory : null, tcp > 0 || (known && tcpComplete) ? tcp : null);
    }
}
