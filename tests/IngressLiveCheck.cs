using System.Diagnostics;
using RouteProtect.Core;

namespace RouteProtect.Tests;

// Explicit integration check against a pre-verified installed worker. Run
// only after installation checks, including the loopback-only WFP test.
internal static class IngressLiveCheck
{
    public static async Task Run(int port)
    {
        if (port is < 30000 or > 46000) throw new ArgumentOutOfRangeException(nameof(port));
        int pid = LocalPorts.Owner(port);
        if (pid <= 4) throw new IOException("Installed worker missing.");
        using var worker = Process.GetProcessById(pid);
        bool Pinned() => !worker.HasExited && LocalPorts.Owner(port) == pid &&
            string.Equals(LocalPorts.ProcessImagePath(pid), GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(55));
        var ct = deadline.Token;
        using var image = await LiveRouteTest.PinAsync(GuardProtocol.Worker, ct);
        using var child = await LiveRouteTest.PinAsync(GuardProtocol.RouteTestWorker, ct);
        if (!Pinned()) throw new IOException("Worker changed.");
        var details = new List<string>();
        string stage = "";
        try
        {
            await LiveRouteTest.ExerciseAsync(port, Pinned, details, value => stage = value, ct);
            if (!Pinned() || details.Count < 4) throw new IOException("Incomplete live test.");
        }
        catch
        {
            Console.Error.WriteLine(stage);
            throw;
        }
        finally
        {
            foreach (var line in details) Console.WriteLine(line);
        }
        Console.WriteLine("PASS real restricted child, dedicated DoH, verified TLS, test-only revocation and HTTPS recovery");
    }
}
