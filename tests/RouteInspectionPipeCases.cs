using System.Diagnostics;
using System.Security.Principal;
using RouteProtect.Core;
using RouteProtect.Service;

namespace RouteProtect.Tests;

internal static class RouteInspectionPipeCases
{
    private static void Check(bool pass, string reason)
    {
        if (!pass) throw new InvalidOperationException(reason);
    }

    public static async Task RunAsync()
    {
        Check(!StringComparer.OrdinalIgnoreCase.Equals(GuardProtocol.RouteInspectionPipe, GuardProtocol.Pipe),
            "Route inspection would share the active lease endpoint.");
        var request = new Request(GuardProtocol.RouteInspectionOp);
        Check(RouteInspectionClient.Failure(false, null) == null && RouteInspectionClient.Failure(false, 2) == null &&
            RouteInspectionClient.Failure(false, 231)?.Code == "busy" &&
            RouteInspectionClient.Failure(false, 5)?.Code == "pipe_denied" &&
            RouteInspectionClient.Failure(false, 0)?.Code == "unavailable" &&
            RouteInspectionClient.Failure(true, 2)?.Code == "unavailable",
            "A busy, denied or interrupted service was misreported as a user WMI error.");
        foreach (var invalid in new[]
        {
            new Request("Block"), new Request("Release"), new Request("Enable"), new Request("Renew"),
            request with { Host = "test" }, request with { InterfaceLuid = 1 }, request with { BootGuard = true },
            request with { ExtraClaudeCodePaths = ["unexpected"] }, request with { ThirdPartyApps = ["unexpected"] }
        })
            Check(!GuardService.IsInspectionRequest(invalid), "Inspection accepted a command or variable target.");

        var scope = new GuardService.InspectionScope("owner", 2, [@"C:\Desktop\Claude.exe"]);
        Check(scope.Matches(scope with { Paths = [@"c:\desktop\CLAUDE.exe"] }) &&
            !scope.Matches(null) && !scope.Matches(scope with { Owner = "other" }) &&
            !scope.Matches(scope with { Generation = 3 }) && !scope.Matches(scope with { Paths = [] }) &&
            !scope.Matches(scope with { Paths = [@"C:\New\Claude.exe"] }),
            "Stale or foreign route evidence was accepted.");

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        try
        {
            await RouteInspectionClient.TryReadAsync(cancelled.Token);
            throw new InvalidOperationException("Inspection ignored cancellation.");
        }
        catch (OperationCanceledException) { }

        // A warm test runner already loaded System.Security.Claims. Use a new
        // process so the first identity check exercises the service's cold path.
        using var identity = WindowsIdentity.GetCurrent();
        var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            start.ArgumentList.Add(typeof(RouteInspectionPipeCases).Assembly.Location);
        start.ArgumentList.Add("--inspection-pipe-cold");
        start.ArgumentList.Add(identity.User!.Value);
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Could not run cold pipe check.");
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Check(child.ExitCode == 0, "Cold service inspection handshake failed.");
        Console.WriteLine("PASS cold route inspection pipe, production ACL, sender SID, fixed request, scope changes and cancellation");
    }

    internal static async Task CheckColdPipeAsync(SecurityIdentifier owner)
    {
        // Use the production ACL on a private name. A CurrentUserOnly test
        // server would mask a missing ReadAttributes grant on the service.
        var request = new Request(GuardProtocol.RouteInspectionOp);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        string name = "RouteProtect.Tests.Inspect." + Guid.NewGuid().ToString("N");
        using (var other = GuardService.CreateInspectionPipe(name + ".other", owner))
        {
            var accepted = other.WaitForConnectionAsync(token);
            Check(!WindowsGuard.TryOpenVerifiedPipe(name + ".other", uint.MaxValue, out var rejected, out int error) &&
                rejected == null && error == 0, $"Inspection must open the pipe then reject a different PID (Win32 {error}).");
            await accepted;
        }
        using var server = GuardService.CreateInspectionPipe(name, owner);
        var connected = server.WaitForConnectionAsync(token);
        using var client = WindowsGuard.OpenVerifiedPipe(name, (uint)Environment.ProcessId);
        await connected;
        var reading = GuardProtocol.Read<Request>(server, token);
        await GuardProtocol.Write(client, request, token);
        Check(GuardService.IsInspectionRequest(await reading) &&
            GuardService.IsInspectionOwner(server, owner.Value) &&
            !GuardService.IsInspectionOwner(server, "S-1-0-0"), "Route inspection owner check failed.");
        var reply = GuardProtocol.Read<RouteInspectionResult>(client, token);
        await GuardProtocol.Write(server, new RouteInspectionResult("no_profiles") { BaselineVerified = true }, token);
        Check((await reply).BaselineVerified, "WFP readback status lost in transit.");
    }
}
