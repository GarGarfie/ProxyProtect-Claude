namespace RouteProtect.Core;

internal static class RouteInspectionClient
{
    // Only a missing service or a pre-upgrade endpoint should fall back to
    // querying as the user. Busy and rejected pipes are unrelated to WMI ACLs.
    internal static RouteInspectionResult? Failure(bool connected, int? openError) =>
        connected ? new("unavailable") : openError switch
        {
            null or 2 => null,
            231 => new("busy"),
            5 => new("pipe_denied"),
            _ => new("unavailable")
        };

    // Opening the protection pipe a second time can displace a real lease.
    // Only contact the separate inspection endpoint of the running service.
    internal static async Task<RouteInspectionResult?> TryReadAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(9000);
        uint connectedPid = 0;
        int? openError = null;
        try
        {
            if (!Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory).Equals(
                    Path.Combine(GuardProtocol.Home, "app"), StringComparison.OrdinalIgnoreCase))
                return null;
            using var pipe = await WindowsGuard.ConnectWithRetryAsync<System.IO.Pipes.NamedPipeClientStream>(
                () => WindowsGuard.TryQueryRunningServicePid(out uint pid) ? (true, pid) : (false, 0u),
                expectedPid =>
                {
                    if (!WindowsGuard.TryOpenVerifiedPipe(GuardProtocol.RouteInspectionPipe, expectedPid,
                            out var stream, out int error))
                    {
                        if (openError != 231 || error != 2) openError = error;
                        return (stream, error);
                    }
                    connectedPid = expectedPid;
                    return (stream, 0);
                }, deadline.Token, maxWaitMs: 240).ConfigureAwait(false);
            await GuardProtocol.Write(pipe, new Request(GuardProtocol.RouteInspectionOp), deadline.Token).ConfigureAwait(false);
            var result = await GuardProtocol.Read<RouteInspectionResult>(pipe, deadline.Token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            return WindowsGuard.TryQueryRunningServicePid(out uint pid) && pid == connectedPid ? result : new("stale");
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return new("timeout"); }
        catch
        {
            token.ThrowIfCancellationRequested();
            return Failure(connectedPid != 0, openError);
        }
    }
}
