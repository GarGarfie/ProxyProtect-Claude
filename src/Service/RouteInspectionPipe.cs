using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using RouteProtect.Core;

namespace RouteProtect.Service;

internal sealed partial class GuardService
{
    // Independent from the five-second lease. This endpoint never receives a
    // caller-supplied SID, route, profile, executable path or command to run.
    internal static bool IsInspectionRequest(Request request) =>
        request == new Request(GuardProtocol.RouteInspectionOp);

    internal static bool IsInspectionOwner(NamedPipeServerStream pipe, string expectedSid)
    {
        // Reject nested impersonation and initialize WindowsIdentity (including
        // System.Security.Claims) while the service can still load assemblies.
        // The identification-only client token cannot open files on first use.
        using var previous = WindowsIdentity.GetCurrent(ifImpersonating: true);
        if (previous != null) return false;
        WindowsIdentity? sender = null;
        try
        {
            pipe.RunAsClient(() => sender = WindowsIdentity.GetCurrent(ifImpersonating: true));
            return sender?.User is { } sid && sid.Value == expectedSid;
        }
        finally { sender?.Dispose(); }
    }

    private static bool InspectionClientMatches(int pid) =>
        pid > 4 && (MatchesProcess(pid, Path.Combine(GuardProtocol.Home, "app", "ProxyProtect-Claude.exe")) ||
                    MatchesProcess(pid, Path.Combine(GuardProtocol.Home, "app", "ppc.exe")));

    internal sealed record InspectionScope(string Owner, int Generation, string[] Paths)
    {
        public bool Matches(InspectionScope? current) =>
            current != null && Owner == current.Owner && Generation == current.Generation &&
            Paths.SequenceEqual(current.Paths, StringComparer.OrdinalIgnoreCase);
    }

    private InspectionScope? CaptureInspectionScope()
    {
        lock (stateSync)
            return !suspended && !stale && approved && !audit && guard != null && desktopPaths.Length is 1 or 2
                ? new InspectionScope(owner, desktopGeneration, [.. desktopPaths])
                : null;
    }

    private async Task<RouteInspectionResult> InspectRoutes(CancellationToken token)
    {
        try
        {
            var scope = CaptureInspectionScope();
            if (scope == null) return new("unavailable");
            // No WMI or BFE calls while holding the lease's state lock.
            var result = await RouteInspectionReader.ReadAsync(scope.Owner, [.. scope.Paths], token);
            token.ThrowIfCancellationRequested();
            if (!scope.Matches(CaptureInspectionScope())) return new("stale");
            bool baseline;
            try { baseline = guard!.ReadRouteBaseline(); }
            catch { baseline = false; } // Keep policy visibility separate from enforcement evidence.
            token.ThrowIfCancellationRequested();
            return scope.Matches(CaptureInspectionScope())
                ? result with { BaselineVerified = baseline }
                : new("stale");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { return new("timeout"); }
        catch { return new("unavailable"); }
    }

    internal static NamedPipeServerStream CreateInspectionPipe(string name, SecurityIdentifier ownerSid)
    {
        var acl = new PipeSecurity();
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // CreateFileW also checks FILE_READ_ATTRIBUTES when opening this pipe.
        // Grant it only to the installation owner, without CreateNewInstance.
        acl.AddAccessRule(new PipeAccessRule(ownerSid, PipeAccessRights.ReadData | PipeAccessRights.WriteData |
            PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 4096, 4096, acl);
    }

    private async Task RunRouteInspection()
    {
        Task<RouteInspectionResult>? pending = null;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                using var pipe = CreateInspectionPipe(GuardProtocol.RouteInspectionPipe, new SecurityIdentifier(owner));
                await pipe.WaitForConnectionAsync(stop.Token);
                if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out int pid) || !InspectionClientMatches(pid)) continue;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                timeout.CancelAfter(1000);
                var request = await GuardProtocol.Read<Request>(pipe, timeout.Token);
                if (!IsInspectionRequest(request) || !IsInspectionOwner(pipe, owner)) continue;
                // A native provider can outlive cancellation. Never queue a
                // second query behind it or let it delay service shutdown.
                var result = new RouteInspectionResult("busy");
                if (pending is not { IsCompleted: false })
                {
                    timeout.CancelAfter(8000);
                    var token = timeout.Token;
                    pending = Task.Run(() => InspectRoutes(token), token);
                    try { result = await pending.WaitAsync(token); }
                    catch (OperationCanceledException) when (!stop.IsCancellationRequested) { result = new("timeout"); }
                }
                if (!InspectionClientMatches(pid)) continue;
                using var response = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                response.CancelAfter(500);
                await GuardProtocol.Write(pipe, result, response.Token);
            }
            catch (Exception) when (stop.IsCancellationRequested) { return; }
            catch
            {
                // A stale client or malformed request cannot revoke a lease.
                try { await Task.Delay(100, stop.Token); }
                catch (OperationCanceledException) { return; }
            }
        }
    }
}
