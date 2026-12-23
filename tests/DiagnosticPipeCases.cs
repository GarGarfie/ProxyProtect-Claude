using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using RouteProtect.Core;
using Endpoint = RouteProtect.Core.DiagnosticPipe.Endpoint;

namespace RouteProtect.Tests;

internal static class DiagnosticPipeCases
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    public static async Task Run()
    {
        Check(DiagnosticPipe.Accepts(Endpoint.Channel, "__channel") &&
              !DiagnosticPipe.Accepts(Endpoint.Diagnostics, "__channel") &&
              !DiagnosticPipe.Accepts(Endpoint.Diagnostics, "invalid"), "Pipe endpoints accepted a foreign operation");
        Check(DiagnosticPipe.Accepts(Endpoint.SystemRoute, "__system_route") &&
              !DiagnosticPipe.Accepts(Endpoint.Diagnostics, "__system_route") &&
              !DiagnosticPipe.Accepts(Endpoint.Channel, "__system_route") &&
              !DiagnosticPipe.Accepts(Endpoint.SystemRoute, "__channel") &&
              !DiagnosticPipe.Accepts(Endpoint.SystemRoute, "__system_route extra"),
            "Route endpoint accepted arguments or shared an operation");
        foreach (var selector in CheckCatalog.Select("deep").Concat(["local", "deep", "tunnel"]))
        {
            Check(DiagnosticPipe.Accepts(Endpoint.Diagnostics, selector) &&
                !DiagnosticPipe.Accepts(Endpoint.Channel, selector) && !DiagnosticPipe.Accepts(Endpoint.SystemRoute, selector),
                "A diagnostic could occupy another endpoint");
            var requested = CheckCatalog.Select(selector);
            var offline = DiagnosticPipe.StandaloneChecks(selector).SelectMany(CheckCatalog.Select).ToArray();
            Check(offline.SequenceEqual(requested.Where(id => !CheckCatalog.Remote(id))) &&
                !offline.Contains("18"), $"Standalone selector {selector} changed scope or allowed an external check");
        }
        Check(DiagnosticPipe.StandaloneChecks("invalid").Length == 0 &&
              DiagnosticPipe.StandaloneChecks("deep").SequenceEqual(["local"]), "Invalid or unbatched offline scan");

        var ready = new ChannelInfo(true, nameof(GuardState.Protected), 34567, "ready", ChannelId: "test");
        static ChannelInfo Decode(ChannelInfo info) => DiagnosticPipe.DecodeChannel(JsonSerializer.SerializeToUtf8Bytes(info));
        Check(Decode(ready).Ready && !Decode(ready with { ChannelId = null }).Ready &&
            !Decode(ready with { State = nameof(GuardState.Manual) }).Ready &&
            !Decode(ready with { Port = 0 }).Ready && !Decode(ready with { Ready = false }).Ready,
            "Channel reply without a valid live identity was accepted");

        // Use fresh, private test names. Never open the installed app's endpoints.
        string suffix = ".test." + Guid.NewGuid().ToString("N");
        string diagnostics = DiagnosticPipe.Name(Endpoint.Diagnostics) + suffix;
        string channel = DiagnosticPipe.Name(Endpoint.Channel) + suffix;
        string route = DiagnosticPipe.Name(Endpoint.SystemRoute) + suffix;
        using var user = WindowsIdentity.GetCurrent();
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        string scope = $".{user.User!.Value}.{self.SessionId}.{typeof(DiagnosticPipe).Module.ModuleVersionId:N}";
        Check(diagnostics != channel && diagnostics.EndsWith(scope + suffix) && channel.EndsWith(scope + suffix),
            "Diagnostic and channel endpoints must be distinct and scoped to this user, session and build");
        Check(route != channel && route != diagnostics &&
            route.EndsWith($".{typeof(GuardProtocol).Module.ModuleVersionId:N}" + scope + suffix),
            "Route endpoint omitted user, session, Core or Shared identity");
        static NamedPipeClientStream Client(string name) => new(".", name, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, TokenImpersonationLevel.Identification);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = timeout.Token;
        using var longScan = DiagnosticPipe.Listen(diagnostics);
        using var report = Client(diagnostics);
        var scanConnected = longScan.WaitForConnectionAsync(token);
        await report.ConnectAsync(2000, token);
        await scanConnected;
        // Windows can defer completion of a pipe write until its peer reads it.
        var scanRead = GuardProtocol.Read<string>(longScan, token);
        await GuardProtocol.Write(report, "local", token);
        Check(await scanRead == "local", "Missing simulated local scan");
        var waiting = GuardProtocol.Read<string>(report, token);
        await CheckRoutes(route, ready, token);
        for (int i = 0; i < 5; i++)
        {
            using var server = DiagnosticPipe.Listen(channel);
            using var hook = Client(channel);
            var connected = server.WaitForConnectionAsync(token);
            await hook.ConnectAsync(2000, token);
            await connected;
            var request = GuardProtocol.Read<string>(server, token);
            await GuardProtocol.Write(hook, "__channel", token);
            Check(DiagnosticPipe.Accepts(Endpoint.Channel, await request),
                "Wrong request while diagnostics were outstanding");
            var reply = GuardProtocol.Read<ChannelInfo>(hook, token);
            await GuardProtocol.Write(server, ready, token);
            Check((await reply).Ready && !waiting.IsCompleted,
                "Hook query did not complete independently of the outstanding diagnostic");
        }
        await GuardProtocol.Write(longScan, "done", token);
        Check(await waiting == "done", "Channel queries disturbed the pending diagnostic response");
    }

    private static async Task CheckRoutes(string route, ChannelInfo channel, CancellationToken token)
    {
        var state = new Dashboard(GuardState.Protected, "", "", "", "", "", null, true, true, true, false)
            { ChannelId = channel.ChannelId, TunnelPort = channel.Port, TunnelPid = 1001 };
        static ManagedRouteReport Live() => new("checked", ["已验证当前节点"], true)
            { AddressSource = "current_lease", SyntaxAccepted = true, NodeCheck = "validated" };
        var sample = Live();
        Check(DiagnosticPipe.RouteStillCurrent(sample, state, state, channel) &&
            !DiagnosticPipe.RouteStillCurrent(sample, state, state with { NetworkGeneration = 1 }, channel) &&
            !DiagnosticPipe.RouteStillCurrent(sample, state, state with { ProcessOk = false }, channel) &&
            !DiagnosticPipe.RouteStillCurrent(sample, state, state, channel with { Ready = false }) &&
            !DiagnosticPipe.RouteStillCurrent(sample, state, state, channel with { ChannelId = "new" }) &&
            !DiagnosticPipe.RouteStillCurrent(sample, state, state, channel with { Port = 34568 }) &&
            !DiagnosticPipe.RouteStillCurrent(sample with { PlanValidated = false }, state, state, channel),
            "Changed or unverified lease was published");

        // The diagnostic endpoint is busy in the caller. Use only private pipe names
        // and synthetic responses, never the running desktop's protection session.
        using (var foreign = DiagnosticPipe.Listen(route))
        {
            var connected = foreign.WaitForConnectionAsync(token);
            var denied = DiagnosticPipe.TryQuerySystemRouteAsync(route, _ => false, token);
            await connected;
            Check(await denied == null && await foreign.ReadAsync(new byte[1], token) == 0,
                "A route request reached a mismatched desktop process");
        }
        async Task<ManagedRouteReport?> Exchange(Func<ManagedRouteReport>? makeReply, bool exited = false)
        {
            string name = route + Guid.NewGuid().ToString("N");
            using var server = DiagnosticPipe.Listen(name);
            var connected = server.WaitForConnectionAsync(token);
            bool live = true;
            var result = DiagnosticPipe.TryQuerySystemRouteAsync(name, pid => live && pid == Environment.ProcessId, token);
            await connected;
            Check(await GuardProtocol.Read<string>(server, token) == "__system_route", "Unexpected route request");
            live = !exited;
            if (makeReply == null) server.Dispose();
            else await GuardProtocol.Write(server, makeReply(), token);
            return await result;
        }
        var received = await Exchange(Live);
        Check(received is { AddressSource: "current_lease", PlanValidated: true, CanActivate: false } &&
            received.Details.SequenceEqual(sample.Details), "Live report did not round-trip");
        Check(await Exchange(null) == null && await Exchange(Live, exited: true) == null &&
            await Exchange(() => Live() with { CheckedAt = DateTimeOffset.UnixEpoch }) == null &&
            await Exchange(() => Live() with { AddressSource = "cache" }) == null,
            "Disconnected, stale or inconsistent reports must fall back to standalone checks");
    }
}
