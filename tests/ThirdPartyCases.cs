using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class ThirdPartyCases
{
    private static void Check(bool result, string name)
    {
        if (!result) throw new InvalidOperationException(name);
    }

    public static void Run()
    {
        const string path = @"C:\Demo Apps\Orca\Orca.exe";
        var app = new ThirdPartyApp("orca", "Orca", [path], path);
        var state = new Dashboard(GuardState.Protected, "", "", "", "", "", null, true, true, true, false)
        {
            TunnelPort = 31001
        };
        Check(ThirdPartyProtection.Parse(null) is null && ThirdPartyProtection.Parse("") is { Length: 0 } &&
            ThirdPartyProtection.Parse("orca,cursor,orca")!.SequenceEqual(["orca", "cursor"]) &&
            ThirdPartyProtection.Parse("orca,node") is null, "preserve selection vs explicit opt-out");
        ThirdPartyState Eval(Dashboard d) => ThirdPartyProtection.Evaluate("orca", app, true, d);
        Check(Eval(state) == ThirdPartyState.Unavailable, "older service cannot confirm apps");
        state = state with { ThirdPartySelection = ["orca"], ThirdPartyApps = ["orca"], ThirdPartyPaths = [path] };
        Check(ThirdPartyProtection.Selected(new(), state).SequenceEqual(["orca"]) &&
            ThirdPartyProtection.Selected(new() { ThirdPartyApps = "" }, state).Length == 0, "machine selection fallback");
        Check(Eval(state) == ThirdPartyState.Ready && Eval(state with { State = GuardState.Manual }) == ThirdPartyState.Blocked,
            "confirmed rule vs manual block");
        Check(Eval(state with { ThirdPartyPaths = [] }) == ThirdPartyState.Incomplete &&
            Eval(state with { ThirdPartyApps = [] }) == ThirdPartyState.Incomplete &&
            Eval(state with { State = GuardState.Audit }) != ThirdPartyState.Ready &&
            Eval(state with { TunnelOk = false }) != ThirdPartyState.Ready &&
            Eval(state with { RulesOk = false }) == ThirdPartyState.Unavailable &&
            ThirdPartyProtection.Evaluate("orca", app with { Truncated = true }, true, state) == ThirdPartyState.Incomplete,
            "no false positive on incomplete service or app identity");
        var start = ThirdPartyProtection.StartInfo(app, state.TunnelPort);
        Check(!start.UseShellExecute && start.FileName == path && start.WorkingDirectory == Path.GetDirectoryName(path) &&
            start.ArgumentList.Contains("--proxy-server=http://127.0.0.1:31001") &&
            start.Environment["HTTP_PROXY"] == "http://127.0.0.1:31001" &&
            start.Environment["HTTPS_PROXY"] == start.Environment["HTTP_PROXY"] && !start.Environment.ContainsKey("ALL_PROXY"),
            "proxy launch without shell or system changes");
        const string workspace = @"D:\项目\Bob's [tests] & Tools";
        foreach (var id in new[] { "goose", "opencode" })
        {
            string binary = $@"C:\Tools\{id}.exe";
            var command = ThirdPartyProtection.StartInfo(new(id, id, [binary], binary, Arguments: []), 32007, workspace);
            Check(command.WorkingDirectory == workspace && command.ArgumentList.Count == 0 &&
                command.Environment["HTTPS_PROXY"] == "http://127.0.0.1:32007" && !command.UseShellExecute,
                "CLI starts without Electron flags or shell parsing");
        }
        var shared = new ThirdPartyApp("hermes", "Hermes Agent", [], "", SharedRuntime: true);
        Check(ThirdPartyProtection.Evaluate("hermes", shared, true, state) == ThirdPartyState.Unsupported,
            "do not offer protection for a shared runtime");
        bool refused = false;
        try { ThirdPartyProtection.StartInfo(shared, 31010); }
        catch (InvalidOperationException) { refused = true; }
        Check(refused, "shared Python must not launch as a protected tool");
        using var wire = new MemoryStream();
        var reply = new Reply(true, "Ready", ThirdPartyApps: ["orca"], ThirdPartySelection: ["orca", "cursor"],
            ThirdPartyPaths: Enumerable.Range(1, ThirdPartyCatalog.MaxPathsPerApp * ThirdPartyCatalog.Ids.Count)
                .Select(i => @"C:\" + new string('中', 241) + i + @"\Orca.exe").ToArray());
        GuardProtocol.Write(wire, reply, default).GetAwaiter().GetResult();
        wire.Position = 0;
        var read = GuardProtocol.Read<Reply>(wire, default).GetAwaiter().GetResult();
        Check(read.ThirdPartyPaths!.SequenceEqual(reply.ThirdPartyPaths!) && read.ThirdPartySelection!.Length == 2,
            "long service reply with non-ASCII paths");
        wire.Position = 0;
        try
        {
            GuardProtocol.Read<Request>(wire, default).GetAwaiter().GetResult();
            throw new InvalidOperationException("Oversized pipe request accepted");
        }
        catch (InvalidDataException) { }
    }
}
