using System.Text.Json;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class HermesDiscoveryCases
{
    private static void Check(bool pass, string what)
    {
        if (!pass) throw new InvalidOperationException("Hermes discovery: " + what);
    }

    public static void Run()
    {
        const string python = "python-3.14.9+20261021-win32-x64", node = "node-26.12.1-win32-x64";
        var temp = Directory.CreateTempSubdirectory("hermes-");
        string profile = Path.Combine(temp.FullName, "李 O'Brien");
        string home = Path.Combine(profile, @"AppData\Local\hermes");
        string repo = Path.Combine(home, "hermes-agent");
        string tools = Path.Combine(home, "tools");
        string runtime = Path.Combine(tools, python);
        string facts = Path.Combine(tools, "facts.json");
        var image = Path.ChangeExtension(typeof(HermesDiscoveryCases).Assembly.Location, ".exe");
        if (!File.Exists(image)) image = Environment.ProcessPath!;
        static string Put(string root, string file)
        {
            var path = Path.Combine(root, file);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, "");
            return path;
        }
        void Commit(string entry, string nodeEntry = node) => File.WriteAllText(facts, JsonSerializer.Serialize(
            new { packages = new { python = new { entry }, node = new { entry = nodeEntry } } }), System.Text.Encoding.UTF8);
        ThirdPartyApp? Scan() => ThirdPartyCatalog.DiscoverAt(profile, [], [], ["hermes"]).SingleOrDefault();
        bool Unverified() => Scan() is { SharedRuntime: true, Paths.Length: 0, MainPath: "", Arguments: null };

        try
        {
            Put(profile, @"Python\python.exe");
            Check(Scan() is null, "ordinary Python is not Hermes");
            var wrapper = Put(home, @"bin\hermes.exe");
            var acp = Put(home, @"bin\hermes-acp.exe");
            Put(repo, @"venv\Scripts\python.exe");
            Check(Unverified(), "launcher and venv are not network hosts");
            Put(repo, "hermes_bootstrap.py");
            Put(repo, @"hermes_cli\main.py");
            var host = Put(runtime, "python.exe");
            Commit(python);
            File.Copy(image, host, true);
            Check(Unverified(), "missing private runtime DLL and standard library");
            Put(runtime, "python314.dll");
            Put(runtime, @"Lib\encodings\__init__.py");
            File.WriteAllText(host, "text file named python.exe");
            Check(Unverified(), "a script or text file is not a console image");
            File.Copy(image, host, true);
            var alias = Put(runtime, "python3.exe");
            var js = Put(Path.Combine(tools, node), "node.exe");
            File.Copy(image, js, true);
            var redirect = Put(runtime, "pyvenv.cfg");
            Check(Unverified(), "venv redirector rejected even under private tools");
            File.Delete(redirect);
            var app = Scan()!;
            Check(!app.SharedRuntime && !app.Truncated && app.MainPath == host &&
                app.Paths.ToHashSet().SetEquals([host, alias, js, wrapper, acp]), "only private hosts and launchers");
            Check(app.Arguments is ["-I", "-c", var script, var root, var data] && root == repo && data == home &&
                !script.Contains(profile) && script.Contains("hermes_bootstrap") && script.Contains("hermes_cli.main"),
                "isolated launch with literal directory arguments");
            Check(HermesDiscovery.WatchDirectories(profile).Contains(tools), "watch for PM generation changes");
            const string previous = "python-3.13.7-win32-x64";
            var oldRoot = Path.Combine(tools, previous);
            var oldHost = Put(oldRoot, "python.exe");
            File.Copy(image, oldHost, true);
            Put(oldRoot, "python313.dll");
            Put(oldRoot, @"Lib\encodings\__init__.py");
            File.WriteAllText(facts, JsonSerializer.Serialize(new { packages = new {
                python = new { entry = python, previous = new[] { new { entry = previous }, new { entry = @"..\Python" } } }
            } }));
            Check(Scan() is { } updated && updated.MainPath == host && updated.Paths.Contains(oldHost) &&
                !updated.Paths.Contains(Path.Combine(profile, @"Python\python.exe")),
                "still recorded older PM generations are covered without changing the selected interpreter");
            Commit(python, @"..\external-node");
            Check(Scan() is { Truncated: true } partial && !partial.Paths.Contains(js), "untrusted Node metadata never redirects discovery");
            foreach (var bad in new[] { runtime, @"..\Python", python + @"\.", @"\\server\share", "python", python + ":stream" })
            {
                Commit(bad);
                Check(Unverified(), "reject absolute, traversing or unrecognized store entry");
            }
            File.WriteAllText(facts, "not json");
            Check(Unverified(), "malformed manifest");
            File.WriteAllText(facts, new string(' ', 1_048_577));
            Check(Unverified(), "oversized manifest");
            Commit(python);
            Directory.Move(home, Path.Combine(profile, ".hermes"));
            Check(Scan() is { SharedRuntime: false } prior && prior.MainPath == Path.Combine(profile, ".hermes", "tools", python, "python.exe"),
                "managed installation in earlier home");
        }
        finally { temp.Delete(recursive: true); }
    }
}
