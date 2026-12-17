using System.Text.Json;
using System.Text.RegularExpressions;
using static RouteProtect.Core.ThirdPartyCatalog;

namespace RouteProtect.Core;

// Windows source installs publish bin\hermes.exe (or a .cmd shim), but the
// network client is PM's private Python. A venv redirector can start a shared
// interpreter, so the presence of a launcher or Scripts\python.exe is not enough.
internal static class HermesDiscovery
{
    private const string Id = "hermes", Name = "Hermes Agent";
    private const string PythonEntry = @"\Apython-3\.(?<minor>[1-9][0-9]?)\.[0-9]{1,3}(?:\+[0-9]{8})?-win32-(?:x64|arm64)\z";
    private const string NodeEntry = @"\Anode-[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}-win32-(?:x64|arm64)\z";

    // Equivalent to hermes_cli/_launchers.py runtime_command with explicit
    // home. Keep both user-controlled directories in argv, never in Python code.
    private const string Bootstrap = """
        import os, runpy, sys
        checkout, home = sys.argv[1:3]
        del sys.argv[1:3]
        for key in ('PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV', 'HERMES_INSTALL_ROOT'):
            os.environ.pop(key, None)
        os.environ.update(HERMES_HOME=home, HERMES_RUNTIME_DIR=os.path.join(home, 'tools'))
        sys.path.insert(0, checkout)
        import hermes_bootstrap
        runpy.run_module('hermes_cli.main', alter_sys=True, run_name='__main__')
        """;

    private static IEnumerable<string> Homes(string profile)
    {
        if (!SafePath(profile, directory: true)) yield break;
        foreach (var suffix in new[] { @"AppData\Local\hermes", ".hermes" })
        {
            string home = Path.Combine(profile, suffix);
            if (SafePath(home, directory: true)) yield return home;
        }
    }

    internal static IEnumerable<string> WatchDirectories(string profile)
    {
        foreach (string home in Homes(profile))
            foreach (string sub in new[] { "tools", "bin", @"hermes-agent\.hermes\bin" })
            {
                string directory = Path.Combine(home, sub);
                if (SafePath(directory, directory: true)) yield return directory;
            }
    }

    internal static ThirdPartyApp? Discover(string profile)
    {
        var paths = new List<string>();
        bool incomplete = false;
        string? primary = null;
        string[]? arguments = null;
        foreach (string home in Homes(profile))
        {
            string repo = Path.Combine(home, "hermes-agent");
            string tools = Path.Combine(home, "tools");
            bool checkout = SafePath(Path.Combine(repo, "hermes_bootstrap.py")) &&
                            SafePath(Path.Combine(repo, @"hermes_cli\main.py"));
            var hosts = checkout ? ReadHosts(tools, ref incomplete) : [];
            if (hosts.Length == 0)
            {
                incomplete |= checkout || HasLegacyLauncher(home);
                continue;
            }

            if (primary is null)
            {
                primary = hosts[0];
                arguments = ["-I", "-c", Bootstrap, repo, home];
            }
            paths.AddRange(hosts);
            foreach (string bin in new[] { Path.Combine(home, "bin"), Path.Combine(repo, ".hermes", "bin") })
                foreach (string name in new[] { "hermes.exe", "hermes-acp.exe" })
                    if (SafePath(Path.Combine(bin, name))) paths.Add(Path.Combine(bin, name));
        }
        if (primary is null)
            return incomplete ? new(Id, Name, [], "", SharedRuntime: true) : null;
        return new(Id, Name, paths.Take(MaxPathsPerApp).ToArray(), primary,
            Truncated: incomplete || paths.Count > MaxPathsPerApp, Arguments: arguments);
    }

    private static bool HasLegacyLauncher(string home)
    {
        foreach (var relative in new[]
        {
            @"bin\hermes.exe", @"bin\hermes.cmd", @"bin\hermes-acp.exe", @"bin\hermes-acp.cmd",
            @"hermes-agent\venv\Scripts\python.exe", @"hermes-agent\.venv\Scripts\python.exe",
            @"hermes-agent\venv\Scripts\hermes.exe", @"hermes-agent\.venv\Scripts\hermes.exe"
        })
            if (SafePath(Path.Combine(home, relative))) return true;
        return false;
    }

    private static string? Host(string tools, JsonElement record, bool python)
    {
        if (record.ValueKind != JsonValueKind.Object ||
            !record.TryGetProperty("entry", out var prop) || prop.ValueKind != JsonValueKind.String ||
            prop.GetString() is not { Length: <= 64 } entry) return null;
        var match = Regex.Match(entry, python ? PythonEntry : NodeEntry, RegexOptions.CultureInvariant);
        if (!match.Success) return null;
        string root = Path.Combine(tools, entry);
        string exe = Path.Combine(root, python ? "python.exe" : "node.exe");
        if (!NativeHarnessDiscovery.IsConsoleImage(exe)) return null;
        // Reject redirectors: a standalone build has its own DLL and stdlib,
        // and does not delegate Python startup via a parent pyvenv.cfg.
        if (python && (!SafePath(Path.Combine(root, "python3" + match.Groups["minor"].Value + ".dll")) ||
            !SafePath(Path.Combine(root, @"Lib\encodings\__init__.py")) ||
            File.Exists(Path.Combine(root, "pyvenv.cfg")) || File.Exists(Path.Combine(tools, "pyvenv.cfg"))))
            return null;
        return exe;
    }

    private static string[] ReadHosts(string tools, ref bool incomplete)
    {
        string facts = Path.Combine(tools, "facts.json");
        if (!SafePath(facts)) return [];
        try
        {
            // PM's manifest is untrusted, even when discovery runs as LocalSystem.
            // Bound both input and nesting; never accept an absolute or multi-part entry.
            using var stream = new FileStream(facts, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            long length = stream.Length;
            if (length is < 2 or > 1_048_576) return [];
            byte[] bytes = new byte[(int)length];
            stream.ReadExactly(bytes);
            int offset = bytes.AsSpan().StartsWith("\uFEFF"u8) ? 3 : 0;
            using var doc = JsonDocument.Parse(bytes.AsMemory(offset), new() { MaxDepth = 32, AllowDuplicateProperties = false });
            if (!doc.RootElement.TryGetProperty("packages", out var packages) ||
                !packages.TryGetProperty("python", out var py) ||
                Host(tools, py, true) is not { } primary) return [];
            var hosts = new List<string> { primary };
            if (packages.TryGetProperty("node", out var node))
            {
                if (Host(tools, node, false) is { } js) hosts.Add(js);
                else incomplete = true;
            }
            // PM preserves older pins in "previous" while another install
            // still claims them. Include those hosts without scanning arbitrary folders.
            foreach (var (record, isPython) in new[] { (py, true), (node, false) })
            {
                if (record.ValueKind != JsonValueKind.Object ||
                    !record.TryGetProperty("previous", out var history) || history.ValueKind != JsonValueKind.Array)
                    continue;
                if (history.GetArrayLength() > MaxPathsPerApp) incomplete = true;
                foreach (var item in history.EnumerateArray().Take(MaxPathsPerApp))
                    if (Host(tools, item, isPython) is { } older) hosts.Add(older);
            }
            foreach (var host in hosts.Distinct().Where(p => Path.GetFileName(p) == "python.exe").ToArray())
                foreach (string alias in new[] { "python3.exe", "pythonw.exe" })
                {
                    string path = Path.Combine(Path.GetDirectoryName(host)!, alias);
                    if (SafePath(path)) hosts.Add(path);
                }
            return hosts.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return [];
        }
    }
}
