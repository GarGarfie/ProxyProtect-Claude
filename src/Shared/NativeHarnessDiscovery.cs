using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;

namespace RouteProtect.Core;

// Known CLI layouts only. Never resolve PATH, evaluate a package's wrapper, or
// use the desktop app's similarly named executable as a command-line harness.
internal static class NativeHarnessDiscovery
{
    internal static ThirdPartyApp? Discover(string id, string profile, string[] programRoots)
    {
        var paths = Candidates(id, profile, programRoots).Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(IsConsoleImage).Take(ThirdPartyCatalog.MaxPathsPerApp + 1).ToArray();
        if (paths.Length == 0) return null;
        bool truncated = paths.Length > ThirdPartyCatalog.MaxPathsPerApp;
        if (truncated) Array.Resize(ref paths, ThirdPartyCatalog.MaxPathsPerApp);
        // Both CLIs start an interactive session with no arguments.
        return new(id, ThirdPartyCatalog.DisplayName(id), paths, paths[0], truncated, Arguments: []);
    }

    internal static IEnumerable<string> WatchDirectories(string id, string profile, string[] programRoots) =>
        Candidates(id, profile, programRoots).Select(path => Path.GetDirectoryName(path)!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(dir => ThirdPartyCatalog.SafePath(dir, directory: true));

    private static IEnumerable<string> Candidates(string id, string profile, string[] programRoots)
    {
        if (id is not ("opencode" or "goose")) yield break;
        if (ThirdPartyCatalog.SafePath(profile, directory: true))
        {
            if (id == "goose")
            {
                // goose CLI's download_cli.ps1 uses this path, unlike Goose Desktop.
                yield return Path.Combine(profile, @".local\bin\goose.exe");
                yield break;
            }

            yield return Path.Combine(profile, @".opencode\bin\opencode.exe");
            yield return Path.Combine(profile, @".local\bin\opencode.exe");
            foreach (string prefix in new[] { @"AppData\Roaming\npm", @".bun\install\global" })
                foreach (string path in OpenCodePackages(Path.Combine(profile, prefix, "node_modules")))
                    yield return path;
        }
        if (id != "opencode") yield break;
        foreach (string root in programRoots.Distinct(StringComparer.OrdinalIgnoreCase))
            if (ThirdPartyCatalog.SafePath(root, directory: true))
                foreach (string path in OpenCodePackages(Path.Combine(root, @"nodejs\node_modules")))
                    yield return path;
    }

    private static IEnumerable<string> OpenCodePackages(string modules)
    {
        // The launcher may copy the native image into its own bin folder.
        // npm may also hoist the optional platform package one level up.
        string[] platforms = RuntimeInformation.OSArchitecture == Architecture.Arm64
            ? ["windows-arm64", "windows-x64-baseline", "windows-x64"]
            : Avx2.IsSupported ? ["windows-x64", "windows-x64-baseline"] : ["windows-x64-baseline", "windows-x64"];
        foreach (var (package, prefix) in new[] { (@"@opencode\cli", @"@opencode\cli-"), ("opencode-ai", "opencode-") })
        {
            string root = Path.Combine(modules, package);
            yield return Path.Combine(root, @"bin\opencode.exe");
            foreach (string platform in platforms)
            {
                string relative = Path.Combine(prefix + platform, @"bin\opencode.exe");
                yield return Path.Combine(root, "node_modules", relative);
                yield return Path.Combine(modules, relative);
            }
        }
    }

    internal static bool IsConsoleImage(string path)
    {
        if (!ThirdPartyCatalog.SafePath(path)) return false;
        try
        {
            // Some npm versions leave JavaScript stubs named opencode.exe.
            // Read only bounded PE header fields without mapping or executing code.
            using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> header = stackalloc byte[96];
            if (stream.Length < header.Length) return false;
            stream.ReadExactly(header[..64]);
            if (!header[..2].SequenceEqual("MZ"u8)) return false;
            int offset = BinaryPrimitives.ReadInt32LittleEndian(header[60..]);
            if (offset < 64 || offset > stream.Length - header.Length) return false;
            stream.Position = offset;
            stream.ReadExactly(header);
            if (!header[..4].SequenceEqual("PE\0\0"u8)) return false;
            int machine = BinaryPrimitives.ReadUInt16LittleEndian(header[4..]);
            int optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(header[20..]);
            int flags = BinaryPrimitives.ReadUInt16LittleEndian(header[22..]);
            int format = BinaryPrimitives.ReadUInt16LittleEndian(header[24..]);
            int subsystem = BinaryPrimitives.ReadUInt16LittleEndian(header[92..]);
            return (machine == 0x8664 || (machine == 0xaa64 && RuntimeInformation.OSArchitecture == Architecture.Arm64))
                && optionalSize >= 70 && stream.Length - offset >= 24 + optionalSize
                && (flags & 0x2002) == 0x0002 && format == 0x20b && subsystem == 3;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }
}
