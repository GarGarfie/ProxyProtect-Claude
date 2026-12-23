using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class ReleaseAssets
{
    // Exercise the actual consumer with the files produced by Build.ps1. No GitHub access.
    internal static void Verify(string folder)
    {
        var version = AppUpdater.CurrentVersion();
        var root = Path.GetFileName(folder);
        var zip = folder + ".zip";
        if (root != $"{AppUpdater.RepoName}-{version}-win-x64") throw new InvalidDataException(root);
        var url = $"https://github.com/{AppUpdater.RepoOwner}/{AppUpdater.RepoName}/releases";
        var urls = new[] { zip, zip + ".sha256" }.Select(path =>
        {
            string name = Path.GetFileName(path);
            return new { name, browser_download_url = $"{url}/download/v{version}/{name}" };
        }).ToArray();
        var json = JsonSerializer.Serialize(new[] { new { tag_name = "v" + version, html_url = $"{url}/tag/v{version}", assets = urls } });
        foreach (var previous in new[] { "1.2.1", "1.2.2" })
        {
            var parsed = AppUpdater.ParseReleasesJson(json, previous);
            if (!parsed.HasUpdate || parsed.ZipUrl != urls[0].browser_download_url || parsed.Sha256Url != urls[1].browser_download_url)
                throw new InvalidDataException($"Updater cannot discover {version} from {previous}");
        }
        static string Hash(Stream input) { using (input) return Convert.ToHexString(SHA256.HashData(input)); }
        var digest = AppUpdater.ParseSha256File(File.ReadAllText(zip + ".sha256"));
        if (digest.FileName != Path.GetFileName(zip) || !Hash(File.OpenRead(zip)).Equals(digest.Hash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("ZIP checksum mismatch");
        using var archive = ZipFile.OpenRead(zip);
        var paths = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories)
            .ToDictionary(file => root + "/" + Path.GetRelativePath(folder, file).Replace('\\','/'), StringComparer.OrdinalIgnoreCase);
        int count = paths.Count;
        foreach (var entry in archive.Entries.Where(e => e.Name.Length > 0))
            if (!paths.Remove(entry.FullName, out var local) || Hash(entry.Open()) != Hash(File.OpenRead(local)))
                throw new InvalidDataException("Unexpected release member: " + entry.FullName);
        if (paths.Count != 0 || count == 0) throw new InvalidDataException("Incomplete release archive");
        Console.WriteLine($"PASS updater asset discovery, ZIP root, SHA-256 and {count} file comparisons");
    }
}
