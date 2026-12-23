using System.Buffers.Binary;
using System.Text.Json;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed record WfpDropEvent(long TimestampMs, string Subject, string Protocol, string RemoteKind,
    int RemotePort, string Reason, string? DesktopScope = null);
public sealed record Request(string Op, int LocalPort = 0, string Host = "", int UpstreamPort = 0, int WorkerPid = 0,
    bool ProtectClaudeCode = true, string[]? ExtraClaudeCodePaths = null,
    string UpstreamMode = "direct", string UpstreamProtocol = "tcp", ulong InterfaceLuid = 0,
    bool BootGuard = false, string[]? ThirdPartyApps = null, int DesktopIngressPort = 0);
public sealed record Reply(bool Ok, string Code, string ClaudePath = "", bool Approved = false,
    int ClaudeCodeAllowed = 0, int ClaudeCodeInvalid = 0,
    long TotalDrops = 0, WfpDropEvent[]? RecentDrops = null,
    bool BootGuardActive = false, bool EventsSubscribed = false,
    string[]? ThirdPartyApps = null, string[]? ThirdPartyPaths = null, string[]? ThirdPartySelection = null,
    string[]? DesktopPaths = null, string[]? CoveredCodePaths = null, bool RouteTestReady = false,
    int DesktopIngressPort = 0, uint EventSubscriptionError = 0, long EventGeneration = 0);

public static class GuardProtocol
{
    public const string Service = "ProxyProtectClaude";
    public const string Pipe = "ProxyProtectClaude.v1";
    public const string RouteInspectionPipe = "ProxyProtectClaude.RouteInspection.v1";
    public const string RouteInspectionOp = "InspectRoutes";
    // Distinct from the HTTP worker range. Stable across worker restarts so
    // an existing Desktop process can reconnect to its original endpoint.
    public static int IngressPort(int httpPort) => httpPort is >= 30000 and <= 46000 ? httpPort - 18000 : 0;
    public const string Family = "Claude_pzs8sxrjxfjjc";
    public const string StoreFamily = "AnthropicPBC.Claude_fnn82j28hfe8t";
    public static IReadOnlyList<string> DesktopFamilies { get; } = Array.AsReadOnly<string>([Family, StoreFamily]);
    public static string WindowsAppsRoot { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");

    // Bind product and publisher together. A matching executable name or publisher alone is insufficient.
    public static string? DesktopFamilyForPackage(string? name, out Version version)
    {
        version = new Version();
        if (name?.Split('_') is not [var product, var raw, var arch, "", var publisher] ||
            !arch.Equals("x64", StringComparison.OrdinalIgnoreCase) ||
            !Version.TryParse(raw, out var parsed) || parsed.Revision < 0 || parsed.ToString() != raw ||
            Math.Max(Math.Max(parsed.Major, parsed.Minor), Math.Max(parsed.Build, parsed.Revision)) > ushort.MaxValue)
            return null;
        string id = product + "_" + publisher;
        var family = DesktopFamilies.FirstOrDefault(f => f.Equals(id, StringComparison.OrdinalIgnoreCase));
        if (family is not null) version = parsed;
        return family;
    }

    public static string? DesktopPackageRoot(string? path)
    {
        if (path is null || !path.StartsWith(WindowsAppsRoot + @"\", StringComparison.OrdinalIgnoreCase) ||
            path.Contains('/') || path.IndexOf(':', 2) >= 0 || path.Contains(@"\.", StringComparison.Ordinal))
            return null;
        int start = WindowsAppsRoot.Length + 1;
        int end = path.IndexOf('\\', start);
        string root = end < 0 ? path : path[..end];
        return DesktopFamilyForPackage(root[start..], out _) is null ? null : root;
    }

    public static string? DesktopFamilyForPath(string? path)
    {
        var root = DesktopPackageRoot(path);
        return root is not null && string.Equals(path, Path.Combine(root, "app", "Claude.exe"), StringComparison.OrdinalIgnoreCase)
            ? DesktopFamilyForPackage(Path.GetFileName(root), out _) : null;
    }

    public static string[] LatestDesktopPaths(IEnumerable<string> paths)
    {
        var newest = new Dictionary<string, (Version Version, string Path)>();
        foreach (var path in paths)
        {
            if (DesktopFamilyForPath(path) is not { } family) continue;
            DesktopFamilyForPackage(Path.GetFileName(DesktopPackageRoot(path)), out var version);
            if (!newest.TryGetValue(family, out var previous) || previous.Version < version)
                newest[family] = (version, path);
        }
        return DesktopFamilies.Where(newest.ContainsKey).Select(f => newest[f].Path).ToArray();
    }
    public const string WorkerHash = "3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C";
    // Pin the machine-registered identity for the lifetime of each client/service process.
    private static readonly Lazy<string> InstallRoot = new(ReadInstallRoot);
    public static string Home => InstallRoot.Value;
    public static string Worker => Path.Combine(Home, "engine", "sing-box.exe");
    public static string RouteTestWorker => Path.Combine(Home, "engine", "route-test.exe");

    private static string ReadInstallRoot()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Service);
        if (key is null)
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ProxyProtect-Claude");

        // Never expand a user's environment or infer the trusted client/worker path from a portable copy.
        if (key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string imagePath ||
            !TryGetServiceRoot(imagePath, out var root) || !ClaudeCode.IsSafeLocalFile(imagePath[1..^1]))
            throw new InvalidDataException("Invalid ProxyProtect-Claude service image path.");
        return root;
    }

    internal static bool TryGetServiceRoot(string? imagePath, out string root)
    {
        const string suffix = @"\service\ProxyProtect.Service.exe";
        root = "";
        if (imagePath is not { Length: >= 2 } || imagePath[0] != '"' || imagePath[^1] != '"') return false;
        string image = imagePath[1..^1];
        if (!image.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return false;

        string candidate = image[..^suffix.Length];
        if (candidate.Length is < 4 or > 180 || !char.IsAsciiLetter(candidate[0]) || candidate[1] != ':' || candidate[2] != '\\' ||
            candidate.Any(c => char.IsControl(c) || c is '%' or (>= '\u2018' and <= '\u201F')))
            return false;
        var invalid = Path.GetInvalidFileNameChars();
        foreach (var part in candidate[3..].Split('\\'))
        {
            if (part.Length == 0 || part[^1] is ' ' or '.' || part.IndexOfAny(invalid) >= 0 ||
                Regex.IsMatch(part, @"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]) *(?:\.|$)",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) return false;
        }
        root = candidate;
        return true;
    }

    // Only service replies can contain the full list of covered executable paths.
    private static int MessageLimit<T>() => typeof(T) == typeof(Reply) ? 128 * 1024 : 4096;

    // No proxy credentials or config contents cross this boundary; extra claude.exe paths are offline signature-verified.
    public static async Task Write<T>(Stream pipe, T value, CancellationToken token)
    {
        var msg = JsonSerializer.SerializeToUtf8Bytes(value);
        if (msg.Length > MessageLimit<T>()) throw new InvalidDataException();
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, msg.Length);
        await pipe.WriteAsync(header, token);
        await pipe.WriteAsync(msg, token);
    }

    public static async Task<T> Read<T>(Stream pipe, CancellationToken token)
    {
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header, token);
        int size = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (size < 2 || size > MessageLimit<T>()) throw new InvalidDataException();
        var msg = new byte[size];
        await pipe.ReadExactlyAsync(msg, token);
        return JsonSerializer.Deserialize<T>(msg) ?? throw new InvalidDataException();
    }

    public static bool PublicIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6 || IPAddress.IsLoopback(ip)) return false;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return (b[0] & 0xe0) == 0x20 && ip.ScopeId == 0 &&
                !(b[0] == 0x20 && b[1] == 1 && b[2] == 13 && b[3] == 184) && !(b[0] == 0x20 && b[1] == 2);
        return b[0] is > 0 and < 224 and not (10 or 127)
            && !(b[0] == 169 && b[1] == 254) && !(b[0] == 100 && b[1] is >= 64 and <= 127)
            && !(b[0] == 172 && b[1] is >= 16 and <= 31)
            && !(b[0] == 192 && (b[1] == 168 || (b[1] == 0 && b[2] is 0 or 2) || (b[1] == 88 && b[2] == 99)))
            && !(b[0] == 198 && b[1] is 18 or 19) && !(b[0] == 198 && b[1] == 51 && b[2] == 100)
            && !(b[0] == 203 && b[1] == 0 && b[2] == 113);
    }
}
