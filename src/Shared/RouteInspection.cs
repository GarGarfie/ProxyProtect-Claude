using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace RouteProtect.Core;

// No profile identifiers, RAS handles, XML or user SID cross the service
// boundary. The private interface and generation fields are not exported by CLI.
public sealed record RouteInspectionResult(string Code, string DesktopScope = "",
    string UserStatus = "not_checked", string DeviceStatus = "not_checked",
    int Profiles = 0, int Candidates = 0, int ExactProfiles = 0, int ExpectedFilters = 0,
    bool BaselineVerified = false, string NativeVpnConnection = "not_checked",
    string NativeVpnInterface = "not_checked", ulong NativeVpnInterfaceLuid = 0,
    Guid ConnectionGeneration = default, int? ConflictingProfiles = null);

public static class RouteInspection
{
    private const int MaxProfiles = 256;

    public static string Scope(string[] paths) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
        string.Join('\0', paths.Select(p => p.ToUpperInvariant()).Order(StringComparer.Ordinal)))));

    // Fixed read-only query. The service supplies its recorded owner SID, never
    // a value from a request. A null context means the caller's default partition.
    public static IEnumerable<string?> Query(string? ownerSid, CancellationToken token) =>
        QueryRows(ownerSid, token).Select(row => row.Xml);

    private static IEnumerable<(string? Xml, string? Instance)> QueryRows(string? ownerSid, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        static dynamic Create(string progId) => Activator.CreateInstance(
            Type.GetTypeFromProgID(progId) ?? throw new PlatformNotSupportedException())!;
        dynamic locator = Create("WbemScripting.SWbemLocator");
        dynamic? service = null, rows = null, context = null;
        try
        {
            if (ownerSid != null)
            {
                context = Create("WbemScripting.SWbemNamedValueSet");
                context.Add("PolicyPlatformContext_PrincipalContext_Type", "PolicyPlatform_UserContext", 0);
                context.Add("PolicyPlatformContext_PrincipalContext_Id", ownerSid, 0);
            }
            service = locator.ConnectServer(".", @"root\cimv2\mdm\dmmap", "", "", "", "", 128);
            token.ThrowIfCancellationRequested();
            const string sql = "SELECT InstanceID, ProfileXML FROM MDM_VPNv2_01";
            // Forward-only SWbemObjectSet enumeration can throw DISP_E_EXCEPTION
            // in the .NET COM binder, even on a successful query. Keep a
            // rewindable result and use WMI's indexed access instead.
            const int returnImmediately = 0x10;
            rows = context == null ? service.ExecQuery(sql, "WQL", returnImmediately)
                : service.ExecQuery(sql, "WQL", returnImmediately, context);
            token.ThrowIfCancellationRequested();
            int count = rows.Count;
            if (count is < 0 or > MaxProfiles) throw new InvalidDataException();
            for (int index = 0; index < count; index++)
            {
                token.ThrowIfCancellationRequested();
                dynamic row = rows.ItemIndex(index);
                dynamic? properties = null, property = null, instance = null;
                try
                {
                    token.ThrowIfCancellationRequested();
                    properties = row.Properties_;
                    property = properties.Item("ProfileXML");
                    instance = properties.Item("InstanceID");
                    yield return (property.Value as string, instance.Value as string);
                }
                finally
                {
                    if (instance != null) Marshal.ReleaseComObject(instance);
                    if (property != null) Marshal.ReleaseComObject(property);
                    if (properties != null) Marshal.ReleaseComObject(properties);
                    Marshal.ReleaseComObject(row);
                }
            }
        }
        finally
        {
            if (rows != null) Marshal.ReleaseComObject(rows);
            if (service != null) Marshal.ReleaseComObject(service);
            if (context != null) Marshal.ReleaseComObject(context);
            Marshal.ReleaseComObject(locator);
        }
    }

    // Only fully qualified, service-approved MSIX main executables qualify.
    // A package family also covers helpers and is too broad for C4 activation.
    internal static XElement[] Compile(string[] paths)
    {
        if (paths.Length is < 1 or > 2 || GuardProtocol.LatestDesktopPaths(paths).Length != paths.Length)
            return [];
        return paths.Select(path => new XElement("TrafficFilter",
            new XElement("App", new XElement("Id", path)),
            new XElement("Protocol", "6"), new XElement("RemotePortRanges", "443"),
            new XElement("RoutingPolicyType", "ForceTunnel"), new XElement("Direction", "Outbound"))).ToArray();
    }

    public static RouteInspectionResult Inspect(string[] paths, Func<IEnumerable<string?>> query, CancellationToken token) =>
        InspectRows(paths, () => query().Select(xml => (xml, (string?)null)), token, out _);

    // The instance identifier is used inside the service only, never serialized.
    public static RouteInspectionResult InspectPartition(string[] paths, string? ownerSid, CancellationToken token,
        out string? exactInstance) =>
        InspectRows(paths, () => QueryRows(ownerSid, token), token, out exactInstance);

    internal static RouteInspectionResult InspectRows(string[] paths,
        Func<IEnumerable<(string? Xml, string? Instance)>> query, CancellationToken token, out string? exactInstance)
    {
        exactInstance = null;
        string? matched = null;
        var expected = Compile(paths);
        int count = 0, candidates = 0, exact = 0, conflicts = 0, totalChars = 0;
        try
        {
            token.ThrowIfCancellationRequested();
            foreach (var (raw, instance) in query())
            {
                token.ThrowIfCancellationRequested();
                if (++count > MaxProfiles || string.IsNullOrWhiteSpace(raw) || raw.Length > 512 * 1024 ||
                    (totalChars += raw.Length) > 8 * 1024 * 1024) throw new InvalidDataException();
                string xml = raw.TrimStart().StartsWith('<') ? raw : WebUtility.HtmlDecode(raw);
                using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
                {
                    DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreWhitespace = true,
                    MaxCharactersInDocument = 512 * 1024
                });
                var root = XElement.Load(reader);
                if (root.Name != "VPNProfile") throw new InvalidDataException();
                if (expected.Length == 0) continue;
                if (!Matches(root, paths))
                {
                    // A partial or mixed profile can claim the same app even
                    // though it cannot be used as our dedicated profile.
                    if (OverlapsDesktop(root, paths)) conflicts++;
                    continue;
                }
                candidates++;
                var filters = root.Elements("TrafficFilter").ToArray();
                if (filters.Length == expected.Length && expected.All(rule =>
                    filters.Count(filter => XElement.DeepEquals(filter, rule)) == 1))
                {
                    matched = instance;
                    exact++;
                }
            }
            token.ThrowIfCancellationRequested();
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception e)
        {
            token.ThrowIfCancellationRequested();
            return new(e switch
            {
                UnauthorizedAccessException or System.Security.SecurityException or
                    { HResult: unchecked((int)0x80041003) or unchecked((int)0x80070005) } => "access_denied",
                TimeoutException or { HResult: unchecked((int)0x80041069) or unchecked((int)0x80041088) } => "timeout",
                PlatformNotSupportedException or { HResult: unchecked((int)0x8004100E) or unchecked((int)0x80041010)
                    or unchecked((int)0x80040154) or unchecked((int)0x8004100C) } => "unsupported",
                XmlException or InvalidDataException => "unreadable",
                _ => "unavailable"
            }, Scope(paths), ExpectedFilters: expected.Length);
        }

        if (candidates == 1 && exact == 1 && conflicts == 0) exactInstance = matched;
        return new(count == 0 ? "no_profiles" : candidates == 0 ? "rule_mismatch" : "candidate",
            Scope(paths), Profiles: count, Candidates: candidates, ExactProfiles: exact, ExpectedFilters: expected.Length,
            ConflictingProfiles: conflicts);
    }

    private static bool OverlapsDesktop(XElement root, string[] paths)
    {
        foreach (var filter in root.Elements("TrafficFilter"))
        {
            // Exclude only filters that are demonstrably disjoint. Missing
            // selectors are broad, and an unparseable port range is not proof
            // that the filter excludes TCP 443.
            if (One(filter, "Direction") == "Inbound" || One(filter, "Protocol") == "17" ||
                One(filter, "RemotePortRanges") is { } ranges && Excludes443(ranges)) continue;
            var ids = filter.Elements("App").Elements("Id").ToArray();
            if (ids.Length == 0) return true;
            foreach (var element in ids)
            {
                var id = element.Value.Trim();
                if (id is "" or "*" || paths.Any(path =>
                        id.Equals(path, StringComparison.OrdinalIgnoreCase) ||
                        id.Equals(GuardProtocol.DesktopFamilyForPath(path), StringComparison.OrdinalIgnoreCase)))
                    return true;
            }
        }
        return false;
    }

    private static bool Excludes443(string ranges)
    {
        foreach (string item in ranges.Split(','))
        {
            var pair = item.Split('-', StringSplitOptions.TrimEntries);
            if (pair.Length > 2 || !ushort.TryParse(pair[0], out var start) ||
                !ushort.TryParse(pair[^1], out var end) || start == 0 || start > end ||
                start <= 443 && end >= 443) return false;
        }
        return true;
    }

    private static bool Matches(XElement root, string[] paths)
    {
        if (root.Descendants().Any(e => e.Name.Namespace != XNamespace.None)) return false;
        // PluginProfile does not itself establish split routing. Never infer it
        // from a package name, a trigger, a TUN adapter, or a missing setting.
        var native = root.Element("NativeProfile");
        if (native == null || root.Elements("NativeProfile").Count() != 1 ||
            One(native, "RoutingPolicyType") != "SplitTunnel" ||
            root.Elements().Any(e => e.Name.LocalName is "PluginProfile" or "Route" or "Proxy" or "DomainNameInformation") ||
            root.Elements().Any(e => e.Name.LocalName is "DeviceTunnel" or "LockDown" or "ByPassForLocal" &&
                e.Value is not ("false" or "0"))) return false;

        var covered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var filter in root.Elements("TrafficFilter"))
        {
            if (One(filter, "RoutingPolicyType") != "ForceTunnel" || filter.Elements("App").Count() != 1 ||
                filter.Elements().Any(e => e.Name.LocalName is not ("App" or "RoutingPolicyType" or "Direction" or "Protocol" or "RemotePortRanges")) ||
                filter.Elements("Direction").Any(e => e.Value != "Outbound") ||
                filter.Elements("Protocol").Any(e => e.Value != "6") ||
                filter.Elements("RemotePortRanges").Any(e => e.Value is not ("443" or "443-443"))) return false;
            if (filter.Elements().GroupBy(e => e.Name).Any(g => g.Count() > 1) ||
                filter.Descendants().Any(e => e.HasAttributes || (e.Name != "App" && e.HasElements))) return false;
            var app = filter.Element("App")!;
            if (app.Elements().Any(e => e.Name.LocalName is not ("Id" or "Type"))) return false;
            var id = One(app, "Id");
            var type = One(app, "Type");
            if (id == null || app.Elements("Type").Any() && type == null) return false;
            // ProfileXML normally contains Id only. CSP also exposes a read-only Type.
            var path = paths.FirstOrDefault(p =>
                (type is null or "FilePath") && id.Equals(p, StringComparison.OrdinalIgnoreCase) ||
                (type is null or "PackageFamilyName") && id.Equals(GuardProtocol.DesktopFamilyForPath(p), StringComparison.OrdinalIgnoreCase));
            if (path == null) return false;
            covered.Add(path);
        }
        return covered.Count == paths.Length;
    }

    private static string? One(XElement parent, string name) =>
        parent.Elements(name).ToArray() is [{ HasElements: false } item] ? item.Value : null;
}
