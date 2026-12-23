using System.Net;
using System.Text.Json.Nodes;

namespace RouteProtect.Core;

// Experimental data plane. These rules constrain packets already received by the
// TUN; they do not select which Windows applications enter the TUN. The product
// only uses "check -c stdin". Syntax validation never enables a TUN adapter.
internal static class ManagedRoutePlan
{
    internal static JsonObject Create(ProxySnapshot snapshot, IPAddress address, IReadOnlyList<string> desktopPaths)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (!GuardProtocol.PublicIp(address)) throw new InvalidDataException("Expected a public node IP.");
        return Build(snapshot, address, desktopPaths);
    }

    // If the system cache is empty, parse only the shape of the user's outbound.
    // Never resolve a hostname or substitute a routable endpoint for a missing IP.
    internal static JsonObject SyntaxOnly(ProxySnapshot snapshot, IReadOnlyList<string> desktopPaths) =>
        Build(snapshot, null, desktopPaths);

    private static bool IsSupportedDesktop(string path)
    {
        if (!ClaudePackage.IsDesktopImage(path)) return false;
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string root = Path.Combine(local, "AnthropicClaude");
        if (!path.StartsWith(root + @"\", StringComparison.OrdinalIgnoreCase)) return true;
        var folder = Path.GetDirectoryName(path);
        return string.Equals(Path.GetDirectoryName(folder), root, StringComparison.OrdinalIgnoreCase) &&
            Path.GetFileName(folder) is { Length: > 4 } version && Version.TryParse(version[4..], out _);
    }

    private static JsonObject Build(ProxySnapshot snapshot, IPAddress? address, IReadOnlyList<string> desktopPaths)
    {
        // ProxyAdapter "direct" means a single extracted remote leaf (not a DIRECT action).
        // Never borrow a local relay, another VPN or the external client's routing rules.
        string? host = snapshot.Outbound["server"]?.ToString();
        bool addressMatches = IPAddress.TryParse(host, out var server) ? server.Equals(address) :
            Uri.CheckHostName(host) == UriHostNameType.Dns;
        if (snapshot.UpstreamMode != "direct" ||
            snapshot.Outbound["type"]?.ToString() is not ("shadowsocks" or "vless" or "vmess" or "trojan" or "hysteria2" or "tuic") ||
            snapshot.UpstreamProtocol != OutboundFactory.TransportProtocol(snapshot.Outbound) ||
            snapshot.Outbound["server_port"] is not JsonValue port || !port.TryGetValue<int>(out int n) || n is < 1 or > 65535 ||
            !addressMatches || snapshot.Outbound["network"]?.ToString() != "tcp" ||
            snapshot.Outbound.Any(p => p.Key is not ("tag" or "type" or "server" or "server_port" or "network" or
                "uuid" or "password" or "method" or "security" or "flow" or "alter_id" or "tls" or "transport" or
                "obfs" or "plugin" or "plugin_opts" or "congestion_control" or "udp_relay_mode")))
            throw new InvalidDataException("A single validated IP endpoint is required.");

        if (desktopPaths.Count is < 1 or > 2 ||
            (desktopPaths.Count == 2 && GuardProtocol.LatestDesktopPaths(desktopPaths).Length != 2) ||
            desktopPaths.Any(p => string.IsNullOrWhiteSpace(p) || !Path.IsPathFullyQualified(p) ||
                !string.Equals(Path.GetFullPath(p), p, StringComparison.OrdinalIgnoreCase) || !IsSupportedDesktop(p)))
            throw new InvalidDataException("Expected the registered Claude Desktop paths.");

        var outbound = snapshot.Outbound.DeepClone().AsObject();
        outbound["tag"] = "proxy";
        outbound["server"] = address?.ToString() ?? "192.0.2.1"; // TEST-NET-1, syntax only.
        var paths = new JsonArray();
        foreach (var path in desktopPaths) paths.Add(path);
        var tun = new JsonObject
        {
            ["type"] = "tun", ["tag"] = "managed-in", ["interface_name"] = "PPC-Lab",
            ["address"] = new JsonArray("198.18.0.1/30"),
            ["auto_route"] = false, ["strict_route"] = false, ["dns_mode"] = "disabled"
        };
        var allow = new JsonObject
        {
            ["inbound"] = "managed-in", ["process_path"] = paths,
            ["network"] = "tcp", ["port"] = 443, ["action"] = "route", ["outbound"] = "proxy"
        };
        return new JsonObject
        {
            ["log"] = new JsonObject { ["disabled"] = true },
            ["inbounds"] = new JsonArray(tun),
            ["outbounds"] = new JsonArray(outbound),
            ["route"] = new JsonObject
            {
                ["find_process"] = true,
                ["rules"] = new JsonArray(allow, new JsonObject { ["action"] = "reject" })
            }
        };
    }
}
