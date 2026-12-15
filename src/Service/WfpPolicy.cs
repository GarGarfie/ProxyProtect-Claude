using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using static RouteProtect.Service.WfpNative;

namespace RouteProtect.Service;

// This model contains no BFE calls, so the exact policy can also be inspected
// and regression-tested on a developer machine with no administrator privileges.
internal sealed class WfpPolicy(byte[] claude, byte[] packageSid, byte[] worker, byte[][] helpers,
    byte[][]? claudeCodeDeny = null, byte[][]? claudeCodeAllow = null)
{
    internal static readonly Guid SublayerKey = new("280c161c-ed36-49ee-8e3a-93f55c685a57");
    internal const string Name = "CC-RouteProtect";
    internal readonly record struct Term(Guid Field, uint Type, uint Number = 0, byte[]? Bytes = null, ulong Long = 0);
    internal sealed record Rule(Guid Key, Guid Layer, bool IsPersistent, bool Allow, Term[] Terms)
    {
        // The first matching terminating action wins inside our own sublayer.
        // Permits stay soft so that unrelated providers can block a connection.
        public ulong Weight => Allow ? 0xD000000000000000 : 0x2000000000000000;
    }

    private static readonly Term Tcp = new(Protocol, Uint8Type, (uint)ProtocolType.Tcp);
    private static readonly Term Udp = new(Protocol, Uint8Type, (uint)ProtocolType.Udp);

    internal Rule[] Baseline()
    {
        var rules = new List<Rule>();
        // Match SID *or* path in separate filters. Full-trust MSIX processes
        // cannot be assumed to have an AppContainer SID.
        var appIds = new List<byte[]> { claude, worker };
        foreach (var id in helpers)
            if (!appIds.Any(existing => existing.AsSpan().SequenceEqual(id))) appIds.Add(id);
        if (claudeCodeDeny is not null)
            foreach (var id in claudeCodeDeny)
                if (!appIds.Any(existing => existing.AsSpan().SequenceEqual(id))) appIds.Add(id);
        Term[] subjects = [new(AppId, BlobType, Bytes: claude),
                           new(PackageId, SidType, Bytes: packageSid),
                           new(AppId, BlobType, Bytes: worker),
                           ..appIds.Skip(2).Select(id => new Term(AppId, BlobType, Bytes: id))];
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
        foreach (var subject in subjects)
        {
            // A versioned executable path gets a new deny. Never retire a
            // previous version's deny during an installation or an upgrade.
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            hash.AppendData(SublayerKey.ToByteArray());
            hash.AppendData(layer.ToByteArray());
            hash.AppendData(subject.Field.ToByteArray());
            hash.AppendData(subject.Bytes!);
            var key = new Guid(hash.GetHashAndReset().AsSpan(0, 16));
            rules.Add(new Rule(key, layer, true, false, [subject]));
        }
        return rules.ToArray();
    }

    internal Rule[] Exceptions(int localPort, string[] upstreamIps, int upstreamPort, bool allowClaude,
        bool allowClaudeCode = true, string upstreamMode = "direct", string upstreamProtocol = "tcp", ulong interfaceLuid = 0)
    {
        if (localPort is < 1024 or > 65535)
            throw new ArgumentException("Invalid dedicated tunnel endpoint.");

        var rules = new List<Rule>();
        void Add(Guid layer, bool allow, params Term[] terms) =>
            rules.Add(new Rule(Guid.NewGuid(), layer, false, allow, terms));

        var workerId = new Term(AppId, BlobType, Bytes: worker);
        var port = new Term(LocalPort, Uint16Type, (uint)localPort);
        var local = new Term(LocalAddress, Uint32Type, 0x7F000001);
        var remote = new Term(RemoteAddress, Uint32Type, 0x7F000001);

        // Reserve the endpoint before starting the worker. Resource assignment
        // prevents a new bind, receive/accept also handles existing listeners.
        foreach (var layer in new[] { Bind4, Bind6, Accept4, Accept6 })
            Add(layer, false, Tcp, port);
        Add(Bind4, true, workerId, Tcp, port, local);
        Add(Accept4, true, workerId, Tcp, port, local, remote);

        switch (upstreamMode)
        {
            case "direct":
                ArgumentNullException.ThrowIfNull(upstreamIps);
                if (upstreamPort is < 1 or > 65535 || upstreamIps.Length is < 1 or > 64 ||
                    upstreamProtocol is not ("tcp" or "udp"))
                    throw new ArgumentException("Invalid dedicated tunnel endpoint.");
                var proto = upstreamProtocol == "udp" ? Udp : Tcp;
                foreach (var raw in upstreamIps.Distinct(StringComparer.Ordinal))
                {
                    if (!IPAddress.TryParse(raw, out var ip) || IPAddress.IsLoopback(ip) ||
                        ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv4MappedToIPv6 ||
                        ip.IsIPv6Multicast || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
                        throw new ArgumentException("Invalid upstream address.");
                    var bytes = ip.GetAddressBytes();
                    var v4 = ip.AddressFamily == AddressFamily.InterNetwork;
                    if (v4 ? bytes[0] is 0 or >= 224 || bytes[0] == 169 && bytes[1] == 254 : ip.ScopeId != 0)
                        throw new ArgumentException("Invalid upstream address scope.");
                    var address = v4
                        ? new Term(RemoteAddress, Uint32Type, BinaryPrimitives.ReadUInt32BigEndian(bytes))
                        : new Term(RemoteAddress, Array16, Bytes: bytes);
                    Add(v4 ? Connect4 : Connect6, true, workerId, proto,
                        new Term(RemotePort, Uint16Type, (uint)upstreamPort), address);
                }
                break;

            case "loopback":
                if (upstreamPort is < 1 or > 65535 || upstreamPort == localPort || upstreamProtocol != "tcp")
                    throw new ArgumentException("Invalid loopback upstream proxy.");
                Add(Connect4, true, workerId, Tcp,
                    new Term(RemotePort, Uint16Type, (uint)upstreamPort), remote);
                break;

            case "interface":
                if (interfaceLuid == 0 || upstreamProtocol != "tcp")
                    throw new ArgumentException("Invalid virtual VPN interface.");
                var iface = new Term(LocalInterface, Uint64Type, Long: interfaceLuid);
                Add(Connect4, true, workerId, Tcp, iface);
                Add(Connect6, true, workerId, Tcp, iface);
                break;

            default:
                throw new ArgumentException("Unsupported upstream mode.");
        }

        // Never grant permissions to every executable in the MSIX package.
        if (allowClaude)
        {
            Add(Connect4, true, new Term(AppId, BlobType, Bytes: claude), Tcp,
                new Term(RemotePort, Uint16Type, (uint)localPort), remote);
            if (allowClaudeCode && claudeCodeAllow is not null)
            {
                var allowed = new List<byte[]> { claude };
                foreach (var codeApp in claudeCodeAllow)
                {
                    if (codeApp.AsSpan().SequenceEqual(worker) ||
                        allowed.Any(existing => existing.AsSpan().SequenceEqual(codeApp)))
                        continue;
                    allowed.Add(codeApp);
                    Add(Connect4, true, new Term(AppId, BlobType, Bytes: codeApp), Tcp,
                        new Term(RemotePort, Uint16Type, (uint)localPort), remote);
                }
            }
        }

        return rules.ToArray();
    }
}
