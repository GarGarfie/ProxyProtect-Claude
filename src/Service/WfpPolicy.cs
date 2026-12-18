using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using static RouteProtect.Service.WfpNative;

namespace RouteProtect.Service;

// This model contains no BFE calls, so the exact policy can also be inspected
// and regression-tested on a developer machine with no administrator privileges.
internal sealed class WfpPolicy(byte[] claude, byte[][] packageSids, byte[] worker, byte[][] helpers,
    byte[][]? claudeCodeDeny = null, byte[][]? claudeCodeAllow = null)
{
    internal static readonly Guid SublayerKey = new("280c161c-ed36-49ee-8e3a-93f55c685a57");
    internal static readonly Guid BootSublayerKey = new("280c161c-ed36-49ee-8e3a-93f55c685a58");
    // Optional apps must be removable without retiring any historic Claude version denies.
    internal static readonly Guid ThirdPartySublayerKey = new("280c161c-ed36-49ee-8e3a-93f55c685a59");
    private static readonly Guid ThirdPartyBootKeySeed = new("280c161c-ed36-49ee-8e3a-93f55c685a5a");
    internal sealed record ThirdPartyIdentity(string Name, byte[] Id);
    internal const string Name = "ProxyProtect-Claude";
    internal readonly record struct Term(Guid Field, uint Type, uint Number = 0, byte[]? Bytes = null, ulong Long = 0);
    internal sealed record Rule(Guid Key, Guid Layer, bool IsPersistent, bool Allow, Term[] Terms,
        bool IsBootTime = false, Guid? SublayerOverride = null, string SubjectLabel = "", string ReasonLabel = "")
    {
        public Guid Sublayer => SublayerOverride ?? SublayerKey;
        // The first matching terminating action wins inside our own sublayer.
        // Permits stay soft so that unrelated providers can block a connection.
        public ulong Weight => Allow ? 0xD000000000000000 : 0x2000000000000000;
    }

    private static readonly Term Tcp = new(Protocol, Uint8Type, (uint)ProtocolType.Tcp);
    private static readonly Term Udp = new(Protocol, Uint8Type, (uint)ProtocolType.Udp);

    private List<(Term Term, string Subject)> CollectDenySubjects(bool includePackageSid)
    {
        var list = new List<(Term Term, string Subject)>();
        var seenAppIds = new List<byte[]>();
        void AddApp(byte[] id, string label)
        {
            if (id.Length == 0) return;
            if (seenAppIds.Any(existing => existing.AsSpan().SequenceEqual(id))) return;
            seenAppIds.Add(id);
            list.Add((new Term(AppId, BlobType, Bytes: id), label));
        }

        if (claude.Length > 0) AddApp(claude, "Claude Desktop");
        if (includePackageSid)
            foreach (var sid in packageSids)
                list.Add((new Term(PackageId, SidType, Bytes: sid), "Claude Desktop"));
        AddApp(worker, "专用代理");
        foreach (var id in helpers) AddApp(id, "辅助程序");
        if (claudeCodeDeny is not null)
            foreach (var id in claudeCodeDeny) AddApp(id, "Claude Code");
        return list;
    }

    private static Guid RuleKey(Guid sublayer, Guid layer, Term subject)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(sublayer.ToByteArray());
        hash.AppendData(layer.ToByteArray());
        hash.AppendData(subject.Field.ToByteArray());
        hash.AppendData(subject.Bytes!);
        return new Guid(hash.GetHashAndReset().AsSpan(0, 16));
    }

    internal Rule[] Baseline()
    {
        var rules = new List<Rule>();
        // Match SID *or* path in separate filters. Full-trust MSIX processes
        // cannot be assumed to have an AppContainer SID.
        var subjects = CollectDenySubjects(includePackageSid: true);
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
        foreach (var (subject, label) in subjects)
        {
            // A versioned executable path gets a new deny. Never retire a
            // previous version's deny during an installation or an upgrade.
            var key = RuleKey(SublayerKey, layer, subject);
            string reason = layer == Connect4 || layer == Connect6 ? "禁止直连外网" : "禁止非授权入站";
            rules.Add(new Rule(key, layer, true, false, [subject], SubjectLabel: label, ReasonLabel: reason));
        }
        return rules.ToArray();
    }

    internal Rule[] BootBaseline()
    {
        var rules = new List<Rule>();
        // BFE requires FWPM_FILTER_FLAG_BOOTTIME without FWPM_FILTER_FLAG_PERSISTENT.
        // Boot-time rules target explicit executable AppIds only (no AppContainer PackageId SID).
        var subjects = CollectDenySubjects(includePackageSid: false);
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
        foreach (var (subject, label) in subjects)
        {
            var key = RuleKey(BootSublayerKey, layer, subject);
            rules.Add(new Rule(key, layer, IsPersistent: false, Allow: false, [subject],
                IsBootTime: true, SublayerOverride: BootSublayerKey,
                SubjectLabel: label, ReasonLabel: "开机阶段直连拦截"));
        }
        return rules.ToArray();
    }

    internal static Rule[] ThirdPartyBaseline(ThirdPartyIdentity[] identities, bool bootGuard)
    {
        var rules = new List<Rule>();
        foreach (var identity in identities)
        foreach (var layer in new[] { Connect4, Connect6, Accept4, Accept6 })
        {
            var subject = new Term(AppId, BlobType, Bytes: identity.Id);
            var reason = layer == Connect4 || layer == Connect6 ? "禁止直连外网" : "禁止非授权入站";
            rules.Add(new Rule(RuleKey(ThirdPartySublayerKey, layer, subject), layer, true, false,
                [subject], false, ThirdPartySublayerKey, identity.Name, reason));
            if (bootGuard)
                rules.Add(new Rule(RuleKey(ThirdPartyBootKeySeed, layer, subject), layer, false, false,
                    [subject], true, ThirdPartySublayerKey, identity.Name, "开机阶段直连拦截"));
        }
        return [.. rules];
    }

    internal Rule[] Exceptions(int localPort, string[] upstreamIps, int upstreamPort, bool allowClaude,
        bool allowClaudeCode = true, string upstreamMode = "direct", string upstreamProtocol = "tcp", ulong interfaceLuid = 0,
        ThirdPartyIdentity[]? thirdParty = null)
    {
        if (localPort is < 1024 or > 65535)
            throw new ArgumentException("Invalid dedicated tunnel endpoint.");

        var rules = new List<Rule>();
        void Add(Guid layer, bool allow, params Term[] terms) =>
            rules.Add(new Rule(Guid.NewGuid(), layer, false, allow, terms,
                SubjectLabel: allow ? "" : "其他进程",
                ReasonLabel: allow ? "" : "专用端口保留拦截"));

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
            var allowed = new List<byte[]>();
            if (claude.Length > 0)
            {
                Add(Connect4, true, new Term(AppId, BlobType, Bytes: claude), Tcp,
                    new Term(RemotePort, Uint16Type, (uint)localPort), remote);
                allowed.Add(claude);
            }
            if (allowClaudeCode && claudeCodeAllow is not null)
            {
                foreach (var codeApp in claudeCodeAllow)
                {
                    if (codeApp.Length == 0 || codeApp.AsSpan().SequenceEqual(worker) ||
                        helpers.Any(id => id.AsSpan().SequenceEqual(codeApp)) ||
                        allowed.Any(existing => existing.AsSpan().SequenceEqual(codeApp)))
                        continue;
                    allowed.Add(codeApp);
                    Add(Connect4, true, new Term(AppId, BlobType, Bytes: codeApp), Tcp,
                        new Term(RemotePort, Uint16Type, (uint)localPort), remote);
                }
            }
            if (thirdParty is not null)
            {
                foreach (var identity in thirdParty)
                {
                    // Only release the exact loopback endpoint after the tunnel probe succeeded.
                    rules.Add(new Rule(Guid.NewGuid(), Connect4, false, true, [
                        new Term(AppId, BlobType, Bytes: identity.Id), Tcp,
                        new Term(RemotePort, Uint16Type, (uint)localPort), remote
                    ], SublayerOverride: ThirdPartySublayerKey));
                }
            }
        }

        return rules.ToArray();
    }
}
