using System.Buffers.Binary;
using System.Text.Json;
using System.Net;
using System.Net.Sockets;

namespace RouteProtect.Core;

public sealed record WfpDropEvent(long TimestampMs, string Subject, string Protocol, string RemoteKind, int RemotePort, string Reason);
public sealed record Request(string Op, int LocalPort = 0, string Host = "", int UpstreamPort = 0, int WorkerPid = 0,
    bool ProtectClaudeCode = true, string[]? ExtraClaudeCodePaths = null,
    string UpstreamMode = "direct", string UpstreamProtocol = "tcp", ulong InterfaceLuid = 0,
    bool BootGuard = false);
public sealed record Reply(bool Ok, string Code, string ClaudePath = "", bool Approved = false,
    int ClaudeCodeAllowed = 0, int ClaudeCodeInvalid = 0,
    long TotalDrops = 0, WfpDropEvent[]? RecentDrops = null,
    bool BootGuardActive = false, bool EventsSubscribed = false);

public static class GuardProtocol
{
    public const string Service = "ProxyProtectClaude";
    public const string Pipe = "ProxyProtectClaude.v1";
    public const string Family = "Claude_pzs8sxrjxfjjc";
    public const string WorkerHash = "3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C";
    public static string Home => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ProxyProtect-Claude");
    public static string Worker => Path.Combine(Home, "engine", "sing-box.exe");

    // No proxy credentials or config contents cross this boundary; extra claude.exe paths are offline signature-verified.
    public static async Task Write<T>(Stream pipe, T value, CancellationToken token)
    {
        var msg = JsonSerializer.SerializeToUtf8Bytes(value);
        if (msg.Length > 4096) throw new InvalidDataException();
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
        if (size is < 2 or > 4096) throw new InvalidDataException();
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
