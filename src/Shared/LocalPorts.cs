using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

public static class LocalPorts
{
    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[] table, ref int size, bool order,
        int family, int tableClass, int reserved);

    [DllImport("kernel32.dll")]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeProcessHandle process,
        out long creationTime, out long exitTime, out long kernelTime, out long userTime);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags,
        [Out] char[] name, ref int length);

    public enum ListenerStatus { Unreadable, Missing, Ambiguous, DifferentOwners, Found }
    public readonly record struct ListenerSample(ListenerStatus Status, int OwnerPid = 0);

    // Read both requested ports from the same IPv4 table and the same IPv6
    // table. Never cache ownership across calls or authorize a partial read.
    public static ListenerSample InspectListeners(int port, int pairedPort = 0) =>
        Inspect(port, pairedPort, anyAddress: false);

    private static ListenerSample Inspect(int port, int pairedPort, bool anyAddress)
    {
        if (port is < 1 or > 65535 || pairedPort is < 0 or > 65535 || port == pairedPort) return default;
        var sample = new ListenerScan(port, pairedPort, anyAddress);
        if (!Scan(false, ref sample) || !Scan(true, ref sample)) return default;
        return sample.Result;
    }

    public static int Owner(int port) => InspectListeners(port).OwnerPid;

    // Owner == 0 also covers ambiguous listeners and failed TCP table reads.
    // The bind/accept reservations cover all adapters, so a listener bound
    // only to a LAN address must also prevent us reserving that port.
    public static bool IsFree(int port) => Inspect(port, 0, anyAddress: true).Status == ListenerStatus.Missing;

    private static bool Scan(bool ipv6, ref ListenerScan sample)
    {
        int size = 16384;
        for (int i = 0; i < 4 && size is >= 4 and <= 16777216; ++i)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                size = buffer.Length;
                uint error = GetExtendedTcpTable(buffer, ref size, false, ipv6 ? 23 : 2, 3, 0);
                if (error == 122) continue;
                if (error != 0 || size < 4 || size > buffer.Length) return false;
                return sample.Read(buffer.AsSpan(0, size), ipv6);
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
        }
        return false;
    }

    // MIB_TCP[6]TABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER.
    internal struct ListenerScan(int port, int pairedPort, bool anyAddress)
    {
        private int first, second;
        private bool ambiguous;

        internal readonly ListenerSample Result => ambiguous ? new(ListenerStatus.Ambiguous)
            : first == 0 || pairedPort != 0 && second == 0 ? new(ListenerStatus.Missing)
            : pairedPort != 0 && first != second ? new(ListenerStatus.DifferentOwners)
            : new(ListenerStatus.Found, first);

        internal bool Read(ReadOnlySpan<byte> table, bool ipv6)
        {
            if (table.Length < 4) return false;
            int count = BinaryPrimitives.ReadInt32LittleEndian(table);
            int stride = ipv6 ? 56 : 24;
            if (count < 0 || count > (table.Length - 4) / stride) return false;
            for (int i = 0; i < count; ++i)
            {
                var row = table.Slice(4 + i * stride, stride);
                if (BinaryPrimitives.ReadInt32LittleEndian(row[(ipv6 ? 48 : 0)..]) != 2) continue;
                int local = BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 20 : 8)..]);
                if (local != port && (pairedPort == 0 || local != pairedPort)) continue;
                if (!anyAddress && ipv6)
                {
                    if (!IsLocalV6(row[..16])) continue;
                }
                else if (!anyAddress)
                {
                    int address = BinaryPrimitives.ReadInt32LittleEndian(row[4..8]);
                    if (address != 0 && address != 0x0100007F) continue;
                }
                int pid = BinaryPrimitives.ReadInt32LittleEndian(row[^4..]);
                ref int found = ref (local == port ? ref first : ref second);
                if (pid <= 0 || (found != 0 && pid != found)) ambiguous = true;
                else found = pid;
            }
            return true;
        }
    }

    private static bool IsLocalV6(ReadOnlySpan<byte> addr)
    {
        for (int i = 0; i < 15; ++i)
            if (addr[i] != 0) return false;
        return addr[15] is 0 or 1;
    }

    public static string? ProcessImagePath(int pid)
    {
        if (pid <= 4) return null;
        using var handle = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        return handle.IsInvalid ? null : ImagePath(handle);
    }

    // Read both identity fields from one handle, so the PID cannot be
    // reassigned between the image and creation-time checks.
    public static (string? Image, DateTime? StartedUtc) ProcessIdentity(int pid)
    {
        if (pid <= 4) return default;
        using var handle = OpenProcess(0x1000, false, pid);
        if (handle.IsInvalid || !GetProcessTimes(handle, out long created, out _, out _, out _) || created <= 0)
            return default;
        return (ImagePath(handle), DateTime.FromFileTimeUtc(created));
    }

    private static string? ImagePath(SafeProcessHandle handle)
    {
        var name = ArrayPool<char>.Shared.Rent(2048);
        try
        {
            int length = name.Length;
            return QueryFullProcessImageNameW(handle, 0, name, ref length) && length > 0
                ? new string(name, 0, length)
                : null;
        }
        catch { return null; }
        finally { ArrayPool<char>.Shared.Return(name, clearArray: true); }
    }

    public static string? OwnerProcessName(int port) => ProcessName(Owner(port));

    private static string? ProcessName(int pid)
    {
        try
        {
            if (pid < 1) return null;
            var image = ProcessImagePath(pid);
            if (!string.IsNullOrEmpty(image))
                return Path.GetFileNameWithoutExtension(image);
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch { return null; }
    }

    public static bool IsCore(int port, string client) => IsCoreProcess(Owner(port), client);

    public static bool IsCoreProcess(int pid, string client) => IsCoreName(ProcessName(pid), client);

    public static bool IsCoreName(string? process, string client)
    {
        string? name = process?.ToLowerInvariant();
        if (string.IsNullOrEmpty(name)) return false;
        return client switch
        {
            "v2rayN" => name is "sing-box" or "xray" or "v2ray" or "wv2ray",
            "Mihomo" => name is "mihomo" or "verge-mihomo" or "verge-mihomo-alpha" or "clash-meta"
                or "clash-verge-service" or "mihomo-windows-amd64" or "mihomo-alpha" or "flclashcore"
                or "clash-nyanpasu" or "clash-party" or "mihomo-party" or "clash-win64" or "clash",
            "SingBox" => name is "sing-box" or "singbox" or "hiddifycli" or "nekobox_core"
                or "nekoray_core" or "karing" or "sfm" or "sfi",
            _ => false
        };
    }
}
