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

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags,
        [Out] char[] name, ref int length);

    // MIB_TCP[6]TABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER. Ambiguous reuse is untrusted.
    public static int Owner(int port)
    {
        if (port is < 1 or > 65535) return 0;
        int found = 0;
        if (!Scan(false, port, ref found) || !Scan(true, port, ref found)) return 0;
        return found;
    }

    private static bool Scan(bool ipv6, int port, ref int found)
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
                return Parse(buffer.AsSpan(0, size), ipv6, port, ref found);
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
        }
        return false;
    }

    private static bool Parse(ReadOnlySpan<byte> table, bool ipv6, int port, ref int found)
    {
        int count = BinaryPrimitives.ReadInt32LittleEndian(table);
        int stride = ipv6 ? 56 : 24;
        if (count < 0 || count > (table.Length - 4) / stride) return false;
        for (int i = 0; i < count; ++i)
        {
            var row = table.Slice(4 + i * stride, stride);
            if (BinaryPrimitives.ReadInt32LittleEndian(row[(ipv6 ? 48 : 0)..]) != 2) continue;
            if (ipv6)
            {
                if (!IsLocalV6(row[..16])) continue;
            }
            else
            {
                int address = BinaryPrimitives.ReadInt32LittleEndian(row[4..8]);
                if (address != 0 && address != 0x0100007F) continue;
            }
            if (BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 20 : 8)..]) != port) continue;
            int pid = BinaryPrimitives.ReadInt32LittleEndian(row[^4..]);
            if (pid <= 0 || (found != 0 && pid != found)) return false;
            found = pid;
        }
        return true;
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
        if (handle.IsInvalid) return null;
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

    public static string? OwnerProcessName(int port)
    {
        try
        {
            int pid = Owner(port);
            if (pid < 1) return null;
            var image = ProcessImagePath(pid);
            if (!string.IsNullOrEmpty(image))
                return Path.GetFileNameWithoutExtension(image);
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch { return null; }
    }

    public static bool IsCore(int port, string client)
    {
        string? name = OwnerProcessName(port)?.ToLowerInvariant();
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
