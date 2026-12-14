using System.Diagnostics;
using System.Runtime.InteropServices;

namespace RouteProtect.Core;

public static class LocalPorts
{
    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order,
        int family, int tableClass, int reserved);

    // MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER. Ambiguous reuse is untrusted.
    public static int Owner(int port)
    {
        if (port is < 1 or > 65535) return 0;
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 3, 0);
        if (size is < 4 or > 16777216) return 0;
        var ptr = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(ptr, ref size, false, 2, 3, 0) != 0) return 0;
            int count = Marshal.ReadInt32(ptr);
            if (count > (size - 4) / 24) return 0;
            int found = 0;
            for (int i = 0; i < count; ++i)
            {
                int offset = 4 + 24 * i;
                int address = Marshal.ReadInt32(ptr, offset + 4);
                if (address != 0 && address != 0x0100007F) continue;
                if (Marshal.ReadByte(ptr, offset + 8) * 256 + Marshal.ReadByte(ptr, offset + 9) != port) continue;
                int pid = Marshal.ReadInt32(ptr, offset + 20);
                if (found != 0 && pid != found) return 0;
                found = pid;
            }
            return found;
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    public static bool IsCore(int port, string client)
    {
        try
        {
            int pid = Owner(port);
            if (pid < 1) return false;
            using var p = Process.GetProcessById(pid);
            return client switch
            {
                "v2rayN" => p.ProcessName.Equals("sing-box", StringComparison.OrdinalIgnoreCase),
                "Mihomo" => p.ProcessName.ToLowerInvariant() is "mihomo" or "verge-mihomo" or "verge-mihomo-alpha" or "clash-meta" or "clash-verge-service" or "mihomo-windows-amd64",
                _ => false
            };
        }
        catch { return false; }
    }
}
