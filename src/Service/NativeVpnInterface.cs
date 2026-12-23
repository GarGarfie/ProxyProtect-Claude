using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace RouteProtect.Service;

// The RAS connection's logon LUID and tunnel endpoints do not identify a
// network interface. Match the negotiated *local* addresses against the entire
// unicast table before accepting one currently usable PPP/tunnel interface.
// No address or RAS handle leaves this check.
internal static unsafe class NativeVpnInterface
{
    internal readonly record struct Binding(string Code, ulong Luid = 0);
    internal readonly record struct Projection(uint Protocol, IPAddress? IPv4, IPAddress? IPv6);
    internal readonly record struct AddressRow(IPAddress Address, ulong Luid, int Index, bool Usable);
    internal readonly record struct Sample(Projection Projection, Binding Binding, int Index = 0);

    // Windows SDK ras.h, #pragma pack(4). The tagged union's larger member is
    // RASPPP_PROJECTION_INFO (100 bytes). IKEv2 contains two optional server
    // lists. Never dereference those pointers or retain the native buffer.
    private const int ProjectionSize = 108;
    private const uint RasVersion601 = 4, Ppp = 1, IkeV2 = 2;
    private const uint BufferTooSmall = 603;

    [DllImport("rasapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint RasGetProjectionInfoEx(nint connection, byte* projection, ref uint size);

    // netioapi.h, Windows x64. NET_LUID has 8-byte alignment. SOCKADDR_INET
    // contains the IPv4 address at offset 4 or IPv6 address at offset 8.
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    private struct NativeAddress
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(32)] public ulong Luid;
        [FieldOffset(40)] public int Index;
        [FieldOffset(52)] public uint ValidLifetime;
        [FieldOffset(56)] public uint PreferredLifetime;
        [FieldOffset(61)] public byte SkipAsSource;
        [FieldOffset(64)] public int DadState;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AddressTable
    {
        public uint Count;
        public NativeAddress First;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetUnicastIpAddressTable(ushort family, out AddressTable* table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void FreeMibTable(void* table);

    internal static bool LayoutValid => IntPtr.Size == 8 && BitConverter.IsLittleEndian &&
        sizeof(NativeAddress) == 80 && Marshal.OffsetOf<AddressTable>(nameof(AddressTable.First)) == 8;

    private static Projection ReadProjection(nint handle, CancellationToken token)
    {
        uint bytes = ProjectionSize;
        for (int attempt = 0; attempt < 3; ++attempt)
        {
            token.ThrowIfCancellationRequested();
            var data = new byte[bytes];
            BinaryPrimitives.WriteUInt32LittleEndian(data, RasVersion601);
            fixed (byte* ptr = data)
            {
                uint error = RasGetProjectionInfoEx(handle, ptr, ref bytes);
                if (error == BufferTooSmall && bytes > data.Length && bytes <= 65536) continue;
                if (error != 0 || bytes > data.Length) throw new IOException();
            }
            return Decode(data.AsSpan(0, (int)bytes));
        }
        throw new IOException();
    }

    internal static Projection Decode(ReadOnlySpan<byte> projection)
    {
        if (projection.Length < ProjectionSize ||
            BinaryPrimitives.ReadUInt32LittleEndian(projection) != RasVersion601) throw new InvalidDataException();
        uint protocol = BinaryPrimitives.ReadUInt32LittleEndian(projection[4..]);
        if (protocol is not (Ppp or IkeV2)) return new(protocol, null, null);
        // Both protocols store the local IPv4 address in an IN_ADDR. PPP
        // supplies only a 64-bit IPv6 identifier, never a full IPv6 address.
        IPAddress? v4 = BinaryPrimitives.ReadUInt32LittleEndian(projection[8..]) == 0
            ? new IPAddress(projection.Slice(12, 4)) : null;
        IPAddress? v6 = protocol == IkeV2 && BinaryPrimitives.ReadUInt32LittleEndian(projection[20..]) == 0
            ? new IPAddress(projection.Slice(24, 16)) : null;
        return new(protocol, v4, v6);
    }

    internal static List<AddressRow> ReadRows(Projection projection, CancellationToken token)
    {
        if (GetUnicastIpAddressTable(0, out var table) != 0 || table == null) throw new IOException();
        try
        {
            if (table->Count > 4096) throw new InvalidDataException();
            List<AddressRow> rows = [];
            for (int i = 0; i < table->Count; ++i)
            {
                token.ThrowIfCancellationRequested();
                var row = &table->First + i;
                IPAddress? address = row->Family switch
                {
                    2 when projection.IPv4 != null => new IPAddress(new ReadOnlySpan<byte>((byte*)row + 4, 4)),
                    23 when projection.IPv6 != null => new IPAddress(new ReadOnlySpan<byte>((byte*)row + 8, 16)),
                    _ => null
                };
                if (address == null || (!address.Equals(projection.IPv4) && !address.Equals(projection.IPv6))) continue;
                // Include duplicate addresses even on an unusable or physical
                // interface. Filtering first can manufacture a unique match.
                rows.Add(new(address, row->Luid, row->Index, row->DadState == 4 && row->SkipAsSource == 0 &&
                    row->ValidLifetime > 0 && row->PreferredLifetime > 0));
            }
            return rows;
        }
        finally { FreeMibTable(table); }
    }

    private static bool Usable(ulong luid, int index)
    {
        var row = new WfpNative.IfRow2 { InterfaceLuid = luid };
        return WfpNative.GetIfEntry2(ref row) == 0 && row.InterfaceLuid == luid && row.InterfaceIndex == index &&
            row.OperStatus == 1 && row.Type is 23 or 131 && row.AccessType != 1 && (row.Flags & 1) == 0;
    }

    internal static Sample Match(Projection projection, IReadOnlyList<AddressRow> rows, Func<ulong, int, bool> usable)
    {
        if (projection.Protocol is not (Ppp or IkeV2) || projection is { IPv4: null, IPv6: null } ||
            projection.Protocol == Ppp && projection.IPv6 != null) return new(projection, new("unsupported"));
        ulong luid = 0;
        int index = 0;
        foreach (var address in new[] { projection.IPv4, projection.IPv6 })
        {
            if (address == null) continue;
            var bytes = address.GetAddressBytes();
            if (IPAddress.IsLoopback(address) || (bytes.Length == 4
                ? bytes[0] is 0 or >= 224 || bytes[0] == 169 && bytes[1] == 254
                : address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv4MappedToIPv6 ||
                  address.Equals(IPAddress.IPv6Any) || address.ScopeId != 0))
                return new(projection, new("unavailable"));
            var matches = rows.Where(row => row.Address.Equals(address)).Take(2).ToArray();
            if (matches.Length == 0) return new(projection, new("not_found"));
            if (matches.Length != 1) return new(projection, new("ambiguous"));
            var match = matches[0];
            if (!match.Usable || match.Luid == 0 || match.Index <= 0) return new(projection, new("unavailable"));
            if (luid != 0 && (luid != match.Luid || index != match.Index)) return new(projection, new("ambiguous"));
            luid = match.Luid;
            index = match.Index;
        }
        if (!usable(luid, index)) return new(projection, new("unavailable"));
        string family = projection.IPv4 == null ? "ipv6" : projection.IPv6 == null ? "ipv4" : "dual_stack";
        return new(projection, new(family, luid), index);
    }

    internal static Binding Inspect(nint handle, CancellationToken token)
    {
        if (!LayoutValid || handle == 0) return new("unavailable");
        Sample Read()
        {
            var projection = ReadProjection(handle, token);
            token.ThrowIfCancellationRequested();
            return Match(projection, ReadRows(projection, token), Usable);
        }
        return Confirm(Read, token);
    }

    internal static Binding Confirm(Func<Sample> read, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var first = read();
        token.ThrowIfCancellationRequested();
        if (first.Binding.Luid == 0) return first.Binding;
        var last = read();
        token.ThrowIfCancellationRequested();
        return first == last ? first.Binding : new("changed");
    }
}
