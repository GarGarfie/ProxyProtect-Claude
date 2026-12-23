using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using static RouteProtect.Service.WfpNative;

namespace RouteProtect.Tests;

// Offline round-trip checks for the native filter representation.
internal static class ManagedWfpEncodingCases
{
    private static readonly IPAddress Local = IPAddress.Parse("198.18.0.1");
    private static readonly IPAddress Peer = IPAddress.Parse("198.18.0.2");

    // Exercise the x64 buffers, exact scope and rejection paths without
    // opening a BFE session, starting any processes or touching the network.
    internal static void CheckEncoding()
    {
        CheckLayout();
        byte[] image = [1, 2, 3, 4];
        var layer = Guid.NewGuid();
        var key = Guid.NewGuid();
        WithFilter(layer, key, image, 49152, view =>
        {
            using var copy = new Pin(view);
            var read = Marshal.PtrToStructure<FilterView>(copy.Address);
            Match(read, layer, key, image, 49152);
            if (read.Native.Flags != 0 || read.Native.Action != Deny || read.Native.Layer != Connect4 ||
                read.Native.Count != 6 || read.Native.Provider != 0)
                throw new InvalidDataException("WFP lab filter is not temporary and narrowly scoped.");
            var fields = Enumerable.Range(0, 6)
                .Select(i => Marshal.PtrToStructure<Condition>(read.Terms + i * Marshal.SizeOf<Condition>()))
                .ToDictionary(c => c.Field, c => c.Value.Data);
            if (fields[AppId] == 0 || fields[Protocol] != 6 || fields[LocalAddress] != 0xC6120001u ||
                fields[LocalPort] != 49152 || fields[RemoteAddress] != 0xC6120002u || fields[RemotePort] != 443)
                throw new InvalidDataException("Unexpected WFP lab probe endpoints.");
            static void Reject(Action mismatch)
            {
                try { mismatch(); }
                catch (IOException) { return; }
                throw new InvalidOperationException("WFP lab accepted mismatched filter evidence.");
            }
            Reject(() => Match(read, layer, key, [9, 2, 3, 4], 49152));
            Reject(() => Match(read, layer, key, image, 49153));
            Reject(() => Match(read, Guid.NewGuid(), key, image, 49152));
            read.Native.Flags = Persistent;
            Reject(() => Match(read, layer, key, image, 49152));
        });
        Console.WriteLine("PASS WFP rule scope and readback encoding (offline, no BFE session)");
    }

    // Same WfpNative ABI as the service. The tests project does not enable
    // unsafe compilation. Only expose the conditions pointer as an IntPtr.
    [StructLayout(LayoutKind.Explicit)]
    private struct FilterView
    {
        [FieldOffset(0)] public Filter Native;
        [FieldOffset(120)] public nint Terms;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AppBlob { public uint Size; public nint Data; }
    private sealed class Pin(object value) : IDisposable
    {
        private GCHandle handle = GCHandle.Alloc(value, GCHandleType.Pinned);
        public nint Address => handle.AddrOfPinnedObject();
        public void Dispose() => handle.Free();
    }

    private static Condition[] Terms(int port, nint blob)
    {
        static Condition Equal(Guid field, uint type, nuint data) =>
            new() { Field = field, Match = 0, Value = new Value { Type = type, Data = data } };
        return [
            Equal(AppId, BlobType, (nuint)blob), Equal(Protocol, Uint8Type, 6),
            Equal(LocalAddress, Uint32Type, BinaryPrimitives.ReadUInt32BigEndian(Local.GetAddressBytes())),
            Equal(LocalPort, Uint16Type, checked((ushort)port)),
            Equal(RemoteAddress, Uint32Type, BinaryPrimitives.ReadUInt32BigEndian(Peer.GetAddressBytes())),
            Equal(RemotePort, Uint16Type, 443)
        ];
    }

    private static void WithFilter(Guid layer, Guid key, byte[] identity, int port,
        Action<FilterView> inspect)
    {
        if (Marshal.OffsetOf<Filter>("Conditions") != 120 || Marshal.SizeOf<AppBlob>() != 16)
            throw new PlatformNotSupportedException("Unexpected WFP lab ABI.");
        using var bytes = new Pin(identity);
        using var blob = new Pin(new AppBlob { Size = (uint)identity.Length, Data = bytes.Address });
        var terms = Terms(port, blob.Address);
        using var buffer = new Pin(terms);
        var view = new FilterView
        {
            Native = new Filter
            {
                Key = key, Layer = Connect4, Sublayer = layer, Action = Deny,
                Count = (uint)terms.Length
            },
            Terms = buffer.Address
        };
        inspect(view);
    }

    private static void Match(FilterView view, Guid layer, Guid key, byte[] identity, int port)
    {
        var rule = view.Native;
        var expected = Terms(port, 0).ToDictionary(t => t.Field);
        if (rule.Key != key || rule.Sublayer != layer || rule.Layer != Connect4 || rule.Action != Deny ||
            (rule.Flags & (Persistent | BootTime | Disabled)) != 0 || rule.Count != expected.Count || view.Terms == 0)
            throw new IOException("Unexpected lab filter, conditions, flags or scope.");
        for (int i = 0; i < rule.Count; i++)
        {
            var term = Marshal.PtrToStructure<Condition>(view.Terms + i * Marshal.SizeOf<Condition>());
            if (!expected.Remove(term.Field, out var wanted) || term.Match != 0 || term.Value.Type != wanted.Value.Type)
                throw new IOException("Unexpected lab condition type or match.");
            var value = term.Value.Data;
            bool match = term.Value.Type switch
            {
                BlobType => SameImage((nint)value, identity),
                Uint8Type => (byte)value == wanted.Value.Data,
                Uint16Type => (ushort)value == wanted.Value.Data,
                Uint32Type => (uint)value == wanted.Value.Data,
                _ => false
            };
            if (!match) throw new IOException("Unexpected lab condition value.");
        }
    }

    private static bool SameImage(nint address, byte[] expected)
    {
        if (address == 0) return false;
        var blob = Marshal.PtrToStructure<AppBlob>(address);
        if (blob.Size != expected.Length || blob.Data == 0) return false;
        byte[] copy = new byte[expected.Length];
        Marshal.Copy(blob.Data, copy, 0, copy.Length);
        return copy.SequenceEqual(expected);
    }
}
