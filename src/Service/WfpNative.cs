using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Service;

// SDK names and field order follow fwpmu.h, fwpmtypes.h and fwptypes.h.
// Only the x64 ABI is shipped. The two FWP value unions use pointer-sized
// storage. The anonymous FWPM_FILTER0 context union is 16 bytes, 8-aligned.
internal static unsafe class WfpNative
{
    internal const uint Persistent = 1, Disabled = 0x20, DynamicSession = 1;
    internal const uint NoFilter = 0x80320003, NoLayer = 0x80320007;
    internal const uint Deny = 0x1001, Permit = 0x1002;
    internal const uint Uint8Type = 1, Uint16Type = 2, Uint32Type = 3, Uint64Type = 4;
    internal const uint Array16 = 11, BlobType = 12, SidType = 13;
    internal static readonly Guid Connect4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    internal static readonly Guid Connect6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    internal static readonly Guid Bind4 = new("1247d66d-0b60-4a15-8d44-7155d0f53a0c");
    internal static readonly Guid Bind6 = new("55a650e1-5f0a-4eca-a653-88f53b26aa8c");
    internal static readonly Guid Accept4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    internal static readonly Guid Accept6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");
    internal static readonly Guid AppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    internal static readonly Guid PackageId = new("71bc78fa-f17c-4997-a602-6abb261f351c");
    internal static readonly Guid LocalAddress = new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");
    internal static readonly Guid LocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    internal static readonly Guid RemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    internal static readonly Guid RemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    internal static readonly Guid Protocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    internal static readonly Guid LocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");

    [StructLayout(LayoutKind.Sequential)]
    internal struct Display { public nint Name, Description; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Session
    {
        public Guid Key;
        public Display Display;
        public uint Flags, Timeout, Pid;
        public nint Sid, User;
        public int Kernel;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Blob { public uint Size; public byte* Data; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Sublayer
    {
        public Guid Key;
        public Display Display;
        public uint Flags;
        public nint Provider;
        public Blob ProviderData;
        public ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Value { public uint Type; public nuint Data; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Condition { public Guid Field; public uint Match; public Value Value; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Filter
    {
        public Guid Key;
        public Display Display;
        public uint Flags;
        public nint Provider;
        public Blob ProviderData;
        public Guid Layer, Sublayer;
        public Value Weight;
        public uint Count;
        public Condition* Conditions;
        public uint Action;
        public Guid ActionKey;
        public ulong Context1, Context2;
        public nint Reserved;
        public ulong Id;
        public Value EffectiveWeight;
    }

    // Windows SDK netioapi.h MIB_IF_ROW2, x64.
    [StructLayout(LayoutKind.Explicit, Size = 1352)]
    internal struct IfRow2
    {
        [FieldOffset(0)] public ulong InterfaceLuid;
        [FieldOffset(8)] public int InterfaceIndex;
        [FieldOffset(1128)] public uint Type;
        [FieldOffset(1144)] public uint AccessType;
        [FieldOffset(1152)] public byte Flags;
        [FieldOffset(1156)] public int OperStatus;
    }

    internal static void CheckLayout()
    {
        if (IntPtr.Size != 8 || sizeof(Filter) != 200 || sizeof(Condition) != 40 ||
            sizeof(Session) != 72 || sizeof(Sublayer) != 72 || sizeof(IfRow2) != 1352 ||
            Marshal.OffsetOf<Filter>(nameof(Filter.Id)) != 176 ||
            Marshal.OffsetOf<IfRow2>(nameof(IfRow2.InterfaceLuid)) != 0 ||
            Marshal.OffsetOf<IfRow2>(nameof(IfRow2.InterfaceIndex)) != 8 ||
            Marshal.OffsetOf<IfRow2>(nameof(IfRow2.Type)) != 1128 ||
            Marshal.OffsetOf<IfRow2>(nameof(IfRow2.AccessType)) != 1144 ||
            Marshal.OffsetOf<IfRow2>(nameof(IfRow2.Flags)) != 1152 ||
            Marshal.OffsetOf<IfRow2>(nameof(IfRow2.OperStatus)) != 1156)
            throw new PlatformNotSupportedException("Unexpected WFP ABI. Use the Windows x64 build.");
    }

    internal static bool IsVirtualInterfaceUp(ulong luid)
    {
        if (luid == 0) return false;
        var row = new IfRow2 { InterfaceLuid = luid };
        if (GetIfEntry2(ref row) != 0) return false;
        return row.OperStatus == 1 &&      // IfOperStatusUp
               row.Type != 24 &&           // IF_TYPE_SOFTWARE_LOOPBACK
               row.AccessType != 1 &&      // NET_IF_ACCESS_LOOPBACK
               (row.Flags & 1) == 0;       // !HardwareInterface
    }

    internal static void Require(uint status, [System.Runtime.CompilerServices.CallerArgumentExpression("status")] string? call = null)
    {
        if (status != 0)
            throw new InvalidOperationException($"WFP {call?.Split('(')[0]} failed (0x{status:X8})");
    }

    internal sealed class Engine : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal Engine(bool dynamicSession) : base(true)
        {
            CheckLayout();
            var session = new Session { Flags = dynamicSession ? DynamicSession : 0, Timeout = 1500 };
            Require(FwpmEngineOpen0(0, 10 /* RPC_C_AUTHN_WINNT */, 0, in session, out var h));
            SetHandle(h);
        }

        internal void Transaction(Action update)
        {
            Require(FwpmTransactionBegin0(this, 0));
            try
            {
                update();
                Require(FwpmTransactionCommit0(this));
            }
            catch
            {
                FwpmTransactionAbort0(this);
                throw;
            }
        }

        protected override bool ReleaseHandle() => FwpmEngineClose0(handle) == 0;
    }

    internal static byte[] ApplicationId(string filename)
    {
        if (!Path.IsPathFullyQualified(filename) || !File.Exists(filename))
            throw new FileNotFoundException("A protected executable is missing.");
        Require(FwpmGetAppIdFromFileName0(filename, out var p));
        try
        {
            Blob* app = (Blob*)p;
            if (app->Size == 0) throw new InvalidOperationException("Empty executable identity.");
            return new ReadOnlySpan<byte>(app->Data, checked((int)app->Size)).ToArray();
        }
        finally { FwpmFreeMemory0(ref p); }
    }

    internal static byte[] PackageSid(string family)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(family);
        Require(DeriveAppContainerSidFromAppContainerName(family, out var p));
        try { return new ReadOnlySpan<byte>((void*)p, checked((int)GetLengthSid(p))).ToArray(); }
        finally { FreeSid(p); }
    }

    private const string Wfp = "fwpuclnt.dll";
    [DllImport(Wfp, ExactSpelling = true)]
    private static extern uint FwpmEngineOpen0(nint server, uint auth, nint identity, in Session session, out nint engine);
    [DllImport(Wfp, ExactSpelling = true)]
    private static extern uint FwpmEngineClose0(nint engine);
    [DllImport(Wfp, ExactSpelling = true)]
    private static extern uint FwpmTransactionBegin0(Engine engine, uint flags);
    [DllImport(Wfp, ExactSpelling = true)]
    private static extern uint FwpmTransactionCommit0(Engine engine);
    [DllImport(Wfp, ExactSpelling = true)]
    private static extern uint FwpmTransactionAbort0(Engine engine);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmSubLayerAdd0(Engine engine, in Sublayer layer, nint sd);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmSubLayerGetByKey0(Engine engine, in Guid key, out nint layer);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmSubLayerDeleteByKey0(Engine engine, in Guid key);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmFilterAdd0(Engine engine, in Filter filter, nint sd, out ulong id);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmFilterGetByKey0(Engine engine, in Guid key, out nint filter);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmFilterDeleteByKey0(Engine engine, in Guid key);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmFilterCreateEnumHandle0(Engine engine, nint template, out nint enumeration);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmFilterEnum0(Engine engine, nint enumeration, uint count, out nint entries, out uint size);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern uint FwpmFilterDestroyEnumHandle0(Engine engine, nint enumeration);
    [DllImport(Wfp, ExactSpelling = true)]
    internal static extern void FwpmFreeMemory0(ref nint memory);
    [DllImport(Wfp, ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string filename, out nint blob);
    [DllImport("userenv.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint DeriveAppContainerSidFromAppContainerName(string family, out nint sid);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern nint FreeSid(nint sid);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint GetLengthSid(nint sid);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern uint GetIfEntry2(ref IfRow2 row);
}
