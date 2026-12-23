using System.Runtime.InteropServices;
using RouteProtect.Core;

namespace RouteProtect.Service;

// An exact VPNv2 filter identifies a configured phonebook entry. Only RAS can
// tell us whether a corresponding connection is visible now. Neither observation
// authorizes routing. Keep the profile name, handles and correlation ID here.
internal static unsafe class NativeVpnConnection
{
    internal readonly record struct Session(nint Handle, Guid Entry, Guid Correlation);

    // A VPN can reconnect while retaining both its name and the same local
    // interface. Use an opaque tag across the two preflight reads. It carries
    // no phonebook entry name and expires when the observed session changes.
    private static readonly object GenerationLock = new();
    private static Session? previous;
    private static Guid generation;

    private static Guid GenerationFor(Session? current)
    {
        lock (GenerationLock)
        {
            if (previous != current)
            {
                generation = current == null ? Guid.Empty : Guid.NewGuid();
                previous = current;
            }
            return generation;
        }
    }

    // ras.h uses 4-byte packing even for HRASCONN on x64.
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct RasConnection
    {
        public uint Size;
        public nint Handle;
        public fixed char Name[257];
        public fixed char Type[17];
        public fixed char Device[129];
        public fixed char Phonebook[260];
        public uint SubEntry;
        public Guid Entry;
        public uint Flags;
        public ulong LogonId; // not a network interface LUID
        public Guid Correlation;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct RasStatus
    {
        public uint Size, State, Error;
        public fixed char Type[17];
        public fixed char Device[129];
        public fixed char Phone[129];
        public fixed uint Endpoints[10]; // two RASTUNNELENDPOINT values
        public uint Substate;
    }

    [DllImport("rasapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint RasEnumConnectionsW(RasConnection* connections, ref uint size, out uint count);

    [DllImport("rasapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint RasGetConnectStatusW(nint connection, ref RasStatus status);

    internal static bool LayoutValid => sizeof(RasConnection) == 1388 && sizeof(RasStatus) == 608 &&
        Marshal.OffsetOf<RasConnection>(nameof(RasConnection.Entry)) == 1344 &&
        Marshal.OffsetOf<RasStatus>(nameof(RasStatus.Substate)) == 604;

    private static ReadOnlySpan<char> Field(char* field, int capacity)
    {
        var text = new ReadOnlySpan<char>(field, capacity);
        int end = text.IndexOf('\0');
        if (end < 0) throw new InvalidDataException();
        return text[..end];
    }

    internal static Session[] Find(string name, CancellationToken token)
    {
        if (!LayoutValid) throw new PlatformNotSupportedException();
        const uint bufferTooSmall = 603;
        int capacity = 4;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            token.ThrowIfCancellationRequested();
            var array = new RasConnection[capacity];
            fixed (RasConnection* rows = array)
            {
                rows[0].Size = (uint)sizeof(RasConnection);
                uint bytes = (uint)(capacity * sizeof(RasConnection));
                uint error = RasEnumConnectionsW(rows, ref bytes, out uint count);
                if (error == bufferTooSmall && bytes <= 256 * sizeof(RasConnection))
                {
                    capacity = checked((int)bytes + sizeof(RasConnection) - 1) / sizeof(RasConnection);
                    if (capacity <= array.Length) throw new IOException();
                    continue;
                }
                if (error != 0 || count > capacity) throw new IOException();
                List<Session> matches = [];
                for (int i = 0; i < count; ++i)
                {
                    var row = rows + i;
                    if (row->Size != sizeof(RasConnection)) throw new InvalidDataException();
                    if (!Field(row->Name, 257).Equals(name, StringComparison.OrdinalIgnoreCase) ||
                        !Field(row->Type, 17).Equals("vpn", StringComparison.OrdinalIgnoreCase)) continue;
                    matches.Add(new(row->Handle, row->Entry, row->Correlation));
                }
                return matches.ToArray();
            }
        }
        throw new IOException();
    }

    private static bool Connected(Session session)
    {
        const uint connected = 0x2000;
        var status = new RasStatus { Size = (uint)sizeof(RasStatus) };
        if (RasGetConnectStatusW(session.Handle, ref status) != 0) throw new IOException();
        return status.Error == 0 && status.State == connected && status.Substate is 0 or connected &&
            Field(status.Type, 17).Equals("vpn", StringComparison.OrdinalIgnoreCase);
    }

    internal static RouteInspectionResult InspectWithInterface(RouteInspectionResult result, string? instance,
        CancellationToken token, Func<string, CancellationToken, Session[]>? find = null,
        Func<Session, bool>? connected = null,
        Func<nint, CancellationToken, NativeVpnInterface.Binding>? inspect = null)
    {
        var binding = new NativeVpnInterface.Binding("not_checked");
        Session? candidate = null;
        string status = Inspect(result, instance, token, find, connected, session =>
        {
            candidate = session;
            // Query the negotiated addresses only between two successful
            // connection checks. A provider failure must not hide RAS status.
            try { binding = (inspect ?? NativeVpnInterface.Inspect)(session.Handle, token); }
            catch (OperationCanceledException) { throw; }
            catch { binding = new("unavailable"); }
        });
        token.ThrowIfCancellationRequested();
        if (status != "connected") binding = new("not_checked");
        return result with
        {
            NativeVpnConnection = status,
            NativeVpnInterface = binding.Code,
            NativeVpnInterfaceLuid = binding.Code is "ipv4" or "ipv6" or "dual_stack" ? binding.Luid : 0,
            ConnectionGeneration = GenerationFor(status == "connected" ? candidate : null)
        };
    }

    internal static string Inspect(RouteInspectionResult result, string? instance, CancellationToken token,
        Func<string, CancellationToken, Session[]>? find = null, Func<Session, bool>? connected = null,
        Action<Session>? inspect = null)
    {
        token.ThrowIfCancellationRequested();
        if (result.Code == "no_profiles") return "no_profile";
        if (result.Code is not ("candidate" or "rule_mismatch")) return "not_checked";
        if (result.Candidates > 1 || result.ExactProfiles > 1) return "ambiguous";
        if (result.Code != "candidate" || result.ExpectedFilters <= 0 || result.ExactProfiles != 1 ||
            result.Candidates != 1) return "no_exact_match";
        if (string.IsNullOrWhiteSpace(instance) || instance.Length > 2304) return "unavailable";
        try
        {
            // The CSP instance name is URI-escaped. Decode once and reject
            // malformed or ambiguous escapes, never use a partial match.
            string name = Uri.UnescapeDataString(instance);
            if (string.IsNullOrWhiteSpace(name) || name.Length > 256 || name.Any(char.IsControl) ||
                name.Contains('%') || name.Contains('/') || name.Contains('\\')) return "unavailable";
            find ??= Find;
            connected ??= Connected;
            var matches = find(name, token);
            if (matches.Length == 0) return "not_visible";
            if (matches.Length != 1) return "ambiguous";
            var first = matches[0];
            if (first.Handle == 0 || first.Entry == Guid.Empty || first.Correlation == Guid.Empty) return "unavailable";
            if (!connected(first)) return "inactive";
            token.ThrowIfCancellationRequested();
            inspect?.Invoke(first);
            token.ThrowIfCancellationRequested();
            var again = find(name, token);
            if (again.Length != 1 || again[0] != first || !connected(first)) return "changed";
            token.ThrowIfCancellationRequested();
            return "connected";
        }
        catch (OperationCanceledException) { throw; }
        catch { return "unavailable"; }
    }
}
