using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using RouteProtect.Core;
using static RouteProtect.Service.WfpNative;

namespace RouteProtect.Service;

// Real-time BFE net-event stream for our own WFP DENY filters.
// Never requires auditpol; never blocks service startup if BFE denies subscription.
internal sealed unsafe class WfpEvents : IDisposable
{
    internal const int Capacity = 128;
    internal const int MaxIpcEvents = 8;

    private readonly ConcurrentDictionary<ulong, (string Subject, string Reason)> ownedFilters = new();
    private readonly object ringSync = new();
    private readonly WfpDropEvent[] ring = new WfpDropEvent[Capacity];
    private int ringHead, ringCount;
    private long totalDrops;
    private Engine? engine;
    private nint subscription;
    private GCHandle selfHandle;
    private volatile bool subscribed;
    private int disposed;

    internal bool Subscribed => subscribed;
    internal long TotalDrops => Interlocked.Read(ref totalDrops);

    internal void RegisterFilter(ulong filterId, string subject, string reason)
    {
        if (filterId == 0) return;
        ownedFilters[filterId] = (
            string.IsNullOrEmpty(subject) ? "受保护程序" : subject,
            string.IsNullOrEmpty(reason) ? "WFP 规则拦截" : reason);
    }

    internal void UnregisterFilter(ulong filterId)
    {
        if (filterId != 0) ownedFilters.TryRemove(filterId, out _);
    }

    internal void ClearFilters() => ownedFilters.Clear();

    internal void TryStart()
    {
        if (Volatile.Read(ref disposed) != 0 || subscribed) return;
        Engine? created = null;
        GCHandle handle = default;
        try
        {
            created = new Engine(false);
            // Best-effort enable BFE net event collection (non-fatal if restricted).
            var enable = new Value { Type = Uint32Type, Data = 1 };
            _ = FwpmEngineSetOption0(created, EngineOptionCollectNetEvents, in enable);

            handle = GCHandle.Alloc(this);
            var sub = new NetEventSubscription();
            uint status = FwpmNetEventSubscribe4(created, in sub, &OnNetEvent, GCHandle.ToIntPtr(handle), out var subHandle);
            if (status != 0 || subHandle == 0)
            {
                if (handle.IsAllocated) handle.Free();
                created.Dispose();
                return;
            }
            engine = created;
            selfHandle = handle;
            subscription = subHandle;
            subscribed = true;
        }
        catch
        {
            if (handle.IsAllocated) handle.Free();
            created?.Dispose();
            subscribed = false;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnNetEvent(nint context, NetEvent5* ev)
    {
        try
        {
            if (context == 0 || ev == null) return;
            var target = GCHandle.FromIntPtr(context).Target as WfpEvents;
            target?.HandleEvent(ev);
        }
        catch
        {
            // Never let a managed exception unwind across a native BFE RPC thread.
        }
    }

    internal void HandleEvent(NetEvent5* ev)
    {
        if (ev == null || ev->Type != NetEventTypeClassifyDrop || ev->Payload == 0) return;
        var drop = (NetEventClassifyDrop2*)ev->Payload;
        if (!ownedFilters.TryGetValue(drop->FilterId, out var meta)) return;

        long tsMs = DecodeTimestamp(ev->Header.TimeStampLow, ev->Header.TimeStampHigh);
        string protocol = (ev->Header.Flags & NetEventFlagIpProtocolSet) != 0
            ? ev->Header.IpProtocol switch { 6 => "TCP", 17 => "UDP", _ => "其他" }
            : "其他";
        int remotePort = (ev->Header.Flags & NetEventFlagRemotePortSet) != 0
            ? ev->Header.RemotePort
            : 0;
        string remoteKind = ClassifyRemote(in ev->Header);
        var item = new WfpDropEvent(tsMs, meta.Subject, protocol, remoteKind, remotePort, meta.Reason);

        Interlocked.Increment(ref totalDrops);
        lock (ringSync)
        {
            ring[ringHead] = item;
            ringHead = (ringHead + 1) % Capacity;
            if (ringCount < Capacity) ringCount++;
        }
    }

    private static long DecodeTimestamp(uint low, uint high)
    {
        long ft = ((long)high << 32) | low;
        if (ft > 0)
        {
            try { return DateTimeOffset.FromFileTime(ft).ToUnixTimeMilliseconds(); }
            catch { }
        }
        return DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    }

    // Privacy-preserving classification: never emit raw external IP addresses over IPC.
    private static string ClassifyRemote(in NetEventHeader3 header)
    {
        const uint needed = NetEventFlagRemoteAddrSet | NetEventFlagIpVersionSet;
        if ((header.Flags & needed) != needed) return "未知";

        if (header.IpVersion == IpVersionV4)
        {
            Span<byte> buf = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, header.RemoteAddrV4);
            var ip = new IPAddress(buf);
            if (IPAddress.IsLoopback(ip)) return "本机回环";
            return GuardProtocol.PublicIp(ip) ? "公网 IPv4" : "局域网";
        }
        if (header.IpVersion == IpVersionV6)
        {
            Span<byte> buf = stackalloc byte[16];
            fixed (byte* src = header.RemoteAddrV6)
                new ReadOnlySpan<byte>(src, 16).CopyTo(buf);
            var ip = new IPAddress(buf);
            if (IPAddress.IsLoopback(ip)) return "本机回环";
            return GuardProtocol.PublicIp(ip) ? "公网 IPv6" : "局域网";
        }
        return "未知";
    }

    internal (long Total, WfpDropEvent[] Recent) Snapshot(int max = MaxIpcEvents)
    {
        int take = Math.Clamp(max, 0, MaxIpcEvents);
        return SnapshotInternal(take);
    }

    internal (long Total, WfpDropEvent[] Recent) SnapshotInternal(int max)
    {
        int take = Math.Clamp(max, 0, Capacity);
        long total = Interlocked.Read(ref totalDrops);
        if (take == 0) return (total, []);
        lock (ringSync)
        {
            int n = Math.Min(take, ringCount);
            if (n == 0) return (total, []);
            var result = new WfpDropEvent[n];
            for (int i = 0; i < n; ++i)
            {
                int idx = (ringHead - 1 - i + Capacity) % Capacity;
                result[i] = ring[idx];
            }
            return (total, result);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        subscribed = false;
        var eng = engine;
        var sub = subscription;
        engine = null;
        subscription = 0;
        // Unsubscribe outside any lock held by the callback to prevent deadlocks.
        if (eng is not null && sub != 0)
        {
            try { FwpmNetEventUnsubscribe0(eng, sub); }
            catch { }
        }
        if (selfHandle.IsAllocated) selfHandle.Free();
        eng?.Dispose();
    }
}
