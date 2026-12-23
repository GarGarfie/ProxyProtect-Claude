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
    internal const int MaxSubscriptionAppIds = 32;

    private readonly ConcurrentDictionary<ulong, (string Subject, string Reason, string? DesktopScope)> ownedFilters = new();
    private readonly object ringSync = new();
    private readonly object subSync = new();
    private readonly WfpDropEvent[] ring = new WfpDropEvent[Capacity];
    private int ringHead, ringCount;
    private long totalDrops;
    // The callback receives only an opaque, never-recycled token, not a pointer
    // or a GCHandle that could be freed and reallocated after a failed cancel.
    private static readonly ConcurrentDictionary<nint, WfpEvents> Receivers = new();
    private static long nextToken;
    private readonly Func<INetEventSession> openSession;
    private readonly List<nint> handles = new(MaxSubscriptionAppIds);
    private INetEventSession? engine;
    private nint context;
    private uint lastSubscriptionError, lastUnsubscribeError;
    private List<byte[]> subscribedAppIds = [];
    private volatile bool subscribed;
    private int disposed;

    internal WfpEvents() : this(static () => new Engine(false)) { }
    internal WfpEvents(Func<INetEventSession> openSession) => this.openSession = openSession;

    internal bool Subscribed => subscribed;
    // Read status without waiting for a native unsubscribe on the guard's renewal path.
    internal uint LastSubscriptionError => Volatile.Read(ref lastSubscriptionError);
    internal long Generation => subscribed ? Volatile.Read(ref context).ToInt64() : 0;
    internal uint LastUnsubscribeError { get { lock (subSync) return lastUnsubscribeError; } }
    internal long TotalDrops => Interlocked.Read(ref totalDrops);
    internal int SubscribedAppIdCount
    {
        get { lock (subSync) return subscribedAppIds.Count; }
    }

    internal void RegisterFilter(ulong filterId, string subject, string reason, string? desktopScope = null)
    {
        if (filterId == 0) return;
        ownedFilters[filterId] = (
            string.IsNullOrEmpty(subject) ? "受保护程序" : subject,
            string.IsNullOrEmpty(reason) ? "WFP 规则拦截" : reason, desktopScope);
    }

    internal void UnregisterFilter(ulong filterId)
    {
        if (filterId != 0) ownedFilters.TryRemove(filterId, out _);
    }

    internal void ClearFilters() => ownedFilters.Clear();

    internal static List<byte[]> NormalizeAppIds(IReadOnlyList<byte[]>? protectedAppIds)
    {
        var list = new List<byte[]>();
        if (protectedAppIds is null) return list;
        foreach (var id in protectedAppIds)
        {
            if (id is not { Length: > 0 }) continue;
            if (list.Any(existing => existing.AsSpan().SequenceEqual(id))) continue;
            list.Add([.. id]);
            if (list.Count >= MaxSubscriptionAppIds) break;
        }
        list.Sort(static (a, b) => a.AsSpan().SequenceCompareTo(b));
        return list;
    }

    private static bool SameAppIds(List<byte[]> a, List<byte[]> b)
    {
        if (a.Count != b.Count) return false;
        for (int i = 0; i < a.Count; i++)
            if (!a[i].AsSpan().SequenceEqual(b[i])) return false;
        return true;
    }

    private void UnsubscribeLocked()
    {
        // Unsubscribe can block until the callbacks have returned. Never hold
        // ringSync during native calls. A failed unsubscribe can also deliver
        // late events. Removing the unique token first makes these harmless.
        subscribed = false;
        subscribedAppIds = [];
        nint oldContext = context;
        if (oldContext != 0)
        {
            Receivers.TryRemove(oldContext, out _);
            lock (ringSync) context = 0;
        }
        var session = engine;
        engine = null;
        if (session == null) return;
        lastUnsubscribeError = 0;
        foreach (var handle in handles)
        {
            try
            {
                uint status = session.Unsubscribe(handle);
                if (status != 0 && lastUnsubscribeError == 0) lastUnsubscribeError = status;
            }
            catch (Exception ex)
            {
                if (lastUnsubscribeError == 0) lastUnsubscribeError = unchecked((uint)ex.HResult);
            }
        }
        handles.Clear();
        // Closing the session also cancels subscriptions left by an RPC failure.
        try { session.Dispose(); }
        catch (Exception ex) { if (lastUnsubscribeError == 0) lastUnsubscribeError = unchecked((uint)ex.HResult); }
    }

    internal void Unsubscribe()
    {
        lock (subSync) UnsubscribeLocked();
    }

    // FWPM_NET_EVENT_ENUM_TEMPLATE0 requires distinct ANDed conditions.
    // Use a separate one-condition subscription for each approved application.
    private static uint SubscribeOne(INetEventSession session, byte[] id, nint token, out nint handle)
    {
        fixed (byte* data = id)
        {
            var blob = new Blob { Size = (uint)id.Length, Data = data };
            var condition = new Condition
            {
                Field = AppId, Match = 0, // FWP_MATCH_EQUAL
                Value = new Value { Type = BlobType, Data = (nuint)(&blob) }
            };
            var template = new NetEventEnumTemplate
            {
                EndTime = (ulong)DateTimeOffset.MaxValue.ToFileTime(),
                NumFilterConditions = 1,
                FilterCondition = &condition
            };
            var request = new NetEventSubscription { EnumTemplate = (nint)(&template) };
            return session.Subscribe(in request, &OnNetEvent, token, out handle);
        }
    }

    internal void SyncSubscription(IReadOnlyList<byte[]>? protectedAppIds)
    {
        if (Volatile.Read(ref disposed) != 0) return;
        var blobs = NormalizeAppIds(protectedAppIds);
        lock (subSync)
        {
            if (Volatile.Read(ref disposed) != 0) return;
            if (subscribed && SameAppIds(subscribedAppIds, blobs)) return;
            UnsubscribeLocked();
            lastSubscriptionError = 0;
            if (blobs.Count == 0) return; // No wildcard subscription.

            try
            {
                engine = openSession();
                var token = checked((nint)Interlocked.Increment(ref nextToken));
                if (token <= 0) throw new InvalidOperationException();
                foreach (var id in blobs)
                {
                    uint status = SubscribeOne(engine, id, token, out var handle);
                    if (status != 0 || handle == 0)
                    {
                        lastSubscriptionError = status != 0 ? status : 6u; // ERROR_INVALID_HANDLE
                        return;
                    }
                    handles.Add(handle);
                }
                // No callback is accepted until every requested subscription is live.
                if (!Receivers.TryAdd(token, this)) throw new InvalidOperationException();
                lock (ringSync) context = token;
                subscribedAppIds = blobs;
                subscribed = true;
            }
            catch (Exception ex) { lastSubscriptionError = unchecked((uint)ex.HResult); }
            finally
            {
                if (!subscribed) UnsubscribeLocked();
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnNetEvent(nint context, NetEvent5* ev)
    {
        try
        {
            if (context == 0 || ev == null) return;
            if (Receivers.TryGetValue(context, out var target)) target.HandleEvent(ev, context);
        }
        catch
        {
            // Never let a managed exception unwind across a native BFE RPC thread.
        }
    }

    internal void HandleEvent(NetEvent5* ev) => HandleEvent(ev, 0);

    private void HandleEvent(NetEvent5* ev, nint token)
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
        var item = new WfpDropEvent(tsMs, meta.Subject, protocol, remoteKind, remotePort, meta.Reason, meta.DesktopScope);

        lock (ringSync)
        {
            if (Volatile.Read(ref disposed) != 0 || (token != 0 && token != context)) return;
            Interlocked.Increment(ref totalDrops);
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
        // An event with an invalid FILETIME must not count as a fresh post-block denial.
        return 0;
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
        lock (ringSync)
        {
            long total = Interlocked.Read(ref totalDrops);
            if (take == 0) return (total, []);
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
        Unsubscribe();
    }
}
