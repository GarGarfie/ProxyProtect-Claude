using System.Runtime.InteropServices;
using static RouteProtect.Service.WfpNative;
using static RouteProtect.Service.WfpPolicy;

namespace RouteProtect.Service;

// Persistent blocks and dynamic exceptions MUST live in different BFE
// sessions. Only the dynamic session is torn down when a lease ends.
internal sealed unsafe class WfpGuard : IDisposable
{
    private readonly object sync = new();
    private readonly WfpPolicy policy;
    private readonly Rule[] baseline;
    private readonly Engine persistent;
    private Engine? lease;
    private Rule[] exceptions = [];
    private bool installed, disposed;

    internal WfpGuard(string claudeExe, string packageFamily, string workerExe)
    {
        CheckLayout();
        var app = ApplicationId(claudeExe);
        var worker = ApplicationId(workerExe);
        var resources = Path.Combine(Path.GetDirectoryName(claudeExe)!, "resources");
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = false,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        byte[][] helpers = Directory.Exists(resources)
            ? Directory.EnumerateFiles(resources, "*.exe", options).Select(ApplicationId).ToArray()
            : [];
        if (app.AsSpan().SequenceEqual(worker) || helpers.Any(id => id.AsSpan().SequenceEqual(worker)))
            throw new InvalidOperationException("The dedicated worker must have its own program path.");
        policy = new WfpPolicy(app, PackageSid(packageFamily), worker, helpers);
        baseline = policy.Baseline();
        persistent = new Engine(false);
    }

    internal void Install()
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Block();
            installed = false;
            persistent.Transaction(() =>
            {
                if (!HasSublayer(persistent)) AddSublayer(persistent);
                foreach (var rule in baseline)
                    if (!Exists(persistent, rule)) Add(persistent, rule);
            });
            installed = true;
            if (!Check()) throw new InvalidOperationException("Cannot verify WFP blocking policy.");
        }
    }

    internal void SetAccess(int localPort, string[] upstreamIps, int upstreamPort, bool allowClaude)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            try
            {
                if (!Check()) throw new InvalidOperationException("WFP blocking policy not ready.");
                var next = policy.Exceptions(localPort, upstreamIps, upstreamPort, allowClaude);
                var engine = lease ??= new Engine(true);
                // No transient bind window between staging the upstream and
                // allowing the verified Claude.exe to use the local listener.
                engine.Transaction(() =>
                {
                    foreach (var old in exceptions) Require(FwpmFilterDeleteByKey0(engine, old.Key));
                    foreach (var rule in next) Add(engine, rule);
                });
                exceptions = next;
                if (!Check()) throw new InvalidOperationException("WFP exception verification failed.");
            }
            catch
            {
                Block();
                throw;
            }
        }
    }

    internal void Block()
    {
        lock (sync)
        {
            lease?.Dispose();
            lease = null;
            // Fail closed in the UI too. An RPC failure or surviving permit
            // must never result in a successful 'blocked' acknowledgement.
            foreach (var rule in exceptions)
                if (Exists(persistent, rule))
                    throw new InvalidOperationException("A WFP lease did not expire.");
            exceptions = [];
        }
    }

    internal bool Check()
    {
        lock (sync)
        {
            if (disposed || !installed) return false;
            try
            {
                if (HasSublayer(persistent) && baseline.All(r => Exists(persistent, r)) &&
                    (exceptions.Length == 0 || lease != null && exceptions.All(r => Exists(lease, r))))
                    return true;
            }
            catch (InvalidOperationException) { /* BFE unavailable or policy mismatch */ }
            // A failed self-test must never leave a usable exception open.
            lease?.Dispose();
            lease = null;
            installed = false;
            return false;
        }
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed) return;
            lease?.Dispose();
            persistent.Dispose();
            disposed = true;
        }
    }

    internal static void Uninstall()
    {
        using var engine = new Engine(false);
        engine.Transaction(() =>
        {
            if (!HasSublayer(engine)) return;
            // Enumerate to include version-specific denies from past upgrades.
            // Only delete objects in this exact sublayer with our own label.
            var keys = new List<Guid>();
            Require(FwpmFilterCreateEnumHandle0(engine, 0, out var cursor));
            try
            {
                while (true)
                {
                    Require(FwpmFilterEnum0(engine, cursor, 256, out var buffer, out var count));
                    try
                    {
                        var page = (Filter**)buffer;
                        for (int i = 0; i < count; ++i)
                        {
                            var item = page[i];
                            if (item->Sublayer == SublayerKey && HasName(item->Display)) keys.Add(item->Key);
                        }
                    }
                    finally { if (buffer != 0) FwpmFreeMemory0(ref buffer); }
                    if (count < 256) break;
                }
            }
            finally { Require(FwpmFilterDestroyEnumHandle0(engine, cursor)); }
            foreach (var key in keys) Require(FwpmFilterDeleteByKey0(engine, key));
            Require(FwpmSubLayerDeleteByKey0(engine, SublayerKey));
        });
    }

    private static bool HasName(Display display) => Marshal.PtrToStringUni(display.Name) == Name;

    private static bool HasSublayer(Engine engine)
    {
        var status = FwpmSubLayerGetByKey0(engine, SublayerKey, out var p);
        if (status == NoLayer) return false;
        Require(status);
        try
        {
            var layer = (Sublayer*)p;
            if (!HasName(layer->Display) || (layer->Flags & Persistent) == 0)
                throw new InvalidOperationException("Unexpected WFP sublayer owner.");
            return true;
        }
        finally { FwpmFreeMemory0(ref p); }
    }

    private static void AddSublayer(Engine engine)
    {
        fixed (char* label = Name)
        {
            var layer = new Sublayer
            {
                Key = SublayerKey, Display = new Display { Name = (nint)label },
                Flags = Persistent, Weight = 0xF100
            };
            Require(FwpmSubLayerAdd0(engine, in layer, 0));
        }
    }

    private static void Add(Engine engine, Rule rule)
    {
        // All native buffers are valid only during this synchronous RPC.
        // The policy emits at most one blob, one SID and one IPv6 address
        // per rule. Pin those managed arrays for the entire call.
        fixed (char* label = Name)
        fixed (byte* identity = rule.Terms.FirstOrDefault(t => t.Type == BlobType).Bytes)
        fixed (byte* sid = rule.Terms.FirstOrDefault(t => t.Type == SidType).Bytes)
        fixed (byte* ip = rule.Terms.FirstOrDefault(t => t.Type == Array16).Bytes)
        {
            var weight = rule.Weight;
            var blob = new Blob { Data = identity };
            Condition* conditions = stackalloc Condition[rule.Terms.Length];
            for (var i = 0; i < rule.Terms.Length; i++)
            {
                var term = rule.Terms[i];
                if (term.Type == BlobType) blob.Size = (uint)term.Bytes!.Length;
                nuint data = term.Type switch
                {
                    BlobType => (nuint)(&blob),
                    SidType => (nuint)sid,
                    Array16 => (nuint)ip,
                    _ => term.Number
                };
                conditions[i] = new Condition
                {
                    Field = term.Field, Match = 0, // FWP_MATCH_EQUAL
                    Value = new Value { Type = term.Type, Data = data }
                };
            }
            var filter = new Filter
            {
                Key = rule.Key, Layer = rule.Layer, Sublayer = SublayerKey,
                Display = new Display { Name = (nint)label },
                Flags = rule.IsPersistent ? Persistent : 0,
                Weight = new Value { Type = Uint64Type, Data = (nuint)(&weight) },
                Conditions = conditions, Count = (uint)rule.Terms.Length,
                Action = rule.Allow ? Permit : Deny
            };
            Require(FwpmFilterAdd0(engine, in filter, 0, out _));
        }
    }

    private static bool Exists(Engine engine, Rule expected)
    {
        var status = FwpmFilterGetByKey0(engine, expected.Key, out var p);
        if (status == NoFilter) return false;
        Require(status);
        try
        {
            var filter = (Filter*)p;
            if (!HasName(filter->Display) || filter->Sublayer != SublayerKey ||
                filter->Layer != expected.Layer || filter->Action != (expected.Allow ? Permit : Deny) ||
                (filter->Flags & (Disabled | Persistent)) != (expected.IsPersistent ? Persistent : 0) ||
                filter->Weight.Type != Uint64Type || filter->Weight.Data == 0 ||
                *(ulong*)filter->Weight.Data != expected.Weight ||
                filter->Count != expected.Terms.Length || !ConditionsMatch(filter, expected))
                throw new InvalidOperationException("Unexpected WFP rule found.");
            return true;
        }
        finally { FwpmFreeMemory0(ref p); }
    }

    private static bool ConditionsMatch(Filter* filter, Rule expected)
    {
        // BFE can reorder conditions. Each planned field is unique.
        foreach (var term in expected.Terms)
        {
            var match = false;
            for (int i = 0; i < filter->Count; ++i)
            {
                var condition = filter->Conditions[i];
                if (condition.Field != term.Field || condition.Match != 0 || condition.Value.Type != term.Type)
                    continue;
                var data = condition.Value.Data;
                match = term.Type switch
                {
                    Uint8Type => (byte)data == term.Number,
                    Uint16Type => (ushort)data == term.Number,
                    Uint32Type => (uint)data == term.Number,
                    BlobType => data != 0 && ((Blob*)data)->Size == term.Bytes!.Length &&
                        new ReadOnlySpan<byte>(((Blob*)data)->Data, term.Bytes.Length).SequenceEqual(term.Bytes),
                    SidType => data != 0 && ((byte*)data)[1] * 4 + 8 == term.Bytes!.Length &&
                        new ReadOnlySpan<byte>((void*)data, term.Bytes.Length).SequenceEqual(term.Bytes),
                    Array16 => data != 0 && new ReadOnlySpan<byte>((void*)data, 16).SequenceEqual(term.Bytes),
                    _ => false
                };
                break;
            }
            if (!match) return false;
        }
        return true;
    }
}
