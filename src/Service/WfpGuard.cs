using System.Runtime.InteropServices;
using RouteProtect.Core;
using static RouteProtect.Service.WfpNative;
using static RouteProtect.Service.WfpPolicy;

namespace RouteProtect.Service;

// Persistent blocks and dynamic exceptions MUST live in different BFE
// sessions. Only the dynamic session is torn down when a lease ends.
internal sealed unsafe class WfpGuard : IDisposable
{
    private readonly object sync = new();
    private byte[] appId;
    internal static byte[][] DesktopPackageSids() =>
        [PackageSid(GuardProtocol.Family), PackageSid(GuardProtocol.StoreFamily)];

    // Both families always get denies, including before installation and during upgrades.
    private readonly byte[][] packageSids = DesktopPackageSids();
    private readonly byte[] workerId;
    private byte[][] helperIds;
    private readonly Dictionary<string, byte[]> seenCodeIds = new(StringComparer.OrdinalIgnoreCase);
    private byte[][] allowCodeIds;
    private ThirdPartyIdentity[] thirdPartyIds = [];
    private Rule[] thirdPartyRules = [];
    private readonly WfpEvents? events;
    private WfpPolicy policy;
    private Rule[] baseline;
    private Rule[] bootBaseline;
    private Engine persistent;
    private Engine? lease;
    private Rule[] exceptions = [];
    private ulong[] exceptionDenyIds = [];
    private (int LocalPort, string[] UpstreamIps, int UpstreamPort, bool AllowClaude, bool AllowClaudeCode,
        string UpstreamMode, string UpstreamProtocol, ulong InterfaceLuid)? activeLease;
    private bool installed, bootGuardEnabled, disposed;

    internal bool BootGuardActive => bootGuardEnabled;
    internal bool HasActiveLease
    {
        get { lock (sync) return !disposed && installed && lease != null && exceptions.Length > 0; }
    }

    internal IReadOnlyList<byte[]> ProtectedAppIds()
    {
        lock (sync)
        {
            if (disposed || !installed) return [];
            var ids = new List<byte[]>(2 + helperIds.Length + seenCodeIds.Count) { workerId };
            if (appId.Length > 0) ids.Add(appId);
            ids.AddRange(thirdPartyIds.Select(item => item.Id));
            ids.AddRange(helperIds);
            ids.AddRange(seenCodeIds.Values);
            return ids;
        }
    }

    internal WfpGuard(string claudeExe, string workerExe,
        IEnumerable<string>? claudeCodeDenyPaths = null, IEnumerable<string>? claudeCodeAllowPaths = null,
        WfpEvents? events = null)
    {
        CheckLayout();
        this.events = events;
        workerId = ApplicationId(workerExe);
        (appId, helperIds) = ResolveDesktopIds(claudeExe);
        allowCodeIds = ResolveCodeIds(claudeCodeAllowPaths);
        _ = ResolveCodeIds(claudeCodeDenyPaths);
        policy = new WfpPolicy(appId, packageSids, workerId, helperIds, [.. seenCodeIds.Values], allowCodeIds);
        baseline = policy.Baseline();
        bootBaseline = policy.BootBaseline();
        persistent = new Engine(false);
    }

    private (byte[] AppId, byte[][] HelperIds) ResolveDesktopIds(string claudeExe)
    {
        if (string.IsNullOrEmpty(claudeExe))
            return ([], []);
        var newAppId = ApplicationId(claudeExe);
        var helperList = new List<byte[]>();
        foreach (var helperPath in DiscoverPackageHelpers(claudeExe))
        {
            var id = ApplicationId(helperPath);
            if (id.AsSpan().SequenceEqual(newAppId) || helperList.Any(existing => existing.AsSpan().SequenceEqual(id)))
                continue;
            helperList.Add(id);
        }
        byte[][] newHelpers = [.. helperList];
        if (newAppId.AsSpan().SequenceEqual(workerId) || newHelpers.Any(id => id.AsSpan().SequenceEqual(workerId)))
            throw new InvalidOperationException("The dedicated worker must have its own program path.");
        return (newAppId, newHelpers);
    }

    internal static string[] DiscoverPackageHelpers(string claudeExe)
    {
        if (string.IsNullOrWhiteSpace(claudeExe)) return [];
        var appDir = Path.GetDirectoryName(claudeExe)!;
        var parent = Directory.GetParent(appDir);
        string appDirName = Path.GetFileName(appDir);
        bool isMsixRoot = appDirName.Equals("app", StringComparison.OrdinalIgnoreCase) &&
            parent is not null &&
            (ClaudeMsix.FamilyOfFolder(parent.Name, out _) != null ||
             File.Exists(Path.Combine(parent.FullName, "AppxManifest.xml")));
        bool isSquirrelRoot = appDirName.StartsWith("app-", StringComparison.OrdinalIgnoreCase) &&
            parent is not null &&
            (parent.Name.Equals("AnthropicClaude", StringComparison.OrdinalIgnoreCase) ||
             File.Exists(Path.Combine(parent.FullName, "Update.exe")));
        var scanRoot = isMsixRoot || isSquirrelRoot ? parent!.FullName : appDir;
        if (!Directory.Exists(scanRoot)) return [];
        var fullClaude = Path.GetFullPath(claudeExe);
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = false,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        return Directory.EnumerateFiles(scanRoot, "*.exe", options)
            .Where(path => !Path.GetFullPath(path).Equals(fullClaude, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private byte[][] ResolveCodeIds(IEnumerable<string>? paths)
    {
        if (paths is null) return [];
        var result = new List<byte[]>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in paths)
        {
            if (string.IsNullOrWhiteSpace(raw) || !seen.Add(raw)) continue;
            byte[] id;
            try { id = ApplicationId(raw); }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { continue; }
            if (id.AsSpan().SequenceEqual(workerId))
                throw new InvalidOperationException("The dedicated worker must have its own program path.");
            seenCodeIds[raw] = id;
            result.Add(id);
        }
        return [.. result];
    }

    internal void Install()
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Block();
            installed = false;
            ApplyBaselineWithReconnect();
            if (thirdPartyIds.Length > 0) ReconcileThirdParty(thirdPartyIds, bootGuardEnabled);
            installed = true;
            if (!Check()) throw new InvalidOperationException("Cannot verify WFP blocking policy.");
        }
    }

    private void ApplyBaselineWithReconnect()
    {
        try
        {
            ApplyBaseline();
        }
        catch (InvalidOperationException)
        {
            // Reopen the persistent engine handle once in case BFE restarted.
            var fresh = new Engine(false);
            persistent.Dispose();
            persistent = fresh;
            ApplyBaseline();
        }
    }

    private void ApplyBootBaselineWithReconnect()
    {
        try
        {
            ApplyBootBaseline();
        }
        catch (InvalidOperationException)
        {
            var fresh = new Engine(false);
            persistent.Dispose();
            persistent = fresh;
            ApplyBootBaseline();
        }
    }

    // Retain every observed secondary/previous executable in the checked policy, including boot
    // rules. Only the selected main image may receive a Desktop loopback permit.
    internal static byte[][] MergeDesktopDenies(byte[] selected, IEnumerable<byte[]> images)
    {
        var result = new List<byte[]>();
        foreach (var id in images)
            if (id.Length > 0 && !id.AsSpan().SequenceEqual(selected) &&
                !result.Any(x => x.AsSpan().SequenceEqual(id))) result.Add(id);
        return [.. result];
    }

    internal void CoverDesktop(string path) => ChangeDesktop(path, select: false);
    internal void AdoptDesktop(string path) => ChangeDesktop(path, select: true);

    private void ChangeDesktop(string claudeExe, bool select)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Block();
            var (candidate, helpers) = ResolveDesktopIds(claudeExe);
            byte[] newAppId = select ? candidate : appId;
            var newHelperIds = MergeDesktopDenies(newAppId, [.. helperIds, appId, candidate, .. helpers]);
            var nextPolicy = new WfpPolicy(newAppId, packageSids, workerId, newHelperIds,
                [.. seenCodeIds.Values], allowCodeIds);
            var nextBaseline = nextPolicy.Baseline();
            var nextBootBaseline = nextPolicy.BootBaseline();
            appId = newAppId;
            helperIds = newHelperIds;
            policy = nextPolicy;
            baseline = nextBaseline;
            bootBaseline = nextBootBaseline;
            if (!installed) return;
            try
            {
                ApplyBaselineWithReconnect();
                if (bootGuardEnabled) ApplyBootBaselineWithReconnect();
                if (!Check()) throw new InvalidOperationException("WFP desktop adoption policy verification failed.");
            }
            catch
            {
                Block();
                throw;
            }
        }
    }

    private void RegisterRuleId(Rule rule, ulong filterId)
    {
        if (!rule.Allow && filterId != 0)
            events?.RegisterFilter(filterId, rule.SubjectLabel, rule.ReasonLabel);
    }

    private bool TryRegisterExistingRules(Guid sublayerKey, Rule[] rules)
    {
        if (!HasSublayer(persistent, sublayerKey)) return false;
        var existingIds = new ulong[rules.Length];
        for (int i = 0; i < rules.Length; i++)
        {
            if (!Exists(persistent, rules[i], out existingIds[i]))
                return false;
        }
        for (int i = 0; i < rules.Length; i++)
            RegisterRuleId(rules[i], existingIds[i]);
        return true;
    }

    private void ApplyBaseline()
    {
        // Read-only fast path: skip opening a BFE write transaction (avoiding ALE_REAUTH churn)
        // when the sublayer and every expected persistent deny filter are already installed.
        if (TryRegisterExistingRules(SublayerKey, baseline))
            return;
        persistent.Transaction(() =>
        {
            if (!HasSublayer(persistent, SublayerKey)) AddSublayer(persistent, SublayerKey, 0xF100);
            foreach (var rule in baseline)
            {
                ulong id = Exists(persistent, rule, out var existingId) ? existingId : Add(persistent, rule);
                RegisterRuleId(rule, id);
            }
        });
    }

    private void ApplyBootBaseline()
    {
        if (TryRegisterExistingRules(BootSublayerKey, bootBaseline))
            return;
        persistent.Transaction(() =>
        {
            if (!HasSublayer(persistent, BootSublayerKey)) AddSublayer(persistent, BootSublayerKey, 0xF110);
            foreach (var rule in bootBaseline)
            {
                ulong id = Exists(persistent, rule, out var existingId) ? existingId : Add(persistent, rule);
                RegisterRuleId(rule, id);
            }
        });
    }

    internal void SetBootGuard(bool enabled)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (enabled)
            {
                try { ApplyBootBaseline(); }
                catch (InvalidOperationException)
                {
                    var fresh = new Engine(false);
                    persistent.Dispose();
                    persistent = fresh;
                    ApplyBootBaseline();
                }
                if (!HasSublayer(persistent, BootSublayerKey) || !bootBaseline.All(r => Exists(persistent, r, out _)))
                    throw new InvalidOperationException("Cannot verify WFP boot-time blocking policy.");
                if (thirdPartyIds.Length > 0) ReconcileThirdParty(thirdPartyIds, true);
                bootGuardEnabled = true;
            }
            else
            {
                try { RemoveSublayerFilters(persistent, BootSublayerKey); }
                catch (InvalidOperationException)
                {
                    var fresh = new Engine(false);
                    persistent.Dispose();
                    persistent = fresh;
                    RemoveSublayerFilters(persistent, BootSublayerKey);
                }
                if (thirdPartyIds.Length > 0) ReconcileThirdParty(thirdPartyIds, false);
                bootGuardEnabled = false;
            }
        }
    }

    internal void UpdateThirdPartyApps(IReadOnlyList<ThirdPartyApp> apps)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (!installed) throw new InvalidOperationException("WFP blocking policy not installed.");
            // No old lease may survive a change of ownership, even on a failed update.
            Block();
            var next = new List<ThirdPartyIdentity>();
            foreach (var app in apps)
            foreach (var path in app.Paths)
            {
                if (!ClaudeCode.IsSafeLocalFile(path)) throw new InvalidDataException("Unsafe optional application path.");
                var id = ApplicationId(path);
                if (id.AsSpan().SequenceEqual(workerId) || id.AsSpan().SequenceEqual(appId) ||
                    helperIds.Any(x => x.AsSpan().SequenceEqual(id)) ||
                    seenCodeIds.Values.Any(x => x.AsSpan().SequenceEqual(id)))
                    throw new InvalidDataException("Conflicting application identity.");
                if (!next.Any(x => x.Id.AsSpan().SequenceEqual(id)))
                    next.Add(new ThirdPartyIdentity(app.Name, id));
            }
            ReconcileThirdParty([.. next], bootGuardEnabled);
            if (!Check()) throw new InvalidOperationException("Cannot verify optional application protection.");
        }
    }

    private void ReconcileThirdParty(ThirdPartyIdentity[] next, bool bootGuard)
    {
        var rules = ThirdPartyBaseline(next, bootGuard);
        if (rules.Length != 0 || HasSublayer(persistent, ThirdPartySublayerKey))
        {
            var retained = rules.Select(rule => rule.Key).ToHashSet();
            var retired = new List<ulong>();
            // Add new blocks and retire deselected paths in the same BFE transaction.
            // Enumerate even at startup, since old filters can outlive the service.
            persistent.Transaction(() =>
            {
                if (HasSublayer(persistent, ThirdPartySublayerKey))
                {
                    foreach (var item in OwnedFilters(persistent, ThirdPartySublayerKey))
                    {
                        if (retained.Contains(item.Key) || (item.Flags & (Persistent | BootTime)) == 0) continue;
                        Require(FwpmFilterDeleteByKey0(persistent, item.Key));
                        retired.Add(item.Id);
                    }
                    if (rules.Length == 0) Require(FwpmSubLayerDeleteByKey0(persistent, ThirdPartySublayerKey));
                }
                else AddSublayer(persistent, ThirdPartySublayerKey, 0xF120);
                foreach (var rule in rules)
                    if (!Exists(persistent, rule, out _)) Add(persistent, rule);
            });
            foreach (var id in retired) events?.UnregisterFilter(id);
        }
        thirdPartyIds = next;
        thirdPartyRules = rules;
        if (rules.Length > 0 && !TryRegisterExistingRules(ThirdPartySublayerKey, rules))
            throw new InvalidOperationException("Optional application rules not installed.");
    }

    internal void UpdateClaudeCode(IEnumerable<string> denyPaths, IEnumerable<string> allowPaths)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            allowCodeIds = ResolveCodeIds(allowPaths);
            _ = ResolveCodeIds(denyPaths);
            policy = new WfpPolicy(appId, packageSids, workerId, helperIds, [.. seenCodeIds.Values], allowCodeIds);
            baseline = policy.Baseline();
            bootBaseline = policy.BootBaseline();
            if (!installed) return;
            try
            {
                ApplyBaseline();
                if (bootGuardEnabled) ApplyBootBaseline();
                if (lease != null && activeLease is { AllowClaude: true } current)
                    ApplyExceptions(current.LocalPort, current.UpstreamIps, current.UpstreamPort,
                        current.AllowClaude, current.AllowClaudeCode,
                        current.UpstreamMode, current.UpstreamProtocol, current.InterfaceLuid);
                if (!Check()) throw new InvalidOperationException("WFP Claude Code policy verification failed.");
            }
            catch
            {
                Block();
                throw;
            }
        }
    }

    internal void SetAccess(int localPort, string[] upstreamIps, int upstreamPort, bool allowClaude,
        bool allowClaudeCode = true, string upstreamMode = "direct", string upstreamProtocol = "tcp", ulong interfaceLuid = 0)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            try
            {
                if (!Check()) throw new InvalidOperationException("WFP blocking policy not ready.");
                ApplyExceptions(localPort, upstreamIps, upstreamPort, allowClaude, allowClaudeCode,
                    upstreamMode, upstreamProtocol, interfaceLuid);
                if (!Check()) throw new InvalidOperationException("WFP exception verification failed.");
            }
            catch
            {
                Block();
                throw;
            }
        }
    }

    private void ApplyExceptions(int localPort, string[] upstreamIps, int upstreamPort, bool allowClaude, bool allowClaudeCode,
        string upstreamMode, string upstreamProtocol, ulong interfaceLuid)
    {
        var next = policy.Exceptions(localPort, upstreamIps, upstreamPort, allowClaude, allowClaudeCode,
            upstreamMode, upstreamProtocol, interfaceLuid, thirdPartyIds);
        var engine = lease ??= new Engine(true);
        var addedDenyIds = new List<ulong>();
        // No transient bind window between staging the upstream and
        // allowing the verified Claude.exe to use the local listener.
        engine.Transaction(() =>
        {
            foreach (var old in exceptions) Require(FwpmFilterDeleteByKey0(engine, old.Key));
            foreach (var rule in next)
            {
                ulong id = Add(engine, rule);
                if (!rule.Allow && id != 0) addedDenyIds.Add(id);
            }
        });
        foreach (var oldId in exceptionDenyIds) events?.UnregisterFilter(oldId);
        int idx = 0;
        foreach (var rule in next)
            if (!rule.Allow && idx < addedDenyIds.Count)
                RegisterRuleId(rule, addedDenyIds[idx++]);
        exceptionDenyIds = [.. addedDenyIds];
        exceptions = next;
        activeLease = (localPort, [.. upstreamIps], upstreamPort, allowClaude, allowClaudeCode,
            upstreamMode, upstreamProtocol, interfaceLuid);
    }

    internal void Block()
    {
        lock (sync)
        {
            lease?.Dispose();
            lease = null;
            activeLease = null;
            foreach (var oldId in exceptionDenyIds) events?.UnregisterFilter(oldId);
            exceptionDenyIds = [];
            // Fail closed in the UI too. An RPC failure or surviving permit
            // must never result in a successful 'blocked' acknowledgement.
            foreach (var rule in exceptions)
                if (Exists(persistent, rule, out _))
                    throw new InvalidOperationException("A WFP lease did not expire.");
            exceptions = [];
        }
    }

    internal void Release()
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            Block();
            Uninstall();
            bool stillPresent;
            try
            {
                stillPresent = HasGuardSublayers(persistent);
            }
            catch (InvalidOperationException)
            {
                using var fresh = new Engine(false);
                stillPresent = HasGuardSublayers(fresh);
            }
            if (stillPresent)
                throw new InvalidOperationException("WFP blocking sublayer could not be removed.");
            installed = false;
            bootGuardEnabled = false;
            thirdPartyIds = [];
            thirdPartyRules = [];
            events?.Unsubscribe();
            events?.ClearFilters();
        }
    }

    internal bool Check()
    {
        lock (sync)
        {
            if (disposed || !installed) return false;
            try
            {
                if (HasSublayer(persistent, SublayerKey) && baseline.All(r => Exists(persistent, r, out _)) &&
                    (!bootGuardEnabled || (HasSublayer(persistent, BootSublayerKey) &&
                        bootBaseline.All(r => Exists(persistent, r, out _)))) &&
                    (thirdPartyRules.Length == 0 || (HasSublayer(persistent, ThirdPartySublayerKey) &&
                        thirdPartyRules.All(r => Exists(persistent, r, out _)))) &&
                    (exceptions.Length == 0 || lease != null && exceptions.All(r => Exists(lease, r, out _))))
                    return true;
            }
            catch (InvalidOperationException) { /* BFE unavailable or policy mismatch */ }
            // A failed self-test must never leave a usable exception open.
            lease?.Dispose();
            lease = null;
            activeLease = null;
            foreach (var oldId in exceptionDenyIds) events?.UnregisterFilter(oldId);
            exceptionDenyIds = [];
            exceptions = [];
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

    private static bool HasGuardSublayers(Engine engine) => HasSublayer(engine, SublayerKey) ||
        HasSublayer(engine, BootSublayerKey) || HasSublayer(engine, ThirdPartySublayerKey);

    internal static void Uninstall()
    {
        using var engine = new Engine(false);
        RemoveSublayerFilters(engine, SublayerKey);
        RemoveSublayerFilters(engine, BootSublayerKey);
        RemoveSublayerFilters(engine, ThirdPartySublayerKey);
    }

    private static void RemoveSublayerFilters(Engine engine, Guid sublayerKey)
    {
        engine.Transaction(() =>
        {
            if (!HasSublayer(engine, sublayerKey)) return;
            foreach (var item in OwnedFilters(engine, sublayerKey)) Require(FwpmFilterDeleteByKey0(engine, item.Key));
            Require(FwpmSubLayerDeleteByKey0(engine, sublayerKey));
        });
    }

    // Include version-specific denies from past upgrades, but never delete another provider's rules.
    private static List<(Guid Key, ulong Id, uint Flags)> OwnedFilters(Engine engine, Guid sublayerKey)
    {
        var filters = new List<(Guid Key, ulong Id, uint Flags)>();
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
                        if (item->Sublayer == sublayerKey && HasName(item->Display))
                            filters.Add((item->Key, item->Id, item->Flags));
                    }
                }
                finally { if (buffer != 0) FwpmFreeMemory0(ref buffer); }
                if (count < 256) break;
            }
        }
        finally { Require(FwpmFilterDestroyEnumHandle0(engine, cursor)); }
        return filters;
    }

    private static bool HasName(Display display) => Marshal.PtrToStringUni(display.Name) == Name;

    private static bool HasSublayer(Engine engine, Guid sublayerKey)
    {
        var status = FwpmSubLayerGetByKey0(engine, sublayerKey, out var p);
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

    private static void AddSublayer(Engine engine, Guid sublayerKey, ushort weight)
    {
        fixed (char* label = Name)
        {
            var layer = new Sublayer
            {
                Key = sublayerKey, Display = new Display { Name = (nint)label },
                Flags = Persistent, Weight = weight
            };
            Require(FwpmSubLayerAdd0(engine, in layer, 0));
        }
    }

    private static ulong Add(Engine engine, Rule rule)
    {
        // All native buffers are valid only during this synchronous RPC.
        // The policy emits at most one blob, one SID, one IPv6 address and one
        // 64-bit integer per rule. Pin those managed/stack values for the entire call.
        fixed (char* label = Name)
        fixed (byte* identity = rule.Terms.FirstOrDefault(t => t.Type == BlobType).Bytes)
        fixed (byte* sid = rule.Terms.FirstOrDefault(t => t.Type == SidType).Bytes)
        fixed (byte* ip = rule.Terms.FirstOrDefault(t => t.Type == Array16).Bytes)
        {
            var weight = rule.Weight;
            var num64 = rule.Terms.FirstOrDefault(t => t.Type == Uint64Type).Long;
            var blob = new Blob { Data = identity };
            Condition* conditions = stackalloc Condition[rule.Terms.Length];
            for (var i = 0; i < rule.Terms.Length; i++)
            {
                var term = rule.Terms[i];
                if (term.Type == BlobType) blob.Size = (uint)term.Bytes!.Length;
                nuint data = term.Type switch
                {
                    Uint64Type => (nuint)(&num64),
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
                Key = rule.Key, Layer = rule.Layer, Sublayer = rule.Sublayer,
                Display = new Display { Name = (nint)label },
                Flags = rule.IsBootTime ? BootTime : rule.IsPersistent ? Persistent : 0,
                Weight = new Value { Type = Uint64Type, Data = (nuint)(&weight) },
                Conditions = conditions, Count = (uint)rule.Terms.Length,
                Action = rule.Allow ? Permit : Deny
            };
            Require(FwpmFilterAdd0(engine, in filter, 0, out var id));
            return id;
        }
    }

    private static bool Exists(Engine engine, Rule expected, out ulong filterId)
    {
        filterId = 0;
        var status = FwpmFilterGetByKey0(engine, expected.Key, out var p);
        if (status == NoFilter) return false;
        Require(status);
        try
        {
            var filter = (Filter*)p;
            uint expectedFlags = expected.IsBootTime ? BootTime : expected.IsPersistent ? Persistent : 0;
            if (!HasName(filter->Display) || filter->Sublayer != expected.Sublayer ||
                filter->Layer != expected.Layer || filter->Action != (expected.Allow ? Permit : Deny) ||
                (filter->Flags & (Disabled | Persistent | BootTime)) != expectedFlags ||
                filter->Weight.Type != Uint64Type || filter->Weight.Data == 0 ||
                *(ulong*)filter->Weight.Data != expected.Weight ||
                filter->Count != expected.Terms.Length || !ConditionsMatch(filter, expected))
                throw new InvalidOperationException("Unexpected WFP rule found.");
            filterId = filter->Id;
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
                    Uint64Type => data != 0 && *(ulong*)data == term.Long,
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
