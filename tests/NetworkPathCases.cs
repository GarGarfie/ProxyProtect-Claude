using RouteProtect.Core;
using RouteProtect.Service;

namespace RouteProtect.Tests;

internal static class NetworkPathCases
{
    internal static async Task Run()
    {
        static void Expect(bool value, string message)
        {
            if (!value) throw new InvalidOperationException("Network path evidence: " + message);
        }

        Expect(CheckCatalog.Select("31").SequenceEqual(["31"]) && CheckCatalog.Select("local").Contains("31") &&
            CheckCatalog.Select("tunnel").Contains("31") && CheckCatalog.Select("deep").Contains("31") &&
            !CheckCatalog.Remote("31") && CheckCatalog.Notice("31") == "", "local diagnostic selection");

        string[] paths = ["current"];
        var now = DateTimeOffset.UtcNow;
        var start = now.AddSeconds(-2);
        var listening = new PathBlock(start, 20, true, paths);
        var drop = new WfpDropEvent(start.ToUnixTimeMilliseconds() + 1, "Claude Desktop", "TCP",
            "公网 IPv4", 443, "禁止直连外网", RouteInspection.Scope(paths));
        foreach (var bad in new[]
        {
            drop with { TimestampMs = start.ToUnixTimeMilliseconds() },
            drop with { TimestampMs = now.ToUnixTimeMilliseconds() + 1 },
            drop with { Subject = "Claude Code" }, drop with { Subject = "专用代理" },
            drop with { Subject = "Claude MSIX" }, drop with { DesktopScope = null },
            drop with { DesktopScope = RouteInspection.Scope(["another-version"]) },
            drop with { RemoteKind = "本机回环" }, drop with { RemoteKind = "局域网" },
            drop with { Reason = "禁止非授权入站" }, drop with { Reason = "开机阶段直连拦截" }
        })
            Expect(listening.Observe(21, [bad], true, now).DeniedAt == null, "unrelated drop counted");

        Expect(listening.Observe(20, [drop], true, now).DeniedAt == null &&
            listening.Observe(19, [drop], true, now).DeniedAt == null &&
            listening.Observe(21, [drop], false, now).DeniedAt == null &&
            (listening with { Recovered = true }).Observe(21, [drop], true, now).DeniedAt == null,
            "drop without a continuous block and event stream");
        var seen = listening.Observe(21, [drop], true, now);
        var renewed = listening with { EventGeneration = 8 };
        Expect(renewed.Observe(22, [drop], true, now, 9) is { Subscribed: false, DeniedAt: null } &&
            renewed.Observe(22, [drop], true, now, 8).DeniedAt == drop.TimestampMs,
            "subscription replacement marked as uninterrupted");
        Expect(seen.DeniedAt == drop.TimestampMs &&
            listening.Observe(21, [drop with { RemoteKind = "公网 IPv6", Protocol = "UDP" }], true, now).DeniedAt != null &&
            seen.Observe(50, [], true, now).DeniedAt != null &&
            seen.Observe(50, [], false, now).DeniedAt == null, "drop selection or invalidation");

        Dashboard active = new(GuardState.Protected, "", "", "", "", "", DateTime.Now, true, true, true, true);
        var blocked = active with { State = GuardState.Blocked, TunnelOk = false };
        var idle = new TrafficSample(true, false, "", "") { Observed = true };
        var ingress = active with { DesktopIngressPort = 45555, ChannelId = "lease-private",
            DesktopIngressActivity = new("lease-private", 45555, 1000, 4, 1, 6, 5) };
        string note = NetworkPathCheck.IngressNote(ingress, 1001);
        Expect(note.Contains("DoH") && note.Contains("成功 4") && note.Contains("转发 6") &&
            !note.Contains("lease-private") && !note.Contains("45555"), "private aggregate evidence");
        Expect(NetworkPathCheck.IngressNote(ingress, 5000) == "" &&
            NetworkPathCheck.IngressNote(ingress with { ChannelId = "different" }, 1002) == "" &&
            NetworkPathCheck.IngressNote(ingress with { DesktopIngressPort = 35555 }, 1002) == "" &&
            NetworkPathCheck.IngressNote(ingress with { State = GuardState.Blocked }, 1002) == "", "stale relay evidence");
        Finding Inspect(Dashboard state, TrafficSample sample, PathBlock? block = null,
            DesktopProxyEvidence proxy = DesktopProxyEvidence.NoVisibleConfig) =>
            NetworkPathCheck.Evaluate(state, proxy, sample, block, paths, now);
        foreach (var proxy in Enum.GetValues<DesktopProxyEvidence>())
            Expect(Inspect(active, idle, null, proxy).Level != "通过", "idle Desktop or CLI traffic passed");
        var deniedLog = active with { EventSubscriptionError = 5, EventsSubscribed = false };
        Expect(Inspect(deniedLog, idle).Detail.Contains("0x00000005") &&
            !Inspect(deniedLog with { EventsSubscribed = true }, idle).Detail.Contains("0x00000005"),
            "missing or stale subscription error");
        Expect(Inspect(ingress, idle).Level == "提醒" && Inspect(ingress, idle).Detail.Contains("仪表盘启动") &&
            Inspect(ingress, idle, proxy: DesktopProxyEvidence.Policy).Level == "提醒" &&
            Inspect(ingress, idle, proxy: DesktopProxyEvidence.HostMapping).Level == "信息" &&
            Inspect(active, idle).Level == "信息", "normal start versus dedicated endpoint mismatch");
        var configured = Inspect(active, idle with { DesktopTunnelTcp = 2 }, null, DesktopProxyEvidence.Flags);
        Expect(configured.Level == "信息" && configured.Detail.Contains("发现应用级代理启动参数") &&
            configured.Detail.Contains("专用端口 2") && configured.Detail.Contains("尚无通道故障"), "app proxy not reported");
        Expect(Inspect(blocked, idle, listening).Detail.Contains("待验证") &&
            Inspect(blocked, idle, seen).Detail.Contains("WFP 已拒绝") &&
            Inspect(blocked, idle, seen with { Subscribed = false }).Detail.Contains("日志不可用") &&
            Inspect(blocked, idle with { DesktopExternalTcp = 1 }, seen).Level == "异常" &&
            Inspect(blocked, idle with { DesktopOtherLoopbackTcp = 1 }, seen).Level == "提醒" &&
            Inspect(active, idle with { Available = false }).Level == "未知", "isolation evidence levels");
        foreach (var invalid in new[]
        {
            blocked with { State = GuardState.Manual }, blocked with { State = GuardState.Switching },
            blocked with { ProcessOk = false }, blocked with { RulesOk = false }, active
        })
            Expect(!Inspect(invalid, idle, seen).Detail.Contains("WFP 已拒绝"), "stale denial used");
        Expect(!Inspect(blocked, idle, seen with { DesktopPaths = ["different"] }).Detail.Contains("WFP 已拒绝") &&
            !Inspect(active, idle, seen with { Recovered = true, Started = now.AddMinutes(-6) }).Detail.Contains("WFP 已拒绝"),
            "wrong installation or expired block");
        await LeaseTransitions();
        await HeartbeatDelivery();
        Console.WriteLine("PASS #31 local path evidence, interruption, drop attribution, recovery and invalidation");
    }

    private sealed class HeartbeatGuard : IGuardChannel
    {
        internal readonly SimulatedGuard Guard = new() { SimulatedEventsSubscribed = true };
        internal bool Inline;
        private long sent = -1;
        public bool Connected => Guard.Connected;
        public void Dispose() => Guard.Dispose();
        public async Task<Reply> Send(Request request, CancellationToken token)
        {
            var reply = await Guard.Send(request, token);
            if (Inline && (request.Op == "Enable" || request.Op == "Renew" && sent != Guard.SimulatedDrops))
            {
                sent = Guard.SimulatedDrops;
                return reply with { RecentDrops = Guard.SimulatedEvents };
            }
            return reply;
        }
    }

    private static async Task HeartbeatDelivery()
    {
        static void Check(bool ok, string reason)
        {
            if (!ok) throw new InvalidOperationException("Heartbeat events: " + reason);
        }
        var cursor = new GuardService.LeaseEvents();
        var initial = new Reply(true, "Enabled", EventsSubscribed: true, EventGeneration: 1);
        var live = initial with { Code = "Live" };
        Check(cursor.Attach(initial, null).RecentDrops is { Length: 0 } &&
              cursor.Attach(live, null).RecentDrops == null &&
              cursor.Attach(live with { EventGeneration = 2 }, null).RecentDrops is { Length: 0 } &&
              cursor.Attach(initial, null).RecentDrops is { Length: 0 } &&
              cursor.Attach(live with { Ok = false }, null).RecentDrops == null,
              "first snapshot, unchanged counts, generation change or failed heartbeat");

        var guard = new HeartbeatGuard { Inline = true };
        var runtime = new SimulatedEnvironment { Running = true };
        using var session = new Session(guard, runtime);
        async Task Tick(GuardState expected)
        {
            var state = await session.Step(new(), false, true, true, _ => { }, default);
            Check(state.State == expected, $"expected {expected}, got {state.State}");
        }
        await Tick(GuardState.Switching);
        await Tick(GuardState.Protected);
        Check(session.LaunchLeaseFresh && Session.IsLaunchLeaseFresh(1000, 4999) &&
            !Session.IsLaunchLeaseFresh(1000, 5000) && !Session.IsLaunchLeaseFresh(1000, 999),
            "launch must expire four seconds from send, independently of the scheduling clock");
        Check(!session.ShouldQueryEvents(false, true) && session.ShouldQueryEvents(true, false),
            "active first snapshot still polled or explicit query suppressed");
        var sample = new WfpDropEvent(1, "Claude Desktop", "TCP", "公网 IPv4", 443, "禁止直连外网",
            RouteInspection.Scope([guard.Guard.ClaudePath]));
        guard.Guard.SimulatedDrops = 1;
        guard.Guard.SimulatedEvents = [sample];
        await Tick(GuardState.Protected);
        await Tick(GuardState.Protected);
        Check(!session.ShouldQueryEvents(false, true) && session.EventsSnapshot().Recent.Single() == sample,
            "new snapshot not consumed or unchanged reply erased it");
        runtime.Worker!.Dispose();
        await Tick(GuardState.Blocked);
        Check(!session.LaunchLeaseFresh && session.ShouldQueryEvents(false, true), "blocked launch or polling");
        var block = session.View().LastPathBlock ?? throw new InvalidOperationException("No block recorded");
        await Task.Delay(20);
        guard.Guard.SimulatedDrops++;
        guard.Guard.SimulatedEvents = [sample with { TimestampMs = block.Started.ToUnixTimeMilliseconds() + 1 }];
        await Tick(GuardState.Protected);
        Check(session.View().LastPathBlock is { Recovered: true, DeniedAt: not null },
            "final pre-Enable drop was lost");
        guard.Inline = false;
        runtime.Worker!.Dispose();
        await Tick(GuardState.Blocked);
        await Tick(GuardState.Protected);
        Check(session.ShouldQueryEvents(false, true), "legacy service lost periodic polling after reconnect");
        await session.QueryEventsAsync(default);
        Check(!session.ShouldQueryEvents(false, false), "fresh legacy events caused a redundant query");
        guard.Guard.SimulatedDrops++;
        await Tick(GuardState.Protected);
        Check(session.ShouldQueryEvents(false, false), "legacy drop counter change was ignored");

        var language = L10n.Current;
        try
        {
            foreach (var locale in new[] { AppLanguage.Zh, AppLanguage.En, AppLanguage.Ru })
            {
                L10n.SetLanguage(locale);
                string timing = Session.RenewalTiming(1000, 1731, 6672, 6703);
                Check(timing.Contains("5672") && timing.Contains("731") && timing.Contains("4941") &&
                    timing.Contains(" 31 "), "request gap, prior reply, age or current wait misreported");
            }
        }
        finally { L10n.SetLanguage(language); }
    }

    private static async Task LeaseTransitions()
    {
        var guard = new SimulatedGuard { SimulatedDrops = 5, SimulatedEventsSubscribed = true };
        var runtime = new SimulatedEnvironment { Running = true };
        using var session = new Session(guard, runtime, _ => throw new InvalidOperationException("Unexpected policy write."), () => { });
        async Task Tick(GuardState expected, bool manual = false)
        {
            var result = await session.Step(new(), manual, true, true, _ => { }, default);
            if (result.State != expected) throw new InvalidOperationException($"Path: {result.State}, expected {expected}");
        }
        await Tick(GuardState.Switching);
        await Tick(GuardState.Protected);
        runtime.Worker!.Dispose();
        await Tick(GuardState.Blocked);
        if (session.View().LastPathBlock is not { Baseline: 5, Subscribed: true } failure || guard.Enabled)
            throw new InvalidOperationException("Lost worker did not record a confirmed block");
        guard.SimulatedDrops++;
        await Task.Delay(20);
        guard.SimulatedEvents =
        [
            new(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), "Claude Desktop", "TCP", "公网 IPv4", 443, "禁止直连外网",
                RouteInspection.Scope([guard.ClaudePath]))
        ];
        await session.QueryEventsAsync(default);
        if (session.View().LastPathBlock?.DeniedAt is not { } time || time <= failure.Started.ToUnixTimeMilliseconds())
            throw new InvalidOperationException("Fresh denial missing");
        await Tick(GuardState.Protected);
        if (session.View().LastPathBlock is not { Recovered: true, DeniedAt: not null })
            throw new InvalidOperationException("Recovery lost previous block evidence");
        await Tick(GuardState.Manual, true);
        if (session.View().LastPathBlock != null) throw new InvalidOperationException("Manual block retained previous denial");
        await Tick(GuardState.Switching);
        await Tick(GuardState.Protected);
        runtime.SampleAvailable = false;
        await Tick(GuardState.Blocked);
        if (session.View().LastPathBlock != null) throw new InvalidOperationException("Missing sample counted as failure");
        runtime.SampleAvailable = true;
        await Tick(GuardState.Protected);
        runtime.Direct = true;
        await Tick(GuardState.Blocked);
        if (session.View().LastPathBlock is not { UpstreamUnverified: true } upstream || guard.Enabled)
            throw new InvalidOperationException("Unverified upstream not distinguished");
        await Tick(GuardState.Blocked);
        if (session.View().LastPathBlock?.Started != upstream.Started)
            throw new InvalidOperationException("Repeat block erased the original failure");
        runtime.Direct = false;
        await Tick(GuardState.Switching);
        await Tick(GuardState.Protected);
        if (session.View().LastPathBlock is not { UpstreamUnverified: true, Recovered: true })
            throw new InvalidOperationException("Same-route recovery lost evidence");
        runtime.Node = "B";
        await Tick(GuardState.Switching);
        if (session.View().LastPathBlock != null) throw new InvalidOperationException("Changed route retained old evidence");
    }
}
