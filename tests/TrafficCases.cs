using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using RouteProtect.Core;
using static RouteProtect.Core.TrafficMonitor;

namespace RouteProtect.Tests;

internal static class TrafficCases
{
    static void Check(bool ok, string name)
    {
        if (!ok) throw new InvalidOperationException("Traffic: " + name);
    }

    public static async Task Run()
    {
        var loop = IPAddress.Loopback;
        var node = IPAddress.Parse("192.0.2.13");
        var v6 = IPAddress.Parse("2001:db8::12");
        var app = new Connection(Role.Claude, 5, loop, 32120, loop, 34122);
        var inbound = new Connection(Role.Worker, 5, loop, 34122, loop, 32120);
        var outbound = new Connection(Role.Worker, 5, IPAddress.Parse("10.0.0.2"), 45123, node, 443);
        TrafficSample Active(params Connection[] rows) => Evaluate(rows, 123, 34122, node, 443);
        Check(!Active().Observed && !Active(outbound).Observed, "worker mistaken for Claude");
        Check(Active(app, inbound, outbound) is { Unsafe: false, Observed: true }, "valid channel");
        Check(Active(app with { RemotePort = 12345 }).Unsafe, "wrong localhost port");
        Check(Active(app with { Remote = node }).Unsafe, "direct connection");
        Check(Active(app with { Remote = node }).Summary.Contains("192.0.2.13:34122"), "IPv4 endpoint missing");
        Check(Active(outbound with { Remote = v6 }).Summary.Contains("[2001:db8::12]:443"), "IPv6 endpoint missing");
        Check(Active(app with { Owner = Role.Helper }).Unsafe, "helper received permission");
        Check(Active(outbound with { Owner = Role.OldWorker }).Unsafe, "stale worker reused");
        Check(Active(outbound with { RemotePort = 444 }).Unsafe, "wrong upstream port");
        Check(Active(outbound with { Remote = v6 }) is { Unsafe: true, IPv6Unsafe: true }, "wrong v6 peer");
        Check(Evaluate([outbound with { Remote = v6 }], 23, 34122, v6, 443) is
            { Unsafe: false, IPv6Observed: true }, "expected v6 upstream");
        Check(Evaluate([app, inbound], 0, 34122, null, 0).Unsafe, "old stream not drained");
        Check(Evaluate([outbound], 123, 34122, null, 0).Unsafe, "prior worker retained its lease");
        Check(!Active(app with { State = 11, Remote = node }).Unsafe, "TIME_WAIT treated as live");
        Check(Active(app with { State = 3, Remote = node }).Summary.Contains("已建立 0"), "SYN classified as established");
        var empty = Active();
        Check(!empty.IPv6Observed && !empty.Unsafe && empty.Available, "empty snapshot");

        var code = new Connection(Role.ClaudeCode, 5, loop, 32125, loop, 34122);
        var codeOk = Active(code, inbound, outbound);
        Check(codeOk is { Unsafe: false, Observed: true } && codeOk.Summary.Contains("Claude Code 至专用端口 1 条"),
            "valid Claude Code loopback channel");
        var codeWrongPort = Active(code with { RemotePort = 12345 });
        Check(codeWrongPort.Unsafe && codeWrongPort.Summary.Contains("Claude Code"), "Claude Code wrong loopback port");
        var codeExternal = Active(code with { Remote = node });
        Check(codeExternal.Unsafe && codeExternal.Summary.Contains("Claude Code"), "Claude Code external connection");
        Check(Evaluate([code], 0, 34122, null, 0).Unsafe, "Claude Code stale stream while closing");
        Check(Active(code with { Owner = Role.Helper }).Unsafe, "invalid claude.exe classified as Helper must be unsafe");

        var directApp = new Connection(Role.Claude, 5, IPAddress.Parse("10.0.0.2"), 45100, node, 443);
        var helperSyn = new Connection(Role.Helper, 3, loop, 32126, loop, 34122);
        var timeWait = app with { State = 11 };
        var liveSnap = EvaluateSnapshot([app, code, inbound, outbound, directApp, helperSyn, timeWait], 123, 34122, node, 443);
        Check(liveSnap.Available && liveSnap.WorkerPid == 123 && liveSnap.LocalPort == 34122 &&
            liveSnap.UpstreamEndpoint == "192.0.2.13:443" && liveSnap.Rows.Count == 6, "live status snapshot metadata");
        Check(liveSnap.Rows[0] is { Subject: "Claude Desktop", Verdict: "通道外", Unsafe: true, TcpState: "ESTABLISHED", Family: "IPv4" } &&
            liveSnap.Rows[1] is { Subject: "辅助程序", Verdict: "通道外", Unsafe: true, TcpState: "SYN_SENT" },
            "unsafe rows must be sorted first with ESTABLISHED before SYN_SENT");
        Check(liveSnap.Rows.Any(r => r is { Subject: "Claude Desktop", Verdict: "受控回环", Unsafe: false }) &&
            liveSnap.Rows.Any(r => r is { Subject: "Claude Code", Verdict: "受控回环", Unsafe: false }) &&
            liveSnap.Rows.Any(r => r is { Subject: "专用代理", Verdict: "回环监听", Unsafe: false }) &&
            liveSnap.Rows.Any(r => r is { Subject: "专用代理", Verdict: "上游节点", Unsafe: false }),
            "authorized snapshot row verdicts");
        var closingSnap = EvaluateSnapshot([app], 0, 34122, null, 0);
        Check(closingSnap.UpstreamEndpoint == "" && closingSnap.Rows.Count == 1 &&
            closingSnap.Rows[0] is { Verdict: "残留连接", Unsafe: true }, "closing snapshot verdict");
        var missingSnap = Snapshot("", 0, 0, null, 0);
        Check(!missingSnap.Available && missingSnap.Rows.Count == 0, "missing claude path snapshot");

        // Loopback local proxy mode (Tier 2)
        var workerToLocal = new Connection(Role.Worker, 5, loop, 45200, loop, 7890);
        var loopEval = Evaluate([app, inbound, workerToLocal], 123, 34122, loop, 7890, "loopback");
        Check(loopEval is { Unsafe: false, Observed: true } && loopEval.Summary.Contains("专用代理至上级代理 1 条"),
            "valid loopback channel");
        var loopSnap = EvaluateSnapshot([app, inbound, workerToLocal, outbound], 123, 34122, loop, 7890, "loopback");
        Check(loopSnap.UpstreamEndpoint == "127.0.0.1:7890 (本地代理)" &&
            loopSnap.Rows.Any(r => r is { Subject: "专用代理", Verdict: "上级代理", Unsafe: false }) &&
            loopSnap.Rows.Any(r => r is { Subject: "专用代理", Verdict: "通道外", Unsafe: true }),
            "loopback snapshot must allow upstream proxy and block external worker");
        Check(Evaluate([workerToLocal with { RemotePort = 7891 }], 123, 34122, loop, 7890, "loopback").Unsafe,
            "loopback wrong upstream port must be unsafe");
        Check(Evaluate([workerToLocal], 123, 7890, loop, 7890, "loopback").Unsafe,
            "loopback same local and upstream port must be inactive/unsafe");

        // Virtual VPN interface mode (Tier 3)
        IPAddress vpnV4 = IPAddress.Parse("10.8.0.2"), vpnV6 = IPAddress.Parse("fd00::2");
        var workerViaVpnV4 = new Connection(Role.Worker, 5, vpnV4, 45300, node, 443);
        var workerViaVpnV6 = new Connection(Role.Worker, 5, vpnV6, 45301, v6, 443);
        var workerViaPhys = new Connection(Role.Worker, 5, IPAddress.Parse("192.168.1.50"), 45302, node, 443);
        var ifaceEval = Evaluate([app, inbound, workerViaVpnV4, workerViaVpnV6], 123, 34122, null, 0,
            "interface", [vpnV4, vpnV6], "WireGuard");
        Check(ifaceEval is { Unsafe: false, Observed: true, IPv6Observed: true, IPv6Unsafe: false } &&
            ifaceEval.Summary.Contains("专用代理经 VPN 网卡 2 条"),
            "valid interface channel");
        var ifaceSnap = EvaluateSnapshot([app, inbound, workerViaVpnV4, workerViaPhys], 123, 34122, null, 0,
            "interface", [vpnV4, vpnV6], "WireGuard");
        Check(ifaceSnap.UpstreamEndpoint == "VPN 网卡 · WireGuard" &&
            ifaceSnap.Rows.Any(r => r is { Subject: "专用代理", Verdict: "VPN 网卡", Unsafe: false }) &&
            ifaceSnap.Rows.Any(r => r is { Subject: "专用代理", Verdict: "通道外", Unsafe: true }),
            "interface snapshot must allow VPN local IP and block physical NIC");
        Check(Evaluate([workerToLocal], 123, 34122, null, 0, "interface", [vpnV4], "WireGuard").Unsafe,
            "interface mode must reject worker loopback outbound");
        Check(Evaluate([workerViaVpnV4], 123, 34122, null, 0, "interface", [], "WireGuard").Unsafe,
            "interface mode without local IPs must be inactive/unsafe");

        var decoded = new List<Connection>();
        var bytes = new byte[60];
        bytes[0] = 1;
        bytes[52] = 5;
        bytes[56] = 127;
        IPAddress.IPv6Loopback.GetAddressBytes().CopyTo(bytes, 4);
        v6.GetAddressBytes().CopyTo(bytes, 28);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(24), 30000);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(48), 443);
        Decode(bytes, true, p => p == 127 ? Role.Worker : Role.Other, decoded);
        Check(decoded.Count == 1 && decoded[0].Remote.Equals(v6) && decoded[0].LocalPort == 30000 &&
            decoded[0].RemotePort == 443, "MIB_TCP6ROW_OWNER_PID layout");
        try { Decode(bytes.AsSpan(0, 59), true, _ => Role.Worker, decoded); throw new Exception("truncated table"); }
        catch (InvalidDataException) { }

        const string path = @"C:\Program Files\WindowsApps\Claude_1.2.3.4_x64__pzs8sxrjxfjjc\app\Claude.exe";
        const string validCode = @"C:\Users\tester\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe";
        const string invalidCode = @"C:\Users\tester\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode\claude.exe";
        var scope = new Scope(path, 123, [validCode], [invalidCode]);
        Check(scope.Classify(path.Replace("1.2.3.4", "1.0.1.2"), 18) == Role.Helper, "old MSIX path");
        Check(scope.Classify(path.Replace("Claude.exe", @"resources\helper.exe"), 18) == Role.Helper, "helper path");
        Check(scope.Classify(@"C:\test\Claude.exe", 18) == Role.Other, "name-only match");
        Check(scope.Classify(validCode, 19) == Role.ClaudeCode, "valid Claude Code role");
        Check(scope.Classify(invalidCode, 20) == Role.Helper, "invalid Claude Code classified as Helper");
        Check(scope.Classify(GuardProtocol.Worker, 123) == Role.Worker &&
            scope.Classify(GuardProtocol.Worker, 125) == Role.OldWorker, "worker identity");

        var zeroScope = new Scope(path, 0, [validCode], [invalidCode]);
        Check(IdentifyOwner(zeroScope, pid: 0, workerPid: 0, active: false, image: null) == Role.Other,
            "PID 0 with workerPid 0 must never be classified as OldWorker");
        Check(IdentifyOwner(new Scope(path, 4), pid: 4, workerPid: 4, active: false, image: null) == Role.Other,
            "PID 4 with workerPid 4 must never be classified as OldWorker");
        Check(IdentifyOwner(new Scope(path, 1234), pid: 1234, workerPid: 1234, active: false, image: null, accessDenied: false) == Role.OldWorker,
            "exited/inaccessible non-denied worker PID must still fail closed as OldWorker");
        Check(IdentifyOwner(new Scope(path, 1234), pid: 1234, workerPid: 1234, active: false, image: null, accessDenied: true) == Role.Other,
            "closing check on previousPid reused by elevated/SYSTEM/PPL process (ERROR_ACCESS_DENIED) must not deadlock");
        Check(IdentifyOwner(new Scope(path, 1234), pid: 1234, workerPid: 1234, active: true, image: null, accessDenied: true) == Role.OldWorker,
            "active worker PID returning ERROR_ACCESS_DENIED must still fail closed as OldWorker");
        Check(IdentifyOwner(new Scope(path, 1234), pid: 1234, workerPid: 1234, active: true, image: @"C:\other.exe") == Role.OldWorker,
            "active reused worker PID must still fail closed as OldWorker");
        Check(IdentifyOwner(new Scope(path, 1234), pid: 1234, workerPid: 1234, active: true, image: GuardProtocol.Worker) == Role.Worker,
            "matching live worker PID must be classified as Worker");

        string Event(int id, params (string Name, string Value)[] data) =>
            $"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>{id}</EventID><TimeCreated SystemTime="2025-01-01T00:00:00Z"/></System><EventData>""" +
            string.Concat(data.Select(d => $"<Data Name=\"{d.Name}\">{d.Value}</Data>")) + "</EventData></Event>";
        var audit = new TrafficAudit(path, 123);
        Finding Result(string id) => audit.Results(true, empty).Single(item => item.Id == id);
        void Feed(string xml) => audit.Consume(xml, (pid, _) => pid == 123 ? path : null);
        Check(Result("07").Level == "未知" && Result("05").Level == "未知", "missing logs reported as pass");
        void Security(int id, string protocol, string direction = "%%14593") => Feed(Event(id, ("Direction", direction),
            ("Application", path), ("ProcessId", "123"), ("Protocol", protocol), ("DestAddress", node.ToString())));
        Security(5152, "17", "%%14592");
        Check(Result("07").Level == "未知", "ignored inbound");
        Security(5157, "17");
        Security(5156, "17");
        Security(5152, "6");
        Check(Result("07").Detail.Contains("拦截 1，许可 1") && Result("07").Detail.Contains("实际发送未知"),
            "WFP permit treated as transmission");
        Check(Result("02").Detail.Contains("拦截 1"), "TCP blocked attempt");
        Feed(Event(42, ("PID", "123"), ("daddr", node.ToString()), ("dport", "443")));
        Feed(Event(58, ("PID", "777"), ("daddr", v6.ToString()), ("dport", "443")));
        Check(Result("07").Level == "异常" && Result("07").Detail.Contains("外发 1"), "UDP send attribution");
        audit.Consume(Event(3010, ("QueryName", "claude.ai"), ("ClientPID", "456")), (_, _) => @"C:\test\browser.exe");
        Check(!Result("05").Detail.Contains("发起进程未知"), "ignored unrelated browser");
        Feed(Event(3010, ("QueryName", "otherclaude.ai"), ("ClientPID", "123")));
        Feed(Event(3010, ("QueryName", "claude.ai.")));
        Check(Result("05").Level == "未知" && Result("05").Detail.Contains("发起进程未知"), "DNS attribution");
        Feed(Event(3010, ("QueryName", "api.anthropic.com."), ("ClientPID", "123")));
        Check(Result("05").Level == "提醒" && Result("05").Detail.Contains("发出 1"), "DNS resolver evidence");
        var details = string.Join(' ', audit.Results(true, empty).Select(f => f.Detail));
        Check(!details.Contains(path) && !details.Contains("api.anthropic.com") && !details.Contains(node.ToString()),
            "report privacy");

        var codeAudit = new TrafficAudit(path, 123, [validCode], [invalidCode]);
        codeAudit.Consume(Event(5152, ("Direction", "%%14593"), ("Application", validCode),
            ("ProcessID", "321"), ("Protocol", "6"), ("DestAddress", node.ToString())), (_, _) => validCode);
        Check(codeAudit.Results(true, empty).Single(item => item.Id == "02").Detail.Contains("拦截 1"),
            "Claude Code external TCP audit not tracked");

        var udpAudit = new TrafficAudit(path, 123, [validCode], [invalidCode], allowWorkerUdp: true);
        udpAudit.Consume(Event(5156, ("Direction", "%%14593"), ("Application", GuardProtocol.Worker),
            ("ProcessID", "123"), ("Protocol", "17"), ("DestAddress", node.ToString())), (_, _) => GuardProtocol.Worker);
        udpAudit.Consume(Event(42, ("PID", "123"), ("daddr", node.ToString()), ("dport", "443")),
            (pid, _) => pid == 123 ? GuardProtocol.Worker : null);
        Check(udpAudit.Results(false, empty, "direct").Single(item => item.Id == "07").Level == "未知",
            "expected worker UDP for Hysteria2/TUIC must not trigger anomaly");
        Check(udpAudit.Results(null, empty, "interface").Single(item => item.Id == "05").Detail.Contains("DoH"),
            "interface check 05 must mention DoH");
        Check(udpAudit.Results(false, empty, "loopback").Single(item => item.Id == "05").Detail.Contains("上级本地代理"),
            "loopback check 05 must mention upstream local proxy");
        udpAudit.Consume(Event(5152, ("Direction", "%%14593"), ("Application", GuardProtocol.Worker),
            ("ProcessID", "123"), ("Protocol", "17"), ("DestAddress", node.ToString())), (_, _) => GuardProtocol.Worker);
        Check(udpAudit.Results(false, empty, "direct").Single(item => item.Id == "07") is { Level: "提醒" } deniedWorkerUdp &&
            deniedWorkerUdp.Detail.Contains("拦截 1"),
            "denied worker UDP must still be audited");
        udpAudit.Consume(Event(42, ("PID", "555"), ("daddr", node.ToString()), ("dport", "443")),
            (pid, _) => pid == 555 ? validCode : null);
        Check(udpAudit.Results(false, empty, "direct").Single(item => item.Id == "07") is { Level: "异常" } codeUdp &&
            codeUdp.Detail.Contains("外发 1"),
            "Claude Code UDP must still trigger anomaly when allowWorkerUdp is true");

        // Exercise the real IP Helper table and owner lookup without a single non-loopback request.
        using var listener = new TcpListener(loop, 0);
        listener.Start();
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(loop, ((IPEndPoint)listener.LocalEndpoint).Port);
        using var accepted = await listener.AcceptTcpClientAsync();
        var live = Capture(Environment.ProcessPath!, 0, 0, null, 0);
        Check(live is { Available: true, Unsafe: true, Observed: true }, "live loopback evidence");
        if (Socket.OSSupportsIPv6)
        {
            using var ipv6 = new TcpListener(IPAddress.IPv6Loopback, 0);
            ipv6.Start();
            using var c6 = new TcpClient(AddressFamily.InterNetworkV6);
            await c6.ConnectAsync(IPAddress.IPv6Loopback, ((IPEndPoint)ipv6.LocalEndpoint).Port);
            using var a6 = await ipv6.AcceptTcpClientAsync();
            Check(Capture(Environment.ProcessPath!, 0, 0, null, 0) is { IPv6Observed: true, IPv6Unsafe: true },
                "live IPv6 loopback evidence");
        }
        Check(!Capture("", 0, 0, null, 0).Available, "unknown identity accepted");
        Check(Inspect("", 0, 0, null, 0, null).All(row => row.Level == "未知"), "missing app/permissions");

        // Binary Decode + live OS check: PID 0 / PID 4 sockets must never be misclassified as OldWorker when workerPid == 0
        var v4Pid0 = new byte[4 + 24 * 2];
        BinaryPrimitives.WriteInt32LittleEndian(v4Pid0.AsSpan(0, 4), 2);
        BinaryPrimitives.WriteInt32LittleEndian(v4Pid0.AsSpan(4, 4), 6); // FIN_WAIT1, pid = 0
        BinaryPrimitives.WriteInt32LittleEndian(v4Pid0.AsSpan(28, 4), 5); // ESTABLISHED, pid = 4
        BinaryPrimitives.WriteInt32LittleEndian(v4Pid0.AsSpan(48, 4), 4);
        var pid0Rows = new List<Connection>();
        Decode(v4Pid0, false, p => IdentifyOwner(zeroScope, p, 0, false, null), pid0Rows);
        Check(pid0Rows.Count == 0, "Decode + IdentifyOwner must ignore PID 0 and PID 4 sockets");

        var liveZero = Capture(@"C:\__routeprotect_absent__\Claude.exe", 0, 0, null, 0);
        Check(liveZero.Available, "live OS Capture with workerPid=0 must remain available");
        bool hostHasLiveWorker = System.Diagnostics.Process.GetProcessesByName("sing-box").Any(p =>
        {
            try { return string.Equals(Image(p.Id), GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase); }
            finally { p.Dispose(); }
        });
        if (!hostHasLiveWorker)
            Check(!liveZero.Unsafe, "live OS Capture with workerPid=0 misclassified system/PID-0 sockets as Unsafe");
    }
}

