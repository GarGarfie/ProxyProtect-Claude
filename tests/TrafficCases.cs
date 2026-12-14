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
        var scope = new Scope(path, 123);
        Check(scope.Classify(path.Replace("1.2.3.4", "1.0.1.2"), 18) == Role.Helper, "old MSIX path");
        Check(scope.Classify(path.Replace("Claude.exe", @"resources\helper.exe"), 18) == Role.Helper, "helper path");
        Check(scope.Classify(@"C:\test\Claude.exe", 18) == Role.Other, "name-only match");
        Check(scope.Classify(GuardProtocol.Worker, 123) == Role.Worker &&
            scope.Classify(GuardProtocol.Worker, 125) == Role.OldWorker, "worker identity");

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
    }
}

