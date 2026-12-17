using System.Net;
using RouteProtect.Core;
using TcpRow = RouteProtect.Core.ProcessHygiene.TcpEndpointRow;

namespace RouteProtect.Tests;

public static class ThirdPartyMonitorCases
{
    private static void Check(bool pass, string name)
    {
        if (!pass) throw new InvalidOperationException("ThirdPartyMonitor: " + name);
    }

    public static void Run()
    {
        const string main = @"C:\Programs\orca\Orca.exe", helper = @"C:\Orca\build-a\Orca.exe";
        var app = new ThirdPartyApp("orca", "Orca", [main, helper], main);
        var processes = new Dictionary<int, (int ParentPid, string ExeName)>
        {
            [10] = (1, "ORCA.EXE"), [11] = (10, "Orca.exe"), [12] = (1, "Orca.exe"),
            [20] = (11, "pwsh.exe"), [21] = (20, "claude.exe"), [30] = (1, "unrelated.exe")
        };
        var paths = new Dictionary<int, string>
        {
            [10] = main.ToUpperInvariant(), [11] = helper, [12] = @"C:\Other\Orca.exe",
            [21] = @"C:\npm\bin\claude.exe"
        };
        var now = DateTime.UtcNow;
        var created = new Dictionary<int, DateTime?>
        {
            [10] = now.AddSeconds(-4), [11] = now.AddSeconds(-3),
            [20] = now.AddSeconds(-2), [21] = now.AddSeconds(-1)
        };
        // All IPs, sockets and DNS answers are synthetic. No resolution or network calls.
        var ipv4 = IPAddress.Parse("8.8.8.8");
        var ipv6 = IPAddress.Parse("2606:4700:4700::1111");
        List<TcpRow> sockets =
        [
            new(10, 5, IPAddress.Loopback, 35670), new(11, 5, IPAddress.Loopback.MapToIPv6(), 35670),
            new(10, 5, IPAddress.Parse("127.0.0.2"), 35670), new(10, 5, IPAddress.IPv6Loopback, 35670),
            new(10, 5, IPAddress.Loopback, 39999), new(11, 3, ipv4, 443),
            new(21, 5, ipv4, 443), new(12, 5, ipv4, 443), new(30, 5, ipv4, 443),
            new(10, 5, IPAddress.Parse("192.168.1.2"), 443), new(11, 5, ipv4, 8080)
        ];
        var dns = new Lazy<HashSet<IPAddress>>(() => [ipv4]);
        ThirdPartyObservation Observe(bool complete = true, int port = 35670) =>
            ThirdPartyMonitor.Evaluate(app, port, processes, now, sockets, complete,
                pid => paths[pid], pid => created[pid], dns);

        var observed = Observe();
        Check(observed is { Running: true, ProcessChecked: false, UnmatchedImage: true, ClaudeChild: true, ExternalConnections: 2,
            TunnelConnections: 2, NetworkChecked: false, PossibleAnthropic: false, DnsChecked: false },
            "only established TCP sockets of the exact application paths count");
        processes.Remove(12);
        Check(Observe() is { ProcessChecked: true, NetworkChecked: true, UnmatchedImage: false },
            "same-name copy outside the selected paths must prevent a full coverage indicator");
        Check(!dns.IsValueCreated, "no DNS cache inspection without a public HTTPS connection");
        var python = @"C:\Users\Demo\AppData\Local\hermes\tools\python-3.14.9-win32-x64\python.exe";
        var hermes = new ThirdPartyApp("hermes", "Hermes Agent", [python], python);
        var workers = new Dictionary<int, (int ParentPid, string ExeName)>
        {
            [10] = (1, "python.exe"), [11] = (1, "python.exe")
        };
        ThirdPartyObservation PythonSample(string other) =>
            ThirdPartyMonitor.Evaluate(hermes, 35670, workers, now, sockets, true,
                pid => pid == 10 ? python : other, pid => created[pid], dns);
        Check(PythonSample(@"C:\Tools\Python\python.exe") is
            { Running: true, UnmatchedImage: false, ProcessChecked: true, TunnelConnections: 1, ExternalConnections: 1 },
            "ignore unrelated Python processes when attributing Hermes sockets");
        Check(PythonSample(python.Replace("3.14.9", "3.14.10")).UnmatchedImage,
            "watch for an unprotected private Hermes upgrade");
        Check(Observe(port: 0).TunnelConnections == 0, "no tunnel without a valid dedicated port");

        sockets.Add(new(11, 5, ipv6, 443));
        Check(Observe() is { DnsChecked: true, PossibleAnthropic: false }, "port alone does not identify Anthropic");
        dns = new(() => []);
        Check(Observe() is { DnsChecked: false, PossibleAnthropic: false }, "missing DNS evidence stays unknown");
        dns = new(() => [ipv6]);
        Check(Observe() is { PossibleAnthropic: true, ExternalConnections: 3 }, "IPv6 cache correlation");
        sockets.Add(new(10, 5, ipv4.MapToIPv6(), 443));
        dns = new(() => [ipv4]);
        Check(Observe(false) is { NetworkChecked: false, PossibleAnthropic: true }, "partial table keeps positive evidence");

        created[20] = now;
        Check(!Observe().ClaudeChild, "intermediate parent PID reused after child started");
        created[20] = null;
        Check(!Observe().ClaudeChild, "unavailable process birth time");
        created[20] = now.AddSeconds(-2);
        paths[21] = @"C:\Local\Programs\Claude\Claude.exe";
        Check(!Observe().ClaudeChild, "Claude Desktop is not Claude Code");
        paths[21] = @"C:\npm\bin\claude.exe";
        processes[20] = (21, "pwsh.exe");
        Check(!Observe().ClaudeChild, "cyclic ancestry is not evidence");
        processes[20] = (11, "pwsh.exe");
        created[10] = created[11] = now.AddMilliseconds(1);
        Check(Observe() is { Running: false, ProcessChecked: false, NetworkChecked: false, ClaudeChild: false,
            ExternalConnections: 0, TunnelConnections: 0 }, "reused socket owner PID after snapshot");
    }
}
