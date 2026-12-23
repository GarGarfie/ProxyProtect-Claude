using System.Buffers.Binary;
using System.Net;
using RouteProtect.Core;
using static RouteProtect.Core.TrafficMonitor;

namespace RouteProtect.Tests;

internal static class IngressMonitorCases
{
    private const int Http = 34567, Source = 51002, Client = 700, Relay = 711;
    private static readonly int Ingress = GuardProtocol.IngressPort(Http);

    private static void Check(bool ok, string reason)
    {
        if (!ok) throw new InvalidOperationException("Desktop ingress: " + reason);
    }

    internal static void Run()
    {
        Check(Ingress > 0 && Ingress != Http, "ports must be distinct");
        VerifyPairs();
        VerifyMonitoring();
        VerifyArguments();
        Console.WriteLine("PASS Desktop ingress ownership, isolated ports, mapping flags and route evidence (offline)");
    }

    private static void VerifyPairs()
    {
        static byte[] Table(params (int Pid, int From, int To, int State)[] rows)
        {
            byte[] bytes = new byte[4 + rows.Length * 24];
            BinaryPrimitives.WriteInt32LittleEndian(bytes, rows.Length);
            for (int i = 0; i < rows.Length; ++i)
            {
                var (pid, from, to, state) = rows[i];
                var row = bytes.AsSpan(4 + 24 * i, 24);
                BinaryPrimitives.WriteInt32LittleEndian(row, state);
                IPAddress.Loopback.GetAddressBytes().CopyTo(row[4..]);
                IPAddress.Loopback.GetAddressBytes().CopyTo(row[12..]);
                BinaryPrimitives.WriteUInt16BigEndian(row[8..], (ushort)from);
                BinaryPrimitives.WriteUInt16BigEndian(row[16..], (ushort)to);
                BinaryPrimitives.WriteInt32LittleEndian(row[20..], pid);
            }
            return bytes;
        }

        var a = (Client, Source, Ingress, 5);
        var b = (Relay, Ingress, Source, 5);
        static int Resolve(byte[] bytes) => DesktopFlowPid(bytes, Source, Ingress, Relay);
        Check(Resolve(Table(b, (900, Source + 1, Ingress, 5), a)) == Client, "exact reversed tuple");
        Check(Resolve(Table(a)) == 0 && Resolve(Table(b)) == 0 && Resolve(Table(a, a, b)) == 0 &&
            Resolve(Table(a, b, b)) == 0 && Resolve(Table(a, b, (901, Source, Ingress, 5))) == 0, "ambiguous endpoint");
        Check(Resolve(Table(a, (Client, Ingress, Source, 5))) == 0 &&
            Resolve(Table((Relay, Source, Ingress, 5), b)) == 0 &&
            Resolve(Table(a, (Relay, Ingress, Source + 1, 5))) == 0, "wrong process or tuple");
        Check(Resolve(Table((Client, Source, Ingress, 3), b)) == 0 &&
            Resolve(Table(a, (Relay, Ingress, Source, 8))) == 0, "handshaking or closing");
        byte[] bytes = Table(a, b);
        Check(Resolve(bytes[..^1]) == 0 && Resolve([]) == 0, "truncated input");
        bytes[4 + 12 + 3] = 2;
        Check(Resolve(bytes) == 0, "different loopback address");
        Check(!VerifiedDesktopFlow(Source, Ingress, []) &&
            !VerifiedDesktopFlow(Source, Ingress, [@"C:\Unapproved\Claude.exe"]), "untrusted image");
    }

    private static void VerifyMonitoring()
    {
        var node = IPAddress.Parse("203.0.113.14");
        var desktop = new Connection(Role.Claude, 5, IPAddress.Loopback, Source, IPAddress.Loopback, Ingress);
        var cli = desktop with { Owner = Role.ClaudeCode, LocalPort = 51003, RemotePort = Http };
        var inbound = cli with { Owner = Role.Worker, LocalPort = Http, RemotePort = cli.LocalPort };
        TrafficSample Sample(params Connection[] flows) => Evaluate(flows, 97, Http, node, 443, desktopIngressPort: Ingress);
        Check(Sample(desktop, cli, inbound) is { Unsafe: false, DesktopTunnelTcp: 1 }, "valid split traffic");
        Check(Sample(desktop with { RemotePort = Http }) is { Unsafe: true, DesktopOtherLoopbackTcp: 1 } &&
            Sample(cli with { RemotePort = Ingress }).Unsafe &&
            Sample(desktop with { Owner = Role.Helper }).Unsafe, "cross-port, helper or old session");
        Check(Evaluate([desktop], 97, Http, node, 443).Unsafe &&
            !Evaluate([desktop with { RemotePort = Http }], 97, Http, node, 443).Unsafe, "HTTP compatibility");
        Check(Evaluate([desktop], 0, Http, node, 443, desktopIngressPort: Ingress).Unsafe &&
            Evaluate([desktop], 97, Http, node, 443, "loopback", desktopIngressPort: Ingress).Unsafe &&
            Evaluate([desktop], 97, Http + 1, node, 443, desktopIngressPort: Ingress).Unsafe, "invalid or lost lease");
        var snapshot = EvaluateSnapshot([desktop, cli, cli with { RemotePort = Ingress }, desktop with { RemotePort = Http }],
            97, Http, node, 443, desktopIngressPort: Ingress);
        Check(snapshot.Rows.Count(r => r.Unsafe) == 2 && snapshot.ProtectedConnectionObserved == null, "live verdict");
        var peer = desktop with { Owner = Role.Ingress, LocalPort = Ingress, RemotePort = Source };
        var hop = cli with { Owner = Role.Ingress };
        static string Egress(Connection[] rows, bool own = true) => RouteEgress.Evaluate(rows, 0, () => [], _ => 0,
            p => p == Http, p => own && p == Ingress).Code;
        Check(Egress([desktop, peer, hop, inbound]) == "ingress_only" &&
            Egress([desktop, peer, hop, inbound], false) == "loopback_only" &&
            Egress([desktop, peer, hop]) == "loopback_only" &&
            Egress([desktop, peer with { RemotePort = Source + 4 }, hop, inbound]) == "loopback_only",
            "only paired listeners can establish a local two-hop observation");
    }

    private static void VerifyArguments()
    {
        string path = Path.Combine(GuardProtocol.WindowsAppsRoot, "AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t", "app", "Claude.exe");
        var args = ClaudePackage.DesktopArguments(Http, Ingress);
        var regular = ClaudePackage.DesktopArguments(Http, 0);
        string[] restrictions = ["--disable-quic", "--dns-prefetch-disable",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"];
        Check(regular.SequenceEqual(restrictions) && args.Length == restrictions.Length + 1 &&
            args[0] == $"--host-resolver-rules=MAP *:443 127.0.0.1:{Ingress}, MAP * ~NOTFOUND" &&
            args.Skip(1).SequenceEqual(restrictions), "Desktop launch must not add proxy switches");
        string plain = $"\"{path}\" " + ClaudePackage.DesktopActivationArguments(regular);
        bool Regular(string cmd) => ProcessHygiene.HasProtectedDesktopFlags(cmd, Http);
        Check(Regular(plain) && !ProcessHygiene.HasProtectedDesktopFlags(plain, Http, Ingress) &&
            restrictions.All(arg => !Regular(plain.Replace(arg, ""))) &&
            !Regular(plain + " --no-proxy-server") && !Regular(plain + " --proxy-server=http://127.0.0.1:8080") &&
            !Regular(plain + " --proxy-auto-detect") && !Regular(plain + " --enable-quic"),
            "regular Desktop restrictions and proxy conflicts");
        string command = $"\"{path}\" " + ClaudePackage.DesktopActivationArguments(args);
        Check(ProcessHygiene.TokenizeCommandLine(plain).SequenceEqual(new[] { path }.Concat(regular)) &&
            ProcessHygiene.TokenizeCommandLine(command).SequenceEqual(new[] { path }.Concat(args)),
            "MSIX launch arguments must match unpackaged Desktop");
        bool Valid(string cmd) => ProcessHygiene.HasProtectedDesktopFlags(cmd, Http, Ingress);
        Check(Valid(command) && !ProcessHygiene.HasProtectedDesktopFlags(command, Http), "mapped launch only");
        Check(!Valid(command.Replace("--dns-prefetch-disable", "")) &&
            !Valid(command + " --no-proxy-server") &&
            !Valid(command.Replace("~NOTFOUND", "127.0.0.1")) &&
            !Valid(command.Replace($":{Ingress}", $":{Ingress + 1}")) &&
            !Valid(command + $" --proxy-server=http://127.0.0.1:{Http}") &&
            !Valid(command + " --host-resolver-rules=x") && !Valid("Claude.exe -- " + command), "invalid launch arguments");
        var proc = new ProcessHygiene.ProcessSnapshot(Client, 0, path, command, DateTime.UtcNow);
        string direct = Path.Combine(GuardProtocol.WindowsAppsRoot, "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc", "app", "Claude.exe");
        string classic = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Anthropic", "Claude", "Claude.exe");
        Check(ValidDesktopScope([path]) && ValidDesktopScope([classic]) && ValidDesktopScope([direct, path]) &&
            !ValidDesktopScope([path, classic]) && !ValidDesktopScope([path, path]) &&
            !ValidDesktopScope([direct.Replace("Claude.exe", @"resources\Claude.exe")]), "approved Desktop scope shape");
        Check(ProcessHygiene.AuditSnapshot([proc], path, Http, Ingress).AllProtected, "healthy Store Desktop");
        DesktopProxyEvidence Inspect(bool policy) => ProcessHygiene.InspectDesktopProxy([path],
            () => new([(Client, 0, "Claude.exe")], new Dictionary<int, string>(), 0, true),
            _ => path, _ => command, () => policy);
        Check(Inspect(false) == DesktopProxyEvidence.HostMapping && Inspect(true) == DesktopProxyEvidence.HostMappingAndPolicy,
            "mapping is visible configuration");
    }
}
