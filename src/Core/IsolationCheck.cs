using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace RouteProtect.Core;

// Exercise production session transitions without accessing the system service,
// real proxy, external DNS or any existing application. All test sockets bind to localhost.
internal static class IsolationCheck
{
    private sealed class TestGuard : IGuardChannel
    {
        public bool Connected { get; private set; }
        public bool Allowed { get; private set; }
        public Task<Reply> Send(Request request, CancellationToken token)
        {
            Connected = true;
            if (request.Op == "Enable") Allowed = true;
            if (request.Op == "Block") Allowed = false;
            return Task.FromResult(new Reply(true, "Audit", "loopback", false));
        }
        public void Dispose() { Allowed = Connected = false; }
    }

    private sealed class TestChannel : ITunnel
    {
        private readonly TcpListener server = new(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        public TcpClient? Peer;
        public bool Healthy { get; private set; }
        public int Pid => 1;
        public int Port { get; private set; }
        public Task Start(JsonObject config, CancellationToken token)
        {
            server.Start();
            Port = ((IPEndPoint)server.LocalEndpoint).Port;
            Healthy = true;
            return Task.CompletedTask;
        }
        public async Task<TcpClient> Join(CancellationToken token)
        {
            var socket = new TcpClient(AddressFamily.InterNetwork);
            try
            {
                await socket.ConnectAsync(IPAddress.Loopback, Port, token);
                Peer = await server.AcceptTcpClientAsync(token);
                var bytes = new byte[1];
                await Peer.GetStream().WriteAsync(new byte[] {42}, token);
                await socket.GetStream().ReadExactlyAsync(bytes, token);
                if (bytes[0] != 42) throw new IOException();
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }
        public Task<ProbeResult> Probe(CancellationToken token, bool confirm = false) =>
            Task.FromResult(Healthy ? ProbeResult.Ok : ProbeResult.ListenerLost);
        public Task<(string Ip, string Country)> Lookup() => Task.FromResult(("", ""));
        public void Dispose()
        {
            Healthy = false;
            Peer?.Dispose();
            server.Dispose();
        }
    }

    private sealed class Lab : SessionEnvironment
    {
        public bool Direct, Offline, Stale;
        public TestChannel? Channel;
        public override string[] CurrentDesktops() => ["loopback"];
        public override bool ClaudeRunning() => false;
        public override bool ClaudeCodeRunning(IEnumerable<string>? extraPaths = null) => false;
        public override IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode(IEnumerable<string>? extraPaths = null) => [];
        public override ITunnel CreateTunnel(int port) => Channel = new();
        public override void Route(IPAddress address, string bind) { }
        public override string Verify(Settings settings, ProxySnapshot snapshot) => "";
        public override TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort,
            IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
            string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
            IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0)
            => new(true, Stale, "模拟", "未观测");
        public override Task<ProxySnapshot> Read(Settings settings, CancellationToken token)
        {
            if (Offline) throw new AdapterError("代理已关闭。");
            if (Direct)
                return Task.FromResult(ProxyAdapter.FromDocuments(new Settings { Client = "Mihomo" },
                    "external-controller: 127.0.0.1:9000", """{"mode":"direct"}""", "{}"));
            return Task.FromResult(new ProxySnapshot
            {
                Mode = "Rule", Node = "fixture", Port = 1, ApiPort = 2, Revision = "fixture",
                // A numeric placeholder satisfies the same config validator. No upstream socket exists.
                Outbound = new JsonObject { ["type"]="shadowsocks", ["server"]="1.1.1.1", ["server_port"]=443 }
            });
        }
    }

    private static async Task Scenario(bool direct, CancellationToken ct)
    {
        var guard = new TestGuard();
        var lab = new Lab();
        using var session = new Session(guard, lab);
        Task<Dashboard> Step() => session.Step(new(), false, true, true, _ => { }, ct);
        var entering = await Step();
        if (entering.State != GuardState.Switching)
            throw new InvalidOperationException($"Simulation entry: {entering.State}");
        var enabled = await Step();
        if (enabled.State != GuardState.Audit || !guard.Allowed)
            throw new InvalidOperationException($"Simulation start: {enabled.State}, {enabled.Reason}");
        var channel = lab.Channel!;
        using var old = await channel.Join(ct);
        lab.Direct = direct;
        lab.Offline = !direct;
        var failed = await Step();
        if (failed.State != GuardState.Blocked || guard.Allowed || channel.Healthy ||
            (direct && !(failed.Reason.Contains("直连", StringComparison.Ordinal) ||
                failed.Reason.Contains("direct", StringComparison.OrdinalIgnoreCase) ||
                failed.Reason.Contains("прям", StringComparison.OrdinalIgnoreCase))))
            throw new InvalidOperationException($"Simulation block: {failed.State}, {failed.Reason}");
        try
        {
            if (await old.GetStream().ReadAsync(new byte[1], ct) != 0) throw new InvalidOperationException("Old flow remained active.");
        }
        catch (IOException) { }
        using var retry = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await retry.ConnectAsync(IPAddress.Loopback, channel.Port, ct);
            throw new InvalidOperationException("New flow accepted during isolation.");
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused) { }
        lab.Offline = lab.Direct = false;
        lab.Stale = true;
        if ((await Step()).State != GuardState.Switching || (await Step()).State != GuardState.Blocked || guard.Allowed)
            throw new InvalidOperationException("Stale flow was not blocked.");
    }

    internal static async Task<Finding> Run(CancellationToken token, Action<Exception>? onFailure = null)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            await Scenario(false, timeout.Token);
            await Scenario(true, timeout.Token);
            return new("01", "通过",
                L10n.T(
                    "本机模拟中，代理退出或切换直连后，旧连接已关闭，新连接被拒绝。仍有残留连接时保持阻断。",
                    "In the local simulation, stopping the proxy or switching to direct mode closed existing connections and refused new ones. Access stayed blocked while old connections remained.",
                    "В локальном тесте остановка прокси или переход на прямое подключение закрывали старые соединения и запрещали новые. До закрытия всех соединений блокировка сохранялась."),
                L10n.T("本机回环模拟", "Local Loopback Simulation", "Локальная loopback-симуляция"));
        }
        catch (Exception exception) when (!token.IsCancellationRequested)
        {
            onFailure?.Invoke(exception);
            return new("01", "异常",
                L10n.T(
                    "本机回环模拟未完成或未通过。请检查本机回环通信和端口占用后重测。",
                    "Local loopback simulation failed or did not complete. Check loopback access and port conflicts, then retry.",
                    "Локальная loopback-симуляция не пройдена. Проверьте loopback и занятость портов и повторите."),
                L10n.T("本机回环模拟", "Local Loopback Simulation", "Локальная loopback-симуляция"));
        }
    }
}
