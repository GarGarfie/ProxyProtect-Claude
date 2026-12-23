using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using RouteProtect.Core;
using static RouteProtect.Core.ManagedRouteSelfTest;

namespace RouteProtect.Tests;

/// <summary>Real pinned engine, no WFP, elevation, remote API, machine proxy or DNS required.</summary>
public static class WorkerCases
{
    public static async Task RunAsync(string exe)
    {
        exe = Path.GetFullPath(exe);
        using var binary = File.OpenRead(exe);
        if (Convert.ToHexString(await SHA256.HashDataAsync(binary)) != GuardProtocol.WorkerHash)
            throw new InvalidDataException("Refusing to run an unverified test engine.");
        await TestOwnerReplacementAsync(exe);
        await TestSelectionAsync(exe);
        await TestManagedRouteAsync(exe);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        using var destination = Reserve();
        using var upstream = Reserve();
        using var frontend = Reserve();
        int targetPort = Port(destination), serverPort = Port(upstream), localPort = Port(frontend);
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var snap = new ProxySnapshot
        {
            Mode = "Rule", Node = "fixture", Port = localPort, ApiPort = 0, Revision = "fixture",
            Outbound = new JsonObject
            {
                ["type"] = "shadowsocks", ["server_port"] = serverPort,
                ["method"] = Method, ["password"] = secret, ["network"] = "tcp"
            }
        };
        // Never weaken the production address validator. Replace the placeholder in memory
        // before serialization. Run the client only when the sole destination is loopback.
        var config = Tunnel.Configuration(snap, IPAddress.Parse("1.1.1.1"), localPort, "");
        using var ss = await Engine.StartAsync(exe, upstream, Server(serverPort, targetPort, secret), token);
        using var worker = await Engine.StartAsync(exe, frontend, LoopbackConfig(config), token);
        using var browser = await ConnectAsync(localPort, targetPort, token);
        var stream = browser.GetStream();
        var response = await ReadHeadersAsync(stream, token);
        if (!response.StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal))
            throw new IOException("Synthetic CONNECT was rejected.");

        var challenge = RandomNumberGenerator.GetBytes(32);
        await stream.WriteAsync(challenge, token);
        using var remote = await destination.AcceptTcpClientAsync(token);
        var received = new byte[challenge.Length];
        await remote.GetStream().ReadExactlyAsync(received, token);
        if (!received.SequenceEqual(challenge)) throw new IOException("Forwarded data mismatch.");
        Array.Reverse(challenge);
        await remote.GetStream().WriteAsync(challenge, token);
        await stream.ReadExactlyAsync(received, token);
        if (!received.SequenceEqual(challenge)) throw new IOException("Return data mismatch.");

        // Leave both HTTP worker and target alive. Fail if the old stream survives or
        // any fresh attempt reaches the same target after the upstream has exited.
        ss.Stop();
        await ExpectClosedAsync(stream, token);
        using var retry = await ConnectAsync(localPort, targetPort, token);
        var retryStream = retry.GetStream();
        string headers;
        try { headers = await ReadHeadersAsync(retryStream, token); }
        catch (IOException) { headers = ""; }
        if (headers.StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal))
        {
            // A proxy is allowed to send 200 before its encrypted upstream is established.
            try { await retryStream.WriteAsync(challenge, token); }
            catch (IOException) { }
            await ExpectClosedAsync(retryStream, token);
        }
        await Task.Delay(200, token);
        if (destination.Pending() || !worker.Listening || LocalPorts.Owner(serverPort) != 0)
            throw new IOException("Unexpected direct connection or invalid test listener state.");
    }

    // Run the exact client/CLI test, including transport recovery. An invalid binary or
    // caller cancellation must not launch the fixture or disclose the executable path.
    static async Task TestManagedRouteAsync(string exe)
    {
        string wrong = Environment.ProcessPath ?? throw new InvalidOperationException();
        var invalid = await ManagedRouteSelfTest.RunAsync(wrong, CancellationToken.None);
        if (invalid.Passed || invalid.Details.Append(invalid.Summary).Any(line => line.Contains(wrong, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Untrusted engine accepted or path disclosed.");
        try
        {
            await ManagedRouteSelfTest.RunAsync(exe, new CancellationToken(canceled: true));
            throw new InvalidDataException("Loopback test ignored cancellation.");
        }
        catch (OperationCanceledException) { }

        var report = await ManagedRouteSelfTest.RunAsync(exe, CancellationToken.None);
        if (!report.Passed) throw new IOException(string.Join(Environment.NewLine, report.Details));
        Console.WriteLine("PASS managed route loopback TCP, process and port rejection, node loss and recovery (synthetic ingress, no TUN/WFP or Claude)");
    }

    static async Task TestOwnerReplacementAsync(string exe)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        using var one = Reserve();
        using var two = Reserve();
        int api = Port(one), proxy = Port(two);
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var config = JsonSerializer.Serialize(new
        {
            log = new { disabled = true },
            inbounds = new[] { api, proxy }.Select(port => new
            {
                type = "http", tag = $"fixture-{port}", listen = "127.0.0.1", listen_port = port,
                users = new[] { new { username = "fixture", password = secret } }
            }),
            route = new { rules = new[] { new { action = "reject" } } }
        });
        var settings = new Settings { Client = "SingBox" };
        ProxySnapshot Snapshot(NetworkChecks.NodeOwner owner) => new()
        {
            Port = proxy, ApiPort = api, Mode = "Rule", Node = "local", Outbound = new JsonObject(), Revision = "local",
            UpstreamOwnerPid = owner.Pid, UpstreamStartedUtc = owner.StartedUtc
        };
        void MustReject(ProxySnapshot old)
        {
            try { NetworkChecks.VerifyNodeOwner(settings, old); }
            catch (AdapterError) { return; }
            throw new InvalidOperationException("Stale listener identity authorized after restart");
        }
        async Task<NetworkChecks.NodeOwner> WaitForBoth(int pid)
        {
            while (LocalPorts.InspectListeners(api, proxy).OwnerPid != pid) await Task.Delay(20, ct);
            return NetworkChecks.ReadCoreOwner("SingBox", api, proxy);
        }
        one.Stop();
        two.Stop();
        ProxySnapshot previous;
        using (var first = await ManagedRouteSelfTest.Engine.StartAsync(exe, api, config, ct))
        {
            previous = Snapshot(await WaitForBoth(first.Pid));
            if (NetworkChecks.VerifyNodeOwner(settings, previous) != first.Pid) throw new InvalidOperationException();
        }
        MustReject(previous);
        using var replacement = await ManagedRouteSelfTest.Engine.StartAsync(exe, api, config, ct);
        var fresh = Snapshot(await WaitForBoth(replacement.Pid));
        MustReject(previous);
        if (NetworkChecks.VerifyNodeOwner(settings, fresh) != replacement.Pid) throw new InvalidOperationException();
        Console.WriteLine("PASS same-port two-listener restart, stale snapshot denied, new owner revalidated");
    }

    static string LoopbackConfig(JsonObject config)
    {
        var routes = config["outbounds"]!.AsArray();
        if (routes.Count != 1 || routes[0]!["type"]!.GetValue<string>() != "shadowsocks" ||
            config["route"]!["final"]!.GetValue<string>() != "proxy" ||
            config["inbounds"]![0]!["listen"]!.GetValue<string>() != "127.0.0.1")
            throw new InvalidDataException("Unexpected worker routes or inbound.");
        routes[0]!["server"] = "127.0.0.1";
        return config.ToJsonString();
    }

    // Simulate the system guard and remote probes. Exercise the actual adapter,
    // session revocation, live selector API and workers on loopback only.
    static async Task TestSelectionAsync(string exe)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        using var destA = Reserve();
        using var destB = Reserve();
        using var srvA = Reserve();
        using var srvB = Reserve();
        int portA = Port(srvA), portB = Port(srvB);
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        using var a = await Engine.StartAsync(exe, srvA, Server(portA, Port(destA), secret), token);
        using var b = await Engine.StartAsync(exe, srvB, Server(portB, Port(destB), secret), token);
        var dir = Directory.CreateTempSubdirectory("ppc-selector-");
        string path = Path.Combine(dir.FullName, "fixture.json");
        var settings = new Settings { Client = "SingBox", ConfigPath = path, ProtectClaudeCode = false };
        var guard = new SimulatedGuard();
        using var session = new Session(guard, new LoopbackEnvironment(exe, portA, portB),
            _ => throw new InvalidOperationException("Unexpected policy write."), () => { });
        var peers = new List<TcpClient>();
        int apiPort = 0;
        try
        {
            using var controller = await StartController();
            await Tick(GuardState.Switching);
            await Tick(GuardState.Protected);
            using var first = await VerifyRoute(destA, portA);
            await Select(controller, "B");
            await Revoke(first, destA, GuardState.Switching);
            await Tick(GuardState.Protected);
            using var second = await VerifyRoute(destB, portB);
            await Select(controller, "DIRECT");
            await Revoke(second, destB, GuardState.Blocked);
            await Select(controller, "A");
            await Tick(GuardState.Switching);
            await Tick(GuardState.Protected);
            using var restored = await VerifyRoute(destA, portA);
            controller.Stop();
            await Revoke(restored, destA, GuardState.Blocked);
            using var restarted = await StartController();
            await Tick(GuardState.Switching);
            await Tick(GuardState.Protected);
            using var afterRestart = await VerifyRoute(destA, portA);
            Console.WriteLine("PASS real loopback sing-box A/B switch, DIRECT rejection and controller stop/recovery (simulated guard)");
        }
        finally
        {
            foreach (var peer in peers) peer.Dispose();
            File.Delete(path);
            dir.Delete();
        }

        async Task<Engine> StartController()
        {
            using var api = Reserve();
            using var proxy = Reserve();
            apiPort = Port(api);
            object Node(string tag, int port) => new { type = "shadowsocks", tag, server = "127.0.0.1",
                server_port = port, network = "tcp", method = Method, password = secret };
            var json = JsonSerializer.Serialize(new
            {
                log = new { disabled = true },
                inbounds = new[] { new { type = "http", listen = "127.0.0.1", listen_port = Port(proxy),
                    users = new[] { new { username = "fixture", password = secret } } } },
                experimental = new { clash_api = new { external_controller = $"127.0.0.1:{apiPort}", secret, default_mode = "rule" } },
                outbounds = new object[] {
                    new { type = "selector", tag = "fixture", outbounds = new[] { "A", "B", "DIRECT" }, @default = "A" },
                    Node("A", portA), Node("B", portB), new { type = "direct", tag = "DIRECT" }
                },
                route = new { final = "fixture", rules = new object[] {
                    new { ip_cidr = new[] { "127.0.0.1/32" }, port = new[] { Port(destA), Port(destB) }, action = "route", outbound = "fixture" },
                    new { ip_cidr = new[] { "0.0.0.0/0", "::/0" }, action = "reject" }
                } }
            });
            await File.WriteAllTextAsync(path, json, token);
            api.Stop();
            var engine = await Engine.StartAsync(exe, proxy, json, token);
            try
            {
                while (LocalPorts.Owner(apiPort) != engine.Id)
                {
                    if (!engine.Listening) throw new IOException("Fixture controller exited.");
                    await Task.Delay(25, token);
                }
                return engine;
            }
            catch { engine.Dispose(); throw; }
        }

        async Task Select(Engine controller, string name)
        {
            if (LocalPorts.Owner(apiPort) != controller.Id) throw new IOException("Fixture controller changed.");
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false });
            client.DefaultRequestHeaders.Authorization = new("Bearer", secret);
            using var body = new StringContent(JsonSerializer.Serialize(new { name }), Encoding.UTF8, "application/json");
            using var reply = await client.PutAsync($"http://127.0.0.1:{apiPort}/proxies/fixture", body, token);
            reply.EnsureSuccessStatusCode();
        }

        async Task Tick(GuardState expected)
        {
            var result = await session.Step(settings, false, true, true, _ => { }, token);
            if (result.State != expected || guard.Enabled != (expected == GuardState.Protected))
                throw new IOException($"Expected {expected}, observed {result.State}. {result.Reason}");
        }

        async Task<TcpClient> VerifyRoute(TcpListener target, int server)
        {
            var view = session.View();
            if (view.RemotePort != server || !session.Live) throw new IOException("Wrong node selected.");
            var client = await ConnectAsync(view.Port, Port(target), token);
            try
            {
                var stream = client.GetStream();
                if (!(await ReadHeadersAsync(stream, token)).StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal))
                    throw new IOException("Selected node rejected CONNECT.");
                var challenge = RandomNumberGenerator.GetBytes(32);
                await stream.WriteAsync(challenge, token);
                var peer = await target.AcceptTcpClientAsync(token);
                peers.Add(peer); // Keep both ends live until the session revokes the worker.
                byte[] received = new byte[challenge.Length];
                await peer.GetStream().ReadExactlyAsync(received, token);
                if (!received.SequenceEqual(challenge)) throw new IOException("Selected node data mismatch.");
                return client;
            }
            catch { client.Dispose(); throw; }
        }

        async Task Revoke(TcpClient old, TcpListener target, GuardState expected)
        {
            var port = session.View().Port;
            await Tick(expected);
            await ExpectClosedAsync(old.GetStream(), token);
            if (session.Live || LocalPorts.Owner(port) != 0) throw new IOException("Old worker still available.");
            try
            {
                using var retry = await ConnectAsync(port, Port(target), token);
                throw new IOException("Revoked worker accepted a new connection.");
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused) { }
            if (destA.Pending() || destB.Pending()) throw new IOException("Unexpected connection after revocation.");
        }
    }

    sealed class LoopbackEnvironment(string exe, int portA, int portB) : SessionEnvironment
    {
        public override string[] CurrentDesktops() => ["current"];
        public override bool ClaudeRunning() => false;
        public override bool ClaudeCodeRunning(IEnumerable<string>? extraPaths = null) => false;
        public override bool ServiceRunning() => true;
        public override bool ServiceAbsentOrDisabled() => false;
        public override IReadOnlyList<ClaudeCodeBinary> DiscoverClaudeCode(IEnumerable<string>? extraPaths = null) => [];
        public override async Task<ProxySnapshot> Read(Settings settings, CancellationToken token)
        {
            var snapshot = await ProxyAdapter.ReadAsync(settings, token);
            int port = snapshot.Outbound.Port("server_port");
            if (port != portA && port != portB || snapshot.Outbound.Text("server") != "127.0.0.1")
                throw new InvalidDataException("Unexpected upstream in fixture.");
            // Only the in-memory validation step sees this placeholder. LoopbackConfig
            // always replaces it before the engine receives any configuration.
            snapshot.Outbound["server"] = "1.1.1.1";
            return snapshot;
        }
        public override string Verify(Settings settings, ProxySnapshot snapshot) => "";
        public override void Route(IPAddress address, string bind) { }
        public override ITunnel CreateTunnel(int port) => new LoopbackTunnel(exe, port);
        public override TrafficSample Sample(string path, int pid, int port, IPAddress? address, int remotePort,
            IEnumerable<string>? allowedClaudeCode = null, IEnumerable<string>? blockedClaudeCode = null,
            string upstreamMode = "direct", IReadOnlyCollection<IPAddress>? workerLocalIps = null,
            IEnumerable<string>? desktopPaths = null, int desktopIngressPort = 0) => new(true, false, "", "");
    }

    sealed class LoopbackTunnel(string exe, int port) : ITunnel
    {
        Engine? engine;
        public bool Healthy => engine?.Listening == true;
        public int Pid => engine?.Id ?? 0;
        public bool Exited => engine == null;
        public async Task Start(JsonObject config, CancellationToken token)
        {
            using var listener = new TcpListener(IPAddress.Loopback, port) { ExclusiveAddressUse = true };
            listener.Start();
            engine = await Engine.StartAsync(exe, listener, LoopbackConfig(config), token);
        }
        public Task<ProbeResult> Probe(CancellationToken token, bool confirm = false) =>
            Task.FromResult(Healthy ? ProbeResult.Ok : ProbeResult.ListenerLost);
        public Task<(string Ip, string Country)> Lookup() => Task.FromResult(("", ""));
        public void Dispose() { engine?.Dispose(); engine = null; }
    }

    static async Task<TcpClient> ConnectAsync(int port, int targetPort, CancellationToken token)
    {
        var client = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, port, token);
            string target = $"127.0.0.1:{targetPort}";
            var request = Encoding.ASCII.GetBytes($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            await client.GetStream().WriteAsync(request, token);
            return client;
        }
        catch { client.Dispose(); throw; }
    }

    static async Task<string> ReadHeadersAsync(NetworkStream stream, CancellationToken token)
    {
        var bytes = new byte[4096];
        for (int n = 1; n <= bytes.Length; n++)
        {
            await stream.ReadExactlyAsync(bytes.AsMemory(n - 1, 1), token);
            if (n >= 4 && bytes.AsSpan(n - 4, 4).SequenceEqual("\r\n\r\n"u8))
                return Encoding.ASCII.GetString(bytes, 0, n);
        }
        throw new InvalidDataException("Invalid HTTP response length.");
    }

    private sealed class Engine(Process process, int port) : IDisposable
    {
        public int Id => process.Id;
        public int PortNumber => port;
        public bool Listening => !process.HasExited && LocalPorts.Owner(port) == process.Id;

        public static async Task<Engine> StartAsync(string exe, TcpListener reservation, string config, CancellationToken token)
        {
            var info = new ProcessStartInfo(exe, "run -c stdin")
            {
                CreateNoWindow = true, UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe)!,
                RedirectStandardInput = true, RedirectStandardError = true, RedirectStandardOutput = true,
                StandardInputEncoding = new UTF8Encoding(false)
            };
            foreach (string key in new[] { "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY" })
                info.Environment.Remove(key);
            int port = Port(reservation);
            reservation.Stop();
            var process = Process.Start(info) ?? throw new IOException("Could not start test engine.");
            var engine = new Engine(process, port);
            try
            {
                // Suppress diagnostic text which could include generated credentials.
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                await process.StandardInput.WriteAsync(config.AsMemory(), token);
                process.StandardInput.Close();
                while (!engine.Listening)
                {
                    if (process.HasExited) throw new IOException("Test engine exited before becoming ready.");
                    await Task.Delay(25, token);
                }
                return engine;
            }
            catch { engine.Dispose(); throw; }
        }

        public void Stop()
        {
            if (process.HasExited) return;
            process.Kill();
            if (!process.WaitForExit(3000)) throw new TimeoutException("Test engine did not exit.");
        }

        public void Dispose()
        {
            try { Stop(); }
            finally { process.Dispose(); }
        }
    }
}
