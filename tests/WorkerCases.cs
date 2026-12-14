using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using RouteProtect.Core;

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
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        using var destination = Reserve();
        using var upstream = Reserve();
        using var frontend = Reserve();
        int targetPort = Port(destination), serverPort = Port(upstream), localPort = Port(frontend);
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        const string method = "aes-128-gcm";
        var server = new
        {
            log = new { disabled = true },
            inbounds = new[] { new { type = "shadowsocks", listen = "127.0.0.1", listen_port = serverPort,
                network = "tcp", method, password = secret } },
            outbounds = new[] { new { type = "direct", tag = "fixture" } },
            route = new
            {
                rules = new object[]
                {
                    new { ip_cidr = new[] { "127.0.0.1/32" }, port = targetPort, action = "route", outbound = "fixture" },
                    new { action = "reject" }
                }
            }
        };
        var snap = new ProxySnapshot
        {
            Mode = "Rule", Node = "fixture", Port = localPort, ApiPort = 0, Revision = "fixture",
            Outbound = new JsonObject
            {
                ["type"] = "shadowsocks", ["server_port"] = serverPort,
                ["method"] = method, ["password"] = secret, ["network"] = "tcp"
            }
        };
        // Never weaken the production address validator. Replace the placeholder in memory
        // before serialization. Run the client only when the sole destination is loopback.
        var config = Tunnel.Configuration(snap, IPAddress.Parse("1.1.1.1"), localPort, "");
        var routes = config["outbounds"]!.AsArray();
        if (routes.Count != 1 || routes[0]!["type"]!.GetValue<string>() != "shadowsocks" ||
            config["route"]!["final"]!.GetValue<string>() != "proxy" ||
            config["inbounds"]![0]!["listen"]!.GetValue<string>() != "127.0.0.1")
            throw new InvalidDataException("Unexpected worker routes or inbound.");
        routes[0]!["server"] = "127.0.0.1";

        using var ss = await Engine.StartAsync(exe, upstream, JsonSerializer.Serialize(server), token);
        using var worker = await Engine.StartAsync(exe, frontend, config.ToJsonString(), token);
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

    static TcpListener Reserve()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        listener.Start();
        return listener;
    }

    static int Port(TcpListener listener) => ((IPEndPoint)listener.LocalEndpoint).Port;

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

    static async Task ExpectClosedAsync(NetworkStream stream, CancellationToken token)
    {
        try { if (await stream.ReadAsync(new byte[1], token) == 0) return; }
        catch (IOException) { return; }
        throw new InvalidDataException("Proxy delivered data after upstream was stopped.");
    }

    private sealed class Engine(Process process, int port) : IDisposable
    {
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
