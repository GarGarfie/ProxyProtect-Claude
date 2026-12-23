using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using static RouteProtect.Core.ManagedRouteSelfTest;

namespace RouteProtect.Core;

// All endpoints belong to this test and are loopback literals. The controller
// serves as an ordinary Windows application. The restricted helper must only
// reach 127.0.0.1, even when its own routing rules allow the second endpoint.
internal static class LocalRouteIsolation
{
    private static readonly IPAddress Alias = IPAddress.Parse("127.0.0.2");

    internal static async Task VerifyAsync(string image, List<string> details, CancellationToken token)
    {
        if (!image.Equals(GuardProtocol.RouteTestWorker, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Expected the restricted test image.");
        await CheckAsync(image, true, details, token);
    }

    // A build-only fixture can also run the identical loopback configuration
    // with its own test image, which has no installed app restrictions.
    internal static async Task CheckAsync(string image, bool restricted, List<string> details, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(14));
        var ct = budget.Token;
        using var normal = Reserve();
        using var other = Listen(Alias);
        using var v6 = Socket.OSSupportsIPv6 ? Listen(IPAddress.IPv6Loopback) : null;
        using var entry = Reserve();
        using var alternate = Reserve();
        using var six = v6 == null ? null : Reserve();
        using var first = Bind();
        using var second = Bind();
        using var last = Bind();
        using var ipv6 = v6 == null ? null : Bind();
        var cases = new List<(int Local, IPEndPoint Target, int[] Sources)>
        {
            (Port(entry), (IPEndPoint)normal.LocalEndpoint, [Source(first), Source(last)]),
            (Port(alternate), (IPEndPoint)other.LocalEndpoint, [Source(second)])
        };
        if (v6 != null) cases.Add((Port(six!), (IPEndPoint)v6.LocalEndpoint, [Source(ipv6!)]));
        var inputs = new JsonArray();
        var rules = new JsonArray();
        foreach (var (local, target, sources) in cases)
        {
            string ip = target.Address.ToString();
            var config = JsonNode.Parse(LiveRouteTest.ChildConfig(local, target.Port, sources))!;
            var input = config["inbounds"]![0]!.DeepClone();
            string tag = "local-" + local;
            input["tag"] = tag;
            input["override_address"] = ip;
            inputs.Add(input);
            var rule = config["route"]!["rules"]![0]!.DeepClone();
            rule["inbound"] = tag;
            rule["ip_cidr"] = new JsonArray(ip + (target.AddressFamily == AddressFamily.InterNetwork ? "/32" : "/128"));
            rules.Add(rule);
        }
        rules.Add(new JsonObject { ["action"] = "reject" });
        var plan = new JsonObject
        {
            ["log"] = new JsonObject { ["disabled"] = true },
            ["inbounds"] = inputs,
            ["outbounds"] = new JsonArray(new JsonObject { ["type"] = "direct", ["tag"] = "test-inlet" }),
            ["route"] = new JsonObject { ["find_process"] = true, ["rules"] = rules }
        };
        entry.Stop();
        alternate.Stop();
        six?.Stop();
        using var helper = await Engine.StartAsync(image, cases[0].Local, plan.ToJsonString(), ct);
        bool Ready() => helper.Listening && cases.All(x => LocalPorts.Owner(x.Local) == helper.Pid);
        while (!Ready())
        {
            if (!helper.Listening) throw new IOException();
            await Task.Delay(20, ct);
        }
        await Control(normal);
        await Through(first, cases[0].Local, normal, false);
        await Compare(second, cases[1].Local, other);
        if (v6 != null) await Compare(ipv6!, cases[2].Local, v6);
        await Through(last, cases[0].Local, normal, false);
        if (!Ready()) throw new IOException();
        ct.ThrowIfCancellationRequested();
        if (restricted)
        {
            details.Add(L10n.T("同一测试进程可访问指定 IPv4 回环地址，无法访问第二个回环地址。对照进程可正常访问两者。",
                "The test process reached only the allowed IPv4 loopback address. The control reached both.",
                "Тестовый процесс подключился только к разрешённому локальному адресу IPv4. Контрольный процесс подключился к обоим."));
            details.Add(v6 == null
                ? L10n.T("本机不支持 IPv6 回环，未测试此项。", "IPv6 loopback unavailable. Not tested.",
                    "Локальный IPv6 недоступен. Проверка пропущена.")
                : L10n.T("IPv6 回环仅对照进程可达。", "Only the control reached IPv6 loopback.",
                    "Локальный IPv6 доступен только контрольному процессу."));
        }

        async Task Compare(TcpClient client, int local, TcpListener destination)
        {
            await Control(destination);
            await Through(client, local, destination, restricted);
            await Control(destination);
        }

        async Task Control(TcpListener listener)
        {
            var endpoint = (IPEndPoint)listener.LocalEndpoint;
            using var control = new TcpClient(endpoint.AddressFamily);
            await control.ConnectAsync(endpoint, ct);
            await Exchange(control, listener);
        }

        async Task Through(TcpClient client, int local, TcpListener listener, bool shouldBlock)
        {
            if (!Ready() || listener.Pending()) throw new IOException();
            await client.ConnectAsync(IPAddress.Loopback, local, ct);
            if (!shouldBlock)
            {
                await Exchange(client, listener);
                return;
            }
            var stream = client.GetStream();
            try
            {
                await stream.WriteAsync(RandomNumberGenerator.GetBytes(16), ct);
                var read = stream.ReadAsync(new byte[1], ct).AsTask();
                while (!read.IsCompleted)
                {
                    if (!Ready() || listener.Pending()) throw new InvalidDataException();
                    await Task.Delay(25, ct);
                }
                if (await read != 0) throw new InvalidDataException();
            }
            catch (IOException ex) when (ex.InnerException is SocketException
                { SocketErrorCode: SocketError.ConnectionReset or SocketError.ConnectionAborted }) { }
            ct.ThrowIfCancellationRequested();
            if (!Ready() || listener.Pending()) throw new InvalidDataException();
        }

        async Task Exchange(TcpClient client, TcpListener listener)
        {
            byte[] sent = RandomNumberGenerator.GetBytes(24), received = new byte[sent.Length];
            var stream = client.GetStream();
            await stream.WriteAsync(sent, ct);
            using var peer = await listener.AcceptTcpClientAsync(ct);
            var remote = peer.GetStream();
            await remote.ReadExactlyAsync(received, ct);
            if (!received.SequenceEqual(sent)) throw new InvalidDataException();
            Array.Reverse(received);
            await remote.WriteAsync(received, ct);
            await stream.ReadExactlyAsync(sent, ct);
            if (!received.SequenceEqual(sent) || !Ready() || listener.Pending()) throw new InvalidDataException();
        }

        static TcpClient Bind() => new(new IPEndPoint(IPAddress.Loopback, 0));
        static int Source(TcpClient client) => ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        static TcpListener Listen(IPAddress address)
        {
            var listener = new TcpListener(address, 0) { ExclusiveAddressUse = true };
            listener.Start();
            return listener;
        }
    }
}
