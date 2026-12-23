using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

public sealed record ManagedRouteTestReport(bool Passed, string Summary, string[] Details);

/// <summary>Exercise only the post-capture TCP rules, using an isolated loopback fixture.</summary>
public static class ManagedRouteSelfTest
{
    public static Task<ManagedRouteTestReport> RunAsync(CancellationToken token) =>
        Task.Run(() => RunAsync(null, token), token);

    // Tests supply the binary location but cannot override its required hash or supply configuration.
    internal static async Task<ManagedRouteTestReport> RunAsync(string? path, CancellationToken token,
        Func<ChannelInfo>? status = null)
    {
        token.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        var details = new List<string>
        {
            L10n.T("仅测试本机回环 TCP。未使用 Claude、真实节点、TUN 或系统选路，未验证 Claude 实际保护。",
            "Local TCP loopback only. No Claude, real node, TUN or system routing. Live Claude protection is untested.",
            "Только локальные TCP-подключения. Без Claude, реального узла, TUN и системной маршрутизации. Защита Claude не проверялась.")
        };
        var stage = L10n.T("无法验证本地内核路径或 SHA-256。请检查安装包。",
            "Cannot verify the local engine path or its SHA-256. Check the installation.",
            "Не удалось проверить локальный путь к ядру или его SHA-256. Проверьте установку.");
        try
        {
            path ??= await ManagedRouteCheck.ResolveTestWorkerAsync(ct, status);
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(path))
            {
                details.Add(L10n.T("无法确认独立自测内核可用。安装版请更新并启用保护服务，便携版请使用完整的发行包。当前保护保持不变。",
                    "Test engine unavailable. Update and enable the protection service, or use the full portable package. Current protection is unchanged.",
                    "Тестовое ядро недоступно. Обновите и включите службу защиты или используйте полный портативный пакет. Защита не изменена."));
                return new(false, L10n.T("本机回环自测不可用", "Loopback test unavailable", "Локальная проверка недоступна"), details.ToArray());
            }
            // Hold the read lock until all workers have exited. Never copy or relocate the worker at runtime.
            path = Path.GetFullPath(path);
            if (!ClaudeCode.IsSafeLocalFile(path)) throw new InvalidDataException();
            using var binary = File.OpenRead(path);
            if (Convert.ToHexString(await SHA256.HashDataAsync(binary, ct)) != GuardProtocol.WorkerHash)
                throw new InvalidDataException();
            ct.ThrowIfCancellationRequested();
            // A second PID at the service's worker path would be classified as an old worker
            // by TrafficMonitor. Never perturb a live lease or try to override persistent WFP.
            if (path.Equals(GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase) &&
                !WindowsGuard.ServiceAbsentOrDisabled())
            {
                details.Add(L10n.T("测试内核与保护服务共用路径，回环测试可能中断当前保护。已跳过测试，保护规则保持不变。",
                    "The test and guard share an engine path. Skipped to avoid interrupting protection. Rules remain unchanged.",
                    "Тест и служба используют один путь к ядру. Проверка пропущена, чтобы не прерывать защиту. Правила не изменены."));
                return new(false, L10n.T("本机回环自测不可用", "Loopback test unavailable", "Локальная проверка недоступна"), details.ToArray());
            }
            stage = L10n.T("无法创建本机测试配置或监听端口。", "Cannot prepare local configuration or listeners.",
                "Не удалось подготовить локальную конфигурацию или открыть порты.");
            await ExerciseAsync(path, details, message => stage = message, ct);
            if (path.Equals(GuardProtocol.RouteTestWorker, StringComparison.OrdinalIgnoreCase))
            {
                stage = L10n.T("无法确认受限测试进程与普通进程的回环隔离。请检查保护服务和本机回环。",
                    "Cannot verify loopback isolation. Check the guard and loopback availability.",
                    "Не удалось подтвердить разделение процессов. Проверьте службу и локальные подключения.");
                await LocalRouteIsolation.VerifyAsync(path, details, ct);
                var confirmed = status != null ? status() : await DiagnosticPipe.QueryChannelAsync(1500).WaitAsync(ct);
                if (!confirmed.RouteTestReady) throw new IOException();
            }
            ct.ThrowIfCancellationRequested();
            return new(true, L10n.T("本机回环自测通过", "Loopback test passed", "Локальная проверка пройдена"), details.ToArray());
        }
        catch (Exception ex)
        {
            token.ThrowIfCancellationRequested();
            // Never leak runtime diagnostics, paths, or even the temporary test secret to the report.
            details.Add(stage);
            if (ex is OperationCanceledException or TimeoutException)
                details.Add(L10n.T("等待超时，未能完成验证。", "Verification timed out.", "Время проверки истекло."));
            return new(false, L10n.T("本机回环自测未通过", "Loopback test did not pass", "Локальная проверка не пройдена"), details.ToArray());
        }
    }

    static async Task ExerciseAsync(string exe, List<string> details, Action<string> stage, CancellationToken token)
    {
        using var target = Reserve();
        using var upstream = Reserve();
        using var frontend = Reserve();
        int destination = Port(target), serverPort = Port(upstream), localPort = Port(frontend);
        string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        string desktop = Path.Combine(GuardProtocol.WindowsAppsRoot, "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc",
            "app", "Claude.exe");
        string testPath = Environment.ProcessPath ?? throw new InvalidOperationException("Missing test process image.");
        var snapshot = new ProxySnapshot
        {
            Mode = "Rule", Node = "fixture", Port = localPort, ApiPort = 0, Revision = "fixture",
            Outbound = new JsonObject
            {
                ["type"] = "shadowsocks", ["server"] = "1.1.1.1", ["server_port"] = serverPort,
                ["method"] = Method, ["password"] = secret, ["network"] = "tcp"
            }
        };
        var plan = ManagedRoutePlan.Create(snapshot, IPAddress.Parse("1.1.1.1"), [desktop]);
        var inbound = plan["inbounds"]!.AsArray().Single()!.AsObject();
        var outbound = plan["outbounds"]!.AsArray().Single()!.AsObject();
        var rules = plan["route"]!["rules"]!.AsArray();
        var allow = rules[0]!.AsObject();
        if (plan.Count != 4 || plan["log"]?["disabled"]?.GetValue<bool>() != true ||
            plan["route"]?["find_process"]?.GetValue<bool>() != true ||
            inbound.Text("type") != "tun" || inbound.Text("tag") != "managed-in" ||
            outbound.Text("type") != "shadowsocks" || outbound.Text("tag") != "proxy" ||
            outbound.Text("network") != "tcp" || outbound.Port("server_port") != serverPort || rules.Count != 2 ||
            allow.Text("action") != "route" || allow.Text("outbound") != "proxy" ||
            allow.Text("inbound") != "managed-in" || allow.Text("network") != "tcp" || allow.Port("port") != 443 ||
            allow["process_path"]!.AsArray().Single()!.GetValue<string>() != desktop ||
            rules[1]!.AsObject().Text("action") != "reject")
            throw new InvalidDataException("Unexpected managed route plan.");

        // Never start the generated TUN or send the placeholder to an engine. Substitute
        // only the listener, loopback endpoints and test identity before serialization.
        outbound["server"] = "127.0.0.1";
        plan["inbounds"] = new JsonArray(new JsonObject
        {
            ["type"] = "direct", ["tag"] = "managed-in", ["network"] = "tcp",
            ["listen"] = "127.0.0.1", ["listen_port"] = localPort,
            ["override_address"] = "127.0.0.1", ["override_port"] = destination
        });
        string Fixture(TcpListener listener, int port, string path)
        {
            plan["inbounds"]![0]!["listen_port"] = Port(listener);
            allow["port"] = port;
            allow["process_path"] = new JsonArray(path);
            var json = plan.ToJsonString();
            if (json.Contains("1.1.1.1", StringComparison.Ordinal))
                throw new InvalidDataException("Unexpected public endpoint in managed route fixture.");
            return json;
        }

        stage(L10n.T("未能启动测试内核或完成双向通信。当前保护规则可能限制内核回环连接，规则保持不变。",
            "Worker startup or data exchange failed. Existing rules may restrict worker loopback traffic and remain unchanged.",
            "Не удалось запустить ядро или обменяться данными. Действующие правила могут ограничивать локальный трафик. Правила не изменены."));
        string serverConfig = Server(serverPort, destination, secret);
        upstream.Stop();
        using var server = await Engine.StartAsync(exe, serverPort, serverConfig, token);
        using var allowed = await StartClient(frontend, destination, testPath);
        using var client = new TcpClient(AddressFamily.InterNetwork);
        using var firstPeer = await Exchange(client, server);
        details.Add(L10n.T("双向数据校验通过。", "Payloads verified in both directions.", "Данные проверены в обоих направлениях."));

        // Same target and live upstream. Only the process path or allowed port changes.
        stage(L10n.T("无法确认进程不匹配时已拒绝连接。", "Process mismatch rejection unconfirmed.",
            "Не удалось подтвердить блокировку при несовпадении процесса."));
        using (var wrongProcess = Reserve())
        using (var worker = await StartClient(wrongProcess, destination, testPath + ".invalid"))
            await ExpectRejected(worker, serverExpected: true);
        details.Add(L10n.T("进程不匹配，连接被拒绝。", "Mismatched process rejected.", "Соединение другого процесса отклонено."));

        stage(L10n.T("无法确认端口不匹配时已拒绝连接。", "Port mismatch rejection unconfirmed.",
            "Не удалось подтвердить блокировку при несовпадении порта."));
        using (var wrongPort = Reserve())
        using (var worker = await StartClient(wrongPort, localPort, testPath))
            await ExpectRejected(worker, serverExpected: true);
        details.Add(L10n.T("端口不匹配，连接被拒绝。", "Mismatched port rejected.", "Соединение с другим портом отклонено."));

        stage(L10n.T("未能确认节点停止时旧连接已关闭。", "Could not confirm closure of the existing stream on node loss.",
            "Не удалось подтвердить закрытие соединения после остановки узла."));
        if (!server.Listening || !allowed.Listening) throw new IOException();
        var probe = RandomNumberGenerator.GetBytes(32);
        await client.GetStream().WriteAsync(probe, token);
        await VerifyPayload(client.GetStream(), firstPeer.GetStream(), probe, token);
        server.Stop();
        await ExpectClosedAsync(client.GetStream(), token);
        await ExpectClosedAsync(firstPeer.GetStream(), token);
        details.Add(L10n.T("模拟节点停止，旧连接已关闭。", "Existing stream closed on test node loss.",
            "При остановке тестового узла соединение закрылось."));

        stage(L10n.T("未能确认节点停止时新连接被拒绝。", "Could not confirm rejection of new traffic during outage.",
            "Не удалось подтвердить блокировку новых соединений при сбое."));
        await ExpectRejected(allowed, serverExpected: false);
        details.Add(L10n.T("节点停止期间，新连接被拒绝。", "New stream rejected during outage.",
            "Пока узел был недоступен, новое соединение было отклонено."));

        // Restart only the simulated upstream, on the same port and with the same ephemeral key.
        stage(L10n.T("模拟节点恢复后未能重新建立双向通信。", "Could not resume traffic after restarting the test node.",
            "После перезапуска тестового узла двусторонний обмен не восстановился."));
        using var recovered = await Engine.StartAsync(exe, serverPort, serverConfig, token);
        using var fresh = new TcpClient(AddressFamily.InterNetwork);
        using var recoveredPeer = await Exchange(fresh, recovered);
        details.Add(L10n.T("模拟节点恢复，新连接双向校验通过。", "New stream verified both ways after test node recovery.",
            "После восстановления узла проверен двусторонний обмен по новому соединению."));
        stage(L10n.T("未能确认所有测试进程已退出。", "Could not confirm that all test workers exited.",
            "Не удалось подтвердить завершение всех тестовых процессов."));

        Task<Engine> StartClient(TcpListener listener, int port, string path)
        {
            string config = Fixture(listener, port, path);
            int listenPort = Port(listener);
            listener.Stop();
            return Engine.StartAsync(exe, listenPort, config, token);
        }

        async Task<TcpClient> Exchange(TcpClient sender, Engine currentServer)
        {
            // Bound a blocked loopback attempt separately from the full test deadline.
            using var exchange = CancellationTokenSource.CreateLinkedTokenSource(token);
            exchange.CancelAfter(TimeSpan.FromSeconds(5));
            var ct = exchange.Token;
            if (!allowed.Listening || !currentServer.Listening || target.Pending()) throw new IOException();
            await sender.ConnectAsync(IPAddress.Loopback, localPort, ct);
            var stream = sender.GetStream();
            var challenge = RandomNumberGenerator.GetBytes(32);
            await stream.WriteAsync(challenge, ct);
            var peer = await target.AcceptTcpClientAsync(ct);
            try
            {
                await VerifyPayload(stream, peer.GetStream(), challenge, ct);
                if (!allowed.Listening || !currentServer.Listening) throw new IOException();
                return peer;
            }
            catch { peer.Dispose(); throw; }
        }

        static async Task VerifyPayload(NetworkStream stream, NetworkStream destination, byte[] challenge, CancellationToken ct)
        {
            var received = new byte[challenge.Length];
            await destination.ReadExactlyAsync(received, ct);
            if (!received.SequenceEqual(challenge)) throw new IOException();
            Array.Reverse(challenge);
            await destination.WriteAsync(challenge, ct);
            await stream.ReadExactlyAsync(received, ct);
            if (!received.SequenceEqual(challenge)) throw new IOException();
        }

        async Task ExpectRejected(Engine worker, bool serverExpected)
        {
            if (!worker.Listening || (serverExpected ? !server.Listening : LocalPorts.Owner(serverPort) != 0))
                throw new IOException();
            using var retry = new TcpClient(AddressFamily.InterNetwork);
            await retry.ConnectAsync(IPAddress.Loopback, worker.PortNumber, token);
            var retryStream = retry.GetStream();
            try { await retryStream.WriteAsync(RandomNumberGenerator.GetBytes(32), token); }
            catch (IOException) { }
            await ExpectClosedAsync(retryStream, token);
            await Task.Delay(100, token);
            if (target.Pending() || !worker.Listening ||
                (serverExpected ? !server.Listening : LocalPorts.Owner(serverPort) != 0))
                throw new IOException();
        }
    }

    internal const string Method = "aes-128-gcm";
    internal static string Server(int serverPort, int targetPort, string secret) => JsonSerializer.Serialize(new
    {
        log = new { disabled = true },
        inbounds = new[] { new { type = "shadowsocks", listen = "127.0.0.1", listen_port = serverPort,
            network = "tcp", method = Method, password = secret } },
        outbounds = new[] { new { type = "direct", tag = "fixture" } },
        route = new
        {
            rules = new object[]
            {
                new { ip_cidr = new[] { "127.0.0.1/32" }, port = targetPort, action = "route", outbound = "fixture" },
                new { action = "reject" }
            }
        }
    });

    internal static TcpListener Reserve()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        listener.Start();
        return listener;
    }

    internal static int Port(TcpListener listener) => ((IPEndPoint)listener.LocalEndpoint).Port;

    internal static async Task ExpectClosedAsync(NetworkStream stream, CancellationToken token)
    {
        try { if (await stream.ReadAsync(new byte[1], token) == 0) return; }
        catch (IOException) { return; }
        throw new InvalidDataException("Proxy delivered data after upstream was stopped.");
    }

    internal sealed class Engine(Process process, int port) : IDisposable
    {
        SafeFileHandle? job;
        public int PortNumber => port;
        internal int Pid => process.Id;
        public bool Listening => !process.HasExited && LocalPorts.Owner(port) == process.Id;

        public static async Task<Engine> StartAsync(string exe, int port, string config, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var info = new ProcessStartInfo(exe, "run -c stdin")
            {
                CreateNoWindow = true, UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe)!,
                RedirectStandardInput = true, RedirectStandardError = true, RedirectStandardOutput = true,
                StandardInputEncoding = new UTF8Encoding(false)
            };
            // Do not pass parent process secrets, proxy settings, or config overrides.
            info.Environment.Clear();
            info.Environment["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var process = Process.Start(info) ?? throw new IOException();
            var engine = new Engine(process, port);
            try
            {
                engine.job = WorkerJob.Attach(process);
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                await process.StandardInput.WriteAsync(config.AsMemory(), token);
                process.StandardInput.Close();
                while (!engine.Listening)
                {
                    if (process.HasExited) throw new IOException();
                    await Task.Delay(25, token);
                }
                return engine;
            }
            catch { engine.Dispose(); throw; }
        }

        public void Stop()
        {
            job?.Dispose(); // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if (job == null && !process.HasExited) process.Kill();
            if (!process.WaitForExit(3000)) throw new TimeoutException();
        }

        public void Dispose()
        {
            try { Stop(); }
            finally { process.Dispose(); }
        }
    }
}
