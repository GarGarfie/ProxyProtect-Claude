using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using static RouteProtect.Core.ManagedRouteSelfTest;

namespace RouteProtect.Core;

// Opt-in only. A private test child has a loopback-only WFP baseline. Neither
// the real Desktop listener nor the production worker is reconfigured or stopped.
public static class LiveRouteTest
{
    private const string Host = "cloudflare-dns.com";

    public static Task<ManagedRouteTestReport> RunAsync(CancellationToken token) =>
        RunAsync(token, () => DiagnosticPipe.QueryChannelAsync(1500));

    internal static bool SameLease(ChannelInfo first, ChannelInfo next) =>
        first is { Ready: true, State: nameof(GuardState.Protected), RouteTestReady: true, Port: >= 30000 and <= 46000 } &&
        !string.IsNullOrWhiteSpace(first.ChannelId) &&
        next is { Ready: true, State: nameof(GuardState.Protected), RouteTestReady: true } &&
        first.ChannelId == next.ChannelId && first.Port == next.Port;

    internal static async Task<ManagedRouteTestReport> RunAsync(CancellationToken token, Func<Task<ChannelInfo>> status)
    {
        token.ThrowIfCancellationRequested();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        lifetime.CancelAfter(TimeSpan.FromSeconds(55));
        var ct = lifetime.Token;
        var details = new List<string>
        {
            L10n.T("仅验证独立测试进程、专用通道和测试入口的断开恢复。未验证 Claude 或 Windows 原生选路。",
                "Tests a separate process, the dedicated channel and test endpoint recovery. Claude and native Windows routing remain untested.",
                "Проверяется отдельный процесс, выделенный канал и восстановление тестового входа. Claude и маршрутизация Windows не проверяются.")
        };
        var stage = L10n.T("需要已安装并运行的匹配版本、有效的保护通道和受限的测试内核。",
            "Requires a matching installed client, an active protected channel and a restricted test engine.",
            "Нужны установленный клиент той же версии, активный защищённый канал и изолированное тестовое ядро.");
        try
        {
            var lease = await status().WaitAsync(ct);
            if (!SameLease(lease, lease)) throw new IOException();
            int pid = LocalPorts.Owner(lease.Port);
            if (pid <= 4) throw new IOException();
            using var worker = Process.GetProcessById(pid);
            using var mainImage = await PinAsync(GuardProtocol.Worker, ct);
            using var testImage = await PinAsync(GuardProtocol.RouteTestWorker, ct);
            bool Current()
            {
                try
                {
                    return !ct.IsCancellationRequested && !worker.HasExited && LocalPorts.Owner(lease.Port) == pid &&
                        string.Equals(LocalPorts.ProcessImagePath(pid), GuardProtocol.Worker, StringComparison.OrdinalIgnoreCase);
                }
                catch { return false; }
            }
            async Task Recheck()
            {
                if (!Current() || !SameLease(lease, await status().WaitAsync(ct)) || !Current())
                    throw new IOException();
            }
            await Recheck();
            using var watch = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var monitor = MonitorAsync();
            async Task MonitorAsync()
            {
                try
                {
                    while (true)
                    {
                        await Task.Delay(1000, watch.Token);
                        if (!SameLease(lease, await status().WaitAsync(watch.Token)) || !Current())
                        {
                            lifetime.Cancel();
                            return;
                        }
                    }
                }
                catch (OperationCanceledException) when (watch.IsCancellationRequested) { }
                catch { lifetime.Cancel(); }
            }
            try
            {
                await ExerciseAsync(lease.Port, Current, details, message => stage = message, ct);
                await Recheck();
            }
            finally
            {
                watch.Cancel();
                await monitor;
            }
            ct.ThrowIfCancellationRequested();
            return new(true, L10n.T("专用通道联网验证通过", "Dedicated channel test passed",
                "Проверка выделенного канала пройдена"), details.ToArray());
        }
        catch (Exception)
        {
            token.ThrowIfCancellationRequested();
            details.Add(stage);
            if (ct.IsCancellationRequested)
                details.Add(L10n.T("验证超时或通道状态已变化。", "Timed out or channel changed.",
                    "Время истекло или состояние канала изменилось."));
            return new(false, L10n.T("专用通道联网验证未通过", "Dedicated channel test did not pass",
                "Проверка выделенного канала не пройдена"), details.ToArray());
        }
    }

    internal static async Task<FileStream> PinAsync(string path, CancellationToken token)
    {
        if (!ClaudeCode.IsSafeLocalFile(path)) throw new IOException();
        var file = File.OpenRead(path);
        try
        {
            if (Convert.ToHexString(await SHA256.HashDataAsync(file, token)) != GuardProtocol.WorkerHash)
                throw new InvalidDataException();
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    // Only the pre-bound test sockets owned by this process may use the child.
    // The child can only forward to the local test endpoint. No DNS or proxy
    // credentials, user-provided host names or node configuration reach it.
    internal static string ChildConfig(int local, int target, params int[] source)
    {
        if (local is < 1 or > 65535 || target is < 1 or > 65535 || local == target ||
            source.Length is < 1 or > 3 || source.Any(p => p is < 1 or > 65535 || p == target || p == local) ||
            source.Distinct().Count() != source.Length) throw new ArgumentException();
        return JsonSerializer.Serialize(new
        {
            log = new { disabled = true },
            inbounds = new[] { new { type = "direct", network = "tcp", listen = "127.0.0.1",
                listen_port = local, override_address = "127.0.0.1", override_port = target } },
            outbounds = new[] { new { type = "direct", tag = "test-inlet" } },
            route = new
            {
                find_process = true,
                rules = new object[]
                {
                    new { process_path = new[] { Environment.ProcessPath ?? throw new IOException() },
                        source_port = source, ip_cidr = new[] { "127.0.0.1/32" }, port = target,
                        network = "tcp", action = "route", outbound = "test-inlet" },
                    new { action = "reject" }
                }
            }
        });
    }

    internal static async Task ExerciseAsync(int workerPort, Func<bool> current, List<string> details,
        Action<string> stage, CancellationToken token)
    {
        static int Local(TcpClient socket) => ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
        using var first = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var during = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var recovered = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var frontend = Reserve();
        int local = Port(frontend);
        int gatePort = 0, testPid = 0, wrongSource = 0;
        var denied = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool Authorize(int clientPort)
        {
            bool ok = TrafficMonitor.VerifiedRouteTestFlow(clientPort, gatePort, Volatile.Read(ref testPid));
            if (!ok && clientPort == Volatile.Read(ref wrongSource)) denied.TrySetResult();
            return ok;
        }
        int permitted = 1;
        using var initialGate = new DesktopIngressRelay(0, workerPort,
            () => Volatile.Read(ref permitted) == 1 && current(), Authorize, null, Host);
        gatePort = initialGate.Port;
        string config = ChildConfig(local, gatePort, Local(first), Local(during), Local(recovered));
        frontend.Stop();
        using var engine = await Engine.StartAsync(GuardProtocol.RouteTestWorker, local, config, token);
        Volatile.Write(ref testPid, engine.Pid);
        for (int round = 0; round < 2; round++)
        {
            stage(round == 0
                ? L10n.T("无法验证测试内核、进程归属或访问限制。", "Test process or access restriction unverified.",
                    "Не удалось подтвердить процесс или ограничения доступа.")
                : L10n.T("恢复测试入口后未收到有效的 HTTPS 响应。", "No valid HTTPS reply after restoring the test endpoint.",
                    "Нет ответа HTTPS после восстановления тестового входа."));
            var probe = round == 0 ? first : recovered;
            using var gate = round == 0 ? initialGate :
                new DesktopIngressRelay(gatePort, workerPort, current, Authorize, null, Host);
            gate.Activate();

            if (round == 0)
            {
                // This process has a different PID. Its direct attempt must
                // be explicitly rejected before the relay can perform DNS.
                using var stranger = new TcpClient(new IPEndPoint(IPAddress.Loopback, 0));
                Volatile.Write(ref wrongSource, ((IPEndPoint)stranger.Client.LocalEndPoint!).Port);
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(4000);
                await stranger.ConnectAsync(IPAddress.Loopback, gatePort, limit.Token);
                await denied.Task.WaitAsync(limit.Token);
                await ExpectClosedAsync(stranger.GetStream(), limit.Token);
                details.Add(L10n.T("未授权的进程连接已被测试入口拒绝。", "Test endpoint rejected an unauthorized process.",
                    "Тестовый вход отклонил подключение постороннего процесса."));
                stage(L10n.T("独立测试进程未能完成专用 DNS 解析或 TLS 握手。",
                    "The test process could not complete dedicated DNS or TLS.",
                    "Тестовый процесс не смог выполнить DNS-запрос или установить TLS."));
            }

            if (!current() || !engine.Listening || !gate.Healthy) throw new IOException();
            await probe.ConnectAsync(IPAddress.Loopback, local, token);
            using var tls = new SslStream(probe.GetStream());
            var options = Tunnel.TlsOptions();
            options.TargetHost = Host;
            await tls.AuthenticateAsClientAsync(options, token);
            if (!current() || !engine.Listening || !gate.Healthy) throw new IOException();
            if (round == 0)
            {
                details.Add(L10n.T("已核对测试进程双向 TCP 连接，经专用通道完成 Cloudflare DoH 及 TLS 握手。",
                    "Verified the test process TCP pair, Cloudflare DoH and TLS through the dedicated channel.",
                    "Подтверждены TCP-соединения тестового процесса, Cloudflare DoH и TLS через выделенный канал."));
                stage(L10n.T("未能确认测试入口撤销后旧连接关闭、新连接被拒绝。",
                    "Could not verify old and new connections after test endpoint revocation.",
                    "Не удалось проверить закрытие старого и отказ в новом подключении после отзыва доступа."));
                if (probe.Client.Poll(0, SelectMode.SelectRead) && probe.Available == 0) throw new IOException();
                Volatile.Write(ref permitted, 0);
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(9000);
                int read;
                try { read = await tls.ReadAsync(new byte[1], limit.Token); }
                catch (IOException) when (!limit.IsCancellationRequested) { read = 0; }
                if (read != 0) throw new InvalidDataException();
                if (gate.Healthy || !engine.Listening || !current() || !LocalPorts.IsFree(gatePort)) throw new IOException();
                using var retry = new TcpClient(AddressFamily.InterNetwork);
                try
                {
                    await retry.ConnectAsync(IPAddress.Loopback, gatePort, limit.Token);
                    throw new IOException();
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused) { }
                // The actual allowed child must also reject a new request while
                // its upstream gate is absent. Keep this PID throughout recovery.
                await during.ConnectAsync(IPAddress.Loopback, local, limit.Token);
                var retryStream = during.GetStream();
                try { await retryStream.WriteAsync(new byte[] { 0x16 }, limit.Token); }
                catch (IOException) when (!limit.IsCancellationRequested) { }
                await ExpectClosedAsync(retryStream, limit.Token);
                if (!current() || !engine.Listening || !LocalPorts.IsFree(gatePort)) throw new IOException();
                details.Add(L10n.T("仅撤销测试入口，旧连接已关闭，新连接被拒绝。",
                    "Only the test endpoint was revoked. Existing stream closed and new connection refused.",
                    "Отключён только тестовый вход. Старое соединение закрыто, новое отклонено."));
                continue;
            }
            await tls.WriteAsync("HEAD / HTTP/1.1\r\nHost: cloudflare-dns.com\r\nConnection: close\r\n\r\n"u8.ToArray(), token);
            var header = new byte[13];
            await tls.ReadExactlyAsync(header, token);
            if (!current() || !engine.Listening || !gate.Healthy || !ValidResponse(header)) throw new IOException();
            details.Add(L10n.T("测试入口在原端口恢复，新的 HTTPS 请求收到有效响应。",
                "Test endpoint restored on the same port. Fresh HTTPS request succeeded.",
                "Тестовый вход восстановлен на том же порту. Получен ответ на новый запрос HTTPS."));
        }
    }

    internal static bool ValidResponse(ReadOnlySpan<byte> response) =>
        response.Length >= 13 && response.StartsWith("HTTP/1.1 "u8) && response[9] is (byte)'2' or (byte)'3' &&
        response[10] is >= (byte)'0' and <= (byte)'9' && response[11] is >= (byte)'0' and <= (byte)'9' &&
        response[12] == ' ';
}
