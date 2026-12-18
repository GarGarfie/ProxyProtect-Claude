using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

namespace RouteProtect.Core;

internal enum ProbeResult { Ok, Timeout, Transport, Tls, ProxyAuthentication, ListenerLost, Failed }

internal sealed class Tunnel(int port) : ITunnel
{
    private Process? core;
    private Microsoft.Win32.SafeHandles.SafeFileHandle? job;
    private readonly CancellationTokenSource lifetime = new();
    private volatile string lastTlsIssuer = "", mitmKeyword = "";
    private volatile int lastClaudeStatusCode;
    private volatile bool exited;
    private bool disposed;
    internal CancellationToken Lifetime => lifetime.Token;
    internal RemoteChecks.ExitDetails Details { get; } = new();
    private static readonly NodeRatingClient ratingClient = new();
    private Task? ratingTask;
    public ExitMetadata? ExitFor(string ip) => Details.ForAddress(ip);
    public string LastAsn => Details.LastAsn;
    public string LastOrg => Details.LastOrg;
    // Guard renewals only read the cache. Extra provider I/O runs separately
    // and is cancelled together with this tunnel, even across a node switch.
    public NodeRatings RatingsFor(string ip)
    {
        if (!IPAddress.TryParse(ip, out var address) || !GuardProtocol.PublicIp(address))
            return NodeRatings.Empty;
        var credentials = RatingCredentialStore.Current;
        if (!credentials.HasScamalytics && !credentials.HasAbuseIpDb) return NodeRatings.Empty;
        var result = ratingClient.Get(address, credentials);
        if ((result.Scamalytics.State == RatingState.Pending || result.AbuseIpDb.State == RatingState.Pending)
            && ratingTask is not { IsCompleted: false })
            ratingTask = Task.Run(async () =>
            {
                try
                {
                    if (lifetime.IsCancellationRequested || !Healthy || Details.ForAddress(ip) is null ||
                        credentials != RatingCredentialStore.Current) return;
                    using var client = ViaTunnel();
                    await ratingClient.EnsureAsync(address, credentials, client, lifetime.Token);
                }
                catch (OperationCanceledException) { }
                catch (Exception) { /* Never propagate optional provider failures or log authenticated URLs. */ }
            });
        return result;
    }
    public string LastTlsIssuer => lastTlsIssuer;
    public string MitmWarning => string.IsNullOrEmpty(mitmKeyword)
        ? ""
        : L10n.T(
            $"检测到可疑 TLS 证书签发者（{mitmKeyword}），疑似被本机抓包工具或企业 SSL 解密代理拦截。",
            $"Suspicious TLS certificate issuer detected ({mitmKeyword}) — possible local MITM tool or corporate SSL inspection proxy.",
            $"Обнаружен подозрительный издатель TLS-сертификата ({mitmKeyword}) — возможен перехват MITM или корпоративным SSL-прокси.");
    public int LastClaudeStatusCode => lastClaudeStatusCode;
    public int Pid => core?.Id ?? 0;
    public bool Exited => exited;
    public bool Healthy
    {
        get
        {
            try
            {
                return core is { HasExited: false } process && LocalPorts.Owner(port) == process.Id
                    && !lifetime.IsCancellationRequested;
            }
            catch (InvalidOperationException) { return false; } // Concurrent revocation.
        }
    }

    public static JsonObject Configuration(ProxySnapshot snapshot, IPAddress? address, int localPort, string bind)
    {
        var proxy = (JsonObject)snapshot.Outbound.DeepClone();
        proxy["tag"] = "proxy";
        var inbound = new JsonObject
        {
            ["type"] = "http", ["listen"] = "127.0.0.1", ["listen_port"] = localPort
        };

        if (snapshot.UpstreamMode == "loopback")
        {
            string type = proxy["type"]?.ToString() ?? "";
            string server = proxy["server"]?.ToString() ?? "";
            int upstreamPort = proxy["server_port"] is JsonValue pv && pv.TryGetValue<int>(out int p) ? p : 0;
            if (type is not ("http" or "socks") || server != "127.0.0.1" ||
                upstreamPort is < 1 or > 65535 || upstreamPort == localPort)
                throw new AdapterError(L10n.T("本机上游代理配置无效。", "Invalid local upstream proxy configuration.", "Неверная конфигурация локального прокси."));
            return new JsonObject
            {
                ["log"] = new JsonObject { ["disabled"] = true },
                ["inbounds"] = new JsonArray(inbound),
                ["outbounds"] = new JsonArray(proxy),
                ["route"] = new JsonObject { ["final"] = "proxy" }
            };
        }

        if (snapshot.UpstreamMode == "interface")
        {
            string type = proxy["type"]?.ToString() ?? "";
            string iface = proxy["bind_interface"]?.ToString() ?? "";
            if (type != "direct" || string.IsNullOrWhiteSpace(iface))
                throw new AdapterError(L10n.T("VPN 虚拟网卡出站配置无效。", "Invalid VPN virtual adapter outbound configuration.", "Неверная исходящая конфигурация VPN-адаптера."));
            IPAddress? bindV4 = null, bindV6 = null;
            foreach (var rawIp in snapshot.WorkerLocalIps)
            {
                if (!IPAddress.TryParse(rawIp, out var parsed) || IPAddress.IsLoopback(parsed) || parsed.IsIPv4MappedToIPv6)
                    continue;
                if (parsed.AddressFamily == AddressFamily.InterNetwork && !parsed.Equals(IPAddress.Any))
                {
                    bindV4 ??= parsed;
                }
                else if (parsed.AddressFamily == AddressFamily.InterNetworkV6 &&
                         !parsed.IsIPv6LinkLocal && !parsed.Equals(IPAddress.IPv6Any))
                {
                    bindV6 ??= parsed.ScopeId != 0 ? new IPAddress(parsed.GetAddressBytes()) : parsed;
                }
            }
            if (bindV4 is not null) proxy["inet4_bind_address"] = bindV4.ToString();
            if (bindV6 is not null) proxy["inet6_bind_address"] = bindV6.ToString();
            return new JsonObject
            {
                ["log"] = new JsonObject { ["disabled"] = true },
                ["dns"] = new JsonObject
                {
                    ["strategy"] = "prefer_ipv4",
                    ["servers"] = new JsonArray(
                        new JsonObject { ["type"] = "https", ["tag"] = "doh-cf", ["server"] = "1.1.1.1", ["detour"] = "proxy" },
                        new JsonObject { ["type"] = "https", ["tag"] = "doh-google", ["server"] = "8.8.8.8", ["detour"] = "proxy" }
                    ),
                    ["final"] = "doh-cf"
                },
                ["inbounds"] = new JsonArray(inbound),
                ["outbounds"] = new JsonArray(proxy),
                ["route"] = new JsonObject
                {
                    ["final"] = "proxy",
                    ["default_domain_resolver"] = "doh-cf"
                }
            };
        }

        if (proxy["type"]?.ToString() is not ("shadowsocks" or "vless" or "trojan" or "vmess" or "hysteria2" or "tuic") ||
            address is null || !GuardProtocol.PublicIp(address))
            throw new AdapterError(L10n.T("不支持该节点类型或地址。", "Unsupported proxy node type or server address.", "Неподдерживаемый тип узла или адрес сервера."));
        proxy["server"] = address.ToString();
        if (bind != "") proxy["bind_interface"] = bind;
        return new JsonObject
        {
            ["log"] = new JsonObject { ["disabled"] = true },
            ["inbounds"] = new JsonArray(inbound),
            ["outbounds"] = new JsonArray(proxy),
            ["route"] = new JsonObject { ["final"] = "proxy" }
        };
    }

    public static async Task<IPAddress> Resolve(ProxySnapshot snapshot, CancellationToken token)
    {
        if (snapshot.UpstreamMode == "loopback") return IPAddress.Loopback;
        var host = snapshot.Outbound["server"]!.GetValue<string>();
        var ips = IPAddress.TryParse(host, out var parsed) ? [parsed] : await Dns.GetHostAddressesAsync(host, token);
        return ips.Where(GuardProtocol.PublicIp).OrderBy(a => a.AddressFamily != AddressFamily.InterNetwork)
            .FirstOrDefault() ?? throw new AdapterError(L10n.T("节点地址未解析为公共地址，请检查 DNS 或 TUN 设置。", "Node host did not resolve to a public IP; check DNS or TUN settings.", "Адрес узла не разрешился в публичный IP; проверьте DNS или TUN."));
    }

    internal static async Task<IPAddress?> ResolveUpstream(ProxySnapshot snapshot, CancellationToken token) =>
        snapshot.UpstreamMode switch
        {
            "loopback" => IPAddress.Loopback,
            "interface" => null,
            _ => await Resolve(snapshot, token)
        };

    public async Task Start(JsonObject config, CancellationToken token)
    {
        using (var file = File.OpenRead(GuardProtocol.Worker))
            if (Convert.ToHexString(await SHA256.HashDataAsync(file, token)) != GuardProtocol.WorkerHash)
                throw new AdapterError(L10n.T("专用代理程序完整性校验失败。", "Dedicated proxy binary integrity verification failed.", "Ошибка проверки целостности исполняемого файла выделенного прокси."));

        var info = new ProcessStartInfo(GuardProtocol.Worker, "run -c stdin")
        {
            UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(GuardProtocol.Worker)!,
            RedirectStandardInput = true, RedirectStandardError = true, RedirectStandardOutput = true,
            StandardInputEncoding = new UTF8Encoding(false)
        };
        foreach (var name in new[] { "ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY" }) info.Environment.Remove(name);
        core = Process.Start(info) ?? throw new AdapterError(L10n.T("无法启动专用代理。", "Failed to start dedicated proxy.", "Не удалось запустить выделенный прокси."));
        job = WorkerJob.Attach(core);
        core.BeginErrorReadLine();
        core.BeginOutputReadLine();
        await core.StandardInput.WriteAsync(config.ToJsonString().AsMemory(), token);
        core.StandardInput.Close();
        for (int i = 0; i < 40 && !core.HasExited; ++i)
        {
            if (Healthy) return;
            await Task.Delay(50, token);
        }
        throw new AdapterError(L10n.T("专用代理启动失败或监听端口归属不一致。", "Dedicated proxy failed to start or port ownership mismatch.", "Сбой запуска выделенного прокси или несоответствие владельца порта."));
    }

    // All checks share the same PID-verified local endpoint. Never resolve the destination on this side.
    internal async ValueTask<NetworkStream> ConnectLocal(CancellationToken token)
    {
        if (!Healthy) throw new IOException();
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, token);
            if (!Healthy) throw new IOException();
            return new NetworkStream(socket, true);
        }
        catch { socket.Dispose(); throw; }
    }

    // Keep normal TLS hostname, server EKU and trust checks. Avoid side requests for missing issuers.
    internal static SslClientAuthenticationOptions TlsOptions(Action<string>? onIssuer = null)
    {
        var options = new SslClientAuthenticationOptions
        {
            CertificateChainPolicy = new()
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
                ApplicationPolicy = { new Oid("1.3.6.1.5.5.7.3.1") }
            }
        };
        if (onIssuer is not null)
        {
            options.RemoteCertificateValidationCallback = (_, cert, _, errors) =>
            {
                if (cert is not null)
                {
                    try { onIssuer(cert.Issuer ?? ""); }
                    catch { }
                }
                return errors == SslPolicyErrors.None;
            };
        }
        return options;
    }

    private void CaptureTlsIssuer(string issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer)) return;
        lastTlsIssuer = issuer;
        var (suspicious, keyword) = ExitPolicy.DetectSuspiciousTlsIssuer(issuer);
        mitmKeyword = suspicious ? keyword : "";
    }

    internal HttpClient ViaTunnel(Action<string>? onIssuer = null)
    {
        var handler = new SocketsHttpHandler
        {
            Proxy = new WebProxy(IPAddress.Loopback.ToString(), port),
            UseProxy = true, AllowAutoRedirect = false, UseCookies = false,
            ActivityHeadersPropagator = null,
            SslOptions = TlsOptions(onIssuer),
            MaxResponseHeadersLength = 32,
            ConnectCallback = async (ctx, token) =>
            {
                if (ctx.DnsEndPoint.Host != "127.0.0.1" || ctx.DnsEndPoint.Port != port)
                    throw new IOException();
                return await ConnectLocal(token);
            }
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5), MaxResponseContentBufferSize = 16384 };
    }

    internal static bool IsCloudflareChallenge(HttpResponseMessage response) =>
        response.Headers.TryGetValues("cf-mitigated", out var values) &&
        values.Contains("challenge", StringComparer.OrdinalIgnoreCase);

    internal static ProbeResult ClassifyProbeFailure(Exception error) => error switch
    {
        OperationCanceledException or TimeoutException => ProbeResult.Timeout,
        HttpRequestException { StatusCode: HttpStatusCode.ProxyAuthenticationRequired } => ProbeResult.ProxyAuthentication,
        HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => ProbeResult.Tls,
        HttpRequestException or IOException or SocketException => ProbeResult.Transport,
        _ => ProbeResult.Failed
    };

    public async Task<ProbeResult> Probe(CancellationToken token, bool confirm = false)
    {
        try
        {
            using var both = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token, token);
            using var client = ViaTunnel(CaptureTlsIssuer);
            // Recheck a transient HEAD failure with a fresh connection to the same
            // HTTPS origin. Only the response headers are needed in either case.
            if (confirm) client.Timeout = TimeSpan.FromSeconds(8);
            using var request = new HttpRequestMessage(confirm ? HttpMethod.Get : HttpMethod.Head, "https://claude.ai/");
            using var result = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, both.Token);
            lastClaudeStatusCode = result.StatusCode == HttpStatusCode.Forbidden && IsCloudflareChallenge(result)
                ? 0
                : (int)result.StatusCode;
            // A TLS-authenticated HTTP error still establishes the tunnel. It is not an account check.
            if (!Healthy) return ProbeResult.ListenerLost;
            return result.StatusCode == HttpStatusCode.ProxyAuthenticationRequired
                ? ProbeResult.ProxyAuthentication : ProbeResult.Ok;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            return Healthy ? ClassifyProbeFailure(error) : ProbeResult.ListenerLost;
        }
    }

    internal static bool TryParseCloudflareTrace(string? body, out IPAddress? ip, out string country)
    {
        ip = null;
        country = "";
        if (string.IsNullOrWhiteSpace(body)) return false;
        foreach (var raw in body.Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith("ip=", StringComparison.Ordinal))
            {
                string val = line[3..].Trim();
                if (!val.Contains('%') && IPAddress.TryParse(val, out var parsed) && GuardProtocol.PublicIp(parsed))
                    ip = parsed;
            }
            else if (line.StartsWith("loc=", StringComparison.Ordinal))
            {
                string loc = line[4..].Trim().ToUpperInvariant();
                if (loc.Length == 2 && char.IsAsciiLetterUpper(loc[0]) && char.IsAsciiLetterUpper(loc[1]) &&
                    loc is not ("XX" or "T1"))
                    country = loc;
            }
        }
        return ip is not null;
    }

    // Under split routing, fallback endpoints can see a different exit.
    // Never attach a country from another address to the observed primary IP.
    internal static bool AcceptExitCountry(IPAddress? primary, IPAddress? candidate, string code) =>
        candidate is not null && (primary is null || primary.Equals(candidate)) &&
        code.Length == 2 && code.All(char.IsAsciiLetterUpper) && code != "XX";

    public async Task<(string Ip, string Country)> Lookup()
    {
        try
        {
            using var client = ViaTunnel(CaptureTlsIssuer);
            IPAddress? resolvedIp = null;
            string resolvedCountry = "";

            // 1. Primary: claude.ai/cdn-cgi/trace (reflects the exact exit IP & country seen by Anthropic/Cloudflare).
            try
            {
                using var traceResp = await client.GetAsync("https://claude.ai/cdn-cgi/trace", lifetime.Token);
                lastClaudeStatusCode = traceResp.StatusCode == HttpStatusCode.Forbidden && IsCloudflareChallenge(traceResp)
                    ? 0
                    : (int)traceResp.StatusCode;
                if (traceResp.IsSuccessStatusCode)
                {
                    string body = await traceResp.Content.ReadAsStringAsync(lifetime.Token);
                    if (TryParseCloudflareTrace(body, out var traceIp, out var traceCountry))
                    {
                        resolvedIp = traceIp;
                        resolvedCountry = traceCountry;
                    }
                }
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { return ("", ""); }
            catch { }

            // 2. Cross-check / Fallback 1: api.country.is (if trace failed or loc was missing/XX/T1).
            if (resolvedIp is null || resolvedCountry.Length != 2)
            {
                try
                {
                    var json = JsonNode.Parse(await client.GetStringAsync("https://api.country.is/", lifetime.Token));
                    if (IPAddress.TryParse(json?["ip"]?.ToString(), out var apiIp) && GuardProtocol.PublicIp(apiIp))
                    {
                        var code = (json?["country"]?.ToString() ?? "").Trim().ToUpperInvariant();
                        if (AcceptExitCountry(resolvedIp, apiIp, code))
                        {
                            resolvedIp ??= apiIp;
                            resolvedCountry = code;
                        }
                    }
                }
                catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { return ("", ""); }
                catch { }
            }

            // 3. Fallback 2: 1.1.1.1/cdn-cgi/trace (resilience against single-endpoint rate limits).
            if (resolvedIp is null || resolvedCountry.Length != 2)
            {
                try
                {
                    using var cfResp = await client.GetAsync("https://1.1.1.1/cdn-cgi/trace", lifetime.Token);
                    if (cfResp.IsSuccessStatusCode)
                    {
                        string body = await cfResp.Content.ReadAsStringAsync(lifetime.Token);
                        if (TryParseCloudflareTrace(body, out var cfIp, out var cfCountry) &&
                            AcceptExitCountry(resolvedIp, cfIp, cfCountry))
                        {
                            resolvedIp ??= cfIp;
                            resolvedCountry = cfCountry;
                        }
                    }
                }
                catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { return ("", ""); }
                catch { }
            }

            if (resolvedIp is null || resolvedCountry.Length != 2 || !Healthy)
                return ("", "");

            try { await Details.ResolveLocation(resolvedIp, resolvedCountry, client, lifetime.Token); }
            catch { }
            if (!Healthy) return ("", "");
            return (resolvedIp.ToString(), resolvedCountry);
        }
        catch { return ("", ""); }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        lifetime.Cancel();
        job?.Dispose();
        if (core is { } child)
        {
            bool childExited = false;
            try
            {
                if (!child.HasExited)
                {
                    child.Kill();
                    child.WaitForExit(500);
                }
                childExited = child.HasExited;
            }
            catch (Exception) { /* The independent WFP lease is dropped on all error paths. */ }
            child.Dispose();
            core = null;
            if (childExited) exited = true;
        }
        else
        {
            exited = true;
        }
    }
}
