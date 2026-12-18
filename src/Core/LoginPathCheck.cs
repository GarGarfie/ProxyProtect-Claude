using System.IO.Enumeration;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace RouteProtect.Core;

public sealed record LoginPathObservation(string? Ip, int? Port, string Status, string? Source = null);
public sealed record LoginPathReport(LoginPathObservation SystemPath, LoginPathObservation DedicatedPath,
    bool? SameExit, DateTimeOffset CheckedAt)
{
    public bool? MatchesRecordedExit(string recorded) =>
        IPAddress.TryParse(recorded, out var existing) && IPAddress.TryParse(DedicatedPath.Ip, out var observed)
        && existing.AddressFamily == observed.AddressFamily ? existing.Equals(observed) : null;
}

// On demand only. Neither a browser session nor a Claude login URL is needed for this check.
public static class LoginPathCheck
{
    private static readonly Uri[] Services = [new("https://icanhazip.com/"), new("https://api.ipify.org/")];
    private static readonly string[] Hosts = [.. ExitPolicy.EcosystemDomains, "auth.claude.ai",
        "login.claude.ai", "console.anthropic.com", .. Services.Select(uri => uri.Host)];

    public static Task<LoginPathReport> RunAsync(int dedicatedPort, CancellationToken token) =>
        Task.Run(async () =>
        {
            if (dedicatedPort is < 30000 or > 46000) return NotReady();
            int pid = LocalPorts.Owner(dedicatedPort);
            if (pid <= 0 || !string.Equals(LocalPorts.ProcessImagePath(pid), GuardProtocol.Worker,
                    StringComparison.OrdinalIgnoreCase)) return NotReady();

            var proxy = ReadSystemProxy(dedicatedPort);
            using var dedicated = Client(Handler(dedicatedPort, pid));
            using var system = proxy.Issue is null ? Client(Handler(proxy.Port, proxy.Owner)) : null;
            return await Inspect(
                new(dedicatedPort, dedicated, () => LocalPorts.Owner(dedicatedPort) == pid),
                system is null ? null : new(proxy.Port, system, () => ReadSystemProxy(dedicatedPort) == proxy),
                proxy.Issue, token);
        }, token);

    private static LoginPathReport NotReady() => new(
        new(null, null, L10n.T("未检测", "Not checked", "Проверка не выполнена")),
        new(null, null, L10n.T("专用通道未就绪或已变更", "Tunnel unavailable or changed", "Туннель недоступен или изменился")),
        null, DateTimeOffset.Now);

    // Read the active connection as well as the per-user registry. Never evaluate a PAC script or run WPAD.
    [StructLayout(LayoutKind.Sequential)]
    private struct ProxyConfig
    {
        public int AutoDetect;
        public nint AutoConfigUrl, Proxy, Bypass;
    }

    [DllImport("winhttp.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool WinHttpGetIEProxyConfigForCurrentUser(out ProxyConfig config);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern nint GlobalFree(nint memory);

    private static (int Port, int Owner, string? Issue) ReadSystemProxy(int dedicatedPort)
    {
        ProxyConfig config = default;
        try
        {
            if (!WinHttpGetIEProxyConfigForCurrentUser(out config)) return (0, 0, Unverified);
            string? server = Marshal.PtrToStringUni(config.Proxy);
            string? issue = SystemIssue(config.AutoDetect != 0 || config.AutoConfigUrl != 0, server,
                Marshal.PtrToStringUni(config.Bypass));
            if (issue is not null) return (0, 0, issue);

            // Empty ProxyEndpoint requires the explicit Windows proxy, with no port scanning or fallback.
            var local = NetworkChecks.ResolveLocalProxy(new Settings());
            if (local.Port == dedicatedPort || LocalPorts.ProcessImagePath(local.OwnerPid) is null)
                return (0, 0, Unverified);
            NetworkChecks.VerifyProxy(true, server, null, local.Port, p => LocalPorts.Owner(p) == local.OwnerPid);
            return (local.Port, local.OwnerPid, null);
        }
        catch (Exception ex) when (ex is AdapterError or IOException or UnauthorizedAccessException
            or System.Security.SecurityException or InvalidDataException)
        {
            return (0, 0, Unverified);
        }
        finally
        {
            if (config.AutoConfigUrl != 0) GlobalFree(config.AutoConfigUrl);
            if (config.Proxy != 0) GlobalFree(config.Proxy);
            if (config.Bypass != 0) GlobalFree(config.Bypass);
        }
    }

    private static string Unverified => L10n.T("无法确认固定的本机系统代理", "Fixed local system proxy unverified",
        "Не удалось подтвердить фиксированный локальный системный прокси");

    internal static string? SystemIssue(bool automatic, string? server, string? bypass)
    {
        if (automatic)
            return L10n.T("自动检测或 PAC 已启用", "Auto-detect or PAC enabled", "Включены автоопределение или PAC");
        if (string.IsNullOrWhiteSpace(server))
            return L10n.T("系统代理已关闭", "System proxy disabled", "Системный прокси отключён");
        foreach (string entry in (bypass ?? "").Split([';', ',', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            int scheme = entry.IndexOf("://", StringComparison.Ordinal);
            string host = scheme < 0 ? entry : entry[(scheme + 3)..];
            int end = host.IndexOfAny([':', '/']);
            if (end >= 0) host = host[..end];
            host = host.Trim('.');
            if (host.Length == 0 || host.Equals("<local>", StringComparison.OrdinalIgnoreCase)) continue;
            if (Hosts.Any(domain => FileSystemName.MatchesSimpleExpression(host, domain) ||
                host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase) ||
                domain.EndsWith("." + host, StringComparison.OrdinalIgnoreCase)))
                return L10n.T("代理例外包含登录或检测域名", "Login or check domain bypassed",
                    "Домен входа или проверки в исключениях прокси");
        }
        return null;
    }

    internal static HttpClient Client(HttpMessageHandler handler) => new(handler)
    {
        MaxResponseContentBufferSize = 64,
        Timeout = TimeSpan.FromSeconds(5)
    };

    internal static SocketsHttpHandler Handler(int port, int owner) => new()
    {
        Proxy = new WebProxy(IPAddress.Loopback.ToString(), port),
        UseProxy = true,
        AllowAutoRedirect = false,
        UseCookies = false,
        ActivityHeadersPropagator = null,
        SslOptions = Tunnel.TlsOptions(),
        MaxResponseHeadersLength = 16,
        ConnectCallback = async (ctx, token) =>
        {
            if (ctx.DnsEndPoint.Host != "127.0.0.1" || ctx.DnsEndPoint.Port != port ||
                owner <= 0 || LocalPorts.Owner(port) != owner) throw new IOException();
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(IPAddress.Loopback, port, token);
                if (LocalPorts.Owner(port) != owner) throw new IOException();
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch { socket.Dispose(); throw; }
        }
    };

    internal sealed record Route(int Port, HttpClient Client, Func<bool> Current);

    internal static async Task<LoginPathReport> Inspect(Route dedicated, Route? system, string? issue, CancellationToken token)
    {
        LoginPathReport? best = null;
        foreach (Uri service in Services)
        {
            token.ThrowIfCancellationRequested();
            if (!dedicated.Current()) return NotReady();
            if (system is not null && !system.Current())
            {
                system = null;
                issue = Unverified;
                best = null;
            }
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            var results = await Task.WhenAll(
                Observe(dedicated, service, timeout.Token),
                system is null ? Task.FromResult(new LoginPathObservation(null, null, issue ?? Unverified))
                    : Observe(system, service, timeout.Token));
            token.ThrowIfCancellationRequested();
            if (!dedicated.Current()) return NotReady();
            var tunnel = results[0];
            var browser = results[1];
            if (system is not null && !system.Current())
                return new(new(null, null, Unverified), tunnel, null, DateTimeOffset.Now);

            // A second provider gets a fresh pair. Never splice partial results from different rounds.
            bool? same = browser.Ip is { } a && tunnel.Ip is { } b && a.Contains(':') == b.Contains(':')
                ? a == b : null;
            var report = new LoginPathReport(browser, tunnel, same, DateTimeOffset.Now);
            if (same.HasValue || (system is null && tunnel.Ip is not null)) return report;
            if (best is null || Score(report) > Score(best)) best = report;
        }
        return best!;

        static int Score(LoginPathReport report) =>
            (report.DedicatedPath.Ip is null ? 0 : 2) + (report.SystemPath.Ip is null ? 0 : 1);
    }

    private static async Task<LoginPathObservation> Observe(Route route, Uri service, CancellationToken token)
    {
        LoginPathObservation Result(string? ip, string status) => new(ip, route.Port, status, service.Host);
        try
        {
            using var response = await route.Client.GetAsync(service, token);
            if (response.StatusCode == HttpStatusCode.OK)
            {
                string value = (await response.Content.ReadAsStringAsync(token)).Trim();
                if (value.Length <= 45 && value.All(c => char.IsAsciiHexDigit(c) || c is '.' or ':') &&
                    IPAddress.TryParse(value, out var ip) && GuardProtocol.PublicIp(ip) &&
                    (ip.AddressFamily == AddressFamily.InterNetworkV6 || ip.ToString() == value))
                    return Result(ip.ToString(), L10n.T("已检测", "Checked", "Проверено"));
            }
            return Result(null, L10n.T("未返回有效公网 IP", "No valid public IP", "Нет корректного публичного IP"));
        }
        catch (OperationCanceledException)
        {
            // Inspect propagates caller cancellation once both requests have unwound.
            return Result(null, L10n.T("请求超时", "Request timed out", "Время ожидания истекло"));
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or SocketException or InvalidOperationException)
        {
            return Result(null, L10n.T("代理请求失败", "Proxy request failed", "Ошибка запроса через прокси"));
        }
    }
}
