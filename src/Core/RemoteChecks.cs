using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;

namespace RouteProtect.Core;

// On-demand diagnostics are deliberately separate from the guard's allow/deny decision.
internal static class RemoteChecks
{
    private const string Country = "https://api.country.is/";
    private const string Trace = "https://claude.ai/cdn-cgi/trace";
    private const string Network = "https://proxycheck.io/v3/";
    private const string Status = "https://status.claude.com/api/v2/status.json";
    private const string InternetSource = "api.country.is、proxycheck.io";

    internal static async Task<Finding> Run(string id, Tunnel tunnel, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        string source = id switch
        {
            "12" => "claude.ai、api.country.is",
            "13" or "22" => InternetSource,
            "16" or "17" => "claude.ai",
            "18" => "status.claude.com",
            _ => throw new ArgumentOutOfRangeException(nameof(id))
        };
        Finding Unknown(string text) => new(id, "未知", text, source);
        if (!tunnel.Healthy) return Unknown("专用通道未就绪，已跳过。");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, tunnel.Lifetime);
        timeout.CancelAfter(TimeSpan.FromSeconds(9));
        try
        {
            using var client = tunnel.ViaTunnel();
            var result = id == "16" ? await Measure(tunnel, timeout.Token)
                : await Inspect(id, client, tunnel.Details, timeout.Token);
            token.ThrowIfCancellationRequested();
            return tunnel.Healthy ? result : Unknown("专用通道发生变化，结果已作废。");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            return Unknown(tunnel.Lifetime.IsCancellationRequested ? "专用通道已关闭。" : "检测请求超时。");
        }
        catch (HttpRequestException ex)
        {
            return Unknown(ex.StatusCode is { } code ? $"查询失败，HTTP {(int)code}。" :
                ex.HttpRequestError == HttpRequestError.SecureConnectionError ? "TLS 验证或握手失败。" :
                "未能通过专用通道完成请求。");
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or InvalidOperationException
            or IOException or SocketException or AuthenticationException or FormatException)
        {
            return Unknown("连接中断或服务未返回可核实的数据。");
        }
    }

    // The production entry point creates the client above. Tests supply an in-memory HTTP handler.
    internal static async Task<Finding> Inspect(string id, HttpClient client, ExitDetails details, CancellationToken token)
    {
        if (id == "17")
        {
            using var request = new HttpRequestMessage(HttpMethod.Head, "https://claude.ai/");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            int code = (int)response.StatusCode;
            bool challenge = response.Headers.TryGetValues("cf-mitigated", out var values) &&
                values.Contains("challenge", StringComparer.OrdinalIgnoreCase);
            string message = challenge ? "需要网页验证" : code switch
            {
                >= 200 and < 300 => "站点有响应",
                >= 300 and < 400 => "收到重定向，未跟随",
                403 => "站点拒绝访问",
                429 => "请求频率受限",
                >= 500 and < 600 => "服务端或网关异常",
                _ => "站点未接受该请求"
            };
            string level = challenge || !response.IsSuccessStatusCode ? "提醒" : "通过";
            return new(id, level, $"HTTP {code}，{message}。仅反映本次匿名请求。", "claude.ai");
        }
        if (id == "18")
        {
            using var doc = Parse(await client.GetStringAsync(Status, token));
            var root = doc.RootElement;
            var updated = Field(Field(root, "page"), "updated_at");
            string when = updated.ValueKind == JsonValueKind.String && updated.TryGetDateTimeOffset(out var time)
                ? $"页面更新于 {time.LocalDateTime:yyyy-MM-dd HH:mm}" : "页面更新时间未知";
            var (level, summary) = Field(Field(root, "status"), "indicator").GetString() switch
            {
                "none" => ("通过", "官方未报告故障"),
                "minor" => ("提醒", "官方报告性能下降"),
                "major" => ("提醒", "官方报告部分服务中断"),
                "critical" => ("提醒", "官方报告严重故障"),
                "maintenance" => ("提醒", "官方报告维护中"),
                _ => ("未知", "无法识别官方状态")
            };
            return new(id, level, $"{summary}。{when}。", "status.claude.com");
        }
        using var country = Parse(await client.GetStringAsync(Country, token));
        var address = PublicAddress(Field(country.RootElement, "ip").GetString());
        if (id == "12")
        {
            string trace = await client.GetStringAsync(Trace, token);
            var ip = trace.Split('\n', StringSplitOptions.TrimEntries)
                .SingleOrDefault(line => line.StartsWith("ip=", StringComparison.Ordinal));
            var target = PublicAddress(ip?[3..]);
            var pair = $"目标站 {AddressLabel(target)}，通用查询 {AddressLabel(address)}。";
            const string source = "claude.ai、api.country.is";
            if (target.AddressFamily != address.AddressFamily)
                return new(id, "未知", pair + "地址族不同，不能直接比较。", source);
            return target.Equals(address)
                ? new(id, "通过", pair + "本次两处出口相同。", source)
                : new(id, "提醒", pair + "出口不同，请复查分流或动态出口。", source);
        }
        if (id is "13" or "22") return await details.Query(id, address, client, token);
        throw new ArgumentOutOfRangeException(nameof(id));
    }

    private static JsonDocument Parse(string text) => JsonDocument.Parse(text, new() { MaxDepth = 12 });
    private static JsonElement Field(JsonElement source, string key) =>
        source.ValueKind == JsonValueKind.Object && source.TryGetProperty(key, out var value) ? value : default;

    private static IPAddress PublicAddress(string? value)
    {
        if (!IPAddress.TryParse(value, out var ip) || !GuardProtocol.PublicIp(ip)
            || value.Contains('%') || (ip.AddressFamily == AddressFamily.InterNetwork && value != ip.ToString()))
            throw new InvalidDataException();
        return ip;
    }

    private static string AddressLabel(IPAddress ip) =>
        ip.AddressFamily == AddressFamily.InterNetwork ? $"IPv4 {ip}" : $"IPv6 {ip}";

    // Cache only parsed labels for the other view of the same query, scoped to this worker.
    internal sealed class ExitDetails
    {
        private readonly SemaphoreSlim gate = new(1);
        private (IPAddress Address, long Time, Finding Other)? cached;

        internal async Task<Finding> Query(string id, IPAddress ip, HttpClient client, CancellationToken token)
        {
            await gate.WaitAsync(token);
            try
            {
                if (cached is { } previous && previous.Other.Id == id && previous.Address.Equals(ip)
                    && Stopwatch.GetElapsedTime(previous.Time) < TimeSpan.FromSeconds(30))
                {
                    cached = null;
                    return previous.Other with { Source = InternetSource + "（30 秒内同出口结果）" };
                }
                cached = null;
                using var body = new FormUrlEncodedContent([new("ips", ip.ToString())]);
                using var response = await client.PostAsync(Network, body, token);
                response.EnsureSuccessStatusCode();
                using var doc = Parse(await response.Content.ReadAsStringAsync(token));
                if (Field(doc.RootElement, "status").GetString() is not ("ok" or "warning"))
                    throw new InvalidDataException();
                var data = doc.RootElement.EnumerateObject().Single(p =>
                    IPAddress.TryParse(p.Name, out var key) && key.Equals(ip)).Value;
                var info = NetworkInfo(data, ip);
                var labels = Reputation(data, ip);
                cached = (ip, Stopwatch.GetTimestamp(), id == "13" ? labels : info);
                return id == "13" ? info : labels;
            }
            finally { gate.Release(); }
        }
    }

    // Keep only short, plain display labels. Never echo raw response text or service error messages.
    private static string? Label(JsonElement field)
    {
        var s = field.ValueKind == JsonValueKind.String ? field.GetString()?.Trim() : null;
        if (s is not { Length: > 0 and <= 64 } || !s.Any(char.IsLetter)) return null;
        if (s.Contains('.') && s.Any(char.IsDigit)) return null;
        return s.All(c => char.IsLetterOrDigit(c) || " -',&().".Contains(c)) ? s : null;
    }

    private static Finding NetworkInfo(JsonElement data, IPAddress ip)
    {
        var net = Field(data, "network");
        var place = Field(data, "location");
        string? area = Label(Field(place, "country")), city = Label(Field(place, "city"));
        string? isp = Label(Field(net, "provider")) ?? Label(Field(net, "organisation"));
        string? asn = Label(Field(net, "asn"));
        if (asn is null || !asn.StartsWith("AS", StringComparison.Ordinal)
            || !uint.TryParse(asn.AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out _)) asn = null;
        var type = Label(Field(net, "type")) switch
        {
            "Residential" => "住宅", "Business" => "企业", "Wireless" => "无线", "Hosting" => "托管", _ => null
        };
        string level = area is null && city is null && isp is null && asn is null && type is null ? "未知" : "信息";
        return new("13", level, $"{AddressLabel(ip)}，{area ?? "地区未知"} / {city ?? "城市未知"}，" +
            $"{isp ?? "运营商未知"}，{asn ?? "ASN 未知"}，{type ?? "类型未知"}。", InternetSource);
    }

    private static Finding Reputation(JsonElement data, IPAddress ip)
    {
        var flags = Field(data, "detections");
        string Flag(string name) => Field(flags, name).ValueKind switch
        {
            JsonValueKind.True => "是", JsonValueKind.False => "否", _ => "未知"
        };
        var history = Field(data, "attack_history");
        string count = "未知";
        if (history.ValueKind == JsonValueKind.Object)
        {
            var total = Field(history, "total");
            var counts = total.ValueKind == JsonValueKind.Undefined
                ? history.EnumerateObject().Select(p => p.Value).ToArray() : [total];
            if (counts.Length > 0 && counts.All(v => v.ValueKind == JsonValueKind.Number
                && v.TryGetUInt32(out _))) count = counts.Sum(v => (long)v.GetUInt32()) + " 次";
        }
        string[] tags = [Flag("hosting"), Flag("proxy"), Flag("tor"), Flag("vpn")];
        string level = tags.All(t => t == "未知") && count == "未知" ? "未知" : "信息";
        return new("22", level, $"{AddressLabel(ip)}，托管 {tags[0]}，代理 {tags[1]}，Tor {tags[2]}，VPN {tags[3]}，" +
            $"第三方滥用记录 {count}。仅供参考。", InternetSource);
    }

    private static async Task<Finding> Measure(Tunnel tunnel, CancellationToken token)
    {
        string stage = "代理连接";
        try
        {
            var clock = Stopwatch.StartNew();
            using var proxy = await tunnel.ConnectLocal(token);
            await proxy.WriteAsync("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"u8.ToArray(), token);
            await ReadConnect(proxy, token);
            long connect = clock.ElapsedMilliseconds;
            stage = "TLS 握手";
            using var tls = new SslStream(proxy);
            var options = Tunnel.TlsOptions();
            options.TargetHost = "claude.ai";
            await tls.AuthenticateAsClientAsync(options, token);
            long handshake = clock.ElapsedMilliseconds - connect;
            stage = "等待首字节";
            await tls.WriteAsync("HEAD / HTTP/1.1\r\nHost: claude.ai\r\nConnection: close\r\n\r\n"u8.ToArray(), token);
            var b = new byte[1];
            await tls.ReadExactlyAsync(b, token);
            if (b[0] != 'H') throw new InvalidDataException();
            long first = clock.ElapsedMilliseconds - handshake - connect;
            string slow = connect >= handshake && connect >= first ? "代理连接" : handshake >= first ? "TLS 握手" : "首字节";
            return new("16", "信息", $"代理 CONNECT {connect} ms，TLS {handshake} ms，首字节 {first} ms。耗时最长为{slow}。", "claude.ai");
        }
        catch (OperationCanceledException)
        {
            return new("16", "未知", $"{stage}超时或检测已取消。", "claude.ai");
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or SocketException or InvalidDataException)
        {
            return new("16", "未知", $"{stage}未完成。", "claude.ai");
        }
    }

    internal static async Task ReadConnect(Stream proxy, CancellationToken token)
    {
        var bytes = new byte[8192];
        int size = 0;
        while (size < bytes.Length)
        {
            var n = await proxy.ReadAsync(bytes.AsMemory(size), token);
            if (n == 0) throw new EndOfStreamException();
            size += n;
            var headers = bytes.AsSpan(0, size);
            int end = headers.IndexOf("\r\n\r\n"u8);
            if (end < 0) continue;
            if (end + 4 == size && (headers.StartsWith("HTTP/1.1 200 "u8)
                || headers.StartsWith("HTTP/1.0 200 "u8))) return;
            break;
        }
        throw new InvalidDataException();
    }
}
