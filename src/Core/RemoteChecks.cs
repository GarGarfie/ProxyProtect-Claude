using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using System.Text.RegularExpressions;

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
            "12" => L10n.Current == AppLanguage.Zh ? "claude.ai、api.country.is" : "claude.ai, api.country.is",
            "13" or "22" => L10n.Current == AppLanguage.Zh ? InternetSource : "api.country.is, proxycheck.io",
            "16" or "17" => "claude.ai",
            "18" => "status.claude.com",
            _ => throw new ArgumentOutOfRangeException(nameof(id))
        };
        Finding Unknown(string text) => new(id, "未知", text, source);
        if (!tunnel.Healthy) return Unknown(L10n.T("专用通道未就绪，已跳过。", "Dedicated tunnel not ready; skipped.", "Выделенный туннель не готов; пропущено."));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, tunnel.Lifetime);
        timeout.CancelAfter(TimeSpan.FromSeconds(9));
        try
        {
            string capturedIssuer = "";
            using var client = tunnel.ViaTunnel(id == "17" ? issuer => capturedIssuer = issuer : null);
            var result = id == "16" ? await Measure(tunnel, timeout.Token)
                : await Inspect(id, client, tunnel.Details, timeout.Token, () => capturedIssuer);
            token.ThrowIfCancellationRequested();
            return tunnel.Healthy ? result : Unknown(L10n.T("专用通道发生变化，结果已作废。", "Dedicated tunnel changed; result discarded.", "Выделенный туннель изменился; результат аннулирован."));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            return Unknown(tunnel.Lifetime.IsCancellationRequested
                ? L10n.T("专用通道已关闭。", "Dedicated tunnel closed.", "Выделенный туннель закрыт.")
                : L10n.T("检测请求超时。", "Diagnostic request timed out.", "Истекло время ожидания запроса."));
        }
        catch (HttpRequestException ex)
        {
            return Unknown(ex.StatusCode is { } code
                ? L10n.T($"查询失败，HTTP {(int)code}。", $"Query failed with HTTP {(int)code}.", $"Ошибка запроса: HTTP {(int)code}.")
                : ex.HttpRequestError == HttpRequestError.SecureConnectionError
                    ? L10n.T("TLS 验证或握手失败。", "TLS verification or handshake failed.", "Ошибка проверки или рукопожатия TLS.")
                    : L10n.T("未能通过专用通道完成请求。", "Request via dedicated tunnel failed.", "Не удалось выполнить запрос через выделенный туннель."));
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or InvalidOperationException
            or IOException or SocketException or AuthenticationException or FormatException)
        {
            return Unknown(L10n.T("连接中断或服务未返回可核实的数据。", "Connection interrupted or unverifiable response data.", "Соединение прервано или получены некорректные данные."));
        }
    }

    internal static async Task<Finding> RunStatusViaLocalProxy(int proxyPort, int ownerPid, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        string source = L10n.T("status.claude.com（经本机代理）", "status.claude.com (via local proxy)", "status.claude.com (через локальный прокси)");
        if (proxyPort is < 1 or > 65535 || ownerPid <= 0 || LocalPorts.Owner(proxyPort) != ownerPid)
            return new("18", "未知", L10n.T("本机代理不可用，已跳过联网请求。", "Local proxy unavailable; online check skipped.", "Локальный прокси недоступен; онлайн-проверка пропущена."), "status.claude.com");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(6));
        try
        {
            var handler = new SocketsHttpHandler
            {
                Proxy = new WebProxy(IPAddress.Loopback.ToString(), proxyPort),
                UseProxy = true,
                AllowAutoRedirect = false,
                UseCookies = false,
                ActivityHeadersPropagator = null,
                SslOptions = Tunnel.TlsOptions(),
                MaxResponseHeadersLength = 32,
                ConnectCallback = async (ctx, ct) =>
                {
                    if (ctx.DnsEndPoint.Host != "127.0.0.1" || ctx.DnsEndPoint.Port != proxyPort ||
                        LocalPorts.Owner(proxyPort) != ownerPid)
                        throw new IOException();
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        await socket.ConnectAsync(IPAddress.Loopback, proxyPort, ct);
                        if (LocalPorts.Owner(proxyPort) != ownerPid)
                            throw new IOException();
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch { socket.Dispose(); throw; }
                }
            };
            using var client = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(6),
                MaxResponseContentBufferSize = 16384
            };
            var result = await Inspect("18", client, new ExitDetails(), timeout.Token);
            token.ThrowIfCancellationRequested();
            return LocalPorts.Owner(proxyPort) == ownerPid
                ? result with { Source = source }
                : new("18", "未知", L10n.T("本机代理监听进程发生变化，结果已作废。", "Local proxy listener process changed; result discarded.", "Процесс локального прокси изменился; результат аннулирован."), source);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            return new("18", "未知", L10n.T("经本机代理检测请求超时。", "Request via local proxy timed out.", "Истекло время ожидания запроса через локальный прокси."), source);
        }
        catch (HttpRequestException ex)
        {
            return new("18", "未知", ex.StatusCode is { } code
                ? L10n.T($"查询失败，HTTP {(int)code}。", $"Query failed with HTTP {(int)code}.", $"Ошибка запроса: HTTP {(int)code}.")
                : ex.HttpRequestError == HttpRequestError.SecureConnectionError
                    ? L10n.T("TLS 验证或握手失败。", "TLS verification or handshake failed.", "Ошибка проверки или рукопожатия TLS.")
                    : L10n.T("未能通过本机代理完成请求。", "Request via local proxy failed.", "Не удалось выполнить запрос через локальный прокси."), source);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or InvalidOperationException
            or IOException or SocketException or AuthenticationException or FormatException)
        {
            return new("18", "未知", L10n.T("连接中断或服务未返回可核实的数据。", "Connection interrupted or unverifiable response data.", "Соединение прервано или получены некорректные данные."), source);
        }
    }

    // The production entry point creates the client above. Tests supply an in-memory HTTP handler.
    internal static async Task<Finding> Inspect(string id, HttpClient client, ExitDetails details, CancellationToken token,
        Func<string?>? getTlsIssuer = null)
    {
        if (id == "17")
        {
            using var request = new HttpRequestMessage(HttpMethod.Head, "https://claude.ai/");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            int code = (int)response.StatusCode;
            string issuer = getTlsIssuer?.Invoke() ?? "";
            var (suspicious, keyword) = ExitPolicy.DetectSuspiciousTlsIssuer(issuer);
            if (suspicious)
                return new(id, "异常", L10n.T(
                    $"HTTP {code}，检测到可疑 TLS 证书签发者（{keyword}），疑似被 MITM/抓包或企业代理拦截。",
                    $"HTTP {code}; suspicious TLS certificate issuer detected ({keyword}) — possible MITM or corporate proxy interception.",
                    $"HTTP {code}; подозрительный издатель TLS-сертификата ({keyword}) — возможен перехват MITM/корпоративным прокси."), "claude.ai");
            bool challenge = Tunnel.IsCloudflareChallenge(response);
            if (code == 403)
            {
                return challenge
                    ? new(id, "信息", L10n.T(
                        "HTTP 403，Cloudflare 匿名人机验证（正常现象，非出口封禁）。仅反映本次匿名请求。",
                        "HTTP 403 — Cloudflare anonymous challenge (normal for unauthenticated probes, not an IP ban). Reflects this probe only.",
                        "HTTP 403 — анонимная проверка Cloudflare (норма для анонимного запроса, не бан IP). Относится только к этой проверке."), "claude.ai")
                    : new(id, "提醒", L10n.T(
                        "HTTP 403，站点拒绝访问（当前出口 IP 可能受限）。仅反映本次匿名请求。",
                        "HTTP 403 — Access denied (current exit IP may be restricted). Reflects this probe only.",
                        "HTTP 403 — доступ запрещён (текущий IP выхода может быть ограничен). Относится только к этой проверке."), "claude.ai");
            }
            string message = challenge
                ? L10n.T("需要网页验证", "Web challenge required", "Требуется веб-проверка")
                : code switch
                {
                    >= 200 and < 300 => L10n.T("站点有响应", "Site responded normally", "Сайт отвечает нормально"),
                    >= 300 and < 400 => L10n.T("收到重定向，未跟随", "Redirect received (not followed)", "Получено перенаправление (не выполнено)"),
                    429 => L10n.T("请求频率受限", "Rate limited", "Превышен лимит запросов"),
                    >= 500 and < 600 => L10n.T("服务端或网关异常", "Server or gateway error", "Ошибка сервера или шлюза"),
                    _ => L10n.T("站点未接受该请求", "Request not accepted by site", "Запрос не принят сайтом")
                };
            string level = challenge || !response.IsSuccessStatusCode ? "提醒" : "通过";
            return new(id, level, L10n.T(
                $"HTTP {code}，{message}。仅反映本次匿名请求。",
                $"HTTP {code}: {message}. Reflects this anonymous probe only.",
                $"HTTP {code}: {message}. Относится только к этому анонимному запросу."), "claude.ai");
        }
        if (id == "18")
        {
            using var doc = Parse(await client.GetStringAsync(Status, token));
            var root = doc.RootElement;
            var updated = Field(Field(root, "page"), "updated_at");
            string when = updated.ValueKind == JsonValueKind.String && updated.TryGetDateTimeOffset(out var time)
                ? L10n.T($"页面更新于 {time.LocalDateTime:yyyy-MM-dd HH:mm}", $"Page updated at {time.LocalDateTime:yyyy-MM-dd HH:mm}", $"Обновлено {time.LocalDateTime:yyyy-MM-dd HH:mm}")
                : L10n.T("页面更新时间未知", "Update time unknown", "Время обновления неизвестно");
            var (level, summary) = Field(Field(root, "status"), "indicator").GetString() switch
            {
                "none" => ("通过", L10n.T("官方未报告故障", "All systems operational", "Сбоев не зафиксировано")),
                "minor" => ("提醒", L10n.T("官方报告性能下降", "Degraded performance reported", "Зафиксировано снижение производительности")),
                "major" => ("提醒", L10n.T("官方报告部分服务中断", "Partial outage reported", "Зафиксирован частичный сбой")),
                "critical" => ("提醒", L10n.T("官方报告严重故障", "Major outage reported", "Зафиксирован критический сбой")),
                "maintenance" => ("提醒", L10n.T("官方报告维护中", "Scheduled maintenance in progress", "Проводится плановое обслуживание")),
                _ => ("未知", L10n.T("无法识别官方状态", "Unable to parse official status", "Не удалось распознать официальный статус"))
            };
            return new(id, level, L10n.T($"{summary}。{when}。", $"{summary}. {when}.", $"{summary}. {when}."), "status.claude.com");
        }
        using var country = Parse(await client.GetStringAsync(Country, token));
        var address = PublicAddress(Field(country.RootElement, "ip").GetString());
        if (id == "12")
        {
            string trace = await client.GetStringAsync(Trace, token);
            var ip = trace.Split('\n', StringSplitOptions.TrimEntries)
                .SingleOrDefault(line => line.StartsWith("ip=", StringComparison.Ordinal));
            var target = PublicAddress(ip?[3..]);
            var pair = L10n.T(
                $"目标站 {AddressLabel(target)}，通用查询 {AddressLabel(address)}。",
                $"Target {AddressLabel(target)}, lookup {AddressLabel(address)}. ",
                $"Цель {AddressLabel(target)}, проверка {AddressLabel(address)}. ");
            string source = L10n.Current == AppLanguage.Zh ? "claude.ai、api.country.is" : "claude.ai, api.country.is";
            if (target.AddressFamily != address.AddressFamily)
                return new(id, "未知", pair + L10n.T("地址族不同，不能直接比较。", "Address families differ; cannot compare directly.", "Разные семейства адресов; прямое сравнение невозможно."), source);
            return target.Equals(address)
                ? new(id, "通过", pair + L10n.T("本次两处出口相同。", "Both sources observed the same exit IP.", "Оба источника зафиксировали одинаковый IP выхода."), source)
                : new(id, "提醒", pair + L10n.T("出口不同，请复查分流或动态出口。", "Exit IPs differ; check split-routing or rotating exits.", "IP выхода различаются; проверьте правила маршрутизации или ротацию."), source);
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

    // Keep only validated fields, never the provider's raw JSON. Format them in the
    // current UI language when a diagnostic result is requested.
    private sealed record ExitProfile(DateTimeOffset CheckedAt, string? Code, string? Country,
        string? Region, string? City, string? Asn, string? Org, ExitIntelSnapshot Intel);

    private static ExitProfile ReadProfile(JsonElement data, DateTimeOffset checkedAt, IPAddress ip)
    {
        if (data.ValueKind != JsonValueKind.Object) throw new InvalidDataException();
        var net = Field(data, "network");
        string? asn = Label(Field(net, "asn"));
        if (asn is null || !asn.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ||
            !uint.TryParse(asn.AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out _))
            asn = null;
        var place = ExtractLocationParts(data);
        var intel = ExtractExitIntel(data, place, ip);
        string org = intel.Provider.Length > 0 ? intel.Provider : intel.Organisation;
        return new(checkedAt, place.Code, place.Country, place.Region, place.City, asn,
            org.Length > 0 ? org : null, intel);
    }

    internal sealed class ExitDetails(Func<DateTimeOffset>? utcNow = null)
    {
        // A worker may see different exit IPs at claude.ai and api.country.is.
        // Only ResolveLocation binds the dashboard. Manual checks can update
        // that same IP, never select a different one for the dashboard.
        private sealed record Display(IPAddress Ip, string? Fallback, ExitProfile? Profile);
        private volatile Display? display;
        private readonly SemaphoreSlim gate = new(1);
        private readonly Dictionary<IPAddress, (ExitProfile? Profile, DateTimeOffset RetryAt)> entries = new();
        private DateTimeOffset serviceRetryAt;
        private DateTimeOffset Now => utcNow?.Invoke() ?? DateTimeOffset.UtcNow;
        private static readonly TimeSpan RefreshInterval = TimeSpan.FromSeconds(CheckCatalog.Lifetime("22"));

        internal string LastLocation
        {
            get
            {
                var current = display;
                var p = current?.Profile;
                return LocationFormatter.Format(p?.Code ?? current?.Fallback, p?.Country, p?.Region, p?.City);
            }
        }
        internal string LastAsn => display?.Profile?.Asn ?? "";
        internal string LastOrg => display?.Profile?.Org ?? "";
        internal ExitIntelSnapshot LastIntel => display?.Profile?.Intel ?? new();

        // Capture the labels, timestamp and score together. A lookup can finish
        // between guard ticks while the dashboard still refers to the old IP.
        internal ExitMetadata? ForAddress(string address)
        {
            var current = display;
            if (current is null || current.Ip.ToString() != address) return null;
            var p = current.Profile;
            return new(p?.Asn ?? "", p?.Org ?? "",
                LocationFormatter.Format(p?.Code ?? current.Fallback, p?.Country, p?.Region, p?.City),
                p?.Intel ?? new(), p?.CheckedAt);
        }

        // Called only under gate. Bound the history of rotating addresses per tunnel.
        private void Remember(IPAddress ip, ExitProfile? profile, DateTimeOffset retryAt)
        {
            if (entries.Count >= 16 && !entries.ContainsKey(ip))
            {
                var oldest = entries.Where(p => !p.Key.Equals(display?.Ip))
                    .MinBy(p => p.Value.Profile?.CheckedAt ?? p.Value.RetryAt);
                entries.Remove(oldest.Key);
            }
            entries[ip] = (profile, retryAt);
        }

        private async Task<ExitProfile> Fetch(IPAddress ip, HttpClient client, CancellationToken token)
        {
            try
            {
                using var response = await client.GetAsync(Network + ip, token);
                if (!response.IsSuccessStatusCode)
                {
                    var retry = response.Headers.RetryAfter;
                    if (response.StatusCode == HttpStatusCode.TooManyRequests || retry != null)
                    {
                        var now = Now;
                        var until = retry?.Date ?? now + (retry?.Delta ?? RefreshInterval);
                        serviceRetryAt = until > now + RefreshInterval ? until : now + RefreshInterval;
                    }
                    response.EnsureSuccessStatusCode();
                }
                using var doc = Parse(await response.Content.ReadAsStringAsync(token));
                if (Field(doc.RootElement, "status").GetString() is not ("ok" or "warning"))
                    throw new InvalidDataException();
                var data = doc.RootElement.EnumerateObject().Single(p =>
                    IPAddress.TryParse(p.Name, out var key) && key.Equals(ip)).Value;
                var profile = ReadProfile(data, Now, ip);
                Remember(ip, profile, default);
                return profile;
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch
            {
                // Do not discard a previously confirmed profile on a failed manual refresh.
                entries.TryGetValue(ip, out var previous);
                Remember(ip, previous.Profile, Now + RefreshInterval);
                throw;
            }
        }

        internal async Task<Finding> Query(string id, IPAddress ip, HttpClient client, CancellationToken token)
        {
            await gate.WaitAsync(token);
            try
            {
                entries.TryGetValue(ip, out var entry);
                var profile = entry.Profile;
                var now = Now;
                bool cached = true;
                if (profile == null || now - profile.CheckedAt >= RefreshInterval)
                {
                    if (now < serviceRetryAt || now < entry.RetryAt)
                        return new(id, "未知", L10n.T(
                            "上次查询失败或服务限流，已暂停重复查询，请稍后重试。",
                            "The previous query failed or was rate limited. Please try again later.",
                            "Запрос не удался или превышен лимит. Повторите попытку позже."), "proxycheck.io");
                    profile = await Fetch(ip, client, token);
                    cached = false;
                }
                if (display is { } current && current.Ip.Equals(ip))
                    display = current with { Profile = profile };

                var result = id == "13" ? NetworkInfo(profile, ip) : Reputation(profile.Intel, ip);
                return result with
                {
                    CheckedAt = profile.CheckedAt.LocalDateTime,
                    ExpiresAt = (profile.CheckedAt + RefreshInterval).LocalDateTime,
                    Source = cached ? result.Source + L10n.T("（同一出口的缓存）", " (cached for this IP)", " (кэш для этого IP)") : result.Source
                };
            }
            finally { gate.Release(); }
        }

        internal async Task<string> ResolveLocation(IPAddress ip, string? countryCode, HttpClient client, CancellationToken token)
        {
            await gate.WaitAsync(token);
            try
            {
                entries.TryGetValue(ip, out var entry);
                var profile = entry.Profile;
                // A valid profile lasts for this tunnel. A response without usable
                // reputation data can be retried after the same cooldown as an error.
                var now = Now;
                bool needsProfile = profile is null || (!profile.Intel.HasProfile && now - profile.CheckedAt >= RefreshInterval);
                if (needsProfile && now >= entry.RetryAt && now >= serviceRetryAt)
                {
                    try { profile = await Fetch(ip, client, token); }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                    catch { /* Optional enrichment must not prevent an exit check. */ }
                }
                display = new(ip, countryCode, profile);
                return LastLocation;
            }
            finally { gate.Release(); }
        }
    }

    internal static ExitIntelSnapshot ExtractExitIntel(JsonElement data) =>
        ExtractExitIntel(data, ExtractLocationParts(data), null);

    private static ExitIntelSnapshot ExtractExitIntel(JsonElement data, LocationParts parts, IPAddress? ip)
    {
        var place = Field(data, "location");
        string rawGeoCode = LocationFormatter.ResolveCountryCode(parts.Code, parts.Country);

        var net = Field(data, "network");
        string networkType = Label(Field(net, "type"))?.Trim() is { Length: > 0 } rawType
            ? rawType.ToLowerInvariant() switch
            {
                "residential" => "Residential",
                "business" => "Business",
                "wireless" => "Wireless",
                "hosting" => "Hosting",
                _ => ""
            }
            : "";

        var flags = Field(data, "detections");
        static bool? OptBool(JsonElement obj, string name) => obj.ValueKind != JsonValueKind.Object
            ? null
            : Field(obj, name).ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => null
            };

        bool? hosting = OptBool(flags, "hosting");
        bool? proxy = OptBool(flags, "proxy");
        bool? vpn = OptBool(flags, "vpn");
        bool? tor = OptBool(flags, "tor");
        bool? compromised = OptBool(flags, "compromised");
        bool? scraper = OptBool(flags, "scraper");
        bool? anonymous = OptBool(flags, "anonymous");

        // v3 examples put risk under detections, while the OpenAPI schema also lists it at IP level.
        int? riskScore = Score(Field(flags, "risk")) ?? Score(Field(data, "risk"));

        bool hasDetections = hosting.HasValue || proxy.HasValue || vpn.HasValue || tor.HasValue ||
            compromised.HasValue || scraper.HasValue || riskScore.HasValue;
        long? abuseCount = null;
        var history = Field(data, "attack_history");
        // A null history means zero reports only alongside a usable detection result.
        // Empty or malformed detections cannot establish a clean reputation.
        if (history.ValueKind == JsonValueKind.Null && hasDetections)
        {
            abuseCount = 0;
        }
        else if (history.ValueKind == JsonValueKind.Object)
        {
            var total = Field(history, "total");
            var counts = total.ValueKind == JsonValueKind.Undefined
                ? history.EnumerateObject().Select(p => p.Value).ToArray()
                : [total];
            if (counts.Length > 0 && counts.All(v => v.ValueKind == JsonValueKind.Number && v.TryGetUInt32(out _)))
                abuseCount = counts.Sum(v => (long)v.GetUInt32());
        }

        // A positive anonymity flag is actionable on its own. It says nothing about abuse history.
        bool hasProfile = networkType.Length > 0 || hasDetections || anonymous == true || abuseCount.HasValue;
        var devices = Field(data, "device_estimate");
        var detections = Field(data, "detection_history");
        return new ExitIntelSnapshot(rawGeoCode, networkType, hosting, proxy, vpn, tor, compromised, scraper,
            riskScore, abuseCount, hasProfile)
        {
            Country = parts.Country ?? "",
            Region = parts.Region ?? "",
            RegionCode = ShortCode(Field(place, "region_code"), 8),
            City = parts.City ?? "",
            Continent = Label(Field(place, "continent_name")) ?? Label(Field(place, "continent")) ?? "",
            TimeZone = TimeZoneId(Field(place, "timezone")),
            CurrencyCode = LetterCode(Field(Field(place, "currency"), "code"), 3) ?? "",
            PostalCode = ShortCode(Field(place, "postal_code"), 16, allowSpace: true),
            Latitude = Coordinate(Field(place, "latitude"), 90),
            Longitude = Coordinate(Field(place, "longitude"), 180),
            NetworkRange = NetworkRange(Field(net, "range"), ip),
            Hostname = Hostname(Field(net, "hostname")),
            Provider = Label(Field(net, "provider")) ?? "",
            Organisation = Label(Field(net, "organisation")) ?? "",
            OperatorName = Label(Field(Field(data, "operator"), "name")) ?? "",
            AddressDevices = NonNegativeCount(Field(devices, "address")),
            SubnetDevices = NonNegativeCount(Field(devices, "subnet")),
            Anonymous = anonymous,
            Confidence = Score(Field(flags, "confidence")),
            TimesSeen = NonNegativeCount(Field(flags, "times_seen")),
            Delisted = OptBool(detections, "delisted"),
            DelistTime = Timestamp(Field(detections, "delist_datetime")),
            FirstSeen = Timestamp(Field(flags, "first_seen")),
            LastSeen = Timestamp(Field(flags, "last_seen")),
            LastUpdated = Timestamp(Field(data, "last_updated"))
        };
    }

    private readonly record struct LocationParts(string? Code, string? Country, string? Region, string? City);

    private static LocationParts ExtractLocationParts(JsonElement data, string? fallbackCountryCode = null)
    {
        var place = Field(data, "location");
        string? code = LetterCode(Field(place, "country_code"), 2) ?? LetterCode(Field(place, "isocode"), 2);
        if (code is null && fallbackCountryCode is { Length: 2 } && fallbackCountryCode.All(char.IsAsciiLetter))
            code = fallbackCountryCode.ToUpperInvariant();
        string? country = Label(Field(place, "country_name")) ?? Label(Field(place, "country"));
        string? region = Label(Field(place, "region_name")) ?? Label(Field(place, "region"));
        string? city = Label(Field(place, "city_name")) ?? Label(Field(place, "city"));
        return new(code, country, region, city);
    }

    private static readonly Regex Ipv4Label = new(@"(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex Ipv6Label = new(@"[0-9a-fA-F]*:[0-9a-fA-F:]+",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    private static int? Score(JsonElement field) =>
        field.ValueKind == JsonValueKind.Number && field.TryGetInt32(out int n) && n is >= 0 and <= 100 ? n : null;

    private static long? NonNegativeCount(JsonElement field) =>
        field.ValueKind == JsonValueKind.Number && field.TryGetInt64(out long n) && n >= 0 ? n : null;

    private static double? Coordinate(JsonElement field, int limit) =>
        field.ValueKind == JsonValueKind.Number && field.TryGetDouble(out var n) && Math.Abs(n) <= limit ? n : null;

    private static DateTimeOffset? Timestamp(JsonElement field)
    {
        // Require an explicit offset so that an incomplete date cannot pick up the user's time zone.
        var s = PlainText(field);
        if (s is not { Length: >= 20 and <= 35 } || s[10] != 'T' ||
            !(s.EndsWith('Z') || s[^6] is '+' or '-' && s[^3] == ':')) return null;
        return field.TryGetDateTimeOffset(out var stamp) ? stamp.ToUniversalTime() : null;
    }

    private static string? PlainText(JsonElement field)
    {
        if (field.ValueKind != JsonValueKind.String) return null;
        try { return field.GetString()?.Trim(' '); }
        catch (InvalidOperationException) { return null; } // Unpaired Unicode escape in an optional label.
    }

    private static string? LetterCode(JsonElement field, int length) =>
        PlainText(field) is { } s && s.Length == length && s.All(char.IsAsciiLetter) ? s.ToUpperInvariant() : null;

    private static string ShortCode(JsonElement field, int maxLength, bool allowSpace = false) =>
        PlainText(field) is { Length: > 0 } s && s.Length <= maxLength && s.Any(char.IsAsciiLetterOrDigit)
            && s.All(c => char.IsAsciiLetterOrDigit(c) || c == '-' || (allowSpace && c == ' ')) ? s : "";

    private static string TimeZoneId(JsonElement field)
    {
        var s = PlainText(field);
        if (s is "UTC" or "GMT") return s;
        return s is { Length: > 0 and <= 64 } && s.Contains('/') &&
            s.Split('/').All(part => part.Length > 0 && char.IsAsciiLetter(part[0]) &&
                part.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '+')) ? s : "";
    }

    private static string Hostname(JsonElement field)
    {
        var s = PlainText(field);
        if (s is not { Length: > 0 and <= 254 }) return "";
        if (s.EndsWith('.')) s = s[..^1];
        return s.Length <= 253 && s.Contains('.') && !IPAddress.TryParse(s, out _) &&
            s.Split('.').All(part => part.Length is > 0 and <= 63 && part[0] != '-' && part[^1] != '-' &&
                part.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) ? s : "";
    }

    private static string NetworkRange(JsonElement field, IPAddress? ip)
    {
        var s = PlainText(field);
        if (s is not { Length: > 0 and <= 49 } || s.Contains('%') || !IPNetwork.TryParse(s, out var range)
            || (ip != null && !range.Contains(ip))) return "";
        return range.ToString();
    }

    // Keep only short, plain display labels. Never echo raw response text or service error messages.
    private static string? Label(JsonElement field)
    {
        var s = PlainText(field);
        if (s is not { Length: > 0 and <= 64 } || !s.Any(char.IsLetter)) return null;
        if (s.Contains("://", StringComparison.Ordinal) || Ipv4Label.IsMatch(s) || Ipv6Label.IsMatch(s)) return null;
        return s.All(c => char.IsLetterOrDigit(c) || " -',&().".Contains(c)) ? s : null;
    }

    internal static string ParseLocation(JsonElement data, string? fallbackCountryCode = null)
    {
        var parts = ExtractLocationParts(data, fallbackCountryCode);
        return LocationFormatter.Format(parts.Code, parts.Country, parts.Region, parts.City);
    }

    private static Finding NetworkInfo(ExitProfile profile, IPAddress ip)
    {
        var area = profile.Country;
        var city = profile.City;
        var isp = profile.Org;
        var asn = profile.Asn;
        var type = profile.Intel.NetworkType switch
        {
            "Residential" => L10n.T("住宅", "Residential", "Резидентный"),
            "Business" => L10n.T("企业", "Business", "Корпоративный"),
            "Wireless" => L10n.T("无线", "Wireless", "Мобильный"),
            "Hosting" => L10n.T("托管", "Hosting", "Хостинг"),
            _ => null
        };
        string level = area is null && city is null && isp is null && asn is null && type is null ? "未知" : "信息";
        string src = L10n.Current == AppLanguage.Zh ? InternetSource : "api.country.is, proxycheck.io";
        return new("13", level, L10n.T(
            $"{AddressLabel(ip)}，{area ?? "地区未知"} / {city ?? "城市未知"}，{isp ?? "运营商未知"}，{asn ?? "ASN 未知"}，{type ?? "类型未知"}。",
            $"{AddressLabel(ip)}, {area ?? "unknown region"} / {city ?? "unknown city"}, {isp ?? "unknown ISP"}, {asn ?? "unknown ASN"}, {type ?? "unknown type"}.",
            $"{AddressLabel(ip)}, {area ?? "регион неизв."} / {city ?? "город неизв."}, {isp ?? "провайдер неизв."}, {asn ?? "ASN неизв."}, {type ?? "тип неизв."}."), src);
    }

    private static Finding Reputation(ExitIntelSnapshot intel, IPAddress ip)
    {
        string unk = L10n.T("未知", "Unknown", "Неизв.");
        string Flag(bool? value) => value switch
        {
            true => L10n.T("是", "Yes", "Да"),
            false => L10n.T("否", "No", "Нет"),
            _ => unk
        };
        string count = intel.AbuseCount is long sum ? L10n.T($"{sum} 次", $"{sum}", $"{sum}") : unk;
        string[] tags = [Flag(intel.Hosting), Flag(intel.Proxy), Flag(intel.Tor), Flag(intel.Vpn)];
        string level = tags.All(t => t == unk) && count == unk && !intel.Scraper.HasValue &&
            !intel.Compromised.HasValue && !intel.RiskScore.HasValue ? "未知" : "信息";
        string src = L10n.Current == AppLanguage.Zh ? InternetSource : "api.country.is, proxycheck.io";
        string risk = intel.RiskScore is int score ? $"{score}/100" : unk;
        string detail = L10n.T(
            $"{AddressLabel(ip)}，第三方 IP 风险分 {risk}，第三方滥用记录 {count}。托管 {tags[0]}，代理 {tags[1]}，Tor {tags[2]}，VPN {tags[3]}，爬虫标签 {Flag(intel.Scraper)}，失陷 {Flag(intel.Compromised)}。",
            $"{AddressLabel(ip)} · IP risk {risk}, abuse reports {count}. Hosting {tags[0]}, proxy {tags[1]}, Tor {tags[2]}, VPN {tags[3]}, scraper label {Flag(intel.Scraper)}, compromised {Flag(intel.Compromised)}.",
            $"{AddressLabel(ip)} · Риск IP {risk}, жалоб {count}. Хостинг {tags[0]}, прокси {tags[1]}, Tor {tags[2]}, VPN {tags[3]}, метка «Скрапер» {Flag(intel.Scraper)}, компрометация {Flag(intel.Compromised)}.");
        if (intel.Scraper == true) detail += ExitPolicy.ScraperNote;
        return new("22", level, detail, src);
    }

    private static async Task<Finding> Measure(Tunnel tunnel, CancellationToken token)
    {
        string stage = L10n.T("代理连接", "Proxy CONNECT", "Подключение прокси");
        try
        {
            var clock = Stopwatch.StartNew();
            using var proxy = await tunnel.ConnectLocal(token);
            await proxy.WriteAsync("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"u8.ToArray(), token);
            await ReadConnect(proxy, token);
            long connect = clock.ElapsedMilliseconds;
            stage = L10n.T("TLS 握手", "TLS handshake", "TLS-рукопожатие");
            using var tls = new SslStream(proxy);
            var options = Tunnel.TlsOptions();
            options.TargetHost = "claude.ai";
            await tls.AuthenticateAsClientAsync(options, token);
            long handshake = clock.ElapsedMilliseconds - connect;
            stage = L10n.T("等待首字节", "TTFB wait", "Ожидание первого байта");
            await tls.WriteAsync("HEAD / HTTP/1.1\r\nHost: claude.ai\r\nConnection: close\r\n\r\n"u8.ToArray(), token);
            var b = new byte[1];
            await tls.ReadExactlyAsync(b, token);
            if (b[0] != 'H') throw new InvalidDataException();
            long first = clock.ElapsedMilliseconds - handshake - connect;
            string slow = connect >= handshake && connect >= first
                ? L10n.T("代理连接", "Proxy CONNECT", "Подключение прокси")
                : handshake >= first
                    ? L10n.T("TLS 握手", "TLS handshake", "TLS-рукопожатие")
                    : L10n.T("首字节", "TTFB", "Первый байт");
            return new("16", "信息", L10n.T(
                $"代理 CONNECT {connect} ms，TLS {handshake} ms，首字节 {first} ms。耗时最长为{slow}。",
                $"Proxy CONNECT {connect} ms, TLS {handshake} ms, TTFB {first} ms. Slowest stage: {slow}.",
                $"CONNECT {connect} мс, TLS {handshake} мс, первый байт {first} мс. Дольше всего: {slow}."), "claude.ai");
        }
        catch (OperationCanceledException)
        {
            return new("16", "未知", L10n.T($"{stage}超时或检测已取消。", $"{stage} timed out or cancelled.", $"{stage}: таймаут или отмена."), "claude.ai");
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or SocketException or InvalidDataException)
        {
            return new("16", "未知", L10n.T($"{stage}未完成。", $"{stage} did not complete.", $"{stage} не завершено."), "claude.ai");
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

    internal static IPAddress[] GetPublicLocalIpv6Addresses()
    {
        var result = new List<IPAddress>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    !nic.Supports(NetworkInterfaceComponent.IPv6))
                    continue;
                try
                {
                    foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
                    {
                        var addr = unicast.Address;
                        if (addr.AddressFamily != AddressFamily.InterNetworkV6 ||
                            IPAddress.IsLoopback(addr) || addr.IsIPv6LinkLocal ||
                            addr.IsIPv6Multicast || addr.IsIPv6SiteLocal || addr.IsIPv4MappedToIPv6)
                            continue;
                        var bytes = addr.GetAddressBytes();
                        if ((bytes[0] & 0xfe) == 0xfc) continue; // ULA fc00::/7
                        var normalized = new IPAddress(bytes);
                        if (!GuardProtocol.PublicIp(normalized)) continue;
                        if (seen.Add(normalized.ToString())) result.Add(normalized);
                    }
                }
                catch { }
            }
        }
        catch { }
        return [.. result];
    }

    internal static Finding ClassifyIpv6DirectProbe(IReadOnlyList<IPAddress> localGlobalV6, IPAddress? directEgressV6)
    {
        string source = L10n.Current == AppLanguage.Zh ? "api6.ipify.org、icanhazip.com" : "api6.ipify.org, icanhazip.com";
        if (directEgressV6 is not null)
            return new("27", "提醒",
                L10n.T(
                    $"本机存在可直连公网的 IPv6 出口（{directEgressV6}），建议在网卡关闭 IPv6 或确保代理完整接管双栈；受保护的 Claude 进程已由 WFP 封锁 IPv6。",
                    $"Host has direct public IPv6 egress ({directEgressV6}). Disable IPv6 on the NIC or ensure dual-stack proxying; protected Claude processes already block IPv6 via WFP.",
                    $"На хосте есть прямой публичный выход IPv6 ({directEgressV6}). Отключите IPv6 на адаптере или проксируйте оба стека; для Claude IPv6 уже заблокирован WFP."),
                source);
        if (localGlobalV6.Count > 0)
            return new("27", "通过",
                L10n.T(
                    $"本机检测到 {localGlobalV6.Count} 个公网 IPv6 地址，但直连公网 IPv6 探测未连通（已阻断或无公网路由）；受保护的 Claude 进程已由 WFP 封锁 IPv6。",
                    $"Detected {localGlobalV6.Count} public IPv6 address(es), but direct IPv6 egress failed (blocked or unrouted); protected Claude processes block IPv6 via WFP.",
                    $"Обнаружено публичных адресов IPv6: {localGlobalV6.Count}, но прямой выход IPv6 недоступен; для Claude IPv6 заблокирован WFP."),
                source);
        return new("27", "通过",
            L10n.T(
                "本机未检测到公网 IPv6 地址，且直连 IPv6 探测无出口。",
                "No public IPv6 address detected and direct IPv6 probe returned no egress.",
                "Публичных адресов IPv6 не обнаружено, прямой выход IPv6 отсутствует."),
            source);
    }

    internal static async Task<Finding> RunIpv6DirectProbeAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var localV6 = GetPublicLocalIpv6Addresses();
        if (!Socket.OSSupportsIPv6)
            return ClassifyIpv6DirectProbe(localV6, null);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMilliseconds(2500));
        var ct = deadline.Token;

        IPAddress? directEgress = null;
        try
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                UseCookies = false,
                ActivityHeadersPropagator = null,
                SslOptions = Tunnel.TlsOptions(),
                MaxResponseHeadersLength = 32,
                ConnectCallback = async (ctx, connectToken) =>
                {
                    var ips = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, AddressFamily.InterNetworkV6, connectToken);
                    var target = ips.FirstOrDefault(GuardProtocol.PublicIp) ?? throw new SocketException();
                    var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        await socket.ConnectAsync(target, ctx.DnsEndPoint.Port, connectToken);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch { socket.Dispose(); throw; }
                }
            };
            using var client = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromMilliseconds(2500),
                MaxResponseContentBufferSize = 1024
            };
            foreach (string endpoint in new[] { "https://api6.ipify.org/", "https://icanhazip.com/" })
            {
                try
                {
                    string raw = (await client.GetStringAsync(endpoint, ct)).Trim();
                    if (!raw.Contains('%') && IPAddress.TryParse(raw, out var parsed) &&
                        parsed.AddressFamily == AddressFamily.InterNetworkV6 && GuardProtocol.PublicIp(parsed))
                    {
                        directEgress = parsed;
                        break;
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch { }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch { }

        return ClassifyIpv6DirectProbe(localV6, directEgress);
    }
}
