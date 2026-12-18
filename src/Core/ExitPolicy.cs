using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace RouteProtect.Core;

public sealed record ExitPolicyVerdict(bool Allowed, bool Violation, string Reason, string AsnTier, string GeoVelocityAlert);
public sealed record IpStabilityReport(int Distinct48h, int Distinct30d, string Level, string Summary, bool Warning)
{
    public DateTime? FirstRecordUtc { get; init; }
    public DateTime? LastRecordUtc { get; init; }
    public int CurrentIpRecords { get; init; }
}

public static class ExitPolicy
{
    public const string TierHighRiskDatacenter = "高风险机房";
    public const string TierCommercialDatacenter = "商业机房";
    public const string TierResidentialIsp = "住宅/ISP";
    public const string TierUnknown = "未知";

    public static string DisplayTier(string? tier) => tier switch
    {
        TierResidentialIsp => L10n.T("住宅/ISP", "Residential / ISP", "Резидентный / ISP"),
        TierCommercialDatacenter => L10n.T("商业机房", "Commercial Datacenter", "Коммерческий дата-центр"),
        TierHighRiskDatacenter => L10n.T("高风险机房/数据中心", "High-Risk Datacenter", "Дата-центр (высокий риск)"),
        _ => L10n.T("未知网络属性", "Unknown Network", "Неизвестная сеть")
    };

    public static readonly string[] EcosystemDomains =
    [
        "claude.ai",
        "api.anthropic.com",
        "anthropic.com",
        "claude.com",
        "claudeusercontent.com",
        "statsig.anthropic.com",
        "sentry.io",
        "challenges.cloudflare.com",
        "stripe.com",
        "withpersona.com",
        "intercom.io",
        "intercomcdn.com"
    ];

    private static readonly string[] SuspiciousTlsIssuers =
    [
        "Charles",
        "mitmproxy",
        "Fiddler",
        "ZScaler",
        "Clash",
        "Proxyman",
        "Burp",
        "PortSwigger",
        "Netskope",
        "Fortinet",
        "Palo Alto",
        "Kaspersky",
        "Avast",
        "ESET SSL"
    ];

    private static readonly HashSet<string> UnsupportedCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"
    };

    // High-risk VPS / VPN / frequently abused hosting ASNs.
    private static readonly HashSet<int> HighRiskDatacenterAsns =
    [
        6939,   // Hurricane Electric (Tunnelbroker)
        8100,   // QuadraNet
        9009,   // M247
        12876,  // Scaleway / Online S.A.S.
        13335,  // Cloudflare / WARP
        14061,  // DigitalOcean
        16265,  // Leaseweb
        16276,  // OVH
        20473,  // Vultr / Choopa / Constant
        21859,  // Zenlayer
        24940,  // Hetzner
        25532,  // masterhost
        26496,  // GoDaddy
        28753,  // Leaseweb DE
        29802,  // Hivelocity
        30083,  // Server4You / HEG
        30633,  // Leaseweb USA
        32097,  // WholeSale Internet
        35916,  // Multacom
        36007,  // Kamatera
        36352,  // ColoCrossing / RackNerd
        37963,  // Alibaba CN
        40021,  // Contabo US
        44477,  // Stark Industries
        45090,  // Tencent CN
        45102,  // Alibaba Cloud
        46562,  // Performive
        46844,  // Sharktech
        47583,  // Hostinger
        49505,  // Selectel
        49981,  // WorldStream
        51167,  // Contabo DE
        51396,  // Pfcloud
        53667,  // FranTech / BuyVM
        55286,  // B2 Net / ServerMania
        59253,  // Leaseweb APAC
        60068,  // Datacamp / CDN77
        60781,  // Leaseweb NL
        62240,  // Clouvider
        62563,  // GTHost
        63023,  // GTHost
        132203, // Tencent Cloud
        136787, // Tefincom (NordVPN)
        136907, // Huawei Cloud
        141995, // Contabo APAC
        197540, // Netcup
        199524, // G-Core Labs
        200019, // AlexHost
        202053, // UpCloud
        202425, // IP Volume
        205100, // F3 Netze
        206092, // IPXO
        208091, // DataForest
        209242, // Cloudflare
        209605, // Hostinger UAB
        209854, // Surfshark / Cyberzone
        210558, // Njalla / 1337 Services
        212238, // Datacamp / CDN77
        213230, // Hetzner FI
        394711, // Limenet
        396356, // Latitude / Maxihost
        397423, // Tier.Net
        398101, // GoDaddy VPS
        399629  // ExpressVPN
    ];

    // Major enterprise hyperscalers and commercial cloud/CDN ASNs.
    private static readonly HashSet<int> CommercialDatacenterAsns =
    [
        8068,   // Microsoft
        8075,   // Microsoft Azure
        8987,   // AWS
        14618,  // AWS
        15169,  // Google Cloud / GCP
        16509,  // AWS
        16625,  // Akamai
        19527,  // Google
        20446,  // Highwinds / StackPath
        20940,  // Akamai
        22612,  // Namecheap Hosting
        31898,  // Oracle Cloud
        36351,  // IBM Cloud / SoftLayer
        54113,  // Fastly
        63949,  // Linode / Akamai
        138915, // UCloud
        396982  // Google Cloud
    ];

    private static readonly string[] HighRiskKeywords =
    [
        "m247", "datacamp", "cdn77", "contabo", "racknerd", "colocrossing", "vultr", "choopa",
        "hetzner", "ovh", "digitalocean", "leaseweb", "scaleway", "kamatera", "hostinger",
        "upcloud", "buyvm", "frantech", "stark industries", "nordvpn", "surfshark", "expressvpn",
        "mullvad", "protonvpn", "warp", "vpn", "proxy", "bulletproof"
    ];

    private static readonly string[] CommercialKeywords =
    [
        "amazon", "aws", "google cloud", "google llc", "microsoft", "azure", "oracle", "linode",
        "akamai", "alibaba", "aliyun", "tencent", "huawei", "ibm", "softlayer", "fastly",
        "cloudflare", "hosting", "datacenter", "data center", "vps", "cloud", "colocation",
        "server", "cdn"
    ];

    // Valid UTC offset bounds (hours) per country including DST.
    private static readonly Dictionary<string, (double Min, double Max)> CountryTimezones = new(StringComparer.OrdinalIgnoreCase)
    {
        ["US"] = (-10.0, -4.0),
        ["CA"] = (-8.0, -2.5),
        ["MX"] = (-8.0, -5.0),
        ["BR"] = (-5.0, -2.0),
        ["AR"] = (-3.0, -3.0),
        ["CL"] = (-5.0, -3.0),
        ["CO"] = (-5.0, -5.0),
        ["PE"] = (-5.0, -5.0),
        ["UY"] = (-3.0, -3.0),
        ["CU"] = (-5.0, -4.0),
        ["GB"] = (0.0, 1.0),
        ["IE"] = (0.0, 1.0),
        ["IS"] = (0.0, 0.0),
        ["PT"] = (-1.0, 1.0),
        ["ES"] = (0.0, 2.0),
        ["FR"] = (1.0, 2.0),
        ["DE"] = (1.0, 2.0),
        ["NL"] = (1.0, 2.0),
        ["BE"] = (1.0, 2.0),
        ["LU"] = (1.0, 2.0),
        ["CH"] = (1.0, 2.0),
        ["AT"] = (1.0, 2.0),
        ["IT"] = (1.0, 2.0),
        ["SE"] = (1.0, 2.0),
        ["NO"] = (1.0, 2.0),
        ["DK"] = (1.0, 2.0),
        ["PL"] = (1.0, 2.0),
        ["CZ"] = (1.0, 2.0),
        ["HU"] = (1.0, 2.0),
        ["SK"] = (1.0, 2.0),
        ["HR"] = (1.0, 2.0),
        ["FI"] = (2.0, 3.0),
        ["EE"] = (2.0, 3.0),
        ["LV"] = (2.0, 3.0),
        ["LT"] = (2.0, 3.0),
        ["RO"] = (2.0, 3.0),
        ["BG"] = (2.0, 3.0),
        ["GR"] = (2.0, 3.0),
        ["UA"] = (2.0, 3.0),
        ["IL"] = (2.0, 3.0),
        ["ZA"] = (2.0, 2.0),
        ["TR"] = (3.0, 3.0),
        ["SA"] = (3.0, 3.0),
        ["BY"] = (3.0, 3.0),
        ["SY"] = (3.0, 3.0),
        ["IR"] = (3.5, 3.5),
        ["AE"] = (4.0, 4.0),
        ["PK"] = (5.0, 5.0),
        ["IN"] = (5.5, 5.5),
        ["BD"] = (6.0, 6.0),
        ["TH"] = (7.0, 7.0),
        ["VN"] = (7.0, 7.0),
        ["ID"] = (7.0, 9.0),
        ["SG"] = (8.0, 8.0),
        ["MY"] = (8.0, 8.0),
        ["PH"] = (8.0, 8.0),
        ["TW"] = (8.0, 8.0),
        ["HK"] = (8.0, 8.0),
        ["MO"] = (8.0, 8.0),
        ["CN"] = (8.0, 8.0),
        ["JP"] = (9.0, 9.0),
        ["KR"] = (9.0, 9.0),
        ["KP"] = (9.0, 9.0),
        ["AU"] = (8.0, 11.0),
        ["NZ"] = (12.0, 13.0),
        ["RU"] = (2.0, 12.0)
    };

    private static readonly char[] CountrySeparators = [',', '，', ';', '；', ' ', '\t', '\r', '\n'];

    public static bool IsUnsupportedCountry(string? country) =>
        NormalizeCountry(country) is { Length: 2 } code && UnsupportedCountries.Contains(code);

    public static bool ValidAllowedCountries(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return true;
        int count = 0;
        foreach (var token in raw.Split(CountrySeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (NormalizeCountry(token).Length != 2) return false;
            count++;
        }
        return count > 0;
    }

    public static IReadOnlyList<string> ParseAllowedCountries(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        foreach (var token in raw.Split(CountrySeparators, StringSplitOptions.RemoveEmptyEntries))
        {
            string code = NormalizeCountry(token);
            if (code.Length != 2) return [];
            if (seen.Add(code)) list.Add(code);
        }
        return list;
    }

    public static bool ValidLockedExitIp(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return true;
        return TryParseIpOrCidr(raw, out _, out _);
    }

    public static bool MatchesIpOrCidr(string? ipText, string? rule)
    {
        if (!TryParsePlainIp(ipText, out var target) || !TryParseIpOrCidr(rule, out var network, out int prefix))
            return false;
        if (target.AddressFamily != network.AddressFamily)
            return false;

        byte[] a = target.GetAddressBytes();
        byte[] b = network.GetAddressBytes();
        int fullBytes = prefix / 8;
        for (int i = 0; i < fullBytes; ++i)
            if (a[i] != b[i]) return false;

        int remBits = prefix % 8;
        if (remBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remBits));
            if ((a[fullBytes] & mask) != (b[fullBytes] & mask)) return false;
        }
        return true;
    }

    public static ExitPolicyVerdict Evaluate(string? ip, string? country, string? asn, string? org,
        string? allowedCountries, string? lockedExitIp, IEnumerable<(DateTime Time, string Country)>? recentExits)
    {
        string code = NormalizeCountry(country);
        string asnTier = ClassifyAsn(asn, org);
        string geoAlert = CheckGeoVelocity(recentExits, code);
        var violations = new List<string>();

        if (code.Length == 2 && UnsupportedCountries.Contains(code))
            violations.Add(L10n.T(
                $"出口地区 {code} 属于 Anthropic 不支持区域，存在封号风险",
                $"Exit region {code} is unsupported by Anthropic and carries high ban risk",
                $"Регион выхода {code} не поддерживается Anthropic (высокий риск блокировки)"));

        if (!string.IsNullOrWhiteSpace(allowedCountries))
        {
            if (!ValidAllowedCountries(allowedCountries))
                violations.Add(L10n.T(
                    "允许国家/地区白名单格式无效，已按严格模式阻断",
                    "Invalid allowed country/region whitelist format; blocked in strict mode",
                    "Неверный формат белого списка стран/регионов; заблокировано в строгом режиме"));
            else
            {
                var allowList = ParseAllowedCountries(allowedCountries);
                if (code.Length != 2)
                    violations.Add(L10n.T(
                        "未能识别当前出口国家/地区，无法核验地区白名单",
                        "Unable to determine current exit country/region for whitelist check",
                        "Не удалось определить страну выхода для проверки белого списка"));
                else if (!allowList.Contains(code, StringComparer.OrdinalIgnoreCase))
                {
                    string joined = string.Join(", ", allowList);
                    violations.Add(L10n.T(
                        $"出口地区 {code} 不在允许列表（{joined}）内",
                        $"Exit region {code} is not in the allowed list ({joined})",
                        $"Регион выхода {code} не входит в разрешённый список ({joined})"));
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(lockedExitIp))
        {
            if (!ValidLockedExitIp(lockedExitIp))
                violations.Add(L10n.T(
                    "锁定出口 IP/CIDR 策略格式无效，已按严格模式阻断",
                    "Invalid locked exit IP/CIDR format; blocked in strict mode",
                    "Неверный формат правила IP/CIDR выхода; заблокировано в строгом режиме"));
            else if (string.IsNullOrWhiteSpace(ip))
                violations.Add(L10n.T(
                    "未获取到当前出口 IP，无法核验锁定出口策略",
                    "Current exit IP unavailable; cannot verify locked exit policy",
                    "Текущий IP выхода недоступен; невозможно проверить политику фиксации IP"));
            else if (!MatchesIpOrCidr(ip, lockedExitIp))
                violations.Add(L10n.T(
                    $"当前出口 IP（{ip.Trim()}）与锁定策略（{lockedExitIp.Trim()}）不匹配",
                    $"Current exit IP ({ip.Trim()}) does not match locked policy ({lockedExitIp.Trim()})",
                    $"Текущий IP выхода ({ip.Trim()}) не соответствует правилу ({lockedExitIp.Trim()})"));
        }

        if (violations.Count > 0)
            return new ExitPolicyVerdict(false, true, string.Join(L10n.T("；", "; ", "; "), violations) + L10n.T("。", ".", "."), asnTier, geoAlert);

        return new ExitPolicyVerdict(true, false, L10n.T("出口策略校验通过。", "Exit policy verified.", "Политика выхода пройдена."), asnTier, geoAlert);
    }

    public static string ClassifyAsn(string? asn, string? org)
    {
        int asnNumber = ParseAsnNumber(asn);
        if (asnNumber > 0)
        {
            if (HighRiskDatacenterAsns.Contains(asnNumber)) return TierHighRiskDatacenter;
            if (CommercialDatacenterAsns.Contains(asnNumber)) return TierCommercialDatacenter;
        }

        string text = ((org ?? "") + " " + (asn ?? "")).Trim();
        if (text.Length > 0)
        {
            foreach (var kw in HighRiskKeywords)
                if (text.Contains(kw, StringComparison.OrdinalIgnoreCase))
                    return TierHighRiskDatacenter;
            foreach (var kw in CommercialKeywords)
                if (text.Contains(kw, StringComparison.OrdinalIgnoreCase))
                    return TierCommercialDatacenter;
        }

        if (asnNumber > 0 || !string.IsNullOrWhiteSpace(org))
            return TierResidentialIsp;

        return TierUnknown;
    }

    public static string CheckGeoVelocity(IEnumerable<(DateTime Time, string Country)>? recentExits,
        string? currentCountry = null, DateTime? nowUtc = null)
    {
        DateTime reference = nowUtc.HasValue ? ToUtc(nowUtc.Value) : DateTime.UtcNow;
        DateTime cutoff = reference - TimeSpan.FromDays(7);
        DateTime futureCap = reference + TimeSpan.FromMinutes(5);

        var events = new List<(DateTime Time, string Country)>();
        if (recentExits is not null)
        {
            foreach (var (time, country) in recentExits)
            {
                string code = NormalizeCountry(country);
                if (code.Length != 2) continue;
                DateTime utc = ToUtc(time);
                if (utc < cutoff || utc > futureCap) continue;
                events.Add((utc, code));
            }
        }

        string currentCode = NormalizeCountry(currentCountry);
        if (currentCode.Length == 2)
            events.Add((reference, currentCode));

        if (events.Count < 2) return "";
        events.Sort((a, b) => a.Time.CompareTo(b.Time));

        // Sliding 2-hour window: >= 2 distinct countries
        int maxTwoHour = MaxDistinctInWindow(events, TimeSpan.FromHours(2), out var twoHourCountries);
        if (maxTwoHour >= 2)
        {
            string route = string.Join(" → ", twoHourCountries.Select(code => LocationFormatter.CountryName(code)));
            return L10n.T(
                $"近 7 天内检测到 2 小时内跨 {maxTwoHour} 个国家/地区切换（{route}），存在高频跨区风控风险。",
                $"Detected {maxTwoHour} exit regions within 2 hours ({route}) in the past 7 days — high geo-velocity risk.",
                $"За 7 дней зафиксировано переключение между {maxTwoHour} регионами за 2 часа ({route}) — высокий риск антифрода.");
        }

        // Sliding 24-hour window: >= 3 distinct countries
        int maxDay = MaxDistinctInWindow(events, TimeSpan.FromHours(24), out var dayCountries);
        if (maxDay >= 3)
        {
            string route = string.Join(" → ", dayCountries.Select(code => LocationFormatter.CountryName(code)));
            return L10n.T(
                $"近 7 天内检测到 24 小时内跨 {maxDay} 个国家/地区切换（{route}），存在高频跨区风控风险。",
                $"Detected {maxDay} exit regions within 24 hours ({route}) in the past 7 days — high geo-velocity risk.",
                $"За 7 дней зафиксировано переключение между {maxDay} регионами за 24 часа ({route}) — высокий риск антифрода.");
        }

        return "";
    }

    public static (bool Checked, bool Aligned, string Detail) CheckTimezoneMatch(string? countryCode, TimeSpan localUtcOffset)
    {
        string code = NormalizeCountry(countryCode);
        if (code.Length != 2 || !CountryTimezones.TryGetValue(code, out var range))
            return (false, true, "");

        double hours = localUtcOffset.TotalHours;
        bool aligned = hours >= range.Min - 0.01 && hours <= range.Max + 0.01;
        string localLabel = FormatOffset(hours);
        if (aligned)
            return (true, true, L10n.T(
                $"本机时区（{localLabel}）与出口地区 {code} 一致。",
                $"Local timezone ({localLabel}) matches exit region {code}.",
                $"Локальный часовой пояс ({localLabel}) соответствует региону выхода {code}."));

        string expected = Math.Abs(range.Min - range.Max) < 0.01
            ? FormatOffset(range.Min)
            : L10n.T(
                $"{FormatOffset(range.Min)} 至 {FormatOffset(range.Max)}",
                $"{FormatOffset(range.Min)} to {FormatOffset(range.Max)}",
                $"от {FormatOffset(range.Min)} до {FormatOffset(range.Max)}");
        return (true, false, L10n.T(
            $"本机时区（{localLabel}）与出口地区 {code} 常见时区（{expected}）不一致，建议核查浏览器时区指纹。",
            $"Local timezone ({localLabel}) differs from typical {code} range ({expected}); check browser timezone fingerprint.",
            $"Локальный часовой пояс ({localLabel}) не совпадает с поясами {code} ({expected}); проверьте отпечаток времени браузера."));
    }

    public static IpStabilityReport EvaluateIpStability(string? currentIp,
        IReadOnlyList<(DateTime Time, string Ip)>? recentHistory, DateTime? nowUtc = null)
    {
        DateTime now = nowUtc.HasValue ? ToUtc(nowUtc.Value) : DateTime.UtcNow;
        DateTime cutoff48h = now.AddHours(-48);
        DateTime cutoff30d = now.AddDays(-30);

        var set48h = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var set30d = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        DateTime? first = null, last = null;
        int hits = 0;

        if (TryParsePlainIp(currentIp, out var current) && GuardProtocol.PublicIp(current))
        {
            string norm = current.ToString();
            set48h.Add(norm);
            set30d.Add(norm);
        }

        if (recentHistory is not null)
        {
            foreach (var (time, rawIp) in recentHistory)
            {
                DateTime utc = ToUtc(time);
                if (utc < cutoff30d || utc > now.AddMinutes(5)) continue;
                if (!TryParsePlainIp(rawIp, out var parsed) || !GuardProtocol.PublicIp(parsed)) continue;
                if (parsed.Equals(current))
                {
                    if (first == null || utc < first) first = utc;
                    if (last == null || utc > last) last = utc;
                    hits++;
                }
                string norm = parsed.ToString();
                set30d.Add(norm);
                if (utc >= cutoff48h) set48h.Add(norm);
            }
        }

        int d48 = set48h.Count;
        int d30 = set30d.Count;
        IpStabilityReport Report(string level, string text, bool warning) =>
            new(d48, d30, level, text, warning) { FirstRecordUtc = first, LastRecordUtc = last, CurrentIpRecords = hits };
        if (d30 == 0)
            return new IpStabilityReport(0, 0, "未知", L10n.T("暂无可用出口 IP 记录。", "No exit IP history recorded yet.", "История IP выхода пока отсутствует."), false);

        string tier = d30 switch
        {
            1 => "稳定",
            <= 3 => "注意",
            <= 6 => "警告",
            _ => "严重"
        };
        string tierDisplay = tier switch
        {
            "稳定" => L10n.T("稳定", "Stable", "Стабильно"),
            "注意" => L10n.T("注意", "Notice", "Умеренно"),
            "警告" => L10n.T("警告", "Warning", "Предупреждение"),
            _ => L10n.T("严重", "Severe", "Критично")
        };

        if (d48 >= 3)
        {
            string level = d30 >= 7 ? "严重" : "警告";
            return Report(level,
                L10n.T(
                    $"48 小时内使用了 {d48} 个不同的出口 IP，请检查节点是否自动轮换。近 30 天累计 {d30} 个不同出口 IP（{tierDisplay}）。",
                    $"{d48} distinct exit IPs in the past 48h — check for auto-rotating nodes. {d30} distinct IPs over 30d ({tierDisplay}).",
                    $"За 48 ч зафиксировано {d48} разных IP выхода — проверьте авторотацию узлов. За 30 дн.: {d30} IP ({tierDisplay})."), true);
        }

        bool warning = d30 >= 4;
        return Report(tier,
            L10n.T(
                $"近 30 天使用 {d30} 个出口 IP（{tierDisplay}），近 48 小时 {d48} 个。",
                $"{d30} exit IP(s) over 30d ({tierDisplay}); {d48} in the past 48h.",
                $"За 30 дн. использовано {d30} IP выхода ({tierDisplay}), за 48 ч — {d48}."), warning);
    }

    public static (bool Suspicious, string MatchedKeyword) DetectSuspiciousTlsIssuer(string? issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer)) return (false, "");
        foreach (string keyword in SuspiciousTlsIssuers)
        {
            if (issuer.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                return (true, keyword);
        }
        return (false, "");
    }

    private static int MaxDistinctInWindow(List<(DateTime Time, string Country)> sorted, TimeSpan window, out List<string> sample)
    {
        int best = 0;
        sample = [];
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int left = 0;

        for (int right = 0; right < sorted.Count; ++right)
        {
            string rc = sorted[right].Country;
            counts[rc] = counts.GetValueOrDefault(rc) + 1;

            while (sorted[right].Time - sorted[left].Time > window)
            {
                string lc = sorted[left].Country;
                if (--counts[lc] <= 0) counts.Remove(lc);
                left++;
            }

            if (counts.Count > best)
            {
                best = counts.Count;
                sample = [];
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = left; i <= right; ++i)
                    if (seen.Add(sorted[i].Country)) sample.Add(sorted[i].Country);
            }
        }
        return best;
    }

    public static NodeSuitabilityReport EvaluateSuitability(
        string? ip,
        string? claudeCountry,
        string? asn,
        string? org,
        int claudeStatusCode,
        string? mitmWarning,
        ExitIntelSnapshot? intel,
        string? geoVelocityAlert,
        bool ipStabilityWarning,
        string? ipStabilitySummary = null)
    {
        string effectiveTier = ClassifyAsn(asn, org);
        bool isHostingSignal = intel?.Hosting == true ||
            string.Equals(intel?.NetworkType, "Hosting", StringComparison.OrdinalIgnoreCase);
        if (effectiveTier is TierResidentialIsp or TierUnknown && isHostingSignal)
            effectiveTier = TierCommercialDatacenter;

        string claudeCode = CanonicalCountry(claudeCountry);
        if (string.IsNullOrWhiteSpace(ip) || claudeCode.Length != 2)
        {
            return new NodeSuitabilityReport(
                NodeSuitabilityLevel.Unknown,
                L10n.T("正在评估节点…", "Evaluating node…", "Оценка узла…"),
                L10n.T("正在核验当前节点出口属性与纯净度…", "Verifying current exit attributes and IP purity…", "Проверка атрибутов выхода и чистоты IP…"),
                effectiveTier);
        }

        string rawGeo = CanonicalCountry(intel?.RawGeoCountryCode);
        if (rawGeo is "XX" or "T1") rawGeo = "";
        bool hasRawGeo = rawGeo.Length == 2;
        bool geoMismatch = hasRawGeo && !SameCountry(claudeCode, rawGeo);

        NodeSuitabilityLevel level;
        string badge;

        // Tier 4: Unsuitable (Red)
        string? redTag = null;
        if (IsUnsupportedCountry(claudeCode) || (hasRawGeo && IsUnsupportedCountry(rawGeo)))
            redTag = L10n.T("地区受限", "Unsupported Region", "Регион ограничен");
        else if (claudeStatusCode == 403)
            redTag = L10n.T("403 访问受限", "HTTP 403 Restricted", "Доступ 403 ограничен");
        else if (!string.IsNullOrWhiteSpace(mitmWarning))
            redTag = L10n.T("TLS 证书异常", "TLS Interception", "Перехват TLS");
        else if (intel?.Tor == true || intel?.Compromised == true)
            redTag = L10n.T("高危风险 IP", "Compromised / Tor IP", "Опасный IP");
        else if (intel?.AbuseCount is >= 5)
            redTag = L10n.T("滥用记录较多", "Multiple Abuse Reports", "Много жалоб");
        else if (intel?.RiskScore is >= 85)
            redTag = L10n.T("第三方风险分高", "High IP Risk Score", "Высокий балл риска IP");

        if (redTag is not null)
        {
            level = NodeSuitabilityLevel.Unsuitable;
            badge = L10n.T($"不建议使用 · {redTag}", $"Not Recommended · {redTag}", $"Не рекомендуется · {redTag}");
        }
        else
        {
            // Tier 3: Caution (Amber)
            string? amberTag = null;
            if (geoMismatch)
                amberTag = L10n.T("广播/非原生 IP", "Non-Native / Broadcast", "Ненативный IP");
            else if (effectiveTier == TierHighRiskDatacenter)
                amberTag = L10n.T("共享机房", "Shared Datacenter", "Массовый ДЦ");
            else if ((intel?.AbuseCount is >= 1 and < 5) || (intel?.RiskScore is >= 50 and < 85))
                amberTag = L10n.T("纯净度存疑", "Mixed Purity", "Сомнительная чистота");
            else if (intel?.Scraper == true)
                amberTag = L10n.T("IP 爬虫标签", "Scraper IP Label", "Метка «Скрапер»");
            else if (intel?.Proxy == true || intel?.Vpn == true)
                amberTag = L10n.T("VPN/代理标记", "Flagged VPN/Proxy", "Метка VPN/прокси");
            else if (intel?.Anonymous == true)
                amberTag = L10n.T("匿名网络", "Anonymous network", "Анонимная сеть");
            else if (!string.IsNullOrWhiteSpace(geoVelocityAlert) || ipStabilityWarning)
                amberTag = L10n.T("出口频繁变动", "Unstable Exit", "Частая смена IP");

            if (amberTag is not null)
            {
                level = NodeSuitabilityLevel.Caution;
                badge = L10n.T($"谨慎使用 · {amberTag}", $"Use with Caution · {amberTag}", $"С осторожностью · {amberTag}");
            }
            else if (intel is not { HasProfile: true })
            {
                // Show a neutral assessment until third-party data is available.
                level = NodeSuitabilityLevel.Unknown;
                badge = L10n.T("IP 信誉未评估", "IP Reputation Unassessed", "Репутация IP не оценена");
            }
            else
            {
                // Tier 1: Optimal (Mint Green) vs Tier 2: Good (Soft Teal)
                bool isIspOrRes = intel.NetworkType is "Residential" or "Wireless" or "Business" ||
                    (effectiveTier == TierResidentialIsp && !isHostingSignal);
                if (isIspOrRes)
                {
                    string greenTag = intel.NetworkType switch
                    {
                        "Business" => hasRawGeo
                            ? L10n.T("原生商宽", "Native Business ISP", "Нативный бизнес-ISP")
                            : L10n.T("企业/ISP", "Business / ISP", "Бизнес / ISP"),
                        "Wireless" => L10n.T("原生移动网络", "Native Wireless", "Мобильный ISP"),
                        _ => hasRawGeo
                            ? L10n.T("原生住宅", "Native Residential", "Нативный резидентный")
                            : L10n.T("住宅/ISP", "Residential / ISP", "Резидентный / ISP")
                    };
                    level = NodeSuitabilityLevel.Optimal;
                    badge = L10n.T($"适合使用 · {greenTag}", $"Recommended · {greenTag}", $"Подходит · {greenTag}");
                }
                else
                {
                    string tealTag = L10n.T("纯净机房", "Clean Datacenter", "Чистый ДЦ");
                    level = NodeSuitabilityLevel.Good;
                    badge = L10n.T($"可以使用 · {tealTag}", $"Usable · {tealTag}", $"Допустимо · {tealTag}");
                }
            }
        }

        var factors = BuildSuitabilityFactors(claudeCode, rawGeo, hasRawGeo, geoMismatch,
            effectiveTier, asn, org, claudeStatusCode, mitmWarning, intel, geoVelocityAlert,
            ipStabilityWarning, ipStabilitySummary);
        string header = L10n.T(
            $"Claude 节点适用度评估：{badge}",
            $"Claude Node Suitability: {badge}",
            $"Оценка узла для Claude: {badge}");
        var detail = string.Join("\n", factors.Select((item, index) => L10n.Current == AppLanguage.Zh
            ? $"{"①②③④⑤"[index]} {item.Label}：{item.Detail}"
            : $"{index + 1}. {item.Label}: {item.Detail}").Prepend(header));
        return new NodeSuitabilityReport(level, badge, detail, effectiveTier) { Factors = factors };
    }

    private static NodeRiskFactor[] BuildSuitabilityFactors(
        string claudeCode,
        string rawGeo,
        bool hasRawGeo,
        bool geoMismatch,
        string effectiveTier,
        string? asn,
        string? org,
        int claudeStatusCode,
        string? mitmWarning,
        ExitIntelSnapshot? intel,
        string? geoVelocityAlert,
        bool ipStabilityWarning,
        string? ipStabilitySummary)
    {
        // 1. Region & Reachability
        string region = LocationFormatter.CountryName(claudeCode);
        string geo = LocationFormatter.CountryName(rawGeo);
        bool unsupported = IsUnsupportedCountry(claudeCode);
        bool unknown = region == claudeCode;
        var connection = new List<AssessmentTag>
        {
            unsupported
                ? new(L10n.T($"{region} · 地区受限", $"{region} · Restricted", $"{region} · Недоступно"), AssessmentTone.Risk)
                : unknown ? new(L10n.T("地区待核实", "Region unverified", "Регион не проверен"), AssessmentTone.Neutral)
                : new(L10n.T($"{region} · 支持地区", $"{region} · Supported", $"{region} · Поддерживается"), AssessmentTone.Normal)
        };
        if (geoMismatch && IsUnsupportedCountry(rawGeo))
            connection.Add(new(L10n.T($"IP 库 · {geo}受限", $"GeoDB · {geo} restricted", $"Геобаза · {geo} недоступно"), AssessmentTone.Risk));
        connection.Add(claudeStatusCode switch
        {
            >= 200 and < 400 => new(L10n.T("连通正常", "Reachable", "Соединение в норме"), AssessmentTone.Normal),
            >= 400 => new($"claude.ai · HTTP {claudeStatusCode}", claudeStatusCode == 403 ? AssessmentTone.Risk : AssessmentTone.Caution),
            _ => new(L10n.T("连通待核实", "Reachability unverified", "Соединение не проверено"), AssessmentTone.Neutral)
        });
        connection.Add(!string.IsNullOrWhiteSpace(mitmWarning)
            ? new(L10n.T("疑似 TLS 拦截", "Possible TLS interception", "Возможен перехват TLS"), AssessmentTone.Risk)
            : claudeStatusCode >= 200
                ? new(L10n.T("TLS 正常", "TLS verified", "TLS в норме"), AssessmentTone.Normal)
                : new(L10n.T("TLS 待核实", "TLS unverified", "TLS не проверен"), AssessmentTone.Neutral));
        string line1Body = string.Join(" · ", connection.Select(tag => tag.Text));

        // 2. Native Geo Consistency
        string line2Body = hasRawGeo
            ? (geoMismatch
                ? L10n.T($"地区不一致（实测出口 {region} ≠ IP 库 {geo}）",
                    $"Region mismatch (observed {region} ≠ GeoDB {geo})",
                    $"Регионы различаются (выход {region} ≠ геобаза {geo})")
                : L10n.T($"地区一致（实测出口与 IP 库均为{region}）",
                    $"Region match (observed and GeoDB · {region})",
                    $"Регион совпадает (выход и геобаза · {region})"))
            : L10n.T($"实测出口 {region}（IP 库暂未返回归属）",
                $"Observed exit {region} (GeoDB country unavailable)",
                $"Регион выхода {region} (данные геобазы недоступны)");

        // 3. Network Type & ASN
        string netTypeLabel = intel?.NetworkType switch
        {
            "Residential" => L10n.T("住宅", "Residential", "Резидентный"),
            "Business" => L10n.T("商宽/企业", "Business", "Бизнес"),
            "Wireless" => L10n.T("移动网络", "Wireless", "Мобильный"),
            "Hosting" => L10n.T("托管机房", "Hosting", "Хостинг"),
            _ => ""
        };
        var netParts = new List<string> { DisplayTier(effectiveTier) };
        if (netTypeLabel.Length > 0) netParts.Add(netTypeLabel);
        string asnTrim = (asn ?? "").Trim();
        string orgTrim = (org ?? "").Trim();
        if (asnTrim.Length > 0 && orgTrim.Length > 0) netParts.Add($"{asnTrim} · {orgTrim}");
        else if (asnTrim.Length > 0) netParts.Add(asnTrim);
        else if (orgTrim.Length > 0) netParts.Add(orgTrim);
        string line3Body = string.Join(" / ", netParts);

        // 4. IP Purity & Abuse History
        string line4Body;
        var purityTags = new List<AssessmentTag>();
        var flags = new List<string>();
        if (intel?.Tor == true) flags.Add("Tor");
        if (intel?.Compromised == true) flags.Add(L10n.T("失陷", "Compromised", "Компрометация"));
        if (intel?.Scraper == true) flags.Add(L10n.T("爬虫", "Scraper", "Скрапер"));
        if (intel?.Vpn == true) flags.Add("VPN");
        if (intel?.Proxy == true) flags.Add(L10n.T("代理", "Proxy", "Прокси"));
        if (intel?.Anonymous == true) flags.Add(L10n.T("匿名网络", "Anonymous network", "Анонимная сеть"));
        if (intel is not null && (intel.HasProfile || flags.Count > 0 || intel.RiskScore.HasValue || intel.AbuseCount.HasValue))
        {
            var purityParts = new List<string> { "proxycheck.io" };
            string flagRow = L10n.T("出口 IP 标签", "Exit IP labels", "Метки IP выхода");
            string noFlags = L10n.T("未返回风险标签", "No risk labels returned", "Метки риска не получены");
            foreach (string flag in flags)
                purityTags.Add(new(flag, AssessmentTone.Risk, flagRow));
            if (flags.Count == 0)
                purityTags.Add(new(noFlags, AssessmentTone.Neutral, flagRow));
            purityParts.Add(flags.Count > 0
                ? L10n.T($"出口 IP 标签「{string.Join("」「", flags)}」",
                    $"IP labels “{string.Join("”, “", flags)}”", $"Метки IP «{string.Join("», «", flags)}»")
                : noFlags);
            if (intel.RiskScore is int risk)
            {
                purityTags.Add(new($"{risk} / 100", RiskScoreTone(risk), L10n.T("IP 风险分", "IP risk score", "Риск IP")));
                purityParts.Add(L10n.T($"IP 风险分 {risk}/100（分数越高风险越大）",
                    $"IP risk {risk}/100 (higher means greater risk)", $"Риск IP {risk}/100 (чем выше балл, тем выше риск)"));
            }
            if (intel.AbuseCount is long abuse)
            {
                purityTags.Add(new(L10n.T($"{abuse} 次", $"{abuse}", $"{abuse}"),
                    abuse >= 5 ? AssessmentTone.Risk : abuse > 0 ? AssessmentTone.Caution : AssessmentTone.Normal,
                    L10n.T("滥用记录", "Abuse reports", "Жалобы на IP")));
                purityParts.Add(L10n.T($"滥用记录 {abuse} 次", $"Abuse reports — {abuse}", $"Жалоб на IP — {abuse}"));
            }
            line4Body = string.Join(" · ", purityParts);
            if (intel.Scraper == true) line4Body += L10n.T("。", ".", ".") + ScraperNote;
        }
        else
        {
            line4Body = L10n.T("暂无此出口 IP 的第三方信誉数据。可在网络检测中手动运行第 22 项「IP 信誉查询」。",
                "No third-party reputation data for this exit IP. Run check 22 (IP Reputation Check) for details.",
                "Нет сторонних данных о репутации этого IP. Запустите проверку № 22 «Проверка репутации IP».");
            purityTags.Add(new(line4Body, AssessmentTone.Neutral));
        }

        // 5. Exit Stability
        string line5Body;
        if (!string.IsNullOrWhiteSpace(geoVelocityAlert))
            line5Body = geoVelocityAlert.Trim();
        else if (ipStabilityWarning)
            line5Body = !string.IsNullOrWhiteSpace(ipStabilitySummary)
                ? ipStabilitySummary.Trim()
                : L10n.T("近期出口 IP 变动频繁", "Frequent recent exit IP changes", "Частая смена IP выхода");
        else
            line5Body = !string.IsNullOrWhiteSpace(ipStabilitySummary)
                ? ipStabilitySummary.Trim()
                : L10n.T("出口稳定，未见高频地区跳变", "Stable exit; no rapid geo hopping detected", "Выход стабилен, скачков регионов нет");
        return
        [
            new(L10n.T("地区与连通", "Region & Reachability", "Регион и доступность"), line1Body) { Tags = connection },
            new(L10n.T("原生属性", "Native Geo Consistency", "Нативность геолокации"), line2Body)
                { Tags = [new(line2Body, !hasRawGeo ? AssessmentTone.Neutral : geoMismatch ? AssessmentTone.Caution : AssessmentTone.Normal)] },
            new(L10n.T("网络类型", "Network Type & ASN", "Тип сети и ASN"), line3Body)
                { Tags = [new(line3Body, effectiveTier == TierUnknown ? AssessmentTone.Neutral :
                    effectiveTier == TierHighRiskDatacenter ? AssessmentTone.Caution : AssessmentTone.Normal)] },
            new(L10n.T("IP 纯净度", "IP Purity & Abuse History", "Чистота IP и жалобы"), line4Body) { Tags = purityTags },
            new(L10n.T("出口稳定性", "Exit Stability", "Стабильность выхода"), line5Body)
                { Tags = [new(line5Body, !string.IsNullOrWhiteSpace(geoVelocityAlert) || ipStabilityWarning ?
                    AssessmentTone.Caution : AssessmentTone.Normal)] }
        ];
    }

    public static AssessmentTone RiskScoreTone(int? score) => score switch
    {
        null => AssessmentTone.Neutral,
        >= 85 => AssessmentTone.Risk,
        >= 50 => AssessmentTone.Caution,
        _ => AssessmentTone.Normal
    };

    internal static string ScraperNote => L10n.T("「爬虫」标签无法证明本机运行过爬虫。",
        " The scraper label alone cannot establish whether this device ran a scraper.",
        " Метка «Скрапер» не доказывает, что на этом устройстве запускали скрапер.");

    private static string CanonicalCountry(string? country)
    {
        string code = NormalizeCountry(country);
        return code == "UK" ? "GB" : code;
    }

    private static bool SameCountry(string? a, string? b)
    {
        string ca = CanonicalCountry(a);
        string cb = CanonicalCountry(b);
        return ca.Length == 2 && ca == cb;
    }

    private static string NormalizeCountry(string? country)
    {
        if (string.IsNullOrWhiteSpace(country)) return "";
        string trimmed = country.Trim();
        if (trimmed.Length != 2 || !char.IsAsciiLetter(trimmed[0]) || !char.IsAsciiLetter(trimmed[1]))
            return "";
        return trimmed.ToUpperInvariant();
    }

    private static int ParseAsnNumber(string? asn)
    {
        if (string.IsNullOrWhiteSpace(asn)) return 0;
        ReadOnlySpan<char> span = asn.AsSpan().Trim();
        if (span.StartsWith("AS", StringComparison.OrdinalIgnoreCase))
            span = span[2..].TrimStart();
        int len = 0;
        while (len < span.Length && char.IsAsciiDigit(span[len])) len++;
        if (len is < 1 or > 10) return 0;
        return int.TryParse(span[..len], NumberStyles.None, CultureInfo.InvariantCulture, out int num) && num > 0
            ? num : 0;
    }

    private static bool TryParsePlainIp(string? raw, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string trimmed = raw.Trim();
        if (trimmed.Contains('%') || trimmed.Contains('/')) return false;
        if (!IPAddress.TryParse(trimmed, out var parsed)) return false;
        if (parsed.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            return false;
        if (parsed.IsIPv4MappedToIPv6) return false;
        address = parsed;
        return true;
    }

    private static bool TryParseIpOrCidr(string? raw, out IPAddress network, out int prefix)
    {
        network = IPAddress.None;
        prefix = 0;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string trimmed = raw.Trim();
        int slash = trimmed.IndexOf('/');
        if (slash < 0)
        {
            if (!TryParsePlainIp(trimmed, out network)) return false;
            prefix = network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            return true;
        }
        if (trimmed.IndexOf('/', slash + 1) >= 0) return false;
        if (!TryParsePlainIp(trimmed[..slash], out network)) return false;
        string prefixPart = trimmed[(slash + 1)..];
        if (prefixPart.Length == 0 || prefixPart.Any(c => !char.IsAsciiDigit(c))) return false;
        if (!int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out int p)) return false;
        int max = network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (p < 0 || p > max) return false;
        prefix = p;
        return true;
    }

    private static DateTime ToUtc(DateTime value) => value.Kind switch
    {
        DateTimeKind.Utc => value,
        DateTimeKind.Local => value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
    };

    private static string FormatOffset(double hours)
    {
        string sign = hours >= 0 ? "+" : "-";
        double abs = Math.Abs(hours);
        int whole = (int)Math.Truncate(abs);
        int mins = (int)Math.Round((abs - whole) * 60);
        if (mins == 60) { whole++; mins = 0; }
        return mins == 0 ? $"UTC{sign}{whole}" : $"UTC{sign}{whole}:{mins:00}";
    }
}
