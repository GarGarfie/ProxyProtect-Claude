using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace RouteProtect.Core;

public sealed record ExitPolicyVerdict(bool Allowed, bool Violation, string Reason, string AsnTier, string GeoVelocityAlert);
public sealed record IpStabilityReport(int Distinct48h, int Distinct30d, string Level, string Summary, bool Warning);

public static class ExitPolicy
{
    public const string TierHighRiskDatacenter = "高风险机房";
    public const string TierCommercialDatacenter = "商业机房";
    public const string TierResidentialIsp = "住宅/ISP";
    public const string TierUnknown = "未知";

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
            violations.Add($"出口地区 {code} 属于 Anthropic 不支持区域，存在封号风险");

        if (!string.IsNullOrWhiteSpace(allowedCountries))
        {
            if (!ValidAllowedCountries(allowedCountries))
                violations.Add("允许国家/地区白名单格式无效，已按严格模式阻断");
            else
            {
                var allowList = ParseAllowedCountries(allowedCountries);
                if (code.Length != 2)
                    violations.Add("未能识别当前出口国家/地区，无法核验地区白名单");
                else if (!allowList.Contains(code, StringComparer.OrdinalIgnoreCase))
                    violations.Add($"出口地区 {code} 不在允许列表（{string.Join(", ", allowList)}）内");
            }
        }

        if (!string.IsNullOrWhiteSpace(lockedExitIp))
        {
            if (!ValidLockedExitIp(lockedExitIp))
                violations.Add("锁定出口 IP/CIDR 策略格式无效，已按严格模式阻断");
            else if (string.IsNullOrWhiteSpace(ip))
                violations.Add("未获取到当前出口 IP，无法核验锁定出口策略");
            else if (!MatchesIpOrCidr(ip, lockedExitIp))
                violations.Add($"当前出口 IP（{ip.Trim()}）与锁定策略（{lockedExitIp.Trim()}）不匹配");
        }

        if (violations.Count > 0)
            return new ExitPolicyVerdict(false, true, string.Join("；", violations) + "。", asnTier, geoAlert);

        return new ExitPolicyVerdict(true, false, "出口策略校验通过。", asnTier, geoAlert);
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
            return $"近 7 天内检测到 2 小时内跨 {maxTwoHour} 个国家/地区切换（{string.Join(" → ", twoHourCountries)}），存在高频跨区风控风险。";

        // Sliding 24-hour window: >= 3 distinct countries
        int maxDay = MaxDistinctInWindow(events, TimeSpan.FromHours(24), out var dayCountries);
        if (maxDay >= 3)
            return $"近 7 天内检测到 24 小时内跨 {maxDay} 个国家/地区切换（{string.Join(" → ", dayCountries)}），存在高频跨区风控风险。";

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
            return (true, true, $"本机时区（{localLabel}）与出口地区 {code} 一致。");

        string expected = Math.Abs(range.Min - range.Max) < 0.01
            ? FormatOffset(range.Min)
            : $"{FormatOffset(range.Min)} 至 {FormatOffset(range.Max)}";
        return (true, false, $"本机时区（{localLabel}）与出口地区 {code} 常见时区（{expected}）不一致，建议核查浏览器时区指纹。");
    }

    public static IpStabilityReport EvaluateIpStability(string? currentIp,
        IReadOnlyList<(DateTime Time, string Ip)>? recentHistory, DateTime? nowUtc = null)
    {
        DateTime now = nowUtc.HasValue ? ToUtc(nowUtc.Value) : DateTime.UtcNow;
        DateTime cutoff48h = now.AddHours(-48);
        DateTime cutoff30d = now.AddDays(-30);

        var set48h = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var set30d = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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
                string norm = parsed.ToString();
                set30d.Add(norm);
                if (utc >= cutoff48h) set48h.Add(norm);
            }
        }

        int d48 = set48h.Count;
        int d30 = set30d.Count;
        if (d30 == 0)
            return new IpStabilityReport(0, 0, "未知", "暂无可用出口 IP 记录。", false);

        string tier = d30 switch
        {
            1 => "稳定",
            <= 3 => "注意",
            <= 6 => "警告",
            _ => "严重"
        };

        if (d48 >= 3)
        {
            string level = d30 >= 7 ? "严重" : "警告";
            return new IpStabilityReport(d48, d30, level,
                $"48 小时内出口 IP 变动 {d48} 次，请检查节点是否自动轮换。近 30 天累计 {d30} 个不同出口 IP（{tier}）。", true);
        }

        bool warning = d30 >= 4;
        return new IpStabilityReport(d48, d30, tier,
            $"近 30 天使用 {d30} 个出口 IP（{tier}），近 48 小时 {d48} 个。", warning);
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
