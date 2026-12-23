namespace RouteProtect.Core;

public sealed record EnvironmentChangeRow(string Label, string Before, string After);
public sealed record EnvironmentChangeReport(DateTime? PreviousAt, DateTime CurrentAt, EnvironmentChangeRow[] Rows);

public sealed record Finding(string Id, string Level, string Detail, string Source)
{
    // Local UI only. The diagnostic pipe and exports should not include saved node labels.
    [System.Text.Json.Serialization.JsonIgnore]
    public EnvironmentChangeReport? EnvironmentReport { get; init; }
    public string Name => CheckCatalog.Name(Id);
    public DateTime? CheckedAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public bool Stale => ExpiresAt is { } time && time <= DateTime.Now;
    internal Finding Stamp()
    {
        // A cached result keeps its original observation time and expiry.
        if (CheckedAt.HasValue && ExpiresAt.HasValue) return this;
        var now = DateTime.Now;
        return this with { CheckedAt = now, ExpiresAt = now.AddSeconds(CheckCatalog.Lifetime(Id)) };
    }
}

public static class CheckCatalog
{
    private readonly record struct CheckSpec(string Zh, string En, string Ru, int Seconds, string Destinations);

    private static readonly Dictionary<string, CheckSpec> Checks = new()
    {
        ["01"] = new("断代理与直连自测", "Direct-Leak & Proxy-Drop Self-Test", "Тест обрыва прокси и прямых утечек", 1800, ""),
        ["02"] = new("进程连接监测", "Process Connection Audit", "Мониторинг соединений процессов", 30, ""),
        ["03"] = new("旧连接复查", "Stale Connection Recheck", "Проверка старых соединений", 30, ""),
        ["04"] = new("保护状态", "Protection Status", "Состояние защиты", 30, ""),
        ["05"] = new("DNS 解析路径", "DNS Resolution Path", "Маршрут DNS-запросов", 60, ""),
        ["06"] = new("IPv6 绕行检查", "IPv6 Bypass Check", "Проверка обхода по IPv6", 30, ""),
        ["07"] = new("UDP 与 QUIC", "UDP & QUIC", "UDP и QUIC", 60, ""),
        ["08"] = new("兼容性与安装条件", "Compatibility & Installation", "Совместимость и установка", 300, ""),
        ["09"] = new("代理设置冲突", "Proxy Settings Conflicts", "Конфликты настроек прокси", 300, ""),
        ["10"] = new("TUN 与物理出口", "TUN & Physical Uplink", "TUN и физический шлюз", 60, ""),
        ["11"] = new("环境变化对比", "Environment Change Diff", "Сравнение изменений среды", 300, ""),
        ["12"] = new("多来源出口核对", "Multi-Source Exit Check", "Сверка выхода из нескольких источников", 120, "claude.ai、api.country.is"),
        ["13"] = new("出口网络详情", "Exit Network Details", "Сведения о сети выхода", 300, "api.country.is、proxycheck.io"),
        ["16"] = new("分段耗时", "Stage Latency", "Задержки по этапам", 60, "claude.ai"),
        ["17"] = new("访问失败原因", "Access Failure Diagnosis", "Диагностика сбоев доступа", 60, "claude.ai"),
        ["18"] = new("官方服务状态", "Official Service Status", "Статус сервисов Anthropic", 300, "status.claude.com"),
        ["22"] = new("IP 信誉查询", "IP Reputation Check", "Проверка репутации IP", 300, "api.country.is、proxycheck.io"),
        ["24"] = new("时区与语言", "Timezone & Locale", "Часовой пояс и язык", 1800, ""),
        ["25"] = new("UDP / WebRTC STUN 直连探测", "UDP / WebRTC STUN Direct Probe", "Проверка прямого UDP / WebRTC STUN", 60, "stun.miwifi.com、stun.chat.bilibili.com、stun.cloudflare.com、stun.l.google.com"),
        ["26"] = new("启动参数、子进程与代理策略", "Launch flags, child processes and policy", "Параметры запуска, дочерние процессы и политика", 60, ""),
        ["27"] = new("公网 IPv6 直连与双栈出口检测", "Public IPv6 and dual-stack route check", "Проверка прямого доступа по IPv6 и маршрутов IPv4/IPv6", 60, "api6.ipify.org、icanhazip.com"),
        ["28"] = new("WSL2 保护范围", "WSL2 coverage", "Защита WSL2", 60, ""),
        ["29"] = new("Cowork 运行状态与网络", "Cowork activity and network", "Состояние Cowork и сеть", 30, ""),
        ["30"] = new("Claude 安装渠道与服务核验", "Claude packages and service coverage", "Версии Claude и проверка службой", 30, ""),
        ["31"] = new("网络路径独立性检查", "Network path independence", "Независимость сетевого маршрута", 15, "")
    };

    internal static string Name(string id) => Checks.TryGetValue(id, out var check)
        ? L10n.T(check.Zh, check.En, check.Ru) : id;

    internal static int Lifetime(string id) => Checks[id].Seconds;
    public static bool Remote(string id) => Checks.TryGetValue(id, out var check) && check.Destinations.Length != 0;
    public static bool DirectProbe(string id) => id is "25" or "27";

    public static string FormatLevel(string? level) => level switch
    {
        "通过" => L10n.T("通过", "Pass", "ОК"),
        "提醒" => L10n.T("提醒", "Warn", "Предупр."),
        "异常" => L10n.T("异常", "Alert", "Ошибка"),
        "信息" => L10n.T("信息", "Info", "Инфо"),
        "未知" => L10n.T("未知", "Unknown", "Неизв."),
        "待检测" => L10n.T("待检测", "Pending", "Ожидает"),
        "需重测" => L10n.T("需重测", "Stale", "Устарело"),
        _ => level ?? ""
    };

    public static IReadOnlyList<Finding> Empty => Checks.Keys.Select(id =>
        new Finding(
            id,
            "待检测",
            Remote(id)
                ? L10n.T("需要已就绪的专用通道，按需联网检测。", "Requires an active dedicated tunnel; runs on demand.", "Требуется активный выделенный туннель; запускается по запросу.")
                : L10n.T("尚无本次检测结果。", "Not checked yet in this session.", "В этом сеансе ещё не проверялось."),
            Remote(id)
                ? FormatDestinations(Checks[id].Destinations)
                : L10n.T("本机", "Local", "Локально"))).ToArray();

    private static string FormatDestinations(string raw) =>
        L10n.Current == AppLanguage.Zh ? raw : raw.Replace("、", ", ");

    internal static string[] Select(string selector) => selector switch
    {
        "local" => Checks.Keys.Where(id => !Remote(id)).ToArray(),
        "tunnel" => ["02", "03", "04", "06", "16", "17", "25", "27", "31"],
        "deep" => Checks.Keys.ToArray(),
        _ when Checks.ContainsKey(selector) => [selector],
        _ => []
    };

    public static string Notice(string selector)
    {
        if (selector == "18")
            return L10n.T(
                "本次优先通过专用代理访问 status.claude.com；专用通道未就绪时可经已核验的本机代理查询，不降级直连。服务方会看到代理出口 IP，不发送账号或代理凭据，是否继续？",
                "This check queries status.claude.com via the dedicated tunnel (or your verified local proxy if the tunnel is not ready — never direct). The server sees only your proxy exit IP; no account or proxy credentials are sent. Continue?",
                "Проверка обратится к status.claude.com через выделенный туннель (или проверенный локальный прокси, без прямого подключения). Сервер увидит только IP прокси; учётные данные не передаются. Продолжить?");
        var ids = Select(selector);
        string[] Sites(bool direct) => ids.Where(id => DirectProbe(id) == direct)
            .SelectMany(id => Checks[id].Destinations.Split('、', StringSplitOptions.RemoveEmptyEntries))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var sites = Sites(false);
        if (!sites.Any(host => host.Equals("claude.ai", StringComparison.OrdinalIgnoreCase) ||
                               host.Equals("status.claude.com", StringComparison.OrdinalIgnoreCase))) return "";
        string joined = FormatDestinations(string.Join("、", sites));
        string pcNote = sites.Contains("proxycheck.io")
            ? L10n.T(
                "会将查询到的出口 IP 交给 proxycheck.io 查询网络属性与信誉。",
                " The detected exit IP will be queried against proxycheck.io for network attributes and reputation.",
                " Обнаруженный IP выхода будет проверен через proxycheck.io для определения типа сети и репутации.")
            : "";
        string prompt = L10n.T(
            $"将通过代理访问 {joined}。服务方会看到代理出口 IP。{pcNote}不会发送账号或代理凭据。",
            $"This check contacts {joined} through the proxy. Services see your proxy exit IP.{pcNote} No account or proxy credentials are sent.",
            $"Проверка обратится к {joined} через прокси. Сервисы увидят IP выхода прокси.{pcNote} Учётные данные не передаются.");
        if (ids.Contains("18"))
            prompt += "\n\n" + L10n.T(
                "专用通道未就绪时，仅官方状态查询可改用已核验的本机代理。",
                "If the tunnel is unavailable, only the status check can use a verified local proxy.",
                "Если туннель недоступен, только проверка статуса может использовать проверенный локальный прокси.");
        string direct = FormatDestinations(string.Join("、", Sites(true)));
        if (direct.Length > 0)
            prompt += "\n\n" + L10n.T(
                $"STUN 和 IPv6 检测会尝试直连 {direct}，这些服务可能看到本机公网 IP。",
                $"STUN and IPv6 leak checks attempt direct connections to {direct}. These services may see your public IP.",
                $"Для проверки STUN и IPv6 выполняются прямые запросы к {direct}. Эти сервисы могут увидеть ваш публичный IP.");
        return prompt + "\n\n" + L10n.T("是否继续？", "Continue?", "Продолжить?");
    }
}
