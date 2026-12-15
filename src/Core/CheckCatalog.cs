namespace RouteProtect.Core;

public sealed record Finding(string Id, string Level, string Detail, string Source)
{
    public string Name => CheckCatalog.Name(Id);
    public DateTime? CheckedAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public bool Stale => ExpiresAt is { } time && time <= DateTime.Now;
    internal Finding Stamp() {
        var now = DateTime.Now;
        return this with { CheckedAt = now, ExpiresAt = now.AddSeconds(CheckCatalog.Lifetime(Id)) };
    }
}

public static class CheckCatalog
{
    private static readonly Dictionary<string, (string Name, int Seconds, string Destinations)> Checks = new()
    {
        ["01"] = ("断代理与直连自测", 1800, ""),
        ["02"] = ("进程连接监测", 30, ""),
        ["03"] = ("旧连接复查", 30, ""),
        ["04"] = ("保护状态", 30, ""),
        ["05"] = ("DNS 解析路径", 60, ""),
        ["06"] = ("IPv6 绕行检查", 30, ""),
        ["07"] = ("UDP 与 QUIC", 60, ""),
        ["08"] = ("兼容性与安装条件", 300, ""),
        ["09"] = ("代理设置冲突", 300, ""),
        ["10"] = ("TUN 与物理出口", 60, ""),
        ["11"] = ("环境变化对比", 300, ""),
        ["12"] = ("多来源出口核对", 120, "claude.ai、api.country.is"),
        ["13"] = ("出口网络详情", 300, "api.country.is、proxycheck.io"),
        ["16"] = ("分段耗时", 60, "claude.ai"),
        ["17"] = ("访问失败原因", 60, "claude.ai"),
        ["18"] = ("官方服务状态", 300, "status.claude.com"),
        ["22"] = ("IP 信誉查询", 300, "api.country.is、proxycheck.io"),
        ["24"] = ("时区与语言", 1800, ""),
        ["25"] = ("UDP / WebRTC STUN 直连探测", 60, "stun.miwifi.com、stun.chat.bilibili.com、stun.cloudflare.com、stun.l.google.com"),
        ["26"] = ("启动参数、子进程、虚拟机、策略与 WSL2 核对", 60, ""),
        ["27"] = ("公网 IPv6 直连与双栈防漏探测", 60, "api6.ipify.org、icanhazip.com")
    };
    internal static string Name(string id) => Checks.TryGetValue(id, out var check) ? check.Name : id;
    internal static int Lifetime(string id) => Checks[id].Seconds;
    internal static bool Remote(string id) => Checks[id].Destinations.Length != 0;
    public static IReadOnlyList<Finding> Empty { get; } = Checks.Keys.Select(id =>
        new Finding(id, "待检测", Remote(id) ? "需要已就绪的专用通道，按需联网检测。" : "尚无本次检测结果。", Remote(id) ? Checks[id].Destinations : "本机")).ToArray();

    internal static string[] Select(string selector) => selector switch
    {
        "local" => Checks.Keys.Where(id => !Remote(id)).ToArray(),
        "tunnel" => ["02","03","04","06","16","17","25","27"],
        "deep" => Checks.Keys.ToArray(),
        _ when Checks.ContainsKey(selector) => [selector],
        _ => []
    };

    public static string Notice(string selector)
    {
        if (selector == "18")
            return "本次优先通过专用代理访问 status.claude.com；专用通道未就绪时可经已核验的本机代理查询，不降级直连。服务方会看到代理出口 IP，不发送账号或代理凭据，是否继续？";
        var sites = Select(selector).SelectMany(id => Checks[id].Destinations.Split('、', StringSplitOptions.RemoveEmptyEntries)).Distinct().ToArray();
        if (sites.Length == 0) return "";
        return "本次仅通过专用代理访问 " + string.Join("、", sites) + "。服务方会看到代理出口 IP。" +
            (sites.Contains("proxycheck.io") ? "会将查询到的出口 IP 交给 proxycheck.io 查询网络属性与信誉。" : "") +
            "不发送账号或代理凭据。通道不可用时跳过，是否继续？";
    }
}
