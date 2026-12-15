using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using Microsoft.Win32;

namespace RouteProtect.Core;

internal static class LocalChecks
{
    internal static Finding Conflicts(Settings options, int? port, string? exceptions, string? noProxy,
        Func<string,string?> variable, bool proxyEnabled, string? server, string? pac, Func<int, bool>? sameCore = null,
        EnvPollutionReport? envPollution = null)
    {
        List<string> problems = [];
        bool noSysProxyRequired = options.Client == "VpnInterface" ||
            (options.Client == "LocalProxy" && !string.IsNullOrWhiteSpace(options.ProxyEndpoint));
        if (!noSysProxyRequired && !options.Tun && port is > 0)
        {
            try { NetworkChecks.VerifyProxy(proxyEnabled, server, pac, port.Value, sameCore); }
            catch (AdapterError e) { problems.Add(e.Message); }
        }
        else if (!noSysProxyRequired && options.Tun && (proxyEnabled || !string.IsNullOrWhiteSpace(pac)))
            problems.Add("TUN 与系统代理同时启用，请核对是否重复代理。");
        foreach (string name in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY" })
        {
            string? raw = variable(name)?.Trim();
            if (string.IsNullOrEmpty(raw)) continue;
            if (!Uri.TryCreate(raw.Contains("://") ? raw : "http://" + raw, UriKind.Absolute, out var uri)
                || uri.Scheme != "http" || !(uri.Host is "localhost" or "127.0.0.1") || uri.Port != port ||
                (!noSysProxyRequired && options.Tun))
                problems.Add(name + " 与选定代理不一致或无法核对。");
        }
        static bool Bypasses(string? input) =>
            (input ?? "").Split([',',';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Any(part =>
            {
                string domain = part.ToLowerInvariant().Split(':')[0].Trim().TrimStart('*','.');
                return domain == "" && part.Contains('*') || domain.Length != 0 &&
                    ExitPolicy.EcosystemDomains
                    .Any(host => host == domain || host.EndsWith("." + domain) || domain.EndsWith("." + host));
            });
        if (Bypasses(exceptions)) problems.Add("系统代理例外可能包含聊天域名或生态风控域名。");
        if (Bypasses(noProxy)) problems.Add("NO_PROXY 可能包含聊天域名或生态风控域名。");
        if (envPollution is { HasWarnings: true })
        {
            foreach (var warning in envPollution.Findings)
                if (!problems.Contains(warning)) problems.Add(warning);
        }
        return problems.Count > 0 ? new("09","提醒",string.Join("",problems),"系统代理与环境变量")
            : options.Client == "VpnInterface" ? new("09","通过","VPN 虚拟网卡模式不依赖系统代理，未发现聊天域名例外或代理变量冲突。","系统代理与环境变量")
            : port is null or <= 0 ? new("09","未知","未识别代理端口，只核对了本机例外列表。","环境变量")
            : new("09","通过","未发现常见的代理变量或聊天域名例外冲突。","系统代理与环境变量");
    }

    private static Finding ProxyCheck(Settings settings, ProxySnapshot? snapshot)
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        int owner = snapshot switch
        {
            null => 0,
            { ApiPort: > 0 } => LocalPorts.Owner(snapshot.ApiPort),
            { UpstreamOwnerPid: > 0 } => snapshot.UpstreamOwnerPid,
            { Port: > 0 } => LocalPorts.Owner(snapshot.Port),
            _ => 0
        };
        Func<int, bool>? sameCore = owner > 0 ? p => LocalPorts.Owner(p) == owner : null;
        var envPollution = CliIntegration.AuditClaudeEnvPollution();
        return Conflicts(settings, snapshot is { Port: > 0 } ? snapshot.Port : null, key?.GetValue("ProxyOverride") as string,
            Environment.GetEnvironmentVariable("NO_PROXY"), Environment.GetEnvironmentVariable,
            key?.GetValue("ProxyEnable") is 1, key?.GetValue("ProxyServer") as string, key?.GetValue("AutoConfigURL") as string,
            sameCore, envPollution);
    }

    internal static Finding Routes(Settings settings, ProxySnapshot? snapshot, ChannelView view)
    {
        const string source = "Windows 路由表";
        string mode = snapshot?.UpstreamMode ?? (view.Tunnel != null ? view.UpstreamMode : settings.Client switch
        {
            "LocalProxy" => "loopback",
            "VpnInterface" => "interface",
            _ => "direct"
        });
        if (mode == "loopback")
        {
            int upPort = snapshot is { Port: > 0 } ? snapshot.Port : view.RemotePort;
            if (upPort is < 1 or > 65535)
                return new("10", "未知", "尚未识别上级本地代理端口。", source);
            return new("10", "通过", $"使用通用本地代理 127.0.0.1:{upPort}，由上级代理负责外网路由，WFP 已禁止 Claude 与专用通道直连外网。", source);
        }
        if (mode == "interface")
        {
            ulong luid = snapshot?.InterfaceLuid ?? 0;
            string adapter = !string.IsNullOrWhiteSpace(snapshot?.AdapterName) ? snapshot!.AdapterName : view.AdapterName;
            if (luid == 0)
                return new("10", "未知", "尚未识别活动 VPN 虚拟网卡。", source);
            NetworkChecks.VerifyVirtualInterface(luid, adapter);
            return new("10", "通过", $"专用通道已通过 WFP 网卡级规则锁定至 VPN 虚拟网卡 {adapter}，物理网卡直连已禁止。", source);
        }
        static int Best(string address) => NetworkChecks.BestInterface(IPAddress.Parse(address));
        int first = Best("23.0.0.1"), second = Best("151.101.0.1");
        string summary = $"默认路由接口 #{first}" + (first != second ? $"、#{second}" : "") + "。";
        // Use the validated host or the live peer only. A local check never resolves a name.
        string? host = snapshot?.Outbound["server"]?.ToString();
        if (view.Address is { } peer) summary += $"专用通道节点 {peer}。";
        else if (!string.IsNullOrEmpty(host)) summary += $"配置的节点地址 {host}。";
        string binding = "";
        if (settings.Tun)
        {
            if (snapshot == null) return new("10","未知",summary + "请先检查代理客户端的 TUN 配置。",source);
            binding = NetworkChecks.TunUplink(snapshot.TunName);
            var nic = NetworkInterface.GetAllNetworkInterfaces().Single(n => n.Name == binding);
            summary += $"TUN 已接管，物理上行 #{nic.GetIPProperties().GetIPv4Properties().Index}。";
        }
        else if (!NetworkChecks.IsHardware(first) || !NetworkChecks.IsHardware(second))
            return new("10","提醒",summary + "存在虚拟出口，请核对其他 VPN 或 TUN 是否同时开启。",source);
        if (view.Address is { } address) NetworkChecks.VerifyRoute(address, binding);
        else if (IPAddress.TryParse(host, out var numeric))
            NetworkChecks.VerifyRoute(numeric, binding);
        else return new("10","信息",summary + "未获取节点 IP，本机快检不主动解析域名。",source);
        return new("10","通过",summary + "节点的物理出口路由可用。",source);
    }

    private static Finding Compatibility(Settings settings, ProxySnapshot? snapshot, string failure, string path,
        Dashboard state, IReadOnlyList<ClaudeCodeBinary> codeBinaries)
    {
        List<string> facts = [], problems = [];
        if (!OperatingSystem.IsWindowsVersionAtLeast(10,0,22000) || !Environment.Is64BitProcess)
            problems.Add("请使用 Windows 11 x64。");
        if (path == "") problems.Add("未识别受支持的 Claude 软件包。");
        if (snapshot == null) problems.Add(failure);
        else
        {
            string protoTag = snapshot.UpstreamProtocol == "udp"
                ? $"{snapshot.Outbound["type"]} (UDP)"
                : $"{snapshot.Outbound["type"]}";
            facts.Add($"{settings.Client}，{snapshot.Mode} 模式，{protoTag}。");
            try { NetworkChecks.Verify(settings,snapshot); }
            catch (AdapterError e) { problems.Add(e.Message); }
        }
        if (!state.RulesOk)
        {
            using var current = WindowsIdentity.GetCurrent();
            var elevated = new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator);
            facts.Add(File.Exists(GuardProtocol.Worker) ? "尚未确认服务，请检查安装及版本。" :
                elevated ? "未安装保护服务。" : "未安装保护服务，安装时需要管理员授权。");
            if (ClaudePackage.Running()) facts.Add("安装前请退出 Claude。");
        }
        else facts.Add(state.ProcessOk ? "当前版本已验收。" : "当前版本尚未验收。");
        int validCode = codeBinaries.Count(b => b.SignatureValid);
        int invalidCode = codeBinaries.Count - validCode;
        if (validCode > 0 || invalidCode > 0)
            facts.Add($"Claude Code：已验签 {validCode} 个" + (invalidCode > 0 ? $"，{invalidCode} 个签名无效已阻断" : "") + "。");
        return new("08", problems.Count != 0 ? "异常" : !state.ProcessOk ? "提醒" : "通过",
            string.Join("",problems.Concat(facts)), "应用包、权限与本机控制器");
    }

    internal static async Task<List<Finding>> Inspect(string[] ids, Settings settings, Dashboard state, ChannelView view,
        EnvironmentStamp? previous, CancellationToken token)
    {
        var results = new List<Finding>();
        string path = ClaudePackage.Current() ?? "";
        IReadOnlyList<ClaudeCodeBinary> codeBinaries = ids.Any(id => id is "02" or "03" or "05" or "06" or "07" or "08" or "26")
            ? ClaudeCode.Discover(null, ClaudeCode.ParseExtraPaths(settings.ClaudeCodePaths))
            : [];
        string[] allowedCode = settings.ProtectClaudeCode
            ? codeBinaries.Where(b => b.SignatureValid).Select(b => b.Path).ToArray()
            : [];
        string[] blockedCode = settings.ProtectClaudeCode
            ? codeBinaries.Where(b => !b.SignatureValid).Select(b => b.Path).ToArray()
            : codeBinaries.Select(b => b.Path).ToArray();
        ProxySnapshot? snapshot = null;
        string unavailable = "请检查代理客户端、运行配置和策略组。";
        if (ids.Any(id => id is "05" or "08" or "09" or "10" or "11"))
        {
            try { snapshot = await ProxyAdapter.ReadAsync(settings, token); }
            catch (AdapterError e) { unavailable = e.Message; }
            catch (Exception) when (!token.IsCancellationRequested) { }
        }
        IReadOnlyList<Finding>? traffic = null;
        foreach (var id in ids.Where(id => !CheckCatalog.Remote(id)))
        {
            token.ThrowIfCancellationRequested();
            Finding finding;
            try
            {
                switch (id)
                {
                    case "01": finding = await IsolationCheck.Run(token); break;
                    case "02": case "05": case "06": case "07":
                        bool? nodeRequiresDns = snapshot switch
                        {
                            null => null,
                            { UpstreamMode: "loopback" } => false,
                            { UpstreamMode: "interface" } => null,
                            _ => !IPAddress.TryParse(snapshot.Outbound["server"]?.ToString(), out _)
                        };
                        string auditMode = view.Tunnel != null ? view.UpstreamMode : snapshot?.UpstreamMode ?? view.UpstreamMode;
                        bool allowWorkerUdp = view.UpstreamProtocol == "udp" || snapshot?.UpstreamProtocol == "udp";
                        traffic ??= TrafficMonitor.Inspect(path, view.Pid, view.Port, view.Address, view.RemotePort,
                            nodeRequiresDns, allowedCode, blockedCode,
                            auditMode, view.WorkerLocalIps, view.AdapterName, allowWorkerUdp);
                        finding = traffic.Single(item => item.Id == id);
                        if (id is "02" or "07" && state.EventsSubscribed)
                            finding = finding with
                            {
                                Detail = finding.Detail + $" 内核 WFP 实时事件流已订阅，累计拦截 {state.BlockedDropsTotal} 次。"
                            };
                        if (id == "06") finding = finding with {
                            Detail = (state.RulesOk ? "服务已确认双栈规则。" : "系统规则尚未确认。") + finding.Detail,
                            Level = !state.RulesOk && finding.Level == "通过" ? "未知" : finding.Level
                        };
                        break;
                    case "03":
                        var sample = TrafficMonitor.Capture(path, view.Pid, view.Port, view.Address, view.RemotePort,
                            allowedCode, blockedCode, view.UpstreamMode, view.WorkerLocalIps, view.AdapterName);
                        finding = new(id,!sample.Available ? "未知" : sample.Unsafe ? "异常" : "通过",
                            !sample.Available ? "无法读取当前进程连接。" : sample.Unsafe ? sample.Summary + "请退出 Claude 后复查。" :
                            "当前快照未发现残留或未授权的 TCP 连接。","进程 TCP 表");
                        break;
                    case "04":
                        finding = new(id, state.State == GuardState.Protected ? "通过" : state.RulesOk ? "提醒" : "未知",
                            $"版本{(state.ProcessOk ? "已验收" : "未确认")}，规则{(state.RulesOk ? "已确认" : "未确认")}，通道{(state.TunnelOk ? "可用" : "未就绪")}。{state.Connection}",
                            "本机保护服务");
                        break;
                    case "08": finding = Compatibility(settings,snapshot,unavailable,path,state,codeBinaries); break;
                    case "09": finding = ProxyCheck(settings,snapshot); break;
                    case "10": finding = Routes(settings,snapshot,view); break;
                    case "11":
                        if (previous == null || snapshot == null)
                            finding = new(id,"未知",previous == null ? "尚无已验收并成功连接的历史环境。" : unavailable,"本机验证记录");
                        else
                        {
                            var now = EnvironmentStamp.Capture(EnvironmentStamp.Node(snapshot),snapshot.Mode,settings);
                            string changes = previous.Changes(now);
                            finding = changes.Length == 0 ? new(id,"通过","与上次验证通过的环境一致。","本机验证记录") :
                                new(id,"提醒",changes + "有变化，建议重测保护状态与通道。","本机验证记录");
                        }
                        break;
                    case "24":
                        finding = TimezoneCheck(state.Country, TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow));
                        break;
                    case "26":
                        var hygiene = ProcessHygiene.AuditDesktop(path, view.Port);
                        var childAlerts = ProcessHygiene.AuditChildNetwork(path, codeBinaries.Select(b => b.Path));
                        var cowork = ProcessHygiene.InspectCoworkVm(settings.Tun);
                        var policy = DesktopProxyPolicy.Inspect();
                        var wsl = CliIntegration.InspectWsl2(settings.Tun);
                        int highRiskChildren = childAlerts.Count(a => a.HighRisk);
                        bool hasError = hygiene.AnyRunning && !hygiene.AllProtected;
                        bool hasWarn = highRiskChildren > 0 || hygiene.OrphanCount > 0 || cowork.RiskWarning || policy.ExternalConflict || wsl.ProxyWarning;
                        bool hasInfo = childAlerts.Length > 0 && highRiskChildren == 0;
                        string hLevel = hasError ? "异常" : hasWarn ? "提醒" : hasInfo ? "信息" : "通过";
                        string childSummary = childAlerts.Length == 0
                            ? "未发现 Claude 子进程或 MCP 工具直连外部 TCP。"
                            : highRiskChildren > 0
                                ? $"检测到 {highRiskChildren} 条高危 Claude 子进程外网 TCP 连接（总计 {childAlerts.Length} 条，示例：{childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}，{childAlerts[0].RiskReason}）。"
                                : $"检测到 {childAlerts.Length} 条第三方 MCP/子进程外网 TCP 连接（示例：{childAlerts[0].ProcessName} -> {childAlerts[0].RemoteAddress}:{childAlerts[0].RemotePort}；第三方服务外连一般不影响 Anthropic 封号）。";
                        finding = new(id, hLevel,
                            $"{hygiene.Summary} {childSummary} {cowork.Summary} {policy.Detail} {wsl.Detail}",
                            "进程参数、子进程连接、Cowork VM、注册表策略与 WSL2");
                        break;
                    default: throw new ArgumentException();
                }
            }
            catch (AdapterError e) { finding = new(id,"提醒",e.Message,"本机检查"); }
            catch (Exception) when (!token.IsCancellationRequested) { finding = new(id,"未知","未获取本机证据，请检查权限后重试。","本机检查"); }
            results.Add(finding.Stamp());
        }
        return results;
    }

    internal static Finding TimezoneCheck(string? countryCode, TimeSpan localUtcOffset)
    {
        string baseInfo = $"时区 {TimeZoneInfo.Local.Id}，界面语言 {CultureInfo.CurrentUICulture.Name}，区域格式 {CultureInfo.CurrentCulture.Name}。";
        var (checkedTz, aligned, detail) = ExitPolicy.CheckTimezoneMatch(countryCode, localUtcOffset);
        string level = !checkedTz ? "信息" : aligned ? "通过" : "提醒";
        return new("24", level, baseInfo + detail, "Windows 只读与出口时区核对");
    }
}
