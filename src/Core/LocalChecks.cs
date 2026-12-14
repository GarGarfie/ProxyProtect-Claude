using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using Microsoft.Win32;

namespace RouteProtect.Core;

internal static class LocalChecks
{
    internal static Finding Conflicts(Settings options, int? port, string? exceptions, string? noProxy,
        Func<string,string?> variable, bool proxyEnabled, string? server, string? pac)
    {
        List<string> problems = [];
        if (!options.Tun && port.HasValue)
        {
            try { NetworkChecks.VerifyProxy(proxyEnabled, server, pac, port.Value); }
            catch (AdapterError e) { problems.Add(e.Message); }
        }
        else if (options.Tun && (proxyEnabled || !string.IsNullOrWhiteSpace(pac))) problems.Add("TUN 与系统代理同时启用，请核对是否重复代理。");
        foreach (string name in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY" })
        {
            string? raw = variable(name)?.Trim();
            if (string.IsNullOrEmpty(raw)) continue;
            if (!Uri.TryCreate(raw.Contains("://") ? raw : "http://" + raw, UriKind.Absolute, out var uri)
                || uri.Scheme != "http" || !(uri.Host is "localhost" or "127.0.0.1") || uri.Port != port || options.Tun)
                problems.Add(name + " 与选定代理不一致或无法核对。");
        }
        static bool Bypasses(string? input) =>
            (input ?? "").Split([',',';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Any(part =>
            {
                string domain = part.ToLowerInvariant().Split(':')[0].Trim().TrimStart('*','.');
                return domain == "" && part.Contains('*') || domain.Length != 0 &&
                    new[]{"claude.ai", "api.anthropic.com", "anthropic.com", "claude.com", "claudeusercontent.com"}
                    .Any(host => host == domain || host.EndsWith("." + domain) || domain.EndsWith("." + host));
            });
        if (Bypasses(exceptions)) problems.Add("系统代理例外可能包含聊天域名。");
        if (Bypasses(noProxy)) problems.Add("NO_PROXY 可能包含聊天域名。");
        return problems.Count > 0 ? new("09","提醒",string.Join("",problems),"系统代理与环境变量")
            : port == null ? new("09","未知","未识别代理端口，只核对了本机例外列表。","环境变量")
            : new("09","通过","未发现常见的代理变量或聊天域名例外冲突。","系统代理与环境变量");
    }

    private static Finding ProxyCheck(Settings settings, ProxySnapshot? snapshot)
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        return Conflicts(settings, snapshot?.Port, key?.GetValue("ProxyOverride") as string,
            Environment.GetEnvironmentVariable("NO_PROXY"), Environment.GetEnvironmentVariable,
            key?.GetValue("ProxyEnable") is 1, key?.GetValue("ProxyServer") as string, key?.GetValue("AutoConfigURL") as string);
    }

    private static Finding Routes(Settings settings, ProxySnapshot? snapshot, ChannelView view)
    {
        const string source = "Windows 路由表";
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

    private static Finding Compatibility(Settings settings, ProxySnapshot? snapshot, string failure, string path, Dashboard state)
    {
        List<string> facts = [], problems = [];
        if (!OperatingSystem.IsWindowsVersionAtLeast(10,0,22000) || !Environment.Is64BitProcess)
            problems.Add("请使用 Windows 11 x64。");
        if (path == "") problems.Add("未识别受支持的 Claude 软件包。");
        if (snapshot == null) problems.Add(failure);
        else
        {
            facts.Add($"{settings.Client}，{snapshot.Mode} 模式，{snapshot.Outbound["type"]}。");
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
        return new("08", problems.Count != 0 ? "异常" : !state.ProcessOk ? "提醒" : "通过",
            string.Join("",problems.Concat(facts)), "应用包、权限与本机控制器");
    }

    internal static async Task<List<Finding>> Inspect(string[] ids, Settings settings, Dashboard state, ChannelView view,
        EnvironmentStamp? previous, CancellationToken token)
    {
        var results = new List<Finding>();
        string path = ClaudePackage.Current() ?? "";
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
                        traffic ??= TrafficMonitor.Inspect(path,view.Pid,view.Port,view.Address,view.RemotePort,
                            snapshot == null ? null : !IPAddress.TryParse(snapshot.Outbound["server"]?.ToString(), out _));
                        finding = traffic.Single(item => item.Id == id);
                        if (id == "06") finding = finding with {
                            Detail = (state.RulesOk ? "服务已确认双栈规则。" : "系统规则尚未确认。") + finding.Detail,
                            Level = !state.RulesOk && finding.Level == "通过" ? "未知" : finding.Level
                        };
                        break;
                    case "03":
                        var sample = TrafficMonitor.Capture(path,view.Pid,view.Port,view.Address,view.RemotePort);
                        finding = new(id,!sample.Available ? "未知" : sample.Unsafe ? "异常" : "通过",
                            !sample.Available ? "无法读取当前进程连接。" : sample.Unsafe ? sample.Summary + "请退出 Claude 后复查。" :
                            "当前快照未发现残留或未授权的 TCP 连接。","进程 TCP 表");
                        break;
                    case "04":
                        finding = new(id, state.State == GuardState.Protected ? "通过" : state.RulesOk ? "提醒" : "未知",
                            $"版本{(state.ProcessOk ? "已验收" : "未确认")}，规则{(state.RulesOk ? "已确认" : "未确认")}，通道{(state.TunnelOk ? "可用" : "未就绪")}。{state.Connection}",
                            "本机保护服务");
                        break;
                    case "08": finding = Compatibility(settings,snapshot,unavailable,path,state); break;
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
                        finding = new(id,"信息",$"时区 {TimeZoneInfo.Local.Id}，界面语言 {CultureInfo.CurrentUICulture.Name}，区域格式 {CultureInfo.CurrentCulture.Name}。","Windows 只读");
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
}
