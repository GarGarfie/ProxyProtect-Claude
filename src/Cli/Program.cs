using System.Diagnostics;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using RouteProtect.Core;

Console.OutputEncoding = new UTF8Encoding(false);
static string ResolveSelfCliPath()
{
    var current = Environment.ProcessPath;
    if (!string.IsNullOrEmpty(current) && current.EndsWith(@"\ppc.exe", StringComparison.OrdinalIgnoreCase) && File.Exists(current))
        return current;
    return Path.Combine(AppContext.BaseDirectory, "ppc.exe");
}
var jsonEncoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin, UnicodeRanges.CjkUnifiedIdeographs,
    UnicodeRanges.CjkSymbolsandPunctuation, UnicodeRanges.HalfwidthandFullwidthForms, UnicodeRanges.GeneralPunctuation);

if (args is ["--help"] or ["-h"])
{
    Console.WriteLine("ppc.exe --check local | tunnel | deep | ID [--allow-network]");
    Console.WriteLine("ppc.exe claude [参数...]     通过受保护的专用通道运行 Claude Code CLI（别名：ppc.exe run [参数...]）");
    Console.WriteLine("ppc.exe --proxy-env          查询当前已就绪的专用代理地址（未就绪时失败退出）");
    Console.WriteLine("ppc.exe --hook-gate          Claude Code SessionStart / UserPromptSubmit 门控检查（就绪返回 0，否则阻断返回 2）");
    Console.WriteLine("ppc.exe --claude-code        列出本机发现的 claude.exe 与 Anthropic 签名校验状态");
    Console.WriteLine("ppc.exe --browser [URL]      通过专用通道启动隔离的受保护浏览器（默认 https://claude.ai/）");
    Console.WriteLine("ppc.exe --clean-orphans      安全清理残留的 Claude Desktop 孤儿辅助进程");
    Console.WriteLine("ppc.exe --install-shell      在 PowerShell $PROFILE 中安装 claude 保护包装函数");
    Console.WriteLine("ppc.exe --uninstall-shell    从 PowerShell $PROFILE 移除 claude 保护包装函数");
    Console.WriteLine("ppc.exe --install-hook       在 ~/.claude/settings.json 安装 SessionStart 与 UserPromptSubmit 门控 Hook");
    Console.WriteLine("ppc.exe --uninstall-hook     从 ~/.claude/settings.json 移除 ProxyProtect-Claude Hook");
    Console.WriteLine("ppc.exe --install-ide-env [--port <30000-46000>]");
    Console.WriteLine("                             向 ~/.claude/settings.json 同步 IDE 代理与防泄露环境变量（缺省沿用固定端口）");
    Console.WriteLine("ppc.exe --uninstall-ide-env  从 ~/.claude/settings.json 移除 IDE 防泄露环境变量");
    Console.WriteLine("ppc.exe --cleanup-inspect    只读扫描 Claude Desktop 登录与缓存残留（不删除任何文件）");
    Console.WriteLine("ppc.exe --cleanup-apply --root <目录路径>");
    Console.WriteLine("                             安全清理指定 Claude Desktop 目录登录残留（要求已退出 Claude Desktop）");
    Console.WriteLine("ppc.exe --env-audit          只读审计环境变量污染、Cowork VM、Desktop 策略、IDE 环境变量与 WSL2");
    Console.WriteLine("ppc.exe --rules <clash|singbox|v2rayn>");
    Console.WriteLine("                             生成 12 个 Claude 生态与风控验证域名的代理分流规则片段");
    Console.WriteLine("ppc.exe --wsl-check          只读检测 WSL2 镜像网络与代理配置状态");
    Console.WriteLine("local 仅访问本机。tunnel、deep 与单项联网检查须加 --allow-network，并在同目录桌面端建立专用通道。");
    Console.WriteLine("deep 会联系 claude.ai、api.country.is、status.claude.com、STUN、IPv6 探测站并向 proxycheck.io 提交代理出口 IP。");
    foreach (var row in CheckCatalog.Empty) Console.WriteLine($"{row.Id}  {row.Name}  {row.Source}");
    return 0;
}
if (args is ["--hook-gate"])
{
    var compact = new JsonSerializerOptions { Encoder = jsonEncoder };
    var info = await DiagnosticPipe.QueryChannelAsync(timeoutMs: 450);
    if (info.Ready && info.Port is >= 30000 and <= 46000 && info.ProtectClaudeCode)
    {
        Console.WriteLine(JsonSerializer.Serialize(new { decision = "allow", port = info.Port }, compact));
        return 0;
    }
    string reason = !info.ProtectClaudeCode && info.Ready
        ? "未在 ProxyProtect-Claude 设置中开启 Claude Code / CLI 保护。"
        : $"保护通道未就绪（{info.State}）：{info.Reason}";
    Console.WriteLine(JsonSerializer.Serialize(new { decision = "block", reason }, compact));
    return 2;
}
if (args is ["--clean-orphans"])
{
    var (_, failed, message) = ProcessHygiene.CleanOrphans(DiagnosticPipe.CurrentDesktopPath());
    Console.WriteLine(message);
    return failed == 0 ? 0 : 1;
}
if (args is ["--browser"] or ["--browser", _])
{
    var info = await DiagnosticPipe.QueryChannelAsync();
    if (!info.Ready || info.Port is < 30000 or > 46000)
    {
        Console.Error.WriteLine($"保护通道未就绪（{info.State}）：{info.Reason}");
        return 3;
    }
    string url = args.Length == 2 ? args[1] : "https://claude.ai/";
    var (ok, message) = ProtectedBrowser.Launch(info.Port, url);
    if (ok) Console.WriteLine(message);
    else Console.Error.WriteLine(message);
    return ok ? 0 : 3;
}
if (args is ["--install-shell"])
{
    var (ok, message) = CliIntegration.InstallPowerShellWrapper(ResolveSelfCliPath());
    if (ok) Console.WriteLine(message);
    else Console.Error.WriteLine(message);
    return ok ? 0 : 1;
}
if (args is ["--uninstall-shell"])
{
    var (ok, message) = CliIntegration.UninstallPowerShellWrapper();
    if (ok) Console.WriteLine(message);
    else Console.Error.WriteLine(message);
    return ok ? 0 : 1;
}
if (args is ["--install-hook"])
{
    var saved = DiagnosticPipe.SavedSettings();
    int? fixedPort = saved.FixedPort is >= 30000 and <= 46000 ? saved.FixedPort : null;
    var (ok, message) = CliIntegration.InstallClaudeHook(ResolveSelfCliPath(), fixedPort);
    if (ok) Console.WriteLine(message);
    else Console.Error.WriteLine(message);
    return ok ? 0 : 1;
}
if (args is ["--uninstall-hook"])
{
    var (ok, message) = CliIntegration.UninstallClaudeHook();
    if (ok) Console.WriteLine(message);
    else Console.Error.WriteLine(message);
    return ok ? 0 : 1;
}
if (args is ["--install-ide-env"] or ["--install-ide-env", "--port", _])
{
    int port;
    if (args.Length == 3)
    {
        if (!int.TryParse(args[2], out port) || port is < 30000 or > 46000)
        {
            Console.Error.WriteLine("端口无效：请指定 30000 到 46000 之间的端口号。");
            return 2;
        }
    }
    else
    {
        port = DiagnosticPipe.SavedSettings().FixedPort;
        if (port is < 30000 or > 46000)
        {
            Console.Error.WriteLine("未配置固定专用代理端口。请先在设置中配置固定端口，或使用 --install-ide-env --port <30000-46000>。");
            return 2;
        }
    }
    var (ok, message) = CliIntegration.InstallClaudeIdeEnv(port);
    if (ok) Console.WriteLine(message);
    else Console.Error.WriteLine(message);
    return ok ? 0 : 1;
}
if (args is ["--uninstall-ide-env"])
{
    var (ok, message) = CliIntegration.UninstallClaudeIdeEnv();
    if (ok) Console.WriteLine(message);
    else Console.Error.WriteLine(message);
    return ok ? 0 : 1;
}
if (args is ["--cleanup-inspect"])
{
    var report = DesktopCleanup.Inspect();
    Console.WriteLine(report.Summary);
    if (!string.IsNullOrEmpty(report.Root))
        Console.WriteLine($"目录: {report.Root}");
    if (report.DiscoveredRoots.Length > 1)
        Console.WriteLine($"全部发现目录: {string.Join("; ", report.DiscoveredRoots)}");
    if (report.Targets.Length > 0)
        Console.WriteLine($"待清理项 ({report.TargetCount}): {string.Join(", ", report.Targets)}");
    if (report.StrippedConfigKeys.Length > 0)
        Console.WriteLine($"待清理 config.json 登录键: {string.Join(", ", report.StrippedConfigKeys)}");
    if (report.PreservedFiles.Length > 0)
        Console.WriteLine($"完整保留文件: {string.Join(", ", report.PreservedFiles)}");
    return 0;
}
if (args is ["--cleanup-apply", "--root", _])
{
    var report = DesktopCleanup.Apply(args[2]);
    if (report.Applied) Console.WriteLine(report.Summary);
    else Console.Error.WriteLine(report.Summary);
    return report.Applied ? 0 : 1;
}
if (args is ["--env-audit"])
{
    var saved = DiagnosticPipe.SavedSettings();
    var env = CliIntegration.AuditClaudeEnvPollution(Environment.CurrentDirectory);
    var cowork = ProcessHygiene.InspectCoworkVm(saved.Tun);
    var policy = DesktopProxyPolicy.Inspect();
    var integration = CliIntegration.GetStatus(saved.Tun);
    Console.WriteLine($"[环境变量] {env.Summary}");
    foreach (var item in env.Findings)
        Console.WriteLine($"  - {item}");
    Console.WriteLine($"[Cowork VM] {cowork.Summary}");
    Console.WriteLine($"[Desktop 策略] {policy.Detail}");
    Console.WriteLine($"[IDE 环境变量] {integration.IdeEnvDetail}");
    Console.WriteLine($"[WSL2] {integration.WslDetail}");
    return 0;
}
if (args is ["--rules", _])
{
    try
    {
        Console.WriteLine(CliIntegration.EcosystemProxyRulesSnippet(args[1]));
        return 0;
    }
    catch (ArgumentException ex)
    {
        Console.Error.WriteLine(ex.Message);
        return 2;
    }
}
if (args is ["--wsl-check"])
{
    var saved = DiagnosticPipe.SavedSettings();
    var (installed, warning, detail) = CliIntegration.InspectWsl2(saved.Tun);
    Console.WriteLine(detail);
    if (installed && warning)
    {
        var info = await DiagnosticPipe.QueryChannelAsync(timeoutMs: 600);
        int port = info.Ready && info.Port is >= 30000 and <= 46000 ? info.Port
            : saved.FixedPort is >= 30000 and <= 46000 ? saved.FixedPort : 0;
        if (port > 0)
        {
            Console.WriteLine();
            Console.WriteLine(CliIntegration.Wsl2ProxySnippet(port));
        }
    }
    return warning ? 1 : 0;
}
if (args is ["--claude-code"])
{
    var extra = ClaudeCode.ParseExtraPaths(DiagnosticPipe.SavedExtraClaudeCodePaths());
    var discovered = ClaudeCode.Discover(null, extra);
    var primary = ClaudeCode.SelectPrimary(discovered);
    var format = new JsonSerializerOptions
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin, UnicodeRanges.CjkUnifiedIdeographs,
            UnicodeRanges.CjkSymbolsandPunctuation, UnicodeRanges.HalfwidthandFullwidthForms, UnicodeRanges.GeneralPunctuation)
    };
    var payload = discovered.Select(item => new
    {
        item.Path, item.Source, item.Version, item.SignatureValid, item.Detail,
        Primary = primary != null && item.Path.Equals(primary.Path, StringComparison.OrdinalIgnoreCase)
    });
    Console.WriteLine(JsonSerializer.Serialize(payload, format));
    return 0;
}
if (args is ["--proxy-env"])
{
    var info = await DiagnosticPipe.QueryChannelAsync();
    if (!info.Ready || info.Port is < 30000 or > 46000)
    {
        Console.Error.WriteLine($"保护通道未就绪（{info.State}）：{info.Reason}");
        return 3;
    }
    Console.WriteLine($"http://127.0.0.1:{info.Port}");
    return 0;
}
if (args.Length >= 1 && args[0] is "claude" or "run")
{
    var info = await DiagnosticPipe.QueryChannelAsync();
    if (!info.Ready || info.Port is < 30000 or > 46000)
    {
        Console.Error.WriteLine($"保护通道未就绪（{info.State}）：{info.Reason}");
        return 3;
    }
    if (!info.ProtectClaudeCode)
    {
        Console.Error.WriteLine("保护未开启：请在 ProxyProtect-Claude 设置中启用 Claude Code / CLI 保护。");
        return 3;
    }
    var discovered = ClaudeCode.Discover(null, ClaudeCode.ParseExtraPaths(info.ExtraPaths));
    var primary = ClaudeCode.SelectPrimary(discovered);
    if (primary is null)
    {
        Console.Error.WriteLine("未找到通过 Anthropic 官方签名的 claude.exe。请运行 ppc.exe --claude-code 查看详情。");
        return 3;
    }
    string proxy = $"http://127.0.0.1:{info.Port}";
    var psi = new ProcessStartInfo(primary.Path) { UseShellExecute = false };
    for (int i = 1; i < args.Length; ++i) psi.ArgumentList.Add(args[i]);
    psi.Environment["HTTP_PROXY"] = proxy;
    psi.Environment["HTTPS_PROXY"] = proxy;
    psi.Environment["http_proxy"] = proxy;
    psi.Environment["https_proxy"] = proxy;
    psi.Environment["NO_PROXY"] = "";
    psi.Environment["no_proxy"] = "";
    foreach (var (key, val) in CliIntegration.AntiLeakEnvDefaults)
        psi.Environment[key] = val;
    psi.Environment.Remove("ALL_PROXY");
    psi.Environment.Remove("all_proxy");
    Console.CancelKeyPress += (_, e) => e.Cancel = true;
    using var child = Process.Start(psi);
    if (child is null)
    {
        Console.Error.WriteLine("无法启动 claude.exe。");
        return 3;
    }
    await child.WaitForExitAsync();
    return child.ExitCode;
}
if (args is not (["--check", _] or ["--check", _, "--allow-network"]))
{
    Console.Error.WriteLine("参数无效，请运行 ppc.exe --help。");
    return 2;
}
try
{
    Console.WriteLine(await DiagnosticPipe.Query(args[1],args.Length == 3));
    return 0;
}
catch (ArgumentException)
{
    Console.Error.WriteLine("项目无效或未授权联网。请运行 ppc.exe --help 查看访问范围。");
    return 2;
}
catch
{
    Console.Error.WriteLine("无法获取诊断，请确认正在运行同目录、同用户的桌面程序后重试。");
    return 1;
}
