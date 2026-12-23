using System.Diagnostics;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using RouteProtect.Core;

Console.OutputEncoding = new UTF8Encoding(false);
try { L10n.SetLanguage(DiagnosticPipe.SavedSettings().Language); } catch { }
static string ResolveSelfCliPath()
{
    var current = Environment.ProcessPath;
    if (!string.IsNullOrEmpty(current) && current.EndsWith(@"\ppc.exe", StringComparison.OrdinalIgnoreCase) && File.Exists(current))
        return current;
    return Path.Combine(AppContext.BaseDirectory, "ppc.exe");
}
var jsonEncoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin, UnicodeRanges.Cyrillic, UnicodeRanges.CjkUnifiedIdeographs,
    UnicodeRanges.CjkSymbolsandPunctuation, UnicodeRanges.HalfwidthandFullwidthForms, UnicodeRanges.GeneralPunctuation);

if (args is ["--help"] or ["-h"])
{
    Console.WriteLine("ppc.exe --check local | tunnel | deep | ID [--allow-network]");
    Console.WriteLine(L10n.T(
        "ppc.exe --test-system-route   本机回环自测（不使用 Claude 或真实节点）",
        "ppc.exe --test-system-route   Local loopback test (no Claude or actual node)",
        "ppc.exe --test-system-route   Тест loopback без Claude и реального узла"));
    Console.WriteLine(L10n.T(
        "ppc.exe --test-live-route --allow-network   测试进程经专用通道访问 Cloudflare DNS 和 HTTPS，仅中断测试入口",
        "ppc.exe --test-live-route --allow-network   Test Cloudflare DoH and HTTPS over the dedicated channel. Interrupts only the test endpoint.",
        "ppc.exe --test-live-route --allow-network   Проверка Cloudflare DoH и HTTPS через выделенный канал. Прерывается только тестовое соединение."));
    Console.WriteLine(L10n.T(
        "ppc.exe --check-system-route  系统路由兼容性检查（只读，不接管流量）",
        "ppc.exe --check-system-route  System routing compatibility (read-only, no traffic capture)",
        "ppc.exe --check-system-route  Совместимость системной маршрутизации (только чтение)"));
    Console.WriteLine(L10n.T(
        "ppc.exe claude [参数...]     通过受保护的专用通道运行 Claude Code CLI（别名：ppc.exe run [参数...]）",
        "ppc.exe claude [args...]     Run Claude Code CLI via protected dedicated tunnel (alias: ppc.exe run)",
        "ppc.exe claude [арг...]      Запуск Claude Code CLI через защищённый туннель (алиас: ppc.exe run)"));
    Console.WriteLine(L10n.T(
        "ppc.exe --proxy-env          查询当前已就绪的专用代理地址（未就绪时失败退出）",
        "ppc.exe --proxy-env          Print active dedicated proxy URL (exits non-zero if unavailable)",
        "ppc.exe --proxy-env          Вывести адрес активного выделенного прокси (ошибка, если не готов)"));
    Console.WriteLine(L10n.T(
        "ppc.exe --hook-gate          Claude Code SessionStart / UserPromptSubmit 门控检查（就绪返回 0，否则阻断返回 2）",
        "ppc.exe --hook-gate          Claude Code SessionStart / UserPromptSubmit gate (0=allow, 2=block)",
        "ppc.exe --hook-gate          Проверка хука Claude Code SessionStart / UserPromptSubmit (0=разрешить, 2=блок)"));
    Console.WriteLine(L10n.T(
        "ppc.exe --claude-code        列出本机发现的 claude.exe 与 Anthropic 签名校验状态",
        "ppc.exe --claude-code        List discovered claude.exe binaries and Anthropic signature status",
        "ppc.exe --claude-code        Показать найденные claude.exe и статус подписи Anthropic"));
    Console.WriteLine(L10n.T(
        "ppc.exe --browser [URL]      通过专用通道启动隔离的受保护浏览器（默认 https://claude.ai/）",
        "ppc.exe --browser [URL]      Launch isolated protected browser via tunnel (default https://claude.ai/)",
        "ppc.exe --browser [URL]      Запустить изолированный браузер через туннель (по умолч. https://claude.ai/)"));
    Console.WriteLine(L10n.T(
        "ppc.exe --clean-orphans      安全清理残留的 Claude Desktop 孤儿辅助进程",
        "ppc.exe --clean-orphans      Safely terminate orphaned Claude Desktop helper processes",
        "ppc.exe --clean-orphans      Безопасно завершить остаточные процессы Claude Desktop"));
    Console.WriteLine(L10n.T(
        "ppc.exe --install-shell      在 PowerShell $PROFILE 中安装 claude 保护包装函数",
        "ppc.exe --install-shell      Install protected claude wrapper function into PowerShell $PROFILE",
        "ppc.exe --install-shell      Установить защитную обёртку claude в PowerShell $PROFILE"));
    Console.WriteLine(L10n.T(
        "ppc.exe --uninstall-shell    从 PowerShell $PROFILE 移除 claude 保护包装函数",
        "ppc.exe --uninstall-shell    Remove protected claude wrapper from PowerShell $PROFILE",
        "ppc.exe --uninstall-shell    Удалить обёртку claude из PowerShell $PROFILE"));
    Console.WriteLine(L10n.T(
        "ppc.exe --install-hook       在 ~/.claude/settings.json 安装 SessionStart 与 UserPromptSubmit 门控 Hook",
        "ppc.exe --install-hook       Install SessionStart & UserPromptSubmit gate hooks in ~/.claude/settings.json",
        "ppc.exe --install-hook       Установить хуки SessionStart и UserPromptSubmit в ~/.claude/settings.json"));
    Console.WriteLine(L10n.T(
        "ppc.exe --uninstall-hook     从 ~/.claude/settings.json 移除 ProxyProtect-Claude Hook",
        "ppc.exe --uninstall-hook     Remove ProxyProtect-Claude hooks from ~/.claude/settings.json",
        "ppc.exe --uninstall-hook     Удалить хуки ProxyProtect-Claude из ~/.claude/settings.json"));
    Console.WriteLine("ppc.exe --install-ide-env [--port <30000-46000>]");
    Console.WriteLine(L10n.T(
        "                             向 ~/.claude/settings.json 同步 IDE 代理与隐私设置（缺省沿用固定端口）",
        "                             Sync IDE proxy and privacy settings to ~/.claude/settings.json",
        "                             Синхронизировать прокси IDE и защитные переменные в ~/.claude/settings.json"));
    Console.WriteLine(L10n.T(
        "ppc.exe --uninstall-ide-env  从 ~/.claude/settings.json 移除 IDE 代理与隐私设置",
        "ppc.exe --uninstall-ide-env  Remove IDE proxy and privacy settings from ~/.claude/settings.json",
        "ppc.exe --uninstall-ide-env  Удалить защитные переменные IDE из ~/.claude/settings.json"));
    Console.WriteLine(L10n.T(
        "ppc.exe --cleanup-inspect    只读扫描 Claude Desktop 登录与缓存残留（不删除任何文件）",
        "ppc.exe --cleanup-inspect    Read-only scan of Claude Desktop login/cache leftovers (deletes nothing)",
        "ppc.exe --cleanup-inspect    Сканирование остатков входа/кэша Claude Desktop (без удаления)"));
    Console.WriteLine(L10n.T(
        "ppc.exe --cleanup-apply --root <目录路径>",
        "ppc.exe --cleanup-apply --root <directory>",
        "ppc.exe --cleanup-apply --root <каталог>"));
    Console.WriteLine(L10n.T(
        "                             安全清理指定 Claude Desktop 目录登录残留（要求已退出 Claude Desktop）",
        "                             Clean login leftovers in the specified Claude Desktop directory (quit Claude first)",
        "                             Очистить остатки входа в указанном каталоге Claude Desktop (сначала закройте Claude)"));
    Console.WriteLine(L10n.T(
        "ppc.exe --env-audit          只读审计环境变量污染、Cowork VM、Desktop 策略、IDE 环境变量与 WSL2",
        "ppc.exe --env-audit          Read-only audit of env pollution, Cowork VM, Desktop policy, IDE env & WSL2",
        "ppc.exe --env-audit          Аудит загрязнения среды, Cowork VM, политик Desktop, IDE и WSL2"));
    Console.WriteLine("ppc.exe --rules <clash|singbox|v2rayn>");
    Console.WriteLine(L10n.T(
        "                             生成 12 个 Claude 生态与风控验证域名的代理分流规则片段",
        "                             Generate proxy routing rules for 12 Claude ecosystem domains",
        "                             Сгенерировать правила прокси для 12 доменов экосистемы Claude"));
    Console.WriteLine(L10n.T(
        "ppc.exe --wsl-check          只读检测 WSL2 镜像网络与代理配置状态",
        "ppc.exe --wsl-check          Read-only check of WSL2 mirrored networking and autoProxy status",
        "ppc.exe --wsl-check          Проверка зеркальной сети и autoProxy в WSL2"));
    Console.WriteLine(L10n.T(
        "local 仅访问本机。tunnel、deep 与单项联网检查须加 --allow-network，并在同目录桌面端建立专用通道。",
        "local checks run offline. tunnel, deep, and online checks require --allow-network and an active desktop tunnel.",
        "local выполняется локально. tunnel, deep и онлайн-проверки требуют --allow-network и активного туннеля."));
    Console.WriteLine(L10n.T(
        "deep 会联系 claude.ai、api.country.is、status.claude.com、STUN、IPv6 探测站并向 proxycheck.io 提交代理出口 IP。",
        "deep contacts claude.ai, api.country.is, status.claude.com, STUN, IPv6 probes, and submits exit IP to proxycheck.io.",
        "deep обращается к claude.ai, api.country.is, status.claude.com, STUN, IPv6 и отправляет IP выхода в proxycheck.io."));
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
        ? L10n.T("未在 ProxyProtect-Claude 设置中开启 Claude Code / CLI 保护。", "Claude Code / CLI protection is disabled in ProxyProtect-Claude Settings.", "Защита Claude Code / CLI отключена в настройках ProxyProtect-Claude.")
        : L10n.T($"保护通道未就绪（{info.State}）：{info.Reason}", $"Protected tunnel not ready ({info.State}): {info.Reason}", $"Защищённый туннель не готов ({info.State}): {info.Reason}");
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
        Console.Error.WriteLine(L10n.T($"保护通道未就绪（{info.State}）：{info.Reason}", $"Protected tunnel not ready ({info.State}): {info.Reason}", $"Защищённый туннель не готов ({info.State}): {info.Reason}"));
        return 3;
    }
    string url = args.Length == 2 ? args[1] : "https://claude.ai/";
    bool StillCurrent()
    {
        var latest = DiagnosticPipe.QueryChannelAsync(1000).GetAwaiter().GetResult();
        return latest.Ready && !string.IsNullOrEmpty(info.ChannelId) &&
            latest.ChannelId == info.ChannelId && latest.Port == info.Port && latest.State == info.State;
    }
    var (ok, message) = ProtectedBrowser.Launch(info.Port, url, stillCurrent: StillCurrent);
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
            Console.Error.WriteLine(L10n.T("端口无效：请指定 30000 到 46000 之间的端口号。", "Invalid port: specify a port between 30000 and 46000.", "Неверный порт: укажите значение от 30000 до 46000."));
            return 2;
        }
    }
    else
    {
        port = DiagnosticPipe.SavedSettings().FixedPort;
        if (port is < 30000 or > 46000)
        {
            Console.Error.WriteLine(L10n.T("未配置固定专用代理端口。请先在设置中配置固定端口，或使用 --install-ide-env --port <30000-46000>。", "Fixed dedicated proxy port not configured. Set it in Settings or pass --install-ide-env --port <30000-46000>.", "Фиксированный порт прокси не настроен. Задайте его в Настройках или укажите --install-ide-env --port <30000-46000>."));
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
        Console.WriteLine($"{L10n.T("目录", "Directory", "Каталог")}: {report.Root}");
    if (report.DiscoveredRoots.Length > 1)
        Console.WriteLine($"{L10n.T("全部发现目录", "All discovered roots", "Все найденные каталоги")}: {string.Join("; ", report.DiscoveredRoots)}");
    if (report.Targets.Length > 0)
        Console.WriteLine($"{L10n.T("待清理项", "Targets", "К очистке")} ({report.TargetCount}): {string.Join(", ", report.Targets)}");
    if (report.StrippedConfigKeys.Length > 0)
        Console.WriteLine($"{L10n.T("待清理 config.json 登录键", "config.json login keys", "Ключи входа config.json")}: {string.Join(", ", report.StrippedConfigKeys)}");
    if (report.PreservedFiles.Length > 0)
        Console.WriteLine($"{L10n.T("完整保留文件", "Preserved files", "Сохранённые файлы")}: {string.Join(", ", report.PreservedFiles)}");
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
    Console.WriteLine($"[{L10n.T("环境变量", "Env Vars", "Переменные среды")}] {env.Summary}");
    foreach (var item in env.Findings)
        Console.WriteLine($"  - {item}");
    Console.WriteLine($"[Cowork] {cowork.Report}");
    Console.WriteLine($"[{L10n.T("Desktop 策略", "Desktop Policy", "Политика Desktop")}] {policy.Detail}");
    Console.WriteLine($"[{L10n.T("IDE 环境变量", "IDE Env Vars", "Переменные IDE")}] {integration.IdeEnvDetail}");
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
    var wsl = CliIntegration.InspectWsl2(saved.Tun);
    Console.WriteLine(wsl.Detail);
    if (wsl.Unknown) return 2;
    if (wsl.Installed && wsl.ProxyWarning)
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
    return wsl.ProxyWarning ? 1 : 0;
}
if (args is ["--claude-code"])
{
    var extra = ClaudeCode.ParseExtraPaths(DiagnosticPipe.SavedExtraClaudeCodePaths());
    var discovered = ClaudeCode.Discover(null, extra);
    var primary = ClaudeCode.SelectPrimary(discovered);
    var format = new JsonSerializerOptions
    {
        WriteIndented = true,
        Encoder = jsonEncoder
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
        Console.Error.WriteLine(L10n.T($"保护通道未就绪（{info.State}）：{info.Reason}", $"Protected tunnel not ready ({info.State}): {info.Reason}", $"Защищённый туннель не готов ({info.State}): {info.Reason}"));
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
        Console.Error.WriteLine(L10n.T($"保护通道未就绪（{info.State}）：{info.Reason}", $"Protected tunnel not ready ({info.State}): {info.Reason}", $"Защищённый туннель не готов ({info.State}): {info.Reason}"));
        return 3;
    }
    if (!info.ProtectClaudeCode)
    {
        Console.Error.WriteLine(L10n.T("保护未开启：请在 ProxyProtect-Claude 设置中启用 Claude Code / CLI 保护。", "Protection disabled: enable Claude Code / CLI protection in ProxyProtect-Claude Settings.", "Защита отключена: включите защиту Claude Code / CLI в настройках ProxyProtect-Claude."));
        return 3;
    }
    var discovered = ClaudeCode.Discover(null, ClaudeCode.ParseExtraPaths(info.ExtraPaths));
    var primary = ClaudeCode.SelectPrimary(discovered);
    if (primary is null)
    {
        Console.Error.WriteLine(L10n.T("未找到通过 Anthropic 官方签名的 claude.exe。请运行 ppc.exe --claude-code 查看详情。", "No officially Anthropic-signed claude.exe found. Run 'ppc.exe --claude-code' for details.", "Не найден claude.exe с официальной подписью Anthropic. Запустите 'ppc.exe --claude-code'."));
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
    // Discovery and signature checks can outlive the channel used to prepare this launch.
    if (!CliIntegration.CanLaunchCode(info, await DiagnosticPipe.QueryChannelAsync(), primary.Path))
    {
        Console.Error.WriteLine(L10n.T(
            "保护通道或 Claude Code 设置已变化，或无法确认当前状态。未启动 Claude Code，请在保护就绪后重试。",
            "The protected connection or Claude Code settings changed, or the current status could not be verified. Claude Code was not started. Retry when protection is ready.",
            "Защищённое соединение или настройки Claude Code изменились либо не удалось проверить текущее состояние. Claude Code не запущен. Повторите попытку, когда защита будет готова."));
        return 3;
    }
    Console.CancelKeyPress += (_, e) => e.Cancel = true;
    using var child = Process.Start(psi);
    if (child is null)
    {
        Console.Error.WriteLine(L10n.T("无法启动 claude.exe。", "Failed to start claude.exe.", "Не удалось запустить claude.exe."));
        return 3;
    }
    await child.WaitForExitAsync();
    return child.ExitCode;
}
if (args is ["--test-live-route"])
{
    Console.Error.WriteLine(L10n.T(
        "此项会通过专用通道访问 Cloudflare DNS 和 HTTPS。确认联网请加 --allow-network。",
        "This test contacts Cloudflare DoH and HTTPS through the dedicated channel. Use --allow-network to opt in.",
        "Проверка обращается к Cloudflare DoH и HTTPS через выделенный канал. Для согласия добавьте --allow-network."));
    return 2;
}
if (args is ["--test-system-route"] or ["--check-system-route"] or ["--test-live-route", "--allow-network"])
{
    using var stop = new CancellationTokenSource();
    void Cancel(object? sender, ConsoleCancelEventArgs e)
    {
        e.Cancel = true;
        stop.Cancel();
    }
    Console.CancelKeyPress += Cancel;
    try
    {
        var options = new JsonSerializerOptions { Encoder = jsonEncoder, WriteIndented = true };
        if (args[0] == "--check-system-route")
        {
            Console.WriteLine(JsonSerializer.Serialize(await DiagnosticPipe.QuerySystemRouteAsync(stop.Token), options));
            return 0;
        }
        var report = args[0] == "--test-live-route"
            ? await LiveRouteTest.RunAsync(stop.Token)
            : await ManagedRouteSelfTest.RunAsync(stop.Token);
        Console.WriteLine(JsonSerializer.Serialize(report, options));
        return report.Passed ? 0 : 1;
    }
    catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 130; }
    finally { Console.CancelKeyPress -= Cancel; }
}
if (args is not (["--check", _] or ["--check", _, "--allow-network"]))
{
    Console.Error.WriteLine(L10n.T("参数无效，请运行 ppc.exe --help。", "Invalid arguments. Run 'ppc.exe --help'.", "Неверные аргументы. Запустите 'ppc.exe --help'."));
    return 2;
}
try
{
    Console.WriteLine(await DiagnosticPipe.Query(args[1],args.Length == 3));
    return 0;
}
catch (ArgumentException)
{
    Console.Error.WriteLine(L10n.T("项目无效或未授权联网。请运行 ppc.exe --help 查看访问范围。", "Invalid check or missing --allow-network. Run 'ppc.exe --help'.", "Неверный пункт проверки или отсутствует --allow-network. Запустите 'ppc.exe --help'."));
    return 2;
}
catch
{
    Console.Error.WriteLine(L10n.T("无法获取诊断，请确认正在运行同目录、同用户的桌面程序后重试。", "Unable to reach diagnostics. Ensure the desktop app is running from the same folder and user.", "Не удалось подключиться к диагностике. Убедитесь, что приложение запущено из той же папки."));
    return 1;
}
