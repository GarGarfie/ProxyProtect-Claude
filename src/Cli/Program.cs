using System.Diagnostics;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using RouteProtect.Core;

Console.OutputEncoding = new UTF8Encoding(false);
if (args is ["--help"] or ["-h"])
{
    Console.WriteLine("ccrp.exe --check local | tunnel | deep | ID [--allow-network]");
    Console.WriteLine("ccrp.exe claude [参数...]    通过受保护的专用通道运行 Claude Code CLI（别名：ccrp.exe run [参数...]）");
    Console.WriteLine("ccrp.exe --proxy-env         查询当前已就绪的专用代理地址（未就绪时失败退出）");
    Console.WriteLine("ccrp.exe --claude-code       列出本机发现的 claude.exe 与 Anthropic 签名校验状态");
    Console.WriteLine("local 仅访问本机。tunnel、deep 与单项联网检查须加 --allow-network，并在同目录桌面端建立专用通道。");
    Console.WriteLine("deep 会联系 claude.ai、api.country.is、status.claude.com 并向 proxycheck.io 提交代理出口 IP。");
    foreach (var row in CheckCatalog.Empty) Console.WriteLine($"{row.Id}  {row.Name}  {row.Source}");
    return 0;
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
        Console.Error.WriteLine("保护未开启：请在 CC-RouteProtect 设置中启用 Claude Code / CLI 保护。");
        return 3;
    }
    var discovered = ClaudeCode.Discover(null, ClaudeCode.ParseExtraPaths(info.ExtraPaths));
    var primary = ClaudeCode.SelectPrimary(discovered);
    if (primary is null)
    {
        Console.Error.WriteLine("未找到通过 Anthropic 官方签名的 claude.exe。请运行 ccrp.exe --claude-code 查看详情。");
        return 3;
    }
    string proxy = $"http://127.0.0.1:{info.Port}";
    var psi = new ProcessStartInfo(primary.Path) { UseShellExecute = false };
    for (int i = 1; i < args.Length; ++i) psi.ArgumentList.Add(args[i]);
    psi.Environment["HTTP_PROXY"] = proxy;
    psi.Environment["HTTPS_PROXY"] = proxy;
    psi.Environment["http_proxy"] = proxy;
    psi.Environment["https_proxy"] = proxy;
    psi.Environment["NO_PROXY"] = "localhost,127.0.0.1,::1";
    psi.Environment["no_proxy"] = "localhost,127.0.0.1,::1";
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
    Console.Error.WriteLine("参数无效，请运行 ccrp.exe --help。");
    return 2;
}
try
{
    Console.WriteLine(await DiagnosticPipe.Query(args[1],args.Length == 3));
    return 0;
}
catch (ArgumentException)
{
    Console.Error.WriteLine("项目无效或未授权联网。请运行 ccrp.exe --help 查看访问范围。");
    return 2;
}
catch
{
    Console.Error.WriteLine("无法获取诊断，请确认正在运行同目录、同用户的桌面程序后重试。");
    return 1;
}
