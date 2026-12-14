using System.Text;
using RouteProtect.Core;

Console.OutputEncoding = new UTF8Encoding(false);
if (args is ["--help"] or ["-h"])
{
    Console.WriteLine("ccrp.exe --check local | tunnel | deep | ID [--allow-network]");
    Console.WriteLine("local 仅访问本机。tunnel、deep 与单项联网检查须加 --allow-network，并在同目录桌面端建立专用通道。");
    Console.WriteLine("deep 会联系 claude.ai、api.country.is、status.claude.com 并向 proxycheck.io 提交代理出口 IP。");
    foreach (var row in CheckCatalog.Empty) Console.WriteLine($"{row.Id}  {row.Name}  {row.Source}");
    return 0;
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
