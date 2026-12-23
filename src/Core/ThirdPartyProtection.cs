using System.Diagnostics;
using System.Security.Principal;

namespace RouteProtect.Core;

public enum ThirdPartyState { Off, Pending, Unavailable, Blocked, Ready, Incomplete, Unsupported }

public static class ThirdPartyProtection
{
    internal static string[]? Parse(string? value)
    {
        if (value is null) return null;
        if (value.Length == 0) return [];
        // A malformed preference must not silently remove existing machine rules.
        var ids = value.Split(',');
        return ids.All(ThirdPartyCatalog.IsKnown) ? ids.Distinct().ToArray() : null;
    }

    public static string[] Selected(Settings settings, Dashboard dashboard) =>
        Parse(settings.ThirdPartyApps) ?? dashboard.ThirdPartySelection ?? [];

    public static ThirdPartyState Evaluate(string id, ThirdPartyApp? app, bool selected, Dashboard status)
    {
        if (app?.SharedRuntime == true) return ThirdPartyState.Unsupported;
        if (!selected && status.ThirdPartySelection?.Contains(id) != true) return ThirdPartyState.Off;
        if (!status.RulesOk || status.State == GuardState.Unknown || status.ThirdPartySelection is null)
            return ThirdPartyState.Unavailable;
        if (!selected || !status.ThirdPartySelection.Contains(id)) return ThirdPartyState.Pending;
        if (app is null || app.Id != id || app.Truncated || app.Paths.Length == 0 ||
            status.ThirdPartyApps?.Contains(id) != true || status.ThirdPartyPaths is not { } paths ||
            !app.Paths.All(p => paths.Contains(p, StringComparer.OrdinalIgnoreCase)))
            return ThirdPartyState.Incomplete;

        if (status.State is GuardState.Blocked or GuardState.Manual) return ThirdPartyState.Blocked;
        return status is { State: GuardState.Protected, ProcessOk: true, TunnelOk: true, TunnelPort: >= 30000 and <= 46000 }
            ? ThirdPartyState.Ready : ThirdPartyState.Pending;
    }

    internal static string NotReady() => L10n.T(
        "应用规则或专用通道尚未就绪，请检查保护状态。",
        "The app rules or tunnel are not ready. Check protection status.",
        "Правила приложения или канал ещё не готовы. Проверьте состояние защиты.");

    internal static ProcessStartInfo StartInfo(ThirdPartyApp app, int port, string? workspace = null)
    {
        if (port is < 30000 or > 46000) throw new ArgumentOutOfRangeException(nameof(port));
        if (!ThirdPartyCatalog.IsKnown(app.Id) || app.SharedRuntime || app.Truncated ||
            !app.Paths.Contains(app.MainPath, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("No verified program path for this application.");
        bool cli = ThirdPartyCatalog.IsHarness(app.Id);
        string proxy = $"http://127.0.0.1:{port}";
        var info = new ProcessStartInfo(app.MainPath)
        {
            UseShellExecute = false,
            WorkingDirectory = cli ? workspace ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
                : Path.GetDirectoryName(app.MainPath)!
        };
        if (cli)
        {
            // Launch the actual CLI process directly. Directory names are arguments,
            // not shell commands or interpolated Python source.
            if (app.Arguments is null) throw new InvalidOperationException("No CLI launch recipe.");
            foreach (string arg in app.Arguments) info.ArgumentList.Add(arg);
        }
        else
        {
            info.ArgumentList.Add("--proxy-server=" + proxy);
            info.ArgumentList.Add("--disable-quic");
        }
        info.Environment["HTTP_PROXY"] = proxy;
        info.Environment["HTTPS_PROXY"] = proxy;
        info.Environment["NO_PROXY"] = "localhost,127.0.0.1,::1";
        info.Environment.Remove("ALL_PROXY");
        return info;
    }

    internal static string Launch(string id, Dashboard status, string? workspace, Func<bool> stillCurrent)
    {
        try
        {
            var app = ThirdPartyCatalog.Discover(selected: [id]).FirstOrDefault(a => a.Id == id);
            if (app is null || Evaluate(id, app, true, status) != ThirdPartyState.Ready ||
                !app.Paths.Contains(app.MainPath, StringComparer.OrdinalIgnoreCase) ||
                !ClaudeCode.IsSafeLocalFile(app.MainPath)) return NotReady();

            using var identity = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return L10n.T("请以普通用户身份运行保护工具，再启动第三方应用。",
                    "Run the guard as a standard user to launch third-party apps.",
                    "Для запуска приложений запустите защиту без прав администратора.");
            var observation = ThirdPartyMonitor.Capture([app], status.TunnelPort).Single();
            if (observation.Running || !observation.ProcessChecked)
                return L10n.T("请先完全退出该应用及其后台进程，再通过专用代理启动。",
                    "Fully exit the app and its background processes before starting it with the proxy.",
                    "Закройте приложение и его фоновые процессы перед запуском через прокси.");
            var start = StartInfo(app, status.TunnelPort, workspace);
            if (!stillCurrent()) return NotReady();
            using var process = Process.Start(start) ?? throw new InvalidOperationException();
            return L10n.T("已带代理参数启动，请检查应用的实际连接。",
                "Started with proxy options. Check the app's connections.",
                "Приложение запущено с параметрами прокси. Проверьте подключения.");
        }
        catch
        {
            return L10n.T("应用启动失败，请重新识别安装位置。", "Launch failed. Refresh app detection.",
                "Не удалось запустить приложение. Повторите поиск.");
        }
    }
}
