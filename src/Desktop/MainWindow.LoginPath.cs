using System;
using System.Threading;
using System.Windows;
using RouteProtect.Core;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private CancellationTokenSource? _loginCheck;
    private LoginPathReport? _loginReport;

    private void ClearLoginCheck()
    {
        _loginReport = null;
        var active = _loginCheck;
        _loginCheck = null;
        active?.Cancel();
    }

    private void GoToLoginCheck(object sender, RoutedEventArgs e) => JumpToHomeCard(LoginCard, highlight: false);

    private async void CheckLoginClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _loginCheck != null || _exiting || !_state.CanCheckLogin ||
            _busy || _blocking || _confirming) return;

        var before = _state;
        using var request = new CancellationTokenSource();
        _loginReport = null;
        _loginCheck = request;
        RenderLoginCheck();
        try
        {
            var result = await _controller.CheckLoginPathAsync(request.Token);
            if (request.IsCancellationRequested || _exiting || !before.SameLoginRouteAs(_state)) return;
            _loginReport = result;
            if (result == null)
                Notify(T("通道已变化，请重新检查登录路径。", "The route changed. Check again.",
                    "Маршрут изменился. Повторите проверку."));
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested || _exiting) { }
        catch (Exception)
        {
            if (!_exiting && !request.IsCancellationRequested)
                Notify(T("未完成出口对比，请检查代理后重试。", "Could not compare exits. Check your proxy and retry.",
                    "Не удалось сравнить IP. Проверьте прокси и повторите попытку."));
        }
        finally
        {
            if (ReferenceEquals(_loginCheck, request)) _loginCheck = null;
            if (!_exiting) RenderLoginCheck();
        }
    }

    private void RenderLoginCheck()
    {
        bool running = _loginCheck != null;
        bool ready = _state.CanCheckLogin;
        bool expired = _loginReport is { } old && DateTimeOffset.Now - old.CheckedAt >= TimeSpan.FromMinutes(2);
        if (expired) _loginReport = null;
        CheckLogin.IsEnabled = ready && !running && !_busy && !_blocking && !_confirming && !_exiting;
        CheckLogin.Content = running ? T("检查中…", "Checking…", "Проверка…")
            : _loginReport == null ? T("检查登录路径", "Check login routes", "Проверить маршруты")
            : T("重新检查", "Check again", "Проверить снова");
        CheckLogin.ToolTip = T("仅通过代理查询 icanhazip.com，必要时改查 api.ipify.org。不会打开登录页或读取浏览器数据。",
            "Uses proxies only to check icanhazip.com, then api.ipify.org if needed. No login page or browser data is accessed.",
            "Только через прокси запрашивает icanhazip.com и при необходимости api.ipify.org. Страница входа и данные браузера не используются.");
        LoginHint.Text = ready
            ? T("打开邮件链接前，可对比系统代理与 Claude 专用通道的出口 IP。", "Compare the system proxy and Claude tunnel exit IPs before opening an email link.",
                "Перед переходом по ссылке из письма сравните внешние IP системного прокси и туннеля Claude.")
            : T("保护就绪后可检查登录路径。通过浏览器登录时，请使用「安全登录浏览器」。",
                "Check routes once protected. Use Safe Login Browser for browser sign-in.",
                "Проверка доступна после включения защиты. Для входа используйте безопасный браузер.");
        LoginResults.Visibility = _loginReport == null ? Visibility.Collapsed : Visibility.Visible;
        if (_loginReport is not { } report) return;
        var system = report.SystemPath;
        var tunnel = report.DedicatedPath;
        bool split = report.MatchesRecordedExit(_state.Ip) == false;
        string title = report.SameExit switch
        {
            true when split => T("两条路径的检测结果相同，但与当前节点的出口记录不同",
                "Both checks matched, but the recorded node IP differs.",
                "Результаты совпали, но отличаются от IP узла."),
            true => T("本次查询出口一致", "Exit IPs matched for this check", "Внешние IP совпали при проверке"),
            false => T("出口不同，建议使用安全登录浏览器", "Different exits. Use Safe Login Browser.",
                "Разные IP. Используйте безопасный браузер для входа."),
            _ when system.Ip != null && tunnel.Ip != null => T("地址协议不同，无法直接比较",
                "Different IP families. Comparison unavailable.", "Разные версии IP. Сравнение невозможно."),
            _ => T("无法确认出口是否一致", "Exit match unverified", "Совпадение IP не подтверждено")
        };
        LoginVerdict.Text = $"{title}   ·   {report.CheckedAt:HH:mm:ss}   ·   {tunnel.Source ?? system.Source}".TrimEnd(' ', '·');
        LoginVerdict.Foreground = report.SameExit == true && !split ? OkInk : WarnInk;
        static string Port(int? port) => port.HasValue ? $"  ·  127.0.0.1:{port}" : "";
        LoginSystem.Text = T("系统代理", "System proxy", "Системный прокси") + Port(system.Port);
        LoginDedicated.Text = T("专用通道", "Dedicated tunnel", "Туннель Claude") + Port(tunnel.Port);
        LoginSystemIp.Text = system.Ip ?? system.Status;
        LoginDedicatedIp.Text = tunnel.Ip ?? tunnel.Status;
        LoginLimit.Text = T("仅对比检测站点看到的出口。浏览器扩展、分流或代理变化可能使实际登录路径不同。结果保留 2 分钟。",
            "Only the check site's exits are compared. Extensions, routing rules or proxy changes can alter the login path. Results expire after 2 min.",
            "Сравнение относится к сайту проверки. Расширения, правила маршрутизации и смена прокси могут изменить путь входа. Результат действует 2 минуты.");
    }
}
