using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Win32;
using RouteProtect.Core;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private readonly DispatcherTimer _diagnosticTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private string? _runningCheck;

    private sealed record CheckRow(string Id, string Name, string State, string Detail, string Evidence,
        string Action, string Fill, string Ink)
    {
        public string AccessibleAction => Action + Name;
        public Visibility PendingVisibility => State == "待检测" ? Visibility.Visible : Visibility.Collapsed;
        public Visibility DetailVisibility => State == "待检测" ? Visibility.Collapsed : Visibility.Visible;

        public static CheckRow From(Finding value)
        {
            var state = value.Stale ? "需重测" : value.Level;
            var (fill, ink) = state switch
            {
                "通过" => ("#DCF6EE", "#066A55"),
                "异常" => ("#FEEAE7", "#9D3026"),
                "提醒" or "需重测" => ("#FFF1D7", "#80460B"),
                "信息" => ("#E5F0FE", "#215684"),
                _ => ("#EDF2F5", "#526477")
            };
            string evidence = value.Source;
            if (state == "待检测" && CheckCatalog.Notice(value.Id).Length > 0) evidence = "联网  " + evidence;
            if (value.CheckedAt is DateTime check)
            {
                evidence += $"    检测于 {check.ToLocalTime():MM-dd HH:mm:ss}";
                if (value.Stale) evidence += "    已过期或配置有变化";
                else if (value.ExpiresAt is DateTime expiry)
                    evidence += $"    有效至 {expiry.ToLocalTime():MM-dd HH:mm:ss}";
            }
            var detail = value.Stale ? $"上次结果（{value.Level}）  {value.Detail}" : value.Detail;
            return new(value.Id, value.Id + "   " + value.Name, state, detail, evidence,
                value.CheckedAt is null ? "检测" : "重测", fill, ink);
        }
    }

    private void FilterChanged(object sender, RoutedEventArgs e) => RefreshFindings();

    private void RefreshFindings()
    {
        var rows = (_controller?.Findings ?? CheckCatalog.Empty).Select(CheckRow.From)
            .Select(row => row.Id == _runningCheck ? row with { Action = "检测中" } : row).ToArray();
        static bool Attention(CheckRow r) => r.State is "提醒" or "异常" or "未知";
        static bool Stale(CheckRow r) => r.State == "需重测";
        static bool Pending(CheckRow r) => r.State == "待检测";
        AllFilter.Content = $"全部  {rows.Length}";
        AttentionFilter.Content = $"需关注  {rows.Count(Attention)}";
        StaleFilter.Content = $"需重测  {rows.Count(Stale)}";
        PendingFilter.Content = $"待检测  {rows.Count(Pending)}";
        var visible = AttentionFilter.IsChecked == true ? rows.Where(Attention).ToArray()
            : StaleFilter.IsChecked == true ? rows.Where(Stale).ToArray()
            : PendingFilter.IsChecked == true ? rows.Where(Pending).ToArray() : rows;
        if (ResultList.ItemsSource is not CheckRow[] old || !old.SequenceEqual(visible))
            ResultList.ItemsSource = visible;
        EmptyFilter.Visibility = visible.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RunChecks(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string selector }) StartChecks(selector);
    }

    private void StartChecks(string selector)
    {
        if (_controller is null || _busy || _blocking || _exiting) return;
        string notice = CheckCatalog.Notice(selector);
        if (notice.Length > 0 && MessageBox.Show(this, notice, "确认本次联网检测",
            MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;

        bool fromOtherPage = CheckNav.IsChecked != true;
        CheckNav.IsChecked = true;
        if (fromOtherPage || selector is "local" or "deep" or "tunnel") AllFilter.IsChecked = true;
        var single = CheckCatalog.Empty.FirstOrDefault(x => x.Id == selector);
        var label = selector switch
        {
            "local" => "本机快检",
            "tunnel" => "通道检测",
            "deep" => "联网深检",
            _ => single?.Name ?? "单项检测"
        };
        Run(async () =>
        {
            ScanLabel.Text = $"正在进行{label}…";
            ScanProgress.Visibility = Visibility.Visible;
            _runningCheck = single?.Id;
            if (single is not null) RefreshFindings();
            try { return await _controller.DiagnoseAsync(selector); }
            finally
            {
                ScanProgress.Visibility = Visibility.Collapsed;
                _runningCheck = null;
                if (!_exiting)
                {
                    RefreshFindings();
                    if (single is not null && CheckNav.IsChecked == true) RevealResult(single.Id);
                }
            }
        });
    }

    private void RevealResult(string id)
    {
        // Retesting a pending or expired check can remove it from the current filter.
        int Position() => ResultList.ItemsSource is CheckRow[] rows ? Array.FindIndex(rows, r => r.Id == id) : -1;
        if (Position() < 0) AllFilter.IsChecked = true;
        int i = Position();
        if (i < 0) return;
        ResultList.UpdateLayout();
        if (ResultList.ItemContainerGenerator.ContainerFromIndex(i) is not FrameworkElement row) return;
        double top = row.TranslatePoint(new Point(), Viewport).Y;
        if (top < 0 || top + row.ActualHeight > Viewport.ViewportHeight - 90)
            Viewport.ScrollToVerticalOffset(Viewport.VerticalOffset + top - 24);
    }

    private void OpenExternal(object sender, RoutedEventArgs e)
    {
        if (_controller is null || sender is not Button { Tag: string mode }) return;
        bool rtc = mode == "webrtc";
        string prompt = rtc
            ? "将在默认浏览器打开本地测试页。点击页面中的测试按钮后，浏览器会通过 STUN 查询网络路径，可能绕开代理并向 STUN 服务暴露真实公网 IP。\n\n结果仅适用于这个浏览器，不能说明 Claude 的连接路径。是否打开测试页？"
            : "将在默认浏览器打开 Anthropic 官方支持地区清单。外部浏览器使用自己的网络设置，可能直连。是否继续？";
        if (MessageBox.Show(this, prompt, rtc ? "浏览器 WebRTC 自检" : "查看官方支持地区",
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        try
        {
            if (rtc) _controller.OpenBrowserTest();
            else _controller.OpenRegions();
        }
        catch { Notify("无法打开页面，请检查默认浏览器设置。"); }
    }

    private void ShowCommands(object sender, RoutedEventArgs e)
    {
        var preview = new TextPreview("命令行工具与自检", "在 app 目录下打开 PowerShell，复制命令运行。JSON 结果可能包含完整 IP 地址。",
            "启动受保护的 Claude Code\r\n.\\ccrp.exe claude\r\n\r\n" +
            "启动安全登录浏览器（默认 https://claude.ai/）\r\n.\\ccrp.exe --browser\r\n\r\n" +
            "安全清理残留 Claude 孤儿进程\r\n.\\ccrp.exe --clean-orphans\r\n\r\n" +
            "只读盘点与安全清理 Claude Desktop 登录痕迹（保留 MCP 与工作文件）\r\n.\\ccrp.exe --cleanup-inspect\r\n.\\ccrp.exe --cleanup-apply --root <目录路径>\r\n\r\n" +
            "只读审计防封环境（环境变量污染、Cowork VM、官方策略、IDE、WSL2）\r\n.\\ccrp.exe --env-audit\r\n\r\n" +
            "生成 12 个 Claude 生态与风控验证域名的代理分流规则\r\n.\\ccrp.exe --rules clash\r\n.\\ccrp.exe --rules singbox\r\n.\\ccrp.exe --rules v2rayn\r\n\r\n" +
            "查询当前通道地址\r\n.\\ccrp.exe --proxy-env\r\n\r\n" +
            "查看已发现的 Claude Code 与签名\r\n.\\ccrp.exe --claude-code\r\n\r\n" +
            "安装 / 卸载 PowerShell 包装函数、双重 Hook 门禁与 IDE 防漏环境\r\n.\\ccrp.exe --install-shell\r\n.\\ccrp.exe --install-hook\r\n.\\ccrp.exe --install-ide-env\r\n.\\ccrp.exe --uninstall-ide-env\r\n\r\n" +
            "只读检测 WSL2 代理状态\r\n.\\ccrp.exe --wsl-check\r\n\r\n" +
            "本机快检\r\n.\\ccrp.exe --check local\r\n\r\n" +
            "联网深检\r\n.\\ccrp.exe --check deep --allow-network\r\n\r\n" +
            "运行深检前请确认允许以下访问。\r\n" + CheckCatalog.Notice("deep"), false);
        preview.Owner = this;
        preview.ShowDialog();
    }

    private void PreviewReport(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        try
        {
            // Save precisely the snapshot the user reviewed, even if checks finish while it is open.
            var report = _controller.Report();
            var preview = new TextPreview("诊断报告", "报告保留完整 IP 地址。保存仅写入本地文件，分享前请检查内容。",
                report, true) { Owner = this };
            if (preview.ShowDialog() != true) return;
            var save = new SaveFileDialog
            {
                FileName = $"CC-RouteProtect-report-{DateTime.Now:yyyyMMdd-HHmmss}",
                DefaultExt = ".json", Filter = "JSON 报告|*.json", OverwritePrompt = true
            };
            if (save.ShowDialog(this) != true) return;
            if (save.FileName.StartsWith(@"\\", StringComparison.Ordinal) ||
                new DriveInfo(Path.GetPathRoot(save.FileName)!).DriveType == DriveType.Network)
            {
                Notify("请选择本机磁盘上的保存位置。");
                return;
            }
            File.WriteAllText(save.FileName, report);
            Notify("已保存诊断报告。");
        }
        catch { Notify("无法生成或保存报告，请检查本机记录及保存位置。"); }
    }

    private void ClearLogClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || MessageBox.Show(this,
            "将清空本机保存的出口历史、保护事件、环境对比记录及本次检测结果，清空后无法恢复。已导出的文件会保留。确认清空吗？",
            "清空保护记录", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
            return;
        try
        {
            _controller.ClearHistory();
            RefreshHistory();
            Notify("已清空保护记录。");
        }
        catch { Notify("清空失败，请检查本机记录是否可写。"); }
    }
}
