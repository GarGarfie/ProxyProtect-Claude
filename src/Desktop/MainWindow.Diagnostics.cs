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

    private sealed record CheckRow(string Id, string Name, string RawState, string State, string Detail, string Evidence,
        string Action, string Fill, string Ink, EnvironmentChangeReport? Comparison)
    {
        public string AccessibleAction => Action + " " + Name;
        public Visibility PendingVisibility => RawState == "待检测" ? Visibility.Visible : Visibility.Collapsed;
        public Visibility DetailVisibility => RawState == "待检测" ? Visibility.Collapsed : Visibility.Visible;
        public Visibility PlainDetail => Comparison is null ? Visibility.Visible : Visibility.Collapsed;
        public Visibility DesktopPolicyLink => Id == "31" ? Visibility.Visible : Visibility.Collapsed;
        public Visibility ChangeDetail => Comparison is null ? Visibility.Collapsed : Visibility.Visible;
        public string PreviousAt => Comparison?.PreviousAt is DateTime previous
            ? previous.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
            : L10n.T("未记录", "Not recorded", "Нет записи");
        public string CurrentAt => Comparison?.CurrentAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") ?? "";
        public string NetworkNote => CheckCatalog.DirectProbe(Id)
            ? L10n.T("直连探测可能向检测服务暴露本机公网 IP。",
                "Direct probes may expose your public IP to the test services.",
                "При прямой проверке сервисы могут узнать ваш публичный IP.")
            : Id is "13" or "22"
                ? L10n.T("将向 proxycheck.io 提交代理出口 IP 查询信誉。",
                    "The proxy exit IP is sent to proxycheck.io for a reputation check.",
                    "IP выхода прокси передаётся proxycheck.io для проверки репутации.")
                : "";

        public static CheckRow From(Finding value)
        {
            var rawState = value.Stale ? "需重测" : value.Level;
            var displayState = value.Stale
                ? L10n.T("需重测", "Retest", "Повтор")
                : CheckCatalog.FormatLevel(value.Level);
            var (fill, ink) = rawState switch
            {
                "通过" => ("#DCF6EE", "#066A55"),
                "异常" => ("#FEEAE7", "#9D3026"),
                "提醒" or "需重测" => ("#FFF1D7", "#80460B"),
                "信息" => ("#E5F0FE", "#215684"),
                _ => ("#EDF2F5", "#526477")
            };
            string evidence = value.Source;
            if (rawState == "待检测" && CheckCatalog.Remote(value.Id))
                evidence = L10n.T("联网  ", "Network  ", "Сеть  ") + evidence;
            if (value.CheckedAt is DateTime check)
            {
                evidence += L10n.T(
                    $"    检测于 {check.ToLocalTime():MM-dd HH:mm:ss}",
                    $"    Checked {check.ToLocalTime():MM-dd HH:mm:ss}",
                    $"    Проверено {check.ToLocalTime():MM-dd HH:mm:ss}");
                if (value.Stale)
                    evidence += L10n.T("    已过期或配置有变化", "    Expired or config changed", "    Устарело или конфиг изменён");
                else if (value.ExpiresAt is DateTime expiry)
                    evidence += L10n.T(
                        $"    有效至 {expiry.ToLocalTime():MM-dd HH:mm:ss}",
                        $"    Valid until {expiry.ToLocalTime():MM-dd HH:mm:ss}",
                        $"    Действ. до {expiry.ToLocalTime():MM-dd HH:mm:ss}");
            }
            var detail = value.Stale
                ? L10n.T(
                    $"上次结果（{CheckCatalog.FormatLevel(value.Level)}）  {value.Detail}",
                    $"Last result ({CheckCatalog.FormatLevel(value.Level)})  {value.Detail}",
                    $"Прошлый результат ({CheckCatalog.FormatLevel(value.Level)})  {value.Detail}")
                : value.Detail;
            string action = value.CheckedAt is null
                ? L10n.T("检测", "Check", "Тест")
                : L10n.T("重测", "Retest", "Повтор");
            return new(value.Id, value.Id + "   " + value.Name, rawState, displayState, detail, evidence,
                action, fill, ink, value.EnvironmentReport);
        }
    }

    private void FilterChanged(object sender, RoutedEventArgs e) => RefreshFindings();

    private void RefreshFindings()
    {
        string testingText = L10n.T("检测中", "Running", "Идёт...");
        var rows = (_controller?.Findings ?? CheckCatalog.Empty).Select(CheckRow.From)
            .Select(row => row.Id == _runningCheck ? row with { Action = testingText } : row).ToArray();
        static bool Attention(CheckRow r) => r.RawState is "提醒" or "异常" or "未知";
        static bool Stale(CheckRow r) => r.RawState == "需重测";
        static bool Pending(CheckRow r) => r.RawState == "待检测";
        AllFilter.Content = $"{L10n.T("全部", "All", "Все")}  {rows.Length}";
        AttentionFilter.Content = $"{L10n.T("需关注", "Attention", "Внимание")}  {rows.Count(Attention)}";
        StaleFilter.Content = $"{L10n.T("需重测", "Retest", "Повтор")}  {rows.Count(Stale)}";
        PendingFilter.Content = $"{L10n.T("待检测", "Pending", "Ожидают")}  {rows.Count(Pending)}";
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

    private void ShowDesktopPolicy(object sender, RoutedEventArgs e) =>
        JumpToSettingsCard(ServiceSettingsCard, SyncDesktopProxyPolicyCheck);

    private void StartChecks(string selector)
    {
        if (_controller is null || _busy || _blocking || _exiting) return;
        string notice = CheckCatalog.Notice(selector);
        if (notice.Length > 0 && MessageBox.Show(this, notice,
            L10n.T("确认访问 Claude 官方服务", "Confirm Claude service access", "Подтвердите доступ к сервисам Claude"),
            MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;

        bool fromOtherPage = CheckNav.IsChecked != true;
        CheckNav.IsChecked = true;
        if (fromOtherPage || selector is "local" or "deep" or "tunnel") AllFilter.IsChecked = true;
        var single = CheckCatalog.Empty.FirstOrDefault(x => x.Id == selector);
        var label = selector switch
        {
            "local" => L10n.T("本机快检", "Local Quick Check", "Быстрая проверка"),
            "tunnel" => L10n.T("通道检测", "Tunnel Check", "Проверка туннеля"),
            "deep" => L10n.T("联网深检", "Deep Network Check", "Глубокая проверка"),
            _ => single?.Name ?? L10n.T("单项检测", "Single Check", "Выборочная проверка")
        };
        Run(async () =>
        {
            ScanLabel.Text = L10n.T($"正在进行{label}…", $"Running {label}…", $"Выполняется: {label}…");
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
            ? L10n.T(
                "将在默认浏览器打开本地测试页。点击页面中的测试按钮后，浏览器会通过 STUN 查询网络路径，可能绕开代理并向 STUN 服务暴露真实公网 IP。\n\n结果仅适用于这个浏览器，不能说明 Claude 的连接路径。是否打开测试页？",
                "This opens a local test page in your default browser. Clicking Test uses STUN to probe network routes, which may bypass your proxy and expose your real public IP to the STUN server.\n\nResults apply only to that browser, not Claude. Open the test page?",
                "Откроется локальная тестовая страница в браузере по умолчанию. При нажатии кнопки теста браузер отправит STUN-запрос, что может обойти прокси и раскрыть ваш реальный IP серверу STUN.\n\nРезультат относится только к этому браузеру, а не к Claude. Открыть страницу?")
            : L10n.T(
                "将在默认浏览器打开 Anthropic 官方支持地区清单。外部浏览器使用自己的网络设置，可能直连。是否继续？",
                "This opens Anthropic's official supported regions page in your default browser. External browsers use their own network settings and may connect directly. Continue?",
                "Откроется официальный список поддерживаемых регионов Anthropic в браузере по умолчанию. Внешний браузер использует свои сетевые настройки и может выходить напрямую. Продолжить?");
        string caption = rtc
            ? L10n.T("浏览器 WebRTC 自检", "Browser WebRTC Self-Test", "Тест WebRTC в браузере")
            : L10n.T("查看官方支持地区", "Official Supported Regions", "Поддерживаемые регионы");
        if (MessageBox.Show(this, prompt, caption,
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        try
        {
            if (rtc) _controller.OpenBrowserTest();
            else _controller.OpenRegions();
        }
        catch { Notify(L10n.T("无法打开页面，请检查默认浏览器设置。", "Unable to open page. Check your default browser settings.", "Не удалось открыть страницу. Проверьте настройки браузера по умолчанию.")); }
    }

    private void ShowCommands(object sender, RoutedEventArgs e)
    {
        var preview = new TextPreview(
            L10n.T("命令行工具与自检", "CLI Tools & Diagnostics", "Команды CLI и диагностика"),
            L10n.T("在 app 目录下打开 PowerShell，复制命令运行。JSON 结果可能包含完整 IP 地址。",
                "Open PowerShell in the app directory and run the commands below. JSON output may contain full IP addresses.",
                "Откройте PowerShell в каталоге app и выполните команды. Вывод JSON может содержать полные IP-адреса."),
            L10n.T("启动受保护的 Claude Code", "Launch protected Claude Code", "Запуск защищённого Claude Code") + "\r\n.\\ppc.exe claude\r\n\r\n" +
            L10n.T("启动安全登录浏览器（默认 https://claude.ai/）", "Launch safe login browser (default https://claude.ai/)", "Запуск безопасного браузера (по умолчанию https://claude.ai/)") + "\r\n.\\ppc.exe --browser\r\n\r\n" +
            L10n.T("安全清理残留 Claude 孤儿进程", "Safely clean orphan Claude background processes", "Безопасная очистка зависших процессов Claude") + "\r\n.\\ppc.exe --clean-orphans\r\n\r\n" +
            L10n.T("只读盘点与安全清理 Claude Desktop 登录痕迹（保留 MCP 与工作文件）", "Read-only audit & safe cleanup of Claude Desktop login traces (keeps MCP & work files)", "Аудит и безопасная очистка следов входа Claude Desktop (сохраняя MCP и файлы)") + "\r\n.\\ppc.exe --cleanup-inspect\r\n.\\ppc.exe --cleanup-apply --root <path>\r\n\r\n" +
            L10n.T("只读审计防封环境（环境变量污染、Cowork VM、官方策略、IDE、WSL2）", "Read-only network environment audit (env pollution, Cowork VM, policy, IDE, WSL2)", "Аудит среды защиты (переменные, Cowork VM, политика, IDE, WSL2)") + "\r\n.\\ppc.exe --env-audit\r\n\r\n" +
            L10n.T("生成 12 个 Claude 生态与风控验证域名的代理分流规则", "Generate routing rules for 12 Claude ecosystem & verification domains", "Сгенерировать правила для 12 доменов экосистемы Claude") + "\r\n.\\ppc.exe --rules clash\r\n.\\ppc.exe --rules singbox\r\n.\\ppc.exe --rules v2rayn\r\n\r\n" +
            L10n.T("查询当前通道地址", "Print current dedicated proxy env", "Показать адрес выделенного туннеля") + "\r\n.\\ppc.exe --proxy-env\r\n\r\n" +
            L10n.T("查看已发现的 Claude Code 与签名", "List discovered Claude Code binaries & signatures", "Показать найденные копии Claude Code и подписи") + "\r\n.\\ppc.exe --claude-code\r\n\r\n" +
            L10n.T("安装 / 卸载 PowerShell 包装函数、双重 Hook 门禁与 IDE 代理设置", "Install / uninstall PowerShell wrapper, dual Hook gate & IDE proxy settings", "Установить / удалить обёртку PowerShell, двойной Hook и среду IDE") + "\r\n.\\ppc.exe --install-shell\r\n.\\ppc.exe --install-hook\r\n.\\ppc.exe --install-ide-env\r\n.\\ppc.exe --uninstall-ide-env\r\n\r\n" +
            L10n.T("只读检测 WSL2 代理状态", "Read-only WSL2 proxy check", "Проверка прокси WSL2 (только чтение)") + "\r\n.\\ppc.exe --wsl-check\r\n\r\n" +
            L10n.T("本机快检", "Local quick check", "Быстрая локальная проверка") + "\r\n.\\ppc.exe --check local\r\n\r\n" +
            L10n.T("联网深检", "Deep network check", "Глубокая сетевая проверка") + "\r\n.\\ppc.exe --check deep --allow-network\r\n\r\n" +
            L10n.T("运行深检前请确认允许以下访问。", "Before running deep check, confirm you allow the following requests:", "Перед глубокой проверкой убедитесь, что разрешаете следующие запросы:") + "\r\n" + CheckCatalog.Notice("deep"), false);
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
            var preview = new TextPreview(
                L10n.T("诊断报告", "Diagnostic Report", "Диагностический отчёт"),
                L10n.T("报告保留完整 IP 地址。保存仅写入本地文件，分享前请检查内容。",
                    "The report includes full IP addresses. Saving writes only to a local file; review before sharing.",
                    "Отчёт содержит полные IP-адреса. Сохраняется только локально; проверьте содержимое перед отправкой."),
                report, true) { Owner = this };
            if (preview.ShowDialog() != true) return;
            var save = new SaveFileDialog
            {
                FileName = $"ProxyProtect-Claude-report-{DateTime.Now:yyyyMMdd-HHmmss}",
                DefaultExt = ".json",
                Filter = L10n.T("JSON 报告|*.json", "JSON Report|*.json", "Отчёт JSON|*.json"),
                OverwritePrompt = true
            };
            if (save.ShowDialog(this) != true) return;
            if (save.FileName.StartsWith(@"\\", StringComparison.Ordinal) ||
                new DriveInfo(Path.GetPathRoot(save.FileName)!).DriveType == DriveType.Network)
            {
                Notify(L10n.T("请选择本机磁盘上的保存位置。", "Please choose a local disk location.", "Выберите путь на локальном диске."));
                return;
            }
            File.WriteAllText(save.FileName, report);
            Notify(L10n.T("已保存诊断报告。", "Diagnostic report saved.", "Диагностический отчёт сохранён."));
        }
        catch { Notify(L10n.T("无法生成或保存报告，请检查本机记录及保存位置。", "Unable to generate or save report. Check local history and destination path.", "Не удалось создать или сохранить отчёт. Проверьте журнал и путь сохранения.")); }
    }

    private void ClearLogClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || MessageBox.Show(this,
            L10n.T(
                "将清空本机保存的出口历史、保护事件、环境对比记录及本次检测结果，清空后无法恢复。已导出的文件会保留。确认清空吗？",
                "This clears locally saved exit history, protection events, environment snapshots, and current check results. Exported files are preserved. Continue?",
                "Будут удалены локальная история выходов, события защиты, снимки среды и текущие результаты проверок. Экспортированные файлы сохранятся. Продолжить?"),
            L10n.T("清空保护记录", "Clear Protection History", "Очистить журнал защиты"),
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
            return;
        try
        {
            _controller.ClearHistory();
            RefreshHistory();
            Notify(L10n.T("已清空保护记录。", "Protection history cleared.", "Журнал защиты очищен."));
        }
        catch { Notify(L10n.T("清空失败，请检查本机记录是否可写。", "Failed to clear history. Check local file permissions.", "Не удалось очистить журнал. Проверьте права записи.")); }
    }
}
