using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using RouteProtect.Core;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private sealed record AppRow(string Id, string Name, bool Selected, bool Editable, bool Launchable,
        string Status, Brush Ink, Brush Fill, string Detail, string Location, string Paths,
        string LaunchHint, bool ShowBadge)
    {
        public Visibility PathVisibility => Location.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private IReadOnlyList<ThirdPartyApp> _apps = [];
    private IReadOnlyList<ThirdPartyObservation> _observations = [];
    private string[] _nodePackages = [];
    private AppRow[] _appRows = [];
    private sealed record MissingPreference(string Id, string Label);
    private MissingPreference[] _missingPreferences = [];
    private long _nextAppScan;
    private bool _appScanRunning, _appScanFailed;
    private int _observedPort = -1;
    private int _lastLivePort;
    private readonly HashSet<string> _portChanged = [];

    private async void RefreshThirdPartyState(bool force = false)
    {
        DrawThirdParty();
        if (_controller is null || _exiting || _appScanRunning ||
            (!force && _observedPort == _state.TunnelPort && Environment.TickCount64 < _nextAppScan)) return;
        _appScanRunning = true;
        RefreshThirdParty.IsEnabled = false;
        int port = _state.TunnelPort;
        try
        {
            var sample = await Task.Run(() =>
            {
                var apps = ThirdPartyCatalog.Discover();
                return (apps, observations: ThirdPartyMonitor.Capture(apps, port), ThirdPartyCatalog.DetectNodePackages());
            });
            (_apps, _observations, _nodePackages) = sample;
            foreach (var obs in _observations)
                if (obs.ProcessChecked && (!obs.Running || obs.TunnelConnections > 0))
                    _portChanged.Remove(obs.Id);
            _appScanFailed = false;
        }
        catch
        {
            _appScanFailed = true;
            _apps = [];
            _observations = [];
            _nodePackages = [];
        }
        finally
        {
            _appScanRunning = false;
            _observedPort = port;
            _nextAppScan = Environment.TickCount64 + 15000;
            if (!_exiting)
            {
                RefreshThirdParty.IsEnabled = true;
                DrawThirdParty();
            }
        }
    }

    private void DrawThirdParty()
    {
        if (_exiting || ThirdPartyList is null) return;
        var selected = ThirdPartyProtection.Selected(BaseSettings, _state);
        if (_state.TunnelPort > 0)
        {
            if (_lastLivePort > 0 && _state.TunnelPort != _lastLivePort)
                foreach (var obs in _observations.Where(o => o.Running && selected.Contains(o.Id)))
                    _portChanged.Add(obs.Id);
            _lastLivePort = _state.TunnelPort;
        }
        // A missing preference inherits the service selection. Wait for that snapshot before editing.
        bool selectionKnown = _state.ThirdPartySelection is not null || BaseSettings.ThirdPartyApps == "" || selected.Length > 0;
        var rows = _apps.Select(app => AppStatus(app, selected.Contains(app.Id), selectionKnown)).ToArray();
        var notes = new List<string>();
        if (rows.Any(row => row.Selected && _portChanged.Contains(row.Id)))
            notes.Add(T("专用端口已变化，请完全退出仍使用旧端口的应用，再通过代理启动。也可在下方设置固定端口。",
                "The proxy port changed. Fully exit apps still using the old port and start them here, or configure a fixed port below.",
                "Порт изменился. Закройте приложения со старым портом и запустите их здесь или задайте постоянный порт ниже."));
        MissingPreference[] missing = _appScanFailed || _observedPort < 0 ? [] :
            selected.Where(id => ThirdPartyCatalog.IsKnown(id) && rows.All(row => row.Id != id))
                .Select(id => new MissingPreference(id, T("清除保护设置 · ", "Forget protection for ", "Сбросить защиту для ") +
                    ThirdPartyCatalog.DisplayName(id))).ToArray();
        if (!_missingPreferences.SequenceEqual(missing))
            MissingAppPreferences.ItemsSource = _missingPreferences = missing;
        MissingAppPreferences.IsEnabled = _controller is not null && !_busy && !_blocking && !_confirming && !_appScanRunning;
        if (missing.Length > 0)
            notes.Add(T("本次未检测到的应用仍保留原有保护设置。", "Protection settings for undetected apps are preserved.",
                "Настройки защиты для ненайденных приложений сохранены."));
        if (_state.RulesOk && _state.ThirdPartySelection is null)
            notes.Add(T("当前后台服务不支持此功能，请更新安装版。", "Update the installed guard service to use this feature.",
                "Для этой функции обновите установленную службу защиты."));
        if (_observations.Any(o => o.PossibleAnthropic))
            notes.Add(T("外部连接与本机缓存的 Claude 或 Anthropic 地址重合。共享 IP 可能误报，仅凭地址无法确认访问了哪个网站。",
                "A remote IP matches a cached Claude or Anthropic address. Shared IPs can match unrelated sites.",
                "IP совпал с адресом Claude или Anthropic из кэша. Общий IP может принадлежать и другому сайту."));
        if (rows.Any(r => r.Selected && _observations.Any(o => o.Id == r.Id && o.ExternalConnections > 0)))
            notes.Add(T("选中应用仍有非回环 TCP 连接。请完全退出并通过代理重启，再刷新检查。",
                "A selected app still has non-loopback TCP connections. Exit fully, restart with the proxy and rescan.",
                "У выбранного приложения есть внешние TCP-соединения. Закройте его, запустите через прокси и повторите проверку."));
        ThirdPartyNotice.Text = string.Join("\n", notes);
        ThirdPartyNotice.Visibility = notes.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        NodeHarnessNotice.Text = string.Join(", ", _nodePackages) + T(
            " 使用 npm 安装。无法单独限制共享的 Node.js，这些工具未受保护。",
            " installed via npm. These tools are not covered because they share Node.js.",
            " установлены через npm. Из-за общего Node.js защита этих программ недоступна.");
        bool changed = !_appRows.SequenceEqual(rows);
        if (changed) _appRows = rows;
        ShowAppCategory(changed);
        if (!changed) return;
        ThirdPartyBadges.Children.Clear();
        foreach (var row in rows.Where(r => r.ShowBadge))
        {
            ThirdPartyBadges.Children.Add(new Border
            {
                Background = row.Fill, Padding = new Thickness(9, 4, 9, 4), CornerRadius = new CornerRadius(6),
                Margin = new Thickness(0, 3, 8, 3), ToolTip = row.Detail,
                Child = new TextBlock { Text = row.Name + "  ·  " + row.Status, Foreground = row.Ink,
                    FontSize = 12, FontWeight = FontWeights.SemiBold }
            });
        }
        ThirdPartyOverview.Visibility = ThirdPartyBadges.Children.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void AppCategoryChanged(object sender, RoutedEventArgs e)
    {
        if (ThirdPartyList is null) return;
        ShowAppCategory();
    }

    private void ShowAppCategory(bool refreshRows = true)
    {
        bool cli = HarnessFilter.IsChecked == true;
        if (refreshRows)
            ThirdPartyList.ItemsSource = _appRows.Where(row => ThirdPartyCatalog.IsHarness(row.Id) == cli).ToArray();
        if (!ThirdPartyList.HasItems)
            ThirdPartyHint.Text = EmptyAppCategory(cli);
        else if (refreshRows)
            ThirdPartyHint.SetResourceReference(TextBlock.TextProperty, cli ? "S_HarnessHint" : "S_ThirdPartyHint");
        NodeHarnessNotice.Visibility = cli && _nodePackages.Length != 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private string EmptyAppCategory(bool cli)
    {
        if (_appScanFailed)
            return T("识别失败，请刷新后再试。", "Detection failed. Please rescan.", "Ошибка поиска. Повторите сканирование.");
        if (_controller is not null && _observedPort < 0)
            return T("正在识别已安装的工具…", "Detecting installed tools…", "Поиск установленных программ…");
        return cli
            ? T("未检测到可单独保护的命令行工具或 Agent Harness。",
                "No CLI tools or agent harnesses with a dedicated runtime were detected.",
                "Консольные агенты с отдельной средой выполнения не найдены.")
            : T("未检测到支持的桌面应用。", "No supported desktop apps detected.",
                "Поддерживаемые настольные приложения не найдены.");
    }

    private AppRow AppStatus(ThirdPartyApp app, bool selected, bool selectionKnown)
    {
        string id = app.Id;
        var obs = _observations.FirstOrDefault(o => o.Id == id);
        var state = ThirdPartyProtection.Evaluate(id, app, selected, _state);
        bool external = obs?.ExternalConnections > 0;
        var (label, ink, fill) = state switch
        {
            ThirdPartyState.Ready => (T("规则生效", "Rules active", "Правила активны"), OkInk, OkFill),
            ThirdPartyState.Blocked => (T("已阻断", "Blocked", "Заблокировано"), WarnInk, WarnFill),
            ThirdPartyState.Unavailable => (T("服务未确认", "Not confirmed", "Нет подтверждения"), WarnInk, WarnFill),
            ThirdPartyState.Pending => (T("等待确认", "Pending", "Ожидание"), InfoInk, InfoFill),
            ThirdPartyState.Incomplete => (T("未完全覆盖", "Incomplete", "Неполная защита"), ErrorInk, ErrorFill),
            ThirdPartyState.Unsupported => (T("无专属运行时", "No dedicated runtime", "Нет отдельной среды"), WarnInk, WarnFill),
            _ => (T("未启用", "Off", "Выключено"), MutedInk, MutedFill)
        };
        if (obs?.PossibleAnthropic == true)
            (label, ink, fill) = (T("疑似独立访问 Claude", "Possible Claude traffic", "Возможен запрос к Claude"), WarnInk, WarnFill);
        else if (selected && external)
            (label, ink, fill) = (T("检查外部连接", "Check connections", "Проверьте подключения"), WarnInk, WarnFill);
        if (selected && _portChanged.Contains(id))
            (label, ink, fill) = (T("端口已变化", "Port changed", "Порт изменён"), WarnInk, WarnFill);
        if (selected && obs?.ProcessChecked != true)
            (label, ink, fill) = (T("覆盖未确认", "Coverage uncertain", "Охват не подтверждён"), WarnInk, WarnFill);

        var detail = new List<string>();
        if (app.SharedRuntime)
            detail.Add(T("未确认 Hermes 专属 Python。为避免影响其他程序，已跳过共享解释器。",
                "No private Hermes Python was verified. Shared interpreters are left unrestricted.",
                "Отдельный Python для Hermes не подтверждён. Общий интерпретатор не ограничен."));
        else
        {
            detail.Add(T($"识别到 {app.Paths.Length} 条路径", $"Paths found: {app.Paths.Length}", $"Путей найдено: {app.Paths.Length}"));
            if (obs?.UnmatchedImage == true) detail.Add(T("其他路径的同名进程未受保护",
                "A process with the same name runs outside these paths", "Одноимённый процесс запущен из другой папки"));
            if (app.Truncated) detail.Add(T("路径过多，部分未覆盖", "Path limit reached", "Достигнут предел путей"));
            if (obs?.Running == true)
            {
                detail.Add(T("运行中", "Running", "Запущено"));
                if (obs.ClaudeChild) detail.Add(T("检测到 Claude 子进程", "Claude child detected", "Запущен дочерний процесс Claude"));
                if (!obs.NetworkChecked) detail.Add(T("连接检查不完整", "Partial connection check", "Неполная проверка сети"));
                else if (_observedPort == _state.TunnelPort)
                    detail.Add(T($"专用连接 {obs.TunnelConnections} · 外部 TCP {obs.ExternalConnections}",
                        $"Tunnel {obs.TunnelConnections} · External TCP {obs.ExternalConnections}",
                        $"Канал {obs.TunnelConnections} · Внешние TCP {obs.ExternalConnections}"));
                if (external && !obs.DnsChecked) detail.Add(T("域名未核实", "Host unverified", "Домен не подтверждён"));
            }
            else detail.Add(obs?.ProcessChecked == true ? T("未运行", "Not running", "Не запущено")
                : T("进程未确认", "Process unconfirmed", "Процесс не проверен"));
        }
        bool available = _controller is not null && !_busy && !_blocking && !_confirming;
        bool launchable = available && state == ThirdPartyState.Ready && app.MainPath.Length > 0 &&
            obs is { Running: false, ProcessChecked: true };
        return new(id, ThirdPartyCatalog.DisplayName(id), selected,
            available && selectionKnown && (selected || app is { SharedRuntime: false, Paths.Length: > 0 }), launchable,
            label, ink, fill, string.Join(" · ", detail), app.MainPath, string.Join("\n", app.Paths),
            T("开启保护后，请先退出应用及其后台进程，再通过专用代理启动。",
                "Enable protection and fully exit the app before starting it with the proxy.",
                "Включите защиту и полностью закройте приложение перед запуском через прокси."),
            selected || state != ThirdPartyState.Off || obs?.Running == true || obs?.UnmatchedImage == true);
    }

    private void ThirdPartyToggled(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { Tag: string id } box || _controller is null || _exiting) return;
        bool enable = box.IsChecked == true;
        if (enable)
        {
            var prompt = T("这会限制该应用的全部已识别程序，包括其他模型、更新和本地连接。请先保存工作并完全退出应用。要启用保护吗？",
                "This restricts every detected executable for this app, including other models, updates and local connections. Save your work and exit the app first. Enable protection?",
                "Ограничение затронет все найденные программы приложения, включая другие модели, обновления и локальные подключения. Сохраните работу и закройте приложение. Включить защиту?");
            if (MessageBox.Show(this, prompt, ThirdPartyCatalog.DisplayName(id), MessageBoxButton.YesNo,
                    MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
            {
                box.SetCurrentValue(CheckBox.IsCheckedProperty, false);
                return;
            }
        }
        // The confirmation dialog can span a rescan. Merge only this change into the full selection.
        if (!_appRows.Any(row => row.Id == id && row.Editable)) return;
        SaveAppSelection(id, enable);
    }

    private void ForgetMissingApp(object sender, RoutedEventArgs e)
    {
        if (_exiting || _appScanRunning || _appScanFailed || sender is not Button { Tag: string id } ||
            !_missingPreferences.Any(p => p.Id == id)) return;
        string name = ThirdPartyCatalog.DisplayName(id);
        if (MessageBox.Show(this, T($"清除 {name} 的保护设置？下次识别到该应用时，需要手动重新启用保护。",
                $"Forget protection for {name}? You will need to enable it again when the app is detected.",
                $"Сбросить защиту для {name}? При следующем обнаружении приложения защиту нужно будет включить заново."),
                name, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        if (MissingAppPreferences.IsEnabled && !_appScanRunning && _missingPreferences.Any(p => p.Id == id))
            SaveAppSelection(id, false);
    }

    private void SaveAppSelection(string id, bool enable)
    {
        var selected = ThirdPartyProtection.Selected(BaseSettings, _state).ToHashSet();
        if (enable) selected.Add(id);
        else selected.Remove(id);
        EnqueueSettingsSave(BaseSettings with { ThirdPartyApps = string.Join(",", ThirdPartyCatalog.Ids.Where(selected.Contains)) });
        DrawThirdParty();
    }

    private void RefreshThirdPartyClicked(object sender, RoutedEventArgs e) => RefreshThirdPartyState(true);

    private void LaunchThirdPartyClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || sender is not Button { Tag: string id } || _busy || _exiting) return;
        string? workspace = null;
        if (ThirdPartyCatalog.IsHarness(id))
        {
            var picker = new Microsoft.Win32.OpenFolderDialog
            {
                Title = T("选择项目文件夹", "Choose a project folder", "Выберите папку проекта"),
                Multiselect = false
            };
            if (picker.ShowDialog(this) != true || _exiting) return;
            workspace = picker.FolderName;
        }
        Run(async () =>
        {
            var result = await _controller.LaunchThirdPartyAsync(id, workspace);
            _nextAppScan = 0;
            return result;
        });
    }

    private void JumpToThirdPartyClicked(object sender, RoutedEventArgs e)
    {
        SettingsNav.IsChecked = true;
        bool cli = _appRows.Any(r => r.ShowBadge && ThirdPartyCatalog.IsHarness(r.Id));
        bool desktop = _appRows.Any(r => r.ShowBadge && !ThirdPartyCatalog.IsHarness(r.Id));
        if (cli != desktop) (cli ? HarnessFilter : DesktopAppFilter).IsChecked = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (_exiting || !SettingsPage.IsVisible) return;
            ThirdPartyCard.UpdateLayout();
            double top = ThirdPartyCard.TranslatePoint(new Point(0, 0), Viewport).Y;
            Viewport.ScrollToVerticalOffset(Math.Max(0, Viewport.VerticalOffset + top - 12));
            PulseHighlight(ThirdPartyCard);
        });
    }
}
