using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using RouteProtect.Core;
using Forms = System.Windows.Forms;
using TrayIcon = System.Drawing.Icon;

namespace RouteProtect.Desktop;

public partial class MainWindow : Window
{
    private readonly DesktopController? _controller;
    private readonly RadioButton[] _tabs;
    private readonly FrameworkElement[] _pages;
    private readonly DispatcherTimer _notice = new() { Interval = TimeSpan.FromSeconds(6) };
    private readonly Settings _offlineSettings = new();
    private Dashboard _state = new(GuardState.Unknown, "尚未连接保护服务。请先安装服务，并选择代理运行配置。",
        "", "", "", "", null, false, false, false, false);
    private Settings Saved => _controller?.Settings ?? _offlineSettings;
    private bool _exiting;
    private bool _loading;
    private bool _notifiedHide;
    private bool _confirming;
    private bool _busy;
    private bool _blocking;
    private Forms.NotifyIcon? _tray;
    private Forms.ToolStripMenuItem? _trayLaunch;
    private Forms.ToolStripMenuItem? _trayBlock;
    private string? _previousClient;
    private string _lastGroup = "";
    private readonly Dictionary<string, (string Config, string Address)> _edited = new();
    private sealed record Item(string Label, string Detail, string Fill, string Mark, string Shape);

    public MainWindow(DesktopController? controller)
    {
        _controller = controller;
        InitializeComponent();
        _tabs = [HomeNav, ProxyNav, CheckNav, LogNav, SettingsNav];
        _pages = [HomePage, ProxyPage, CheckPage, LogPage, SettingsPage];
        var version = typeof(MainWindow).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        Version.Text = "v" + version?.Split('+')[0];
        _notice.Tick += Dismiss;
        _diagnosticTimer.Tick += (_, _) =>
        {
            if (_exiting || !IsVisible) return;
            if (CheckNav.IsChecked == true) RefreshFindings();
            if (LogNav.IsChecked == true) RefreshHistory();
        };
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        ReadSettings();
        HomeNav.IsChecked = true;
        if (controller is not null)
        {
            CreateTray();
            controller.Changed += DashboardChanged;
            _state = controller.Current;
        }
        Update(_state);
    }

    private void CreateTray()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("打开 CC-RouteProtect", null, (_, _) => Restore());
        _trayLaunch = new Forms.ToolStripMenuItem("启动 Claude", null, (_, _) => RequestLaunch());
        menu.Items.Add(_trayLaunch);
        menu.Items.Add("本机快检", null, (_, _) => { Restore(); StartChecks("local"); });
        menu.Items.Add(new Forms.ToolStripSeparator());
        _trayBlock = new Forms.ToolStripMenuItem("阻断 Claude 联网", null, (_, _) => ToggleBlock());
        menu.Items.Add(_trayBlock);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("退出程序", null, (_, _) =>
        {
            if (MessageBox.Show("退出后将停止节点跟随并关闭专用通道。已安装的持久阻断规则会保留。是否退出？",
                "退出 CC-RouteProtect", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes)
            {
                _exiting = true;
                Application.Current.Shutdown();
            }
        });
        _tray = new Forms.NotifyIcon
        {
            Icon = TrayIcon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? (TrayIcon)System.Drawing.SystemIcons.Application.Clone(),
            ContextMenuStrip = menu,
            Visible = true
        };
        _tray.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) Restore(); };
        _tray.BalloonTipClicked += (_, _) => Restore();
    }

    public void Restore()
    {
        if (_exiting) return;
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (_exiting || _tray is null) return;
        e.Cancel = true;
        Hide();
        if (!_notifiedHide && Saved.Notifications)
        {
            _tray.ShowBalloonTip(3000, "CC-RouteProtect 正在后台运行", "从系统托盘重新打开窗口，或右键选择退出程序。", Forms.ToolTipIcon.Info);
            _notifiedHide = true;
        }
    }

    public void Cleanup()
    {
        _exiting = true;
        _notice.Stop();
        _diagnosticTimer.Stop();
        if (_controller is not null) _controller.Changed -= DashboardChanged;
        if (_tray is not null)
        {
            _tray.Visible = false;
            _tray.ContextMenuStrip?.Dispose();
            _tray.Icon?.Dispose();
            _tray.Dispose();
            _tray = null;
        }
    }

    private void Navigate(object sender, RoutedEventArgs e)
    {
        var index = Array.IndexOf(_tabs, (RadioButton)sender);
        if (index < 0) return;
        for (var i = 0; i < _pages.Length; i++)
            _pages[i].Visibility = i == index ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = _tabs[index].Content?.ToString();
        Report.Visibility = index == 2 ? Visibility.Visible : Visibility.Collapsed;
        SelfTest.Visibility = index == 2 ? Visibility.Collapsed : Visibility.Visible;
        if (index == 2)
        {
            if (AllFilter.IsChecked is not true && PendingFilter.IsChecked is not true &&
                AttentionFilter.IsChecked is not true && StaleFilter.IsChecked is not true)
                AllFilter.IsChecked = true;
            RefreshFindings();
        }
        if (index == 3) RefreshHistory();
        _diagnosticTimer.IsEnabled = _controller is not null && index is 2 or 3;
        Viewport.ScrollToHome();
        Dismiss(null, EventArgs.Empty);
    }

    private void ReadSettings()
    {
        _loading = true;
        try
        {
            var settings = Saved;
            Clash.IsChecked = settings.Client == "Mihomo";
            V2.IsChecked = !Clash.IsChecked;
            Tun.IsChecked = settings.Tun;
            SystemProxy.IsChecked = !settings.Tun;
            ControllerAddress.Text = settings.Controller;
            Config.Text = settings.ConfigPath;
            GroupName.Text = _lastGroup = settings.Group;
            QueryIp.IsChecked = settings.QueryIp;
            KeepOne.IsChecked = settings.RetentionDays == 1;
            KeepMonth.IsChecked = settings.RetentionDays == 30;
            KeepWeek.IsChecked = settings.RetentionDays is not (1 or 30);
            AutoStart.IsChecked = settings.AutoStart;
            Notifications.IsChecked = settings.Notifications;
            _previousClient = Client;
            ShowConfigHint();
        }
        finally { _loading = false; }
    }

    private string Client => Clash.IsChecked == true ? "Mihomo" : "v2rayN";

    private void ClientChanged(object sender, RoutedEventArgs e)
    {
        if (_loading || _previousClient is null || sender is not RadioButton selected) return;
        string next = selected == Clash ? "Mihomo" : "v2rayN";
        if (_previousClient == next) return;
        _edited[_previousClient] = (Config.Text, ControllerAddress.Text);
        if (_previousClient == "Mihomo") _lastGroup = GroupName.Text;
        _previousClient = next;
        var values = _edited.GetValueOrDefault(next);
        Config.Text = values.Config ?? "";
        ControllerAddress.Text = values.Address ?? "";
        GroupName.Text = next == "Mihomo" ? _lastGroup : "";
        ShowConfigHint();
    }

    private void ShowConfigHint()
    {
        GroupPanel.Visibility = Clash.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ConfigHint.Text = Clash.IsChecked == true
            ? "选择 Mihomo 实际加载的 YAML 文件。不要选择订阅链接或订阅列表。"
            : @"选择当前 sing-box 使用的 binConfigs\config.json。出站标签为 proxy 时，当前节点显示协议和服务器地址。";
    }

    private static string Display(string? value, string fallback = "待检测")
        => string.IsNullOrWhiteSpace(value) ? fallback : value;

    private static GuardState Verified(Dashboard d)
    {
        if (!d.RulesOk) return GuardState.Unknown;
        if ((d.State is GuardState.Audit or GuardState.Protected) && !d.TunnelOk) return GuardState.Unknown;
        if (d.State == GuardState.Protected && !d.ProcessOk) return GuardState.Unknown;
        return d.State;
    }

    private void DashboardChanged(Dashboard dashboard)
    {
        // A modal dialog can delay dispatch. Never display an obsolete approval from the queue.
        if (!_exiting) Dispatcher.InvokeAsync(() => { if (!_exiting) Update(_controller?.Current ?? dashboard); });
    }

    private void Update(Dashboard next)
    {
        var previous = _state;
        var before = Verified(previous);
        var current = Verified(next);
        _state = next;
        var connected = current == GuardState.Protected;
        // Use the same verified state for the illustration, controls and tray.
        ShowBanner(current);
        Reason.Text = Display(next.Reason, "正在检查保护服务和专用通道。");
        RouteAction.Content = current switch
        {
            GuardState.Blocked when next.ProcessOk => "检查代理设置",
            GuardState.Unknown when !next.RulesOk => "设置保护服务",
            _ => "查看检测详情"
        };
        var heading = Headline.Text;
        ClientName.Text = Saved.Client == "Mihomo" ? "Clash / Mihomo" : "v2rayN";
        Mode.Text = (Saved.Tun ? "TUN" : "系统代理") + (string.IsNullOrEmpty(next.Mode) ? "" : " · " + next.Mode);
        Node.Text = Display(next.Node, "未检测到");
        ClaudeStatus.Text = next.ClaudeRunning ? "正在运行" : (next.CheckedAt is null ? "待检测" : "未运行");
        LastCheck.Text = next.CheckedAt?.ToLocalTime().ToString("MM-dd  HH:mm:ss") ?? "尚未检测";
        Connection.Text = Display(next.Connection, "未观测");
        ExitAlert.Visibility = string.IsNullOrWhiteSpace(next.Alert) ? Visibility.Collapsed : Visibility.Visible;
        ExitNotice.Text = next.Alert;
        RenderIp();
        var summary = new[]
        {
            Result(next.RulesOk ? "规则已确认" : "规则待确认", next.RulesOk, "已确认持久阻断规则。", "无法确认规则有效，请检查本机服务。"),
            Result(next.TunnelOk ? "专用通道已就绪" : "专用通道未就绪", next.TunnelOk, "已建立当前节点的专用代理通道。", "专用通道尚未通过验证或已关闭。"),
            Result(next.ProcessOk ? "版本验收已通过" : "版本验收待确认", next.ProcessOk, "当前 Claude 版本的验收记录有效。", "未确认当前 Claude 版本的抓包验收记录。")
        };
        if (CheckSummary.ItemsSource is not Item[] last || !last.SequenceEqual(summary))
            CheckSummary.ItemsSource = CheckDetails.ItemsSource = summary;
        DiagnosticStatus.Text = heading + "  ·  " + Reason.Text;
        if (LogNav.IsChecked == true && (before != current || previous.Reason != next.Reason))
            RefreshHistory();
        UpdateActions();
        if (_tray is not null)
        {
            _tray.Text = "CC-RouteProtect · " + (current == GuardState.Audit ? "仅供隔离测试 · 保护未验证" : heading);
            if (Saved.Notifications && !string.IsNullOrWhiteSpace(next.Alert) &&
                (next.Alert != previous.Alert || next.Ip != previous.Ip || next.Country != previous.Country))
                _tray.ShowBalloonTip(5000, "代理出口变化", next.Alert, Forms.ToolTipIcon.Warning);
            if (before != current && Saved.Notifications && current != GuardState.Switching && next.Reason != "正在应用设置。")
            {
                string body = current switch
                {
                    GuardState.Protected => "代理连接正常，专用通道已通过检测。",
                    GuardState.Audit => "仅供隔离测试。尚未核实当前版本的进程和网络覆盖，切勿用于真实会话。",
                    GuardState.Manual => "请手动选择「恢复联网」并通过检测后再连接。",
                    GuardState.Blocked => Display(next.Reason, "请打开程序检查代理和保护服务。"),
                    _ => Display(next.Reason, "请打开程序检查保护服务。当前无法确认阻断有效。")
                };
                _tray.ShowBalloonTip(4000, heading, body, connected ? Forms.ToolTipIcon.Info : Forms.ToolTipIcon.Warning);
            }
        }
    }

    private static Item Result(string title, bool ok, string pass, string pending)
        => ok ? new(title, pass, "#D8F5ED", "#027363", "M1,5 L4,8 L10,1")
            : new(title, pending, "#E8EEF2", "#587080", "M1,5 H9");

    private void UpdateActions()
    {
        var state = Verified(_state);
        var testing = state == GuardState.Audit;
        Launch.IsEnabled = !_busy && !_blocking && !_confirming && (state is GuardState.Protected or GuardState.Audit) && !_state.ClaudeRunning;
        Launch.Content = testing ? "隔离测试启动" : "启动 Claude";
        Launch.Background = Launch.BorderBrush = testing ? new SolidColorBrush(Color.FromRgb(169, 77, 5)) : (Brush)FindResource("Accent");
        Launch.ToolTip = _state.ClaudeRunning ? "Claude 正在运行。" : testing ? "保护未验证，仅供隔离环境测试。" :
            state == GuardState.Protected ? "使用专用代理启动 Claude" : "网络保护通过验证后才能启动。";
        Block.Content = state == GuardState.Manual ? "恢复联网" : "阻断 Claude 联网";
        Block.IsEnabled = !_blocking && (_state.RulesOk || state != GuardState.Unknown);
        Block.ToolTip = Block.IsEnabled ? null : "请先确认系统保护服务和阻断规则。";
        ToolTipService.SetShowOnDisabled(Block, true);
        if (_trayLaunch is not null)
        {
            _trayLaunch.Text = Launch.Content.ToString();
            _trayLaunch.Enabled = Launch.IsEnabled;
        }
        if (_trayBlock is not null)
        {
            _trayBlock.Text = (string)Block.Content;
            _trayBlock.Enabled = Block.IsEnabled;
        }
        SaveClient.IsEnabled = SavePreferences.IsEnabled = Install.IsEnabled = SelfTest.IsEnabled = !_busy;
        RefreshProtection.IsEnabled = Compatibility.IsEnabled = TestActions.IsEnabled = ResultList.IsEnabled = Report.IsEnabled = !_busy && !_blocking;
        RouteAction.IsEnabled = !(_busy && !Block.IsEnabled);
    }

    private void RenderIp()
    {
        bool query = Saved.QueryIp;
        bool usable = query && (Verified(_state) is GuardState.Protected or GuardState.Audit);
        Country.Text = !query ? "查询未开启" : usable ? Display(_state.Country, "未知") : "暂无结果";
        Ip.Text = !query ? "查询未开启" :
            usable && IPAddress.TryParse(_state.Ip, out var address) ? address.ToString() : "暂无结果";
    }

    private void RouteClicked(object sender, RoutedEventArgs e)
    {
        if (!_state.RulesOk) SettingsNav.IsChecked = true;
        else if (Verified(_state) == GuardState.Blocked && _state.ProcessOk) ProxyNav.IsChecked = true;
        else OpenChecks(sender, e);
    }

    private void ProxyClicked(object sender, RoutedEventArgs e) => ProxyNav.IsChecked = true;
    private void SettingsClicked(object sender, RoutedEventArgs e) => SettingsNav.IsChecked = true;
    private void OpenChecks(object sender, RoutedEventArgs e)
    {
        ProtectionDetails.IsExpanded = true;
        CheckNav.IsChecked = true;
    }
    private void CheckClicked(object sender, RoutedEventArgs e) => StartChecks("local");
    private void RefreshProtectionClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is not null) Run(_controller.CheckAsync);
    }
    private void LaunchClicked(object sender, RoutedEventArgs e) => RequestLaunch();

    private void RequestLaunch()
    {
        if (_controller is null || !Launch.IsEnabled || _confirming) return;
        var initial = Verified(_state);
        if (initial == GuardState.Audit)
        {
            Restore();
            _confirming = true;
            UpdateActions();
            try
            {
                var decision = MessageBox.Show(this,
                    "本机尚未通过抓包验证，无法保证 Claude 的所有连接都经过专用代理。\n\n仅限隔离测试环境。请使用测试账号，不要使用真实会话或敏感数据。\n\n确认已准备好隔离环境并启动 Claude 测试？",
                    "仅供隔离测试 · 保护未验证", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                if (decision != MessageBoxResult.Yes) return;
            }
            finally { _confirming = false; UpdateActions(); }
        }
        var latest = _controller.Current;
        if (_exiting || !Launch.IsEnabled || initial != Verified(latest) || latest.ClaudeRunning)
        {
            Notify("保护状态已变化，请重新检测后启动。");
            return;
        }
        Run(_controller.LaunchAsync);
    }
    private void BlockClicked(object sender, RoutedEventArgs e) => ToggleBlock();

    private void ToggleBlock()
    {
        if (!Block.IsEnabled || _controller is null) return;
        if (Verified(_state) == GuardState.Manual) Run(_controller.ResumeAsync);
        else Run(_controller.BlockAsync, interrupt: true);
    }

    private async void Run(Func<Task<string>> operation, bool interrupt = false)
    {
        if (_controller is null || _exiting || (interrupt ? _blocking : _busy)) return;
        if (interrupt) _blocking = true;
        else _busy = true;
        UpdateActions();
        try
        {
            var result = await operation();
            if (!_exiting)
            {
                Update(_controller.Current);
                Notify(result);
            }
        }
        catch (Exception)
        {
            if (!_exiting) Notify("操作未完成。请检查代理和服务状态，再运行自检。");
        }
        finally
        {
            if (interrupt) _blocking = false;
            else _busy = false;
            if (!_exiting) UpdateActions();
        }
    }

    private void InstallClicked(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this,
            "安装需要管理员权限，将给本机所有用户的 Claude 软件包和专用代理添加持久联网限制。即使退出程序，这些规则仍会保留。\n\n安装后请从已安装目录启动并按说明完成抓包验证。未验证前，Claude 可能无法联网。\n\n确认安装保护服务？",
            "安装保护服务", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes)
            Run(_controller!.InstallAsync);
    }

    private void GuideClicked(object sender, RoutedEventArgs e)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Verification.md");
        if (!File.Exists(path))
        {
            Notify("未找到 Verification.md，请从完整发布包中查看验证指南。");
            return;
        }
        try
        {
            using var reader = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "notepad.exe"))
                { UseShellExecute = false, ArgumentList = { path } });
        }
        catch (Exception) { Notify("无法打开记事本。请在程序目录查看 Verification.md。"); }
    }

    private void Browse(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "选择本机运行配置",
            CheckFileExists = true,
            Filter = Client == "v2rayN" ? "sing-box 配置|*.json" : "Mihomo 配置|*.yaml;*.yml"
        };
        if (dialog.ShowDialog(this) == true) Config.Text = dialog.FileName;
    }

    private async void Detect(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        var client = Client;
        string oldValue = Config.Text;
        try
        {
            string path = await Task.Run(() => _controller.DetectConfig(client));
            if (client != Client || oldValue != Config.Text || _exiting) return;
            if (!string.IsNullOrWhiteSpace(path))
            {
                Config.Text = path;
                Notify("已找到配置。请核对文件路径后保存。");
            }
            else Notify("未找到当前配置。请先启动客户端，或手动选择文件。");
        }
        catch (Exception) { Notify("查找失败，请手动选择运行配置文件。"); }
    }

    private void SaveProxy(object sender, RoutedEventArgs e)
    {
        var path = Config.Text.Trim().Trim('"');
        if (path.Length > 0 && (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") ||
            path.StartsWith("//") || path.Contains("://", StringComparison.Ordinal) ||
            (Client == "v2rayN" ? Path.GetExtension(path).ToLowerInvariant() != ".json" :
                Path.GetExtension(path).ToLowerInvariant() is not (".yaml" or ".yml"))))
        {
            Notify("请选择本机运行配置文件。不要输入订阅链接、远程路径或节点凭据。");
            return;
        }
        var settings = Saved with
        {
            Client = Client,
            ConfigPath = path,
            Controller = ControllerAddress.Text.Trim(),
            Group = Client == "Mihomo" ? GroupName.Text.Trim() : "",
            Tun = Tun.IsChecked == true
        };
        Run(() => _controller!.SaveAsync(settings));
    }

    private void SaveSettings(object sender, RoutedEventArgs e)
    {
        var settings = Saved with
        {
            AutoStart = AutoStart.IsChecked == true,
            Notifications = Notifications.IsChecked == true,
            RetentionDays = KeepOne.IsChecked == true ? 1 : KeepMonth.IsChecked == true ? 30 : 7,
            QueryIp = QueryIp.IsChecked == true
        };
        if (settings.RetentionDays < Saved.RetentionDays && MessageBox.Show(this,
            $"保存后将清理超过 {settings.RetentionDays} 天的本机记录，清理后无法恢复。继续保存吗？",
            "缩短保留时间", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        Run(() => _controller!.SaveAsync(settings));
    }

    private void RefreshHistory()
    {
        try
        {
            var logs = _controller?.Logs ?? Array.Empty<LogEntry>();
            if (History.ItemsSource is not LogEntry[] previous || !previous.SequenceEqual(logs))
                History.ItemsSource = logs.ToArray();
            HistoryHint.Text = $"保留 {Saved.RetentionDays} 天，共 {logs.Count} 条。新记录包含完整出口 IP。";
            ClearLogs.IsEnabled = ExportLogs.IsEnabled = logs.Count > 0;
            NoLogs.Text = "暂无保护记录";
            NoLogs.Visibility = logs.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        catch (Exception)
        {
            History.ItemsSource = null;
            ClearLogs.IsEnabled = ExportLogs.IsEnabled = false;
            NoLogs.Text = "读取记录失败";
            NoLogs.Visibility = Visibility.Visible;
        }
    }

    private void Export(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        var save = new SaveFileDialog
        {
            FileName = $"CC-RouteProtect-{DateTime.Now:yyyyMMdd-HHmmss}",
            DefaultExt = ".csv", Filter = "CSV 文件|*.csv", OverwritePrompt = true
        };
        if (save.ShowDialog(this) != true) return;
        try { _controller.Export(save.FileName); Notify("已导出保护记录，文件可能含完整 IP 地址。"); }
        catch (Exception) { Notify("导出失败，请选择可写的位置。"); }
    }

    private void Notify(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        if (!IsVisible && _tray is not null)
        {
            if (Saved.Notifications) _tray.ShowBalloonTip(4000, "CC-RouteProtect", text, Forms.ToolTipIcon.Info);
            return;
        }
        Message.Text = text;
        Toast.Visibility = Visibility.Visible;
        _notice.Stop();
        _notice.Start();
    }

    private void Dismiss(object? sender, EventArgs e)
    {
        _notice.Stop();
        Toast.Visibility = Visibility.Collapsed;
    }

    internal void RenderPreview(string fileName, string? tab)
    {
        if (_controller is not null) throw new InvalidOperationException("Preview requires an offline window.");
        if (int.TryParse(tab, out int index) && index >= 0 && index < _tabs.Length)
            _tabs[index].IsChecked = true;
        var size = new Size(1040, 712);
        Shell.Measure(size);
        Shell.Arrange(new Rect(size));
        Shell.UpdateLayout();
        var render = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32);
        render.Render(Shell);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(render));
        using var output = File.Open(fileName, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        encoder.Save(output);
    }
}
