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
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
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
    private static readonly SolidColorBrush AuditBrush = CreateFrozenBrush(169, 77, 5);
    private static readonly SolidColorBrush OkFill = CreateFrozenBrush(220, 246, 238);
    private static readonly SolidColorBrush OkInk = CreateFrozenBrush(6, 106, 85);
    private static readonly SolidColorBrush ErrorFill = CreateFrozenBrush(254, 234, 231);
    private static readonly SolidColorBrush ErrorInk = CreateFrozenBrush(157, 48, 38);
    private static readonly SolidColorBrush WarnFill = CreateFrozenBrush(255, 241, 215);
    private static readonly SolidColorBrush WarnInk = CreateFrozenBrush(128, 70, 11);
    private static readonly SolidColorBrush InfoFill = CreateFrozenBrush(229, 240, 254);
    private static readonly SolidColorBrush InfoInk = CreateFrozenBrush(33, 86, 132);
    private static readonly SolidColorBrush MutedFill = CreateFrozenBrush(237, 242, 245);
    private static readonly SolidColorBrush MutedInk = CreateFrozenBrush(82, 100, 119);
    private static readonly SolidColorBrush SoftSurface = CreateFrozenBrush(244, 248, 249);
    private static readonly SolidColorBrush WarnBorder = CreateFrozenBrush(240, 208, 154);
    private static readonly SolidColorBrush ErrorBorder = CreateFrozenBrush(242, 184, 178);
    private static readonly SolidColorBrush HighlightBorderBrush = CreateFrozenBrush(212, 96, 74);
    private static readonly SolidColorBrush SuitOptimalBorder = CreateFrozenBrush(188, 229, 216);
    private static readonly SolidColorBrush SuitGoodFill = CreateFrozenBrush(230, 243, 247);
    private static readonly SolidColorBrush SuitGoodBorder = CreateFrozenBrush(195, 224, 234);
    private static readonly SolidColorBrush SuitGoodInk = CreateFrozenBrush(14, 90, 111);
    private static readonly SolidColorBrush SuitCautionBorder = CreateFrozenBrush(238, 210, 165);
    private static readonly SolidColorBrush SuitUnsuitableFill = CreateFrozenBrush(253, 236, 233);
    private static readonly SolidColorBrush SuitUnsuitableBorder = CreateFrozenBrush(243, 195, 188);
    private static readonly SolidColorBrush SuitUnsuitableInk = CreateFrozenBrush(180, 67, 50);
    private static readonly SolidColorBrush SuitUnknownFill = CreateFrozenBrush(238, 243, 245);
    private static readonly SolidColorBrush SuitUnknownBorder = CreateFrozenBrush(218, 227, 231);
    private static readonly SolidColorBrush SuitUnknownInk = CreateFrozenBrush(90, 112, 124);
    private enum BadgeTone { Ok, Error, Warn, Info, Muted }
    private sealed record ConnRowItem(string Subject, string Family, string Endpoint, string TcpState, string Verdict, string Fill, string Ink);
    private sealed record DropRowItem(string Time, string Subject, string Protocol, string Target, string Reason);
    private sealed record ChildRowItem(
        string ProcessName, string PidText, string ParentRole, string Remote,
        string BadgeText, string BadgeFill, string BadgeInk, string CardFill, string CardBorder,
        string TextInk, string RiskReason, string ReasonInk, Visibility ReasonVisibility);
    private sealed record McpRowItem(
        string Source, string ConfigPath, string Name, string CommandSummary,
        bool ProxyEnabled, bool CanToggle, string SourceFill, string SourceInk,
        string CardFill, string CardBorder, Visibility SuggestedVisibility,
        Visibility ProxyBadgeVisibility, string ProxyBadgeText)
    {
        public string AccessibleName => L10n.T($"{Name}（{Source}）定向代理", $"{Name} ({Source}) Dedicated Proxy", $"{Name} ({Source}) Выделенный прокси");
    }
    private sealed record ClaudeCodeRowItem(
        string Path, string Title, string BadgeText, string Detail, Visibility DetailVisibility,
        string CardFill, string CardBorder, string BadgeFill, string BadgeInk,
        Visibility AdviceVisibility, string ExplanationText, string AdviceText,
        string FixCmd1Label, string FixCmd1, Visibility FixCmd1Visibility,
        string FixCmd2Label, string FixCmd2, Visibility FixCmd2Visibility);
    private readonly DesktopController? _controller;
    private readonly RadioButton[] _tabs;
    private readonly FrameworkElement[] _pages;
    private readonly DispatcherTimer _notice = new() { Interval = TimeSpan.FromSeconds(6) };
    private readonly DispatcherTimer _autoUpdateTimer = new() { Interval = TimeSpan.FromSeconds(8) };
    private readonly DispatcherTimer _claudeHighlightTimer = new() { Interval = TimeSpan.FromMilliseconds(1800) };
    private Border? _highlightedCard;
    private readonly Settings _offlineSettings = new();
    private Dashboard _state = new(GuardState.Unknown, "",
        "", "", "", "", null, false, false, false, false) { Connection = "" };
    private Settings Saved => _controller?.Settings ?? _offlineSettings;
    private Settings BaseSettings => _savingSettings ?? Saved;
    private Settings? _savingSettings;
    private bool _hasQueuedSave;
    private bool _queuedRefreshCode;
    private bool _exiting;
    private bool _exitPending;
    private bool _loading;
    private bool _notifiedHide;
    private bool _confirming;
    private bool _busy;
    private bool _blocking;
    private bool _launchingApp;
    private bool _discoveringCode;
    private bool _pendingCodeRefresh;
    private bool _pendingCodeNotify;
    private IReadOnlyList<ClaudeCodeBinary> _claudeCodeBinaries = Array.Empty<ClaudeCodeBinary>();
    private (int Allowed, int Invalid)? _syncedCodeCounts;
    private bool _refreshingAdapters;
    private bool _detectingProxy;
    private bool _cleaningOrphans;
    private bool _cleaningDesktop;
    private bool _refreshingCli;
    private bool _togglingCli;
    private bool _refreshingMcp;
    private bool _togglingMcp;
    private readonly bool _hasLocalInstaller = File.Exists(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Install.ps1")));
    private bool _updating;
    private bool _installingUpdate;
    private bool _serviceInstalled;
    private bool _changingService;
    private bool _refreshingServiceState;
    private bool _autoCheckedOk;
    private bool _tunnelRetryScheduled;
    private string? _notifiedUpdateVersion;
    private GuardState? _lastNotifiedStableState;
    private UpdateCheckResult? _pendingUpdate;
    private IntegrationStatus? _cliIntegration;
    private IReadOnlyList<McpServerEntry> _mcpServers = Array.Empty<McpServerEntry>();
    private DesktopCleanupReport? _lastCleanupInspect;
    private readonly ProtectionNotifications _protectionTips = new();
    private Forms.NotifyIcon? _tray;
    private Forms.ToolStripMenuItem? _trayOpen;
    private Forms.ToolStripMenuItem? _trayLaunch;
    private Forms.ToolStripMenuItem? _trayLaunchCode;
    private Forms.ToolStripMenuItem? _trayLaunchBrowser;
    private Forms.ToolStripMenuItem? _trayCheck;
    private Forms.ToolStripMenuItem? _trayBlock;
    private Forms.ToolStripMenuItem? _trayExit;
    private string? _previousClient;
    private string _lastGroup = "";
    private readonly Dictionary<string, (string Config, string Address)> _edited = new();
    private sealed record Item(string Label, string Detail, string Fill, string Mark, string Shape);

    public MainWindow(DesktopController? controller)
    {
        _controller = controller;
        InitializeComponent();
        _tabs = [HomeNav, ProxyNav, CheckNav, LogNav, SettingsNav, NodeNav];
        _pages = [HomePage, ProxyPage, CheckPage, LogPage, SettingsPage, NodePage];
        var version = typeof(MainWindow).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        Version.Text = SettingsVersion.Text = "v" + version?.Split('+')[0];
        _notice.Tick += Dismiss;
        _autoUpdateTimer.Tick += AutoUpdateTick;
        _claudeHighlightTimer.Tick += (_, _) =>
        {
            _claudeHighlightTimer.Stop();
            ClearHighlightCard();
        };
        _diagnosticTimer.Tick += (_, _) =>
        {
            if (_exiting || !IsVisible || WindowState == WindowState.Minimized) return;
            if (HomeNav.IsChecked == true) RefreshConnections();
            if (CheckNav.IsChecked == true) RefreshFindings();
            if (LogNav.IsChecked == true) RefreshHistory();
        };
        IsVisibleChanged += (_, _) =>
        {
            SyncDiagnosticTimer();
            if (!_exiting && _controller is not null && IsVisible && WindowState != WindowState.Minimized)
            {
                if (HomeNav.IsChecked == true) RefreshConnections();
                else if (CheckNav.IsChecked == true) RefreshFindings();
                else if (LogNav.IsChecked == true) RefreshHistory();
            }
        };
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        ReadSettings();
        if (controller is not null) _state = controller.Current;
        HomeNav.IsChecked = true;
        if (controller is not null)
        {
            CreateTray();
            controller.Changed += DashboardChanged;
        }
        Update(_state);
        RefreshClaudeCodeSummary();
        if (controller is null)
        {
            ApplyOfflineCliIntegration();
            ApplyOfflineMcpServers();
        }
        if (controller is not null)
        {
            RefreshServiceInstalledState();
            if (Saved.AutoCheckUpdates)
                _autoUpdateTimer.Start();
        }
    }

    private void CreateTray()
    {
        var menu = new Forms.ContextMenuStrip();
        _trayOpen = new Forms.ToolStripMenuItem("", null, (_, _) => Restore());
        menu.Items.Add(_trayOpen);
        _trayLaunch = new Forms.ToolStripMenuItem("", null, (_, _) => RequestLaunch());
        menu.Items.Add(_trayLaunch);
        _trayLaunchCode = new Forms.ToolStripMenuItem("", null, (_, _) => RequestLaunchCode());
        menu.Items.Add(_trayLaunchCode);
        _trayLaunchBrowser = new Forms.ToolStripMenuItem("", null, (_, _) => RequestLaunchBrowser());
        menu.Items.Add(_trayLaunchBrowser);
        _trayCheck = new Forms.ToolStripMenuItem("", null, (_, _) => { Restore(); QuickCheck(); });
        menu.Items.Add(_trayCheck);
        menu.Items.Add(new Forms.ToolStripSeparator());
        _trayBlock = new Forms.ToolStripMenuItem("", null, (_, _) => ToggleBlock());
        menu.Items.Add(_trayBlock);
        menu.Items.Add(new Forms.ToolStripSeparator());
        // Let the native menu finish closing before showing the prompt or disposing its owner.
        _trayExit = new Forms.ToolStripMenuItem("", null, (_, _) => Dispatcher.InvokeAsync(RequestExit));
        menu.Items.Add(_trayExit);
        UpdateTrayLabels();
        _tray = new Forms.NotifyIcon
        {
            // Select the tray-sized frame directly to keep the star sharp at small sizes.
            Icon = TrayIcon.ExtractIcon(Environment.ProcessPath!, 0, Forms.SystemInformation.SmallIconSize.Width)
                ?? (TrayIcon)System.Drawing.SystemIcons.Application.Clone(),
            ContextMenuStrip = menu,
            Visible = true
        };
        _tray.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) Restore(); };
        _tray.BalloonTipClicked += (_, _) => Restore();
    }

    private void UpdateTrayLabels()
    {
        if (_trayOpen is not null) _trayOpen.Text = L10n.T("打开 ProxyProtect-Claude", "Open ProxyProtect-Claude", "Открыть ProxyProtect-Claude");
        if (_trayLaunchBrowser is not null) _trayLaunchBrowser.Text = L10n.T("安全登录浏览器", "Safe Login Browser", "Безопасный браузер");
        bool recovery = NeedsDesktopRecovery(_state);
        if (_trayCheck is not null) _trayCheck.Text = recovery
            ? L10n.T("重新核验 Claude", "Verify Claude again", "Проверить Claude ещё раз")
            : L10n.T("本机快检", "Local Quick Check", "Быстрая проверка");
        if (recovery) SelfTest.ToolTip = L10n.T("重新核验 Claude 安装与保护状态", "Verify the Claude installation and protection status", "Проверить установку Claude и состояние защиты");
        else SelfTest.SetResourceReference(ToolTipProperty, "S_QuickCheckTip");
        if (_trayExit is not null)
        {
            _trayExit.Enabled = !_changingService;
            _trayExit.Text = _changingService
                ? L10n.T("服务操作中，稍后可退出", "Service change in progress. Exit when done.", "Выход доступен после изменения службы")
                : L10n.T("退出程序", "Exit", "Выход");
        }
    }

    private async void RequestExit()
    {
        if (_exiting || _confirming || _changingService) return;
        FlushFocusedSettingsField();
        _confirming = true;
        bool restoreWindow = false;
        UpdateActions();
        try
        {
            bool keepBlocked = BaseSettings.BlockOnExit;
            bool disabled = _state.Issue == GuardIssue.ServiceDisabled;
            string prompt = disabled
                ? L10n.T("保护服务已停用，退出后仍不提供保护。是否退出？",
                    "Protection is disabled and will remain off. Exit now?",
                    "Защита отключена и останется выключенной. Выйти?")
                : keepBlocked
                ? L10n.T(
                    "退出后将停止节点跟随并关闭专用通道。已安装的持久阻断规则会保留（可在「设置 → 启动、退出与通知」中关闭“退出后保持持久阻断规则”，改为退出时自动解除阻断）。是否退出？",
                    "Exiting stops node following and closes the dedicated tunnel. Installed persistent WFP block rules will remain active (you can change this under Settings → Startup, Exit & Notifications). Exit now?",
                    "При выходе слежение за узлом остановится и выделенный туннель закроется. Постоянные правила блокировки WFP останутся активны (можно изменить в «Настройки → Запуск, выход и уведомления»). Выйти?")
                : L10n.T(
                    "退出后将停止节点跟随并关闭专用通道，并自动解除本机持久阻断规则（可在「设置 → 启动、退出与通知」中重新开启“退出后保持持久阻断规则”）。是否退出？",
                    "Exiting stops node following, closes the dedicated tunnel, and removes local persistent WFP block rules (you can re-enable persistent blocking under Settings → Startup, Exit & Notifications). Exit now?",
                    "При выходе слежение остановится, туннель закроется, а локальные правила WFP будут сняты (их можно снова включить в «Настройки → Запуск, выход и уведомления»). Выйти?");
            string title = L10n.T("退出 ProxyProtect-Claude", "Exit ProxyProtect-Claude", "Выход из ProxyProtect-Claude");
            if (MessageBox.Show(prompt, title, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            // Releasing the service lease can take seconds. Remove the shell icon
            // immediately and restore it if the user cancels after a failed release.
            _exitPending = true;
            if (_tray is not null) ProtectionNotifications.HideTray(_tray);
            restoreWindow = IsVisible;
            if (restoreWindow) Hide();
            if (!disabled && !keepBlocked && _controller is not null)
            {
                ExitReleaseResult res;
                try { res = await Task.Run(() => _controller.ReleaseOnExitAsync()); }
                catch (Exception) { res = new ExitReleaseResult(false, false, L10n.T("未能自动解除系统阻断规则。", "Unable to remove system block rules automatically.", "Не удалось автоматически снять системные правила блокировки.")); }
                if (_exiting) return;
                if (!res.Ok && MessageBox.Show(
                    L10n.T(
                        "未能自动解除系统阻断规则，请检查 ProxyProtectClaude 服务状态。\n\n是否仍要退出程序？",
                        "Unable to remove system block rules automatically. Check the ProxyProtectClaude service status.\n\nExit anyway?",
                        "Не удалось автоматически снять системные правила блокировки. Проверьте службу ProxyProtectClaude.\n\nВсё равно выйти?"),
                    title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
                    return;
            }
            ShutdownClient();
        }
        finally
        {
            if (!_exiting)
            {
                _exitPending = false;
                if (_tray is { Visible: false }) _tray.Visible = true;
                if (restoreWindow) Show();
                _confirming = false;
                UpdateActions();
            }
        }
    }

    private void SyncDiagnosticTimer()
    {
        bool activeTab = HomeNav.IsChecked == true || CheckNav.IsChecked == true || LogNav.IsChecked == true;
        _diagnosticTimer.IsEnabled = !_exiting && _controller is not null && IsVisible &&
            WindowState != WindowState.Minimized && activeTab;
    }

    public void Restore()
    {
        if (_exiting || _exitPending) return;
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        SyncDiagnosticTimer();
        Activate();
    }

    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        SyncDiagnosticTimer();
        if (!_exiting && _controller is not null && IsVisible && WindowState != WindowState.Minimized)
        {
            if (HomeNav.IsChecked == true) RefreshConnections();
            else if (CheckNav.IsChecked == true) RefreshFindings();
            else if (LogNav.IsChecked == true) RefreshHistory();
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (_exiting || _tray is null) return;
        e.Cancel = true;
        Hide();
        _diagnosticTimer.Stop();
        if (!_notifiedHide && Saved.Notifications)
        {
            _protectionTips.Show(_tray, 3000,
                L10n.T("ProxyProtect-Claude 正在后台运行", "ProxyProtect-Claude is running in background", "ProxyProtect-Claude работает в фоне"),
                L10n.T("从系统托盘重新打开窗口，或右键选择退出程序。", "Reopen from the system tray, or right-click to exit.", "Откройте окно из системного трея или выберите «Выход» в меню."),
                ProtectionNotifications.ForState(Verified(_state)));
            _notifiedHide = true;
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        // WPF can clear Application.MainWindow before App.OnExit runs.
        Cleanup();
        base.OnClosed(e);
    }

    private void ShutdownClient()
    {
        Cleanup();
        Application.Current.Shutdown();
    }

    public void Cleanup()
    {
        if (_exiting) return;
        _exiting = true;
        ClearLoginCheck();
        ClearManagedRouteCheck();
        _notice.Stop();
        _autoUpdateTimer.Stop();
        _claudeHighlightTimer.Stop();
        _diagnosticTimer.Stop();
        if (_controller is not null) _controller.Changed -= DashboardChanged;
        if (_tray is not null)
        {
            var tray = _tray;
            _tray = null;
            if (tray.Visible) ProtectionNotifications.HideTray(tray);
            var icon = tray.Icon;
            var menu = tray.ContextMenuStrip;
            tray.Dispose();
            menu?.Dispose();
            icon?.Dispose();
        }
        _protectionTips.Dispose();
    }

    private void Navigate(object sender, RoutedEventArgs e)
    {
        var index = Array.IndexOf(_tabs, (RadioButton)sender);
        if (index < 0) return;
        if (SettingsPage.Visibility == Visibility.Visible && index != 4)
            FlushFocusedSettingsField();
        for (var i = 0; i < _pages.Length; i++)
            _pages[i].Visibility = i == index ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = _tabs[index].Content?.ToString();
        Report.Visibility = index == 2 ? Visibility.Visible : Visibility.Collapsed;
        if (sender == NodeNav) RenderNodeDetails();
        SelfTest.Visibility = index == 2 ? Visibility.Collapsed : Visibility.Visible;
        if (index == 0)
        {
            RefreshConnections();
            RefreshClaudeCodeSummary();
        }
        if (index == 1 && Client == "VpnInterface") RefreshVirtualAdapters();
        if (index == 2)
        {
            if (AllFilter.IsChecked is not true && PendingFilter.IsChecked is not true &&
                AttentionFilter.IsChecked is not true && StaleFilter.IsChecked is not true)
                AllFilter.IsChecked = true;
            RefreshFindings();
        }
        if (index == 3) RefreshHistory();
        if (index == 4)
        {
            RefreshServiceInstalledState();
            RefreshClaudeCodeSummary();
            RefreshCliIntegration();
            RefreshMcpServers();
        }
        SyncDiagnosticTimer();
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
            SingBoxRadio.IsChecked = settings.Client == "SingBox";
            LocalProxyRadio.IsChecked = settings.Client == "LocalProxy";
            VpnRadio.IsChecked = settings.Client == "VpnInterface";
            V2.IsChecked = settings.Client is not ("Mihomo" or "SingBox" or "LocalProxy" or "VpnInterface");
            Tun.IsChecked = settings.Tun;
            SystemProxy.IsChecked = !settings.Tun;
            ControllerAddress.Text = settings.Controller;
            Config.Text = settings.ConfigPath;
            GroupName.Text = _lastGroup = settings.Group;
            bool manualProxy = !string.IsNullOrWhiteSpace(settings.ProxyEndpoint);
            LocalProxyManual.IsChecked = manualProxy;
            LocalProxyAuto.IsChecked = !manualProxy;
            LocalProxySocks.IsChecked = string.Equals(settings.ProxyProtocol, "socks", StringComparison.OrdinalIgnoreCase);
            LocalProxyHttp.IsChecked = LocalProxySocks.IsChecked != true;
            LocalProxyEndpointBox.Text = settings.ProxyEndpoint;
            VpnAdapterBox.Text = settings.VpnAdapter;
            SetRetentionRadios(settings.RetentionDays);
            AutoStart.IsChecked = settings.AutoStart;
            Notifications.IsChecked = settings.Notifications;
            BlockOnExit.IsChecked = settings.BlockOnExit;
            AutoCheckUpdates.IsChecked = settings.AutoCheckUpdates;
            ProtectClaudeCode.IsChecked = settings.ProtectClaudeCode;
            FixedPortBox.Text = settings.FixedPort is >= 30000 and <= 46000 ? settings.FixedPort.ToString() : "";
            ExtraCodePaths.Text = settings.ClaudeCodePaths;
            BootGuardCheck.IsChecked = settings.BootGuard;
            SyncDesktopProxyPolicyCheck.IsChecked = settings.SyncDesktopProxyPolicy;
            DesktopIngressCheck.IsChecked = settings.DesktopIngress;
            AutoBlockUnsafeExit.IsChecked = settings.AutoBlockUnsafeExit;
            AllowedCountriesBox.Text = settings.AllowedCountries;
            LockedExitIpBox.Text = settings.LockedExitIp;
            LanguagePicker.SelectedValue = L10n.NormalizeSetting(settings.Language);
            _previousClient = Client;
            ShowConfigHint();
        }
        finally { _loading = false; }
    }

    private void LanguageChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _exiting || LanguagePicker.SelectedValue is not string nextSetting) return;
        var resolved = L10n.Resolve(nextSetting);
        App.ApplyLanguage(resolved);
        if (_controller is not null)
            _controller.ApplyLanguage(nextSetting);
        else
            L10n.SetLanguage(resolved);
        RefreshAllLocalizedUi();
        if (_controller is not null)
        {
            var current = BaseSettings;
            if (!string.Equals(L10n.NormalizeSetting(current.Language), nextSetting, StringComparison.Ordinal))
                EnqueueSettingsSave(current with { Language = nextSetting, QueryIp = true });
        }
    }

    private void RefreshAllLocalizedUi()
    {
        ClearLoginCheck();
        ClearManagedRouteCheck();
        UpdateTrayLabels();
        for (int i = 0; i < _tabs.Length; i++)
        {
            if (_tabs[i].IsChecked == true)
            {
                PageTitle.Text = _tabs[i].Content?.ToString();
                break;
            }
        }
        ShowConfigHint();
        if (_controller is not null) _state = _controller.Current;
        Update(_state);
        RefreshFindings();
        RefreshHistory();
        if (_controller is not null)
        {
            _syncedCodeCounts = null;
            RefreshClaudeCodeSummary();
            RefreshCliIntegration();
            RefreshMcpServers();
        }
        else
        {
            RenderClaudeCodeList(_claudeCodeBinaries);
            ApplyOfflineCliIntegration();
            ApplyOfflineMcpServers();
        }
        if (_pendingUpdate is { HasUpdate: true } pending)
            ApplyUpdateResult(pending, userInitiated: false);
        else if (!_updating)
            UpdateStatus.Text = L10n.T("点击「检查更新」查看 GitHub 最新发行版。", "Click \"Check Updates\" to look up the latest GitHub release.", "Нажмите «Проверить обновления» для поиска последнего релиза на GitHub.");
        if (_lastCleanupInspect is null && !_cleaningDesktop)
            CleanupSummaryText.Text = L10n.T("点击「盘点本地登录痕迹」只读扫描本机 Claude Desktop 数据目录；确认存在可清理项后才可启用清理按钮。", "Click \"Audit Local Login Traces\" to scan Claude Desktop data read-only; cleanup unlocks only when cleanable items are confirmed.", "Нажмите «Проверить следы входа» для безопасного сканирования каталога Claude Desktop; кнопка очистки станет активна только при наличии элементов.");
        else if (_lastCleanupInspect is { } inspected)
            CleanupSummaryText.Text = FormatCleanupReport(inspected);
        UpdateActions();
    }

    private string Client =>
        Clash.IsChecked == true ? "Mihomo"
        : SingBoxRadio.IsChecked == true ? "SingBox"
        : LocalProxyRadio.IsChecked == true ? "LocalProxy"
        : VpnRadio.IsChecked == true ? "VpnInterface"
        : "v2rayN";

    private static bool IsConfigClient(string client) => client is "v2rayN" or "Mihomo" or "SingBox";

    private static string ClientLabel(string client) => client switch
    {
        "Mihomo" => "Clash / Mihomo",
        "SingBox" => L10n.T("sing-box 通用", "sing-box Generic", "Ядро sing-box"),
        "LocalProxy" => L10n.T("通用本地代理", "Local Proxy", "Локальный прокси"),
        "VpnInterface" => L10n.T("通用 VPN 网卡", "VPN Adapter", "VPN-адаптер"),
        _ => "v2rayN"
    };

    private static string ModeLabel(Settings settings, string mode)
    {
        if (settings.Client == "VpnInterface") return Display(mode, L10n.T("VPN 网卡", "VPN Adapter", "VPN-адаптер"));
        if (settings.Client == "LocalProxy") return Display(mode, L10n.T("本地代理", "Local Proxy", "Лок. прокси"));
        string baseMode = settings.Tun ? "TUN" : L10n.T("系统代理", "System Proxy", "Системный прокси");
        return string.IsNullOrEmpty(mode) || string.Equals(mode, baseMode, StringComparison.OrdinalIgnoreCase)
            ? baseMode
            : baseMode + " · " + mode;
    }

    private void ClientChanged(object sender, RoutedEventArgs e)
    {
        if (_loading || _previousClient is null || sender is not RadioButton selected) return;
        string next = selected == Clash ? "Mihomo"
            : selected == SingBoxRadio ? "SingBox"
            : selected == LocalProxyRadio ? "LocalProxy"
            : selected == VpnRadio ? "VpnInterface"
            : "v2rayN";
        if (_previousClient == next) return;
        if (IsConfigClient(_previousClient))
            _edited[_previousClient] = (Config.Text, ControllerAddress.Text);
        if (_previousClient == "Mihomo") _lastGroup = GroupName.Text;
        _previousClient = next;
        if (IsConfigClient(next))
        {
            if (_edited.TryGetValue(next, out var values))
            {
                Config.Text = values.Config ?? "";
                ControllerAddress.Text = values.Address ?? "";
            }
            else if (Saved.Client == next)
            {
                Config.Text = Saved.ConfigPath;
                ControllerAddress.Text = Saved.Controller;
            }
            else
            {
                Config.Text = "";
                ControllerAddress.Text = "";
            }
            GroupName.Text = next == "Mihomo" ? _lastGroup : "";
        }
        ShowConfigHint();
        if (next == "VpnInterface") RefreshVirtualAdapters();
    }

    private void LocalProxySourceChanged(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        LocalProxyManualPanel.Visibility = LocalProxyManual.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ShowConfigHint()
    {
        string client = Client;
        bool isConfig = IsConfigClient(client);
        ConfigClientPanel.Visibility = LinkModeCard.Visibility = isConfig ? Visibility.Visible : Visibility.Collapsed;
        LocalProxyPanel.Visibility = client == "LocalProxy" ? Visibility.Visible : Visibility.Collapsed;
        LocalProxyManualPanel.Visibility = LocalProxyManual.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        VpnInterfacePanel.Visibility = client == "VpnInterface" ? Visibility.Visible : Visibility.Collapsed;
        GroupPanel.Visibility = client == "Mihomo" ? Visibility.Visible : Visibility.Collapsed;

        ClientHint.Text = client switch
        {
            "Mihomo" => L10n.T(
                "支持 Clash Verge Rev、Mihomo Party、FlClash、Clash Nyanpasu 等 Mihomo 内核 YAML 配置。节点级强隔离：WFP 仅放行专用通道访问单一节点公网 IP 与端口。",
                "Supports Clash Verge Rev, Mihomo Party, FlClash, Clash Nyanpasu, and other Mihomo YAML configs. Node-level isolation: WFP allows the dedicated worker to reach only the active node IP and port.",
                "Поддерживает YAML-конфигурации Clash Verge Rev, Mihomo Party, FlClash, Clash Nyanpasu и др. Изоляция на уровне узла: WFP разрешает воркеру выход только к IP и порту активного узла."),
            "SingBox" => L10n.T(
                "支持 Hiddify、NekoBox、Karing、sfm 等通用 sing-box 内核 JSON 配置（需开启本地 Clash API）。节点级强隔离：WFP 仅放行专用通道访问单一节点公网 IP 与端口。",
                "Supports Hiddify, NekoBox, Karing, sfm, and generic sing-box JSON configs (with local Clash API enabled). Node-level isolation: WFP allows only the active node IP and port.",
                "Поддерживает JSON-конфигурации Hiddify, NekoBox, Karing, sfm и sing-box (требуется локальный Clash API). Изоляция на уровне узла: WFP разрешает выход только к активному узлу."),
            "LocalProxy" => L10n.T(
                "通用本地代理模式：兼容 Shadowrocket、Shadowsocks、V2Ray、Proxifier 等任意提供本地 HTTP / SOCKS5 代理的客户端。回环隔离：WFP 仅放行专用通道访问本机上游代理端口，禁止直连外网。",
                "Generic local proxy mode: works with Shadowrocket, Shadowsocks, V2Ray, Proxifier, or any local HTTP / SOCKS5 proxy client. Loopback isolation: WFP allows the worker to reach only the local upstream port.",
                "Универсальный локальный прокси: совместим с Shadowrocket, Shadowsocks, V2Ray, Proxifier и любым локальным HTTP / SOCKS5 прокси. Изоляция loopback: WFP разрешает воркеру доступ только к локальному порту."),
            "VpnInterface" => L10n.T(
                "通用 VPN 虚拟网卡模式：兼容 WireGuard、OpenVPN、Tailscale、ZeroTier、NordVPN、Mullvad、ProtonVPN 等纯 VPN 客户端。网卡级 Kill-Switch：WFP 通过 NET_LUID 锁定虚拟网卡并启用 DoH，断连即阻断。",
                "Generic VPN adapter mode: works with WireGuard, OpenVPN, Tailscale, ZeroTier, NordVPN, Mullvad, ProtonVPN, and other VPN clients. NIC-level kill-switch: WFP locks the virtual adapter via NET_LUID with DoH.",
                "Режим VPN-адаптера: совместим с WireGuard, OpenVPN, Tailscale, ZeroTier, NordVPN, Mullvad, ProtonVPN и др. Kill-Switch на уровне адаптера: WFP привязывает трафик к NET_LUID с DoH."),
            _ => L10n.T(
                "支持 v2rayN 的 sing-box 与 Xray 内核配置（SS / VLESS+Reality / Trojan / VMess / Hysteria2 / TUIC）。节点级强隔离：WFP 仅放行专用通道访问单一节点公网 IP 与端口。",
                "Supports v2rayN sing-box and Xray runtime configs (SS / VLESS+Reality / Trojan / VMess / Hysteria2 / TUIC). Node-level isolation: WFP allows the dedicated worker to reach only the active node IP and port.",
                "Поддерживает конфигурации ядер sing-box и Xray в v2rayN (SS / VLESS+Reality / Trojan / VMess / Hysteria2 / TUIC). Изоляция на уровне узла: WFP разрешает доступ только к IP и порту активного узла.")
        };
        ConfigHint.Text = client switch
        {
            "Mihomo" => L10n.T(
                "选择 Mihomo / Clash 客户端实际加载的 YAML 文件。不要选择订阅链接或订阅列表。",
                "Select the active YAML config loaded by your Mihomo / Clash client. Do not enter a subscription URL.",
                "Выберите активный YAML-файл, загруженный клиентом Mihomo / Clash. Не указывайте ссылку подписки."),
            "SingBox" => L10n.T(
                "选择 sing-box 内核当前加载的 JSON 配置文件（需包含 experimental.clash_api）。",
                "Select the active JSON config loaded by sing-box (must include experimental.clash_api).",
                "Выберите активный JSON-файл ядра sing-box (должен содержать experimental.clash_api)."),
            _ => L10n.T(
                @"选择 v2rayN 当前使用的 binConfigs\config.json（自动兼容 sing-box 与 Xray 内核）。",
                @"Select v2rayN's active binConfigs\config.json (compatible with both sing-box and Xray cores).",
                @"Выберите активный файл binConfigs\config.json из v2rayN (поддерживаются sing-box и Xray).")
        };
        if (client == "VpnInterface" && string.IsNullOrWhiteSpace(VpnAdapterHint.Text))
            VpnAdapterHint.Text = _controller is null
                ? L10n.T("离线预览模式：连接保护服务后将自动枚举本机活动中的 VPN 虚拟网卡。", "Offline preview: active VPN virtual adapters will be enumerated once connected to the protection service.", "Предпросмотр: активные виртуальные VPN-адаптеры появятся после подключения службы.")
                : L10n.T("点击「刷新虚拟网卡」查看当前活动中的 VPN 虚拟网卡；留空则自动识别默认路由 VPN 网卡。", "Click \"Refresh Adapters\" to list active VPN virtual adapters, or leave blank to auto-detect the default-route VPN.", "Нажмите «Обновить список» для поиска активных VPN-адаптеров или оставьте пустым для автоопределения.");
    }

    private static string Display(string? value, string? fallback = null)
        => string.IsNullOrWhiteSpace(value) ? (fallback ?? L10n.T("待检测", "Pending", "Ожидание")) : value;

    private static string FormatUtcOffset(DateTime local)
    {
        var offset = TimeZoneInfo.Local.GetUtcOffset(local);
        string sign = offset >= TimeSpan.Zero ? "+" : "-";
        return offset.Minutes == 0
            ? $"UTC{sign}{Math.Abs(offset.Hours)}"
            : $"UTC{sign}{Math.Abs(offset.Hours)}:{Math.Abs(offset.Minutes):00}";
    }

    private static string FormatLocalTimeZoneCity()
    {
        var tz = TimeZoneInfo.Local;
        string mapped = tz.Id switch
        {
            "China Standard Time" => L10n.T("北京", "Beijing", "Пекин"),
            "Taipei Standard Time" => L10n.T("台北", "Taipei", "Тайбэй"),
            "Ekaterinburg Standard Time" => L10n.T("叶卡捷琳堡", "Yekaterinburg", "Екатеринбург"),
            "Russian Standard Time" => L10n.T("莫斯科", "Moscow", "Москва"),
            "Russia Time Zone 3" => L10n.T("萨马拉", "Samara", "Самара"),
            "Kaliningrad Standard Time" => L10n.T("加里宁格勒", "Kaliningrad", "Калининград"),
            "N. Central Asia Standard Time" => L10n.T("新西伯利亚", "Novosibirsk", "Новосибирск"),
            "North Asia Standard Time" => L10n.T("克拉斯诺亚尔斯克", "Krasnoyarsk", "Красноярск"),
            "North Asia East Standard Time" => L10n.T("伊尔库茨克", "Irkutsk", "Иркутск"),
            "Yakutsk Standard Time" => L10n.T("雅库茨克", "Yakutsk", "Якутск"),
            "Vladivostok Standard Time" => L10n.T("符拉迪沃斯托克", "Vladivostok", "Владивосток"),
            "Turkey Standard Time" => L10n.T("伊斯坦布尔", "Istanbul", "Стамбул"),
            "Tokyo Standard Time" => L10n.T("东京", "Tokyo", "Токио"),
            "Korea Standard Time" => L10n.T("首尔", "Seoul", "Сеул"),
            "Singapore Standard Time" => L10n.T("新加坡", "Singapore", "Сингапур"),
            "SE Asia Standard Time" => L10n.T("曼谷", "Bangkok", "Бангкок"),
            "West Asia Standard Time" => L10n.T("塔什干", "Tashkent", "Ташкент"),
            "Central Asia Standard Time" => L10n.T("阿拉木图", "Almaty", "Алматы"),
            "Pakistan Standard Time" => L10n.T("伊斯兰堡", "Islamabad", "Исламабад"),
            "India Standard Time" => L10n.T("新德里", "New Delhi", "Нью-Дели"),
            "Sri Lanka Standard Time" => L10n.T("科伦坡", "Colombo", "Коломбо"),
            "Nepal Standard Time" => L10n.T("加德满都", "Kathmandu", "Катманду"),
            "Bangladesh Standard Time" => L10n.T("达卡", "Dhaka", "Дакка"),
            "Myanmar Standard Time" => L10n.T("仰光", "Yangon", "Янгон"),
            "Ulaanbaatar Standard Time" => L10n.T("乌兰巴托", "Ulaanbaatar", "Улан-Батор"),
            "Arabian Standard Time" => L10n.T("迪拜", "Dubai", "Дубай"),
            "Arab Standard Time" => L10n.T("利雅得", "Riyadh", "Эр-Рияд"),
            "Arabic Standard Time" => L10n.T("巴格达", "Baghdad", "Багдад"),
            "Iran Standard Time" => L10n.T("德黑兰", "Tehran", "Тегеран"),
            "Israel Standard Time" => L10n.T("耶路撒冷", "Jerusalem", "Иерусалим"),
            "Azerbaijan Standard Time" => L10n.T("巴库", "Baku", "Баку"),
            "Georgian Standard Time" => L10n.T("第比利斯", "Tbilisi", "Тбилиси"),
            "Caucasus Standard Time" => L10n.T("埃里温", "Yerevan", "Ереван"),
            "Egypt Standard Time" => L10n.T("开罗", "Cairo", "Каир"),
            "South Africa Standard Time" => L10n.T("约翰内斯堡", "Johannesburg", "Йоханнесбург"),
            "E. Africa Standard Time" => L10n.T("内罗毕", "Nairobi", "Найроби"),
            "W. Central Africa Standard Time" => L10n.T("拉各斯", "Lagos", "Лагос"),
            "GMT Standard Time" => L10n.T("伦敦", "London", "Лондон"),
            "Greenwich Standard Time" => L10n.T("雷克雅未克", "Reykjavik", "Рейкьявик"),
            "W. Europe Standard Time" => L10n.T("柏林", "Berlin", "Берлин"),
            "Romance Standard Time" => L10n.T("巴黎", "Paris", "Париж"),
            "Central Europe Standard Time" => L10n.T("布拉格", "Prague", "Прага"),
            "Central European Standard Time" => L10n.T("华沙", "Warsaw", "Варшава"),
            "E. Europe Standard Time" or "FLE Standard Time" => L10n.T("赫尔辛基", "Helsinki", "Хельсинки"),
            "GTB Standard Time" => L10n.T("雅典", "Athens", "Афины"),
            "Eastern Standard Time" => L10n.T("纽约", "New York", "Нью-Йорк"),
            "US Eastern Standard Time" => L10n.T("印第安纳", "Indiana", "Индиана"),
            "Central Standard Time" => L10n.T("芝加哥", "Chicago", "Чикаго"),
            "Central Standard Time (Mexico)" => L10n.T("墨西哥城", "Mexico City", "Мехико"),
            "Mountain Standard Time" => L10n.T("丹佛", "Denver", "Денвер"),
            "US Mountain Standard Time" => L10n.T("菲尼克斯", "Phoenix", "Финикс"),
            "Pacific Standard Time" => L10n.T("洛杉矶", "Los Angeles", "Лос-Анджелес"),
            "Alaskan Standard Time" => L10n.T("安克雷奇", "Anchorage", "Анкоридж"),
            "Hawaiian Standard Time" => L10n.T("檀香山", "Honolulu", "Гонолулу"),
            "Atlantic Standard Time" => L10n.T("哈利法克斯", "Halifax", "Галифакс"),
            "Newfoundland Standard Time" => L10n.T("圣约翰斯", "St. John's", "Сент-Джонс"),
            "E. South America Standard Time" => L10n.T("圣保罗", "Sao Paulo", "Сан-Паулу"),
            "Argentina Standard Time" => L10n.T("布宜诺斯艾利斯", "Buenos Aires", "Буэнос-Айрес"),
            "SA Pacific Standard Time" => L10n.T("波哥大", "Bogota", "Богота"),
            "Pacific SA Standard Time" => L10n.T("圣地亚哥", "Santiago", "Сантьяго"),
            "AUS Eastern Standard Time" => L10n.T("悉尼", "Sydney", "Сидней"),
            "E. Australia Standard Time" => L10n.T("布里斯班", "Brisbane", "Брисбен"),
            "Cen. Australia Standard Time" => L10n.T("阿德莱德", "Adelaide", "Аделаида"),
            "AUS Central Standard Time" => L10n.T("达尔文", "Darwin", "Дарвин"),
            "W. Australia Standard Time" => L10n.T("珀斯", "Perth", "Перт"),
            "Tasmania Standard Time" => L10n.T("霍巴特", "Hobart", "Хобарт"),
            "New Zealand Standard Time" => L10n.T("奥克兰", "Auckland", "Окленд"),
            "UTC" => L10n.T("协调世界时", "UTC", "UTC"),
            _ => ""
        };
        if (mapped.Length > 0) return mapped;
        string display = (tz.DisplayName ?? "").Trim();
        if (display.StartsWith('(') || display.StartsWith('（'))
        {
            int close = display.IndexOfAny([')', '）']);
            if (close > 0 && close + 1 < display.Length)
                display = display[(close + 1)..].Trim();
        }
        int sep = display.IndexOfAny([',', '，', ';', '；']);
        if (sep > 0) display = display[..sep].Trim();
        return display;
    }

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
        if (!previous.SameLoginRouteAs(next)) ClearLoginCheck();
        if (_managedRouteSettings is { } inspected &&
            (inspected != Saved || !previous.SameSystemRouteAs(next) ||
             previous.ProcessOk != next.ProcessOk || previous.Issue != next.Issue))
            ClearManagedRouteCheck();
        if (NeedsDesktopRecovery(previous) != NeedsDesktopRecovery(next)) UpdateTrayLabels();
        RefreshThirdPartyState();
        // Use the same verified state for the illustration, controls and tray.
        ShowBanner(current);
        Reason.Text = Display(next.Reason, _controller is null
            ? L10n.T("尚未连接保护服务。请先安装服务，并选择代理运行配置。", "Protection service not connected. Install the service and select your proxy configuration.", "Служба защиты не подключена. Установите службу и выберите конфигурацию прокси.")
            : L10n.T("正在检查保护服务和专用通道。", "Checking protection service and dedicated tunnel.", "Проверка службы защиты и выделенного туннеля."));
        RouteAction.Content = current switch
        {
            GuardState.Blocked when next.Issue is GuardIssue.PendingConnections or GuardIssue.OffTunnel
                => L10n.T("查看进程连接", "View connections", "Соединения"),
            GuardState.Blocked when next.Issue == GuardIssue.HttpsProbe => L10n.T("立即重试", "Retry now", "Повторить"),
            _ when NeedsDesktopRecovery(next) => L10n.T("重新核验", "Verify again", "Проверить снова"),
            GuardState.Blocked when next.ProcessOk => L10n.T("检查代理设置", "Check Proxy Settings", "Настройки прокси"),
            _ when next.Issue == GuardIssue.ServiceDisabled => FindResource("S_EnableService"),
            GuardState.Unknown when !next.RulesOk => L10n.T("设置保护服务", "Set Up Service", "Настроить службу"),
            _ => L10n.T("查看检测详情", "View Diagnostics", "Диагностика")
        };
        ClientName.Text = ClientLabel(Saved.Client);
        Mode.Text = ModeLabel(Saved, next.Mode);
        Node.Text = Display(next.Node, L10n.T("未检测到", "Not detected", "Не обнаружен"));
        var notice = ProtectionNotice(next);
        ClaudeStatus.Text = notice?.Label ?? (next.ClaudeRunning ? L10n.T("正在运行", "Running", "Запущен")
            : !next.ClaudeInstalled && next.RulesOk
                ? L10n.T("未安装 · 安装后自动接管", "Not installed · Auto-adopt", "Не установлен · Автозахват")
            : next.CheckedAt is null ? L10n.T("待检测", "Pending", "Ожидание") : L10n.T("未运行", "Not running", "Не запущен"));
        string? storeVerification = next.StoreDesktopVerified && next.ProcessOk && next.RulesOk
            ? next.DirectDesktopVerified
                ? L10n.T("已核验官网版和微软商店版 Claude Desktop。", "Both direct and Microsoft Store installations of Claude Desktop are verified.",
                    "Проверены обе версии Claude Desktop — с сайта и из Microsoft Store.")
                : L10n.T("已核验微软商店版 Claude Desktop。", "Claude Desktop from the Microsoft Store is verified.",
                    "Версия Claude Desktop из Microsoft Store проверена.")
            : null;
        if (storeVerification is not null)
            ClaudeStatus.Text += next.DirectDesktopVerified
                ? L10n.T(" · 官网版 + 商店版", " · Direct + Store", " · Сайт + Store")
                : L10n.T(" · 微软商店版", " · Microsoft Store", " · Microsoft Store");
        ClaudeStatus.ToolTip = notice?.Detail ?? (!next.ClaudeInstalled && next.RulesOk ? DesktopNotFound : storeVerification);
        UpdateSidebarClaudeCode(next);
        bool portReady = next.TunnelOk && next.TunnelPort is >= 30000 and <= 46000;
        LocalProxy.Text = portReady ? $"127.0.0.1:{next.TunnelPort}"
            : Saved.FixedPort is >= 30000 and <= 46000 ? L10n.T($"固定 127.0.0.1:{Saved.FixedPort}（未就绪）", $"Fixed 127.0.0.1:{Saved.FixedPort} (not ready)", $"Фикс. 127.0.0.1:{Saved.FixedPort} (не готов)")
            : L10n.T("未就绪", "Not ready", "Не готов");
        if (next.CheckedAt is DateTime checkedAt)
        {
            var local = checkedAt.ToLocalTime();
            LastCheck.Text = $"{local:MM-dd HH:mm:ss} {FormatUtcOffset(local)}";
            string city = FormatLocalTimeZoneCity();
            LastCheckZone.Text = city.Length > 0 ? L10n.T($"时区：{city}", $"TZ: {city}", $"Час. пояс: {city}") : "";
            LastCheckZone.Visibility = city.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        else
        {
            LastCheck.Text = L10n.T("尚未检测", "Not checked", "Нет данных");
            LastCheckZone.Text = "";
            LastCheckZone.Visibility = Visibility.Collapsed;
        }
        string rawConn = string.Equals(next.Connection, "未观测", StringComparison.Ordinal) ? "" : next.Connection;
        Connection.Text = Display(rawConn, L10n.T("未观测", "Not observed", "Нет данных"));
        UpdateHeroGuide(current, next);
        ServiceRunningBadge.Visibility = next.RulesOk ? Visibility.Visible : Visibility.Collapsed;
        RenderDesktopRecovery(next);
        bool showHygiene = !NeedsDesktopRecovery(next) && (!string.IsNullOrWhiteSpace(next.HygieneAlert) || next.OrphanCount > 0);
        HygieneAlertBar.Visibility = showHygiene ? Visibility.Visible : Visibility.Collapsed;
        CleanOrphansButton.Visibility = next.OrphanCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        HygieneAlertText.Text = !string.IsNullOrWhiteSpace(next.HygieneAlert)
            ? next.HygieneAlert
            : next.OrphanCount > 0
                ? L10n.T(
                    $"检测到 {next.OrphanCount} 个残留 Claude 后台进程，建议清理后再启动。",
                    $"Detected {next.OrphanCount} orphan Claude background process(es). Clean before launching.",
                    $"Обнаружено зависших фоновых процессов Claude: {next.OrphanCount}. Рекомендуется очистить перед запуском.")
                : "";
        if (next.BlockedDropsTotal > 0)
        {
            BlockedDropsLabel.Text = L10n.T($"已拦截 {next.BlockedDropsTotal} 次直连", $"Blocked {next.BlockedDropsTotal} direct", $"Заблокировано: {next.BlockedDropsTotal}");
            BlockedDropsBadge.Visibility = Visibility.Visible;
        }
        else
        {
            BlockedDropsLabel.Text = "";
            BlockedDropsBadge.Visibility = Visibility.Collapsed;
        }
        DesktopPolicyBadge.Visibility = next.DesktopPolicyActive ? Visibility.Visible : Visibility.Collapsed;
        var riskMessages = new List<string>(3);
        bool highRisk = false;
        if (!string.IsNullOrWhiteSpace(next.MitmWarning))
        {
            riskMessages.Add(next.MitmWarning);
            highRisk = true;
        }
        if (next.HighRiskChildLeakCount > 0)
        {
            riskMessages.Add(L10n.T(
                $"发现 {next.HighRiskChildLeakCount} 个高危 Claude 派生子进程直连外网，请查看下方「运行环境与联网风险」。",
                $"Detected {next.HighRiskChildLeakCount} high-risk Claude child process(es) connecting directly. Review Environment & Network Risks below.",
                $"Обнаружено высокорисковых прямых соединений дочерних процессов Claude: {next.HighRiskChildLeakCount}. См. раздел «Среда и сетевые риски» ниже."));
            highRisk = true;
        }
        if (!string.IsNullOrWhiteSpace(next.IpStabilityAlert))
            riskMessages.Add(next.IpStabilityAlert);
        if (riskMessages.Count > 0)
        {
            RiskAlertBar.Background = highRisk ? ErrorFill : WarnFill;
            RiskAlertBar.BorderBrush = highRisk ? ErrorBorder : WarnBorder;
            RiskAlertText.Foreground = highRisk ? ErrorInk : WarnInk;
            RiskAlertText.Text = string.Join("\n", riskMessages);
            RiskAlertAction.Visibility = Visibility.Visible;
            RiskAlertBar.Visibility = Visibility.Visible;
        }
        else
        {
            RiskAlertText.Text = "";
            RiskAlertAction.Visibility = Visibility.Collapsed;
            RiskAlertBar.Visibility = Visibility.Collapsed;
        }
        ExitAlert.Visibility = string.IsNullOrWhiteSpace(next.Alert) ? Visibility.Collapsed : Visibility.Visible;
        ExitNotice.Text = next.Alert;
        RenderIp();
        var summary = new[]
        {
            Result(next.RulesOk ? L10n.T("规则已确认", "Rules Active", "Правила активны") : L10n.T("规则待确认", "Rules Pending", "Правила не подтвержд."),
                next.RulesOk,
                L10n.T("已确认持久阻断规则。", "Persistent WFP block rules confirmed.", "Постоянные правила блокировки WFP подтверждены."),
                L10n.T("无法确认规则有效，请检查本机服务。", "Unable to confirm active WFP rules. Check the local service.", "Не удалось подтвердить правила WFP. Проверьте локальную службу.")),
            Result(next.TunnelOk ? L10n.T("专用通道已就绪", "Tunnel Ready", "Туннель готов") : L10n.T("专用通道未就绪", "Tunnel Not Ready", "Туннель не готов"),
                next.TunnelOk,
                L10n.T("已建立当前节点的专用代理通道。", "Dedicated proxy tunnel established for the active node.", "Выделенный прокси-туннель для текущего узла активен."),
                L10n.T("专用通道尚未通过验证或已关闭。", "Dedicated proxy tunnel is unverified or stopped.", "Выделенный туннель не подтверждён или остановлен.")),
            Result(next.ProcessOk
                    ? (next.ClaudeInstalled
                        ? L10n.T("应用核验通过", "App verified", "Приложение проверено")
                        : L10n.T("预保护已就绪", "Pre-Protection Ready", "Предзащита активна"))
                    : L10n.T("应用待核验", "App verification pending", "Ожидается проверка приложения"),
                next.ProcessOk,
                next.ClaudeInstalled
                    ? storeVerification ?? L10n.T("保护服务已核验当前 Claude Desktop。", "The guard service verified this installation of Claude Desktop.", "Служба защиты проверила установленную версию Claude Desktop.")
                    : DesktopNotFound,
                L10n.T("保护服务尚未确认当前应用的身份。", "The guard service has not verified the application yet.", "Служба защиты ещё не подтвердила подлинность приложения."))
        };
        if (CheckSummary.ItemsSource is not Item[] last || !last.SequenceEqual(summary))
            CheckSummary.ItemsSource = CheckDetails.ItemsSource = summary;
        if (HomeNav.IsChecked == true && (_controller is null || (IsVisible && WindowState != WindowState.Minimized)))
            RefreshConnections();
        else
            UpdateConnectionOverview(next, null);
        var heading = Headline.Text;
        DiagnosticStatus.Text = heading + "  ·  " + Reason.Text;
        if (_controller is not null && !_exiting && Saved.ProtectClaudeCode)
        {
            var nextCodeCounts = (next.ClaudeCodeAllowed, next.ClaudeCodeInvalid);
            int shownValid = _claudeCodeBinaries.Count(b => b.SignatureValid);
            int shownInvalid = _claudeCodeBinaries.Count - shownValid;
            bool countsChanged = next.ClaudeCodeAllowed != previous.ClaudeCodeAllowed ||
                next.ClaudeCodeInvalid != previous.ClaudeCodeInvalid;
            bool diverged = shownValid != next.ClaudeCodeAllowed || shownInvalid != next.ClaudeCodeInvalid;
            if ((countsChanged || diverged) && _syncedCodeCounts != nextCodeCounts)
            {
                _syncedCodeCounts = nextCodeCounts;
                RefreshClaudeCodeSummary();
            }
        }
        if (_controller is not null && !_exiting && next.TunnelOk && !_autoCheckedOk &&
            !_tunnelRetryScheduled && Saved.AutoCheckUpdates && !_updating)
        {
            _tunnelRetryScheduled = true;
            _autoUpdateTimer.Stop();
            _autoUpdateTimer.Interval = TimeSpan.FromSeconds(2);
            _autoUpdateTimer.Start();
        }
        if (LogNav.IsChecked == true && (before != current || previous.Reason != next.Reason))
            RefreshHistory();
        if (_controller is not null && !_exiting && next.RulesOk != previous.RulesOk)
            RefreshServiceInstalledState();
        UpdateActions();
        if (_tray is not null)
        {
            string trayStatus = current == GuardState.Audit
                ? L10n.T("仅供隔离测试 · 保护未验证", "Isolated Test Only · Unverified", "Тестовый режим · Не подтверждено")
                : heading;
            string fullTray = "ProxyProtect-Claude · " + trayStatus;
            _tray.Text = fullTray.Length > 63 ? fullTray[..63] : fullTray;
            if (Saved.Notifications && !string.IsNullOrWhiteSpace(next.Alert) &&
                (next.Alert != previous.Alert || next.Ip != previous.Ip || next.Country != previous.Country))
                _protectionTips.Show(_tray, 5000, L10n.T("代理出口变化", "Proxy Exit Changed", "Смена выходного IP"), next.Alert, ProtectionIcon.Blocked);
            bool applyingReason = next.Reason is "正在应用设置。" or "Applying settings." or "Применение настроек.";
            if (current != GuardState.Switching && !applyingReason)
            {
                if (before != current && _lastNotifiedStableState != current && Saved.Notifications)
                {
                    string body = current switch
                    {
                        GuardState.Protected => Reason.Text,
                        GuardState.Audit => L10n.T("仅供隔离测试。尚未核实当前版本的进程和网络覆盖，切勿用于真实会话。", "Isolated test only. Do not use with real accounts before completing verification.", "Только для изолированного теста. Не используйте с реальными аккаунтами до верификации."),
                        GuardState.Manual => L10n.T("请手动选择「恢复联网」并通过检测后再连接。", "Click Resume Access and verify before reconnecting.", "Нажмите «Разрешить доступ» и проверьте соединение перед работой."),
                        GuardState.Blocked => Display(next.Reason, L10n.T("请打开程序检查代理和保护服务。", "Open the app to check your proxy and protection service.", "Откройте приложение для проверки прокси и службы защиты.")),
                        _ => Display(next.Reason, L10n.T("请打开程序检查保护服务。当前无法确认阻断有效。", "Open the app to check the protection service. Blocking cannot be confirmed.", "Откройте приложение для проверки службы. Блокировка не подтверждена."))
                    };
                    _protectionTips.Show(_tray, 4000, heading, body, ProtectionNotifications.ForState(current));
                }
                _lastNotifiedStableState = current;
            }
        }
    }

    private static Item Result(string title, bool ok, string pass, string pending)
        => ok ? new(title, pass, "#D8F5ED", "#027363", "M1,5 L4,8 L10,1")
            : new(title, pending, "#E8EEF2", "#587080", "M1,5 H9");

    private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private void UpdateActions()
    {
        var state = Verified(_state);
        RenderLoginCheck();
        var testing = state == GuardState.Audit;
        Launch.IsEnabled = !_installingUpdate && !_busy && !_blocking && !_confirming && (state is GuardState.Protected or GuardState.Audit) && _state.ClaudeInstalled && !_state.ClaudeRunning;
        Launch.Content = testing ? L10n.T("隔离测试启动", "Test Launch", "Тест-запуск") : L10n.T("启动 Claude", "Launch Claude", "Запустить");
        Launch.Background = Launch.BorderBrush = testing ? AuditBrush : (Brush)FindResource("Accent");
        Launch.ToolTip = !_state.ClaudeInstalled && _state.RulesOk ? DesktopNotFound
            : _state.ClaudeRunning ? L10n.T("Claude 正在运行。", "Claude is already running.", "Claude уже запущен.")
            : testing ? L10n.T("保护未验证，仅供隔离环境测试。", "Unverified protection; isolated test environment only.", "Защита не подтверждена; только для изолированного теста.")
            : state == GuardState.Protected ? L10n.T("使用专用代理启动 Claude", "Launch Claude through the dedicated proxy", "Запустить Claude через выделенный прокси")
            : L10n.T("网络保护通过验证后才能启动。", "Network protection must be verified before launching.", "Запуск доступен после подтверждения защиты.");
        LaunchCode.IsEnabled = !_installingUpdate && !_busy && !_blocking && !_confirming && Saved.ProtectClaudeCode && (state is GuardState.Protected or GuardState.Audit);
        LaunchCode.Content = testing ? L10n.T("隔离测试 Code", "Test Code", "Тест Code") : L10n.T("启动 Claude Code", "Claude Code", "Claude Code");
        if (testing)
        {
            LaunchCode.BorderBrush = AuditBrush;
            LaunchCode.Foreground = AuditBrush;
        }
        else
        {
            LaunchCode.ClearValue(Control.BorderBrushProperty);
            LaunchCode.ClearValue(Control.ForegroundProperty);
        }
        LaunchCode.ToolTip = !Saved.ProtectClaudeCode ? L10n.T("已在设置中关闭 Claude Code 保护。", "Claude Code protection is disabled in Settings.", "Защита Claude Code отключена в настройках.")
            : testing ? L10n.T("保护未验证，仅供隔离环境测试 Claude Code。", "Unverified protection; isolated test environment only.", "Защита не подтверждена; только для изолированного теста.")
            : state == GuardState.Protected ? L10n.T("打开已配置专用代理的 Claude Code 终端", "Open a terminal with Claude Code routed through the dedicated proxy", "Открыть терминал Claude Code с выделенным прокси")
            : L10n.T("网络保护通过验证后才能启动 Claude Code。", "Network protection must be verified before launching Claude Code.", "Запуск Claude Code доступен после подтверждения защиты.");
        LaunchBrowser.IsEnabled = !_busy && !_blocking && !_confirming && (state is GuardState.Protected or GuardState.Audit);
        if (testing)
        {
            LaunchBrowser.BorderBrush = AuditBrush;
            LaunchBrowser.Foreground = AuditBrush;
        }
        else
        {
            LaunchBrowser.ClearValue(Control.BorderBrushProperty);
            LaunchBrowser.ClearValue(Control.ForegroundProperty);
        }
        LaunchBrowser.ToolTip = testing ? L10n.T("保护未验证，仅供隔离环境测试安全登录浏览器。", "Unverified protection; isolated test environment only.", "Защита не подтверждена; только для изолированного теста.")
            : state == GuardState.Protected ? L10n.T("通过专用代理启动隔离浏览器登录 claude.ai（不影响日常浏览器配置）", "Launch an isolated browser through the dedicated proxy to sign in to claude.ai", "Открыть изолированный браузер через выделенный прокси для входа в claude.ai")
            : L10n.T("专用代理通道就绪后才能打开安全登录浏览器。", "Dedicated tunnel must be ready before opening Safe Browser.", "Безопасный браузер доступен после запуска туннеля.");
        Block.Content = state == GuardState.Manual
            ? L10n.T("恢复联网", "Resume Access", "Разрешить доступ")
            : L10n.T("阻断 Claude 联网", "Block Claude", "Заблокировать Claude");
        Block.IsEnabled = !_blocking && (_state.RulesOk || state != GuardState.Unknown);
        Block.ToolTip = Block.IsEnabled ? null : L10n.T("请先确认系统保护服务和阻断规则。", "Verify the protection service and block rules first.", "Сначала подтвердите службу защиты и правила блокировки.");
        ToolTipService.SetShowOnDisabled(Block, true);
        if (_trayLaunch is not null)
        {
            _trayLaunch.Text = Launch.Content.ToString();
            _trayLaunch.Enabled = Launch.IsEnabled;
        }
        if (_trayLaunchCode is not null)
        {
            _trayLaunchCode.Text = LaunchCode.Content.ToString();
            _trayLaunchCode.Enabled = LaunchCode.IsEnabled;
        }
        if (_trayLaunchBrowser is not null)
            _trayLaunchBrowser.Enabled = LaunchBrowser.IsEnabled;
        if (_trayBlock is not null)
        {
            _trayBlock.Text = (string)Block.Content;
            _trayBlock.Enabled = Block.IsEnabled;
        }
        bool hasProxySnippet = _controller is not null &&
            ((_state.TunnelOk && _state.TunnelPort is >= 30000 and <= 46000) ||
             Saved.FixedPort is >= 30000 and <= 46000);
        CopyProxyEnv.IsEnabled = SettingsCopyProxyEnv.IsEnabled = SettingsCopyJsonEnv.IsEnabled = CopyWslSnippetButton.IsEnabled = hasProxySnippet;
        string copyTip = hasProxySnippet
            ? L10n.T("复制 PowerShell 代理环境变量命令（HTTP_PROXY / HTTPS_PROXY / NO_PROXY）", "Copy PowerShell proxy environment commands (HTTP_PROXY / HTTPS_PROXY / NO_PROXY)", "Скопировать команды переменных прокси для PowerShell (HTTP_PROXY / HTTPS_PROXY / NO_PROXY)")
            : L10n.T("专用通道就绪或设置固定端口后可复制代理变量。", "Available once the dedicated tunnel is ready or a fixed port is set.", "Доступно после запуска туннеля или задания фиксированного порта.");
        CopyProxyEnv.ToolTip = SettingsCopyProxyEnv.ToolTip = copyTip;
        SettingsCopyJsonEnv.ToolTip = hasProxySnippet
            ? L10n.T("复制 ~/.claude/settings.json 代理 env 片段（供 Claude Desktop 内置 Code 与编辑器扩展使用）", "Copy ~/.claude/settings.json proxy env snippet for bundled Code and IDE extensions", "Скопировать фрагмент env для ~/.claude/settings.json (встроенный Code и IDE)")
            : L10n.T("专用通道就绪或设置固定端口后可复制 settings.json 片段。", "Available once the dedicated tunnel is ready or a fixed port is set.", "Доступно после запуска туннеля или задания фиксированного порта.");
        CopyWslSnippetButton.ToolTip = hasProxySnippet
            ? L10n.T("复制 WSL2 代理环境变量片段（适用于 WSL2 镜像网络模式）", "Copy WSL2 proxy environment snippet (for WSL2 mirrored networking)", "Скопировать фрагмент прокси для WSL2 (зеркальная сеть)")
            : L10n.T("专用通道就绪或设置固定端口后可复制 WSL2 代理片段。", "Available once the dedicated tunnel is ready or a fixed port is set.", "Доступно после запуска туннеля или задания фиксированного порта.");
        bool canClean = _controller is not null && !_busy && !_blocking && !_cleaningOrphans;
        CleanOrphansButton.IsEnabled = ConnCleanOrphansButton.IsEnabled = canClean;
        CleanOrphansButton.ToolTip = ConnCleanOrphansButton.ToolTip = _controller is null
            ? L10n.T("连接保护服务后可清理残留 Claude 辅助进程。", "Connect to the protection service to clean orphan Claude processes.", "Подключите службу защиты для очистки зависших процессов.")
            : L10n.T("安全结束残留的 Claude Desktop 孤儿辅助进程", "Safely terminate leftover orphan Claude Desktop helper processes", "Безопасно завершить зависшие фоновые процессы Claude Desktop");
        RefreshCliIntegrationButton.IsEnabled = _controller is not null && !_busy && !_refreshingCli && !_togglingCli;
        RefreshMcpButton.IsEnabled = _controller is not null && !_busy && !_refreshingMcp && !_togglingMcp;
        RestoreAllMcpButton.IsEnabled = _controller is not null && !_busy && !_refreshingMcp && !_togglingMcp && _mcpServers.Any(m => m.ProxyEnabled);
        RestoreAllMcpButton.ToolTip = _controller is null ? L10n.T("连接保护服务后可管理本地 MCP 定向代理。", "Connect to the protection service to manage targeted MCP proxies.", "Подключите службу защиты для управления адресным прокси MCP.")
            : _mcpServers.Any(m => m.ProxyEnabled) ? L10n.T("无损还原所有由本工具启用定向代理的 MCP 配置", "Losslessly restore all MCP configs modified by ProxyProtect-Claude", "Восстановить все конфигурации MCP, изменённые ProxyProtect-Claude")
            : L10n.T("当前尚未对任何本地 MCP 启用定向代理。", "No local MCP servers currently have targeted proxying enabled.", "Адресный прокси не включён ни для одного локального MCP.");
        bool cliToggleReady = _controller is not null && !_busy && !_refreshingCli && !_togglingCli && _cliIntegration is not null;
        PsIntegrationButton.IsEnabled = HookIntegrationButton.IsEnabled = IdeEnvButton.IsEnabled = cliToggleReady;
        PsIntegrationButton.ToolTip = _controller is null ? L10n.T("连接保护服务后可管理 PowerShell 集成。", "Connect to the protection service to manage PowerShell integration.", "Подключите службу защиты для управления интеграцией PowerShell.")
            : _cliIntegration is null ? L10n.T("正在读取 PowerShell 集成状态…", "Reading PowerShell integration status…", "Чтение статуса интеграции PowerShell…")
            : _cliIntegration.PowerShellInstalled ? L10n.T("从 PowerShell $PROFILE 移除 claude 包装函数", "Remove the claude wrapper function from PowerShell $PROFILE", "Удалить обёртку claude из PowerShell $PROFILE")
            : L10n.T("向 PowerShell $PROFILE 安装 claude 包装函数", "Install the claude wrapper function into PowerShell $PROFILE", "Установить обёртку claude в PowerShell $PROFILE");
        HookIntegrationButton.ToolTip = _controller is null ? L10n.T("连接保护服务后可管理 Claude Code Hook 集成。", "Connect to the protection service to manage Claude Code Hook integration.", "Подключите службу защиты для управления Hook-фильтрами.")
            : _cliIntegration is null ? L10n.T("正在读取 Claude Code Hook 状态…", "Reading Claude Code Hook status…", "Чтение статуса Hook-фильтров…")
            : _cliIntegration.HookInstalled ? L10n.T("从 ~/.claude/settings.json 移除 SessionStart 与 UserPromptSubmit 门禁 Hook", "Remove SessionStart and UserPromptSubmit hooks from ~/.claude/settings.json", "Удалить хуки SessionStart и UserPromptSubmit из ~/.claude/settings.json")
            : L10n.T("向 ~/.claude/settings.json 安装 SessionStart 与 UserPromptSubmit 门禁 Hook", "Install SessionStart and UserPromptSubmit gate hooks into ~/.claude/settings.json", "Установить хуки SessionStart и UserPromptSubmit в ~/.claude/settings.json");
        IdeEnvButton.ToolTip = _controller is null ? L10n.T("连接保护服务后可管理 IDE 代理设置同步。", "Connect to the protection service to manage IDE proxy settings sync.", "Подключите службу защиты для управления синхронизацией среды IDE.")
            : _cliIntegration is null ? L10n.T("正在读取 IDE 环境变量同步状态…", "Reading IDE env sync status…", "Чтение статуса среды IDE…")
            : _cliIntegration.IdeEnvInstalled ? L10n.T("从 ~/.claude/settings.json 移除 ProxyProtect-Claude IDE 代理与隐私设置", "Remove ProxyProtect-Claude IDE proxy and privacy settings from ~/.claude/settings.json", "Удалить анти-утечные переменные IDE из ~/.claude/settings.json")
            : L10n.T("向 ~/.claude/settings.json 写入固定端口代理与 7 项网络与隐私环境变量", "Write fixed-port proxy and 7 network and privacy variables to ~/.claude/settings.json", "Записать фиксированный порт прокси и 7 защитных переменных в ~/.claude/settings.json");
        CopyClashRulesButton.IsEnabled = CopySingBoxRulesButton.IsEnabled = CopyV2rayRulesButton.IsEnabled = _controller is not null;
        InspectCleanupButton.IsEnabled = _controller is not null && !_busy && !_blocking && !_cleaningDesktop;
        InspectCleanupButton.ToolTip = _controller is null ? L10n.T("连接保护服务后可只读盘点本机 Claude Desktop 登录痕迹。", "Connect to the protection service to audit Claude Desktop login traces.", "Подключите службу защиты для аудита следов входа.")
            : L10n.T("只读扫描本机 Claude Desktop 登录残留与缓存目录（不删除任何文件）", "Scan Claude Desktop login traces and cache read-only (deletes nothing)", "Сканировать кэш и следы входа Claude Desktop только на чтение");
        bool canApplyCleanup = _controller is not null && !_busy && !_blocking && !_cleaningDesktop &&
            _lastCleanupInspect is { Root.Length: > 0 } inspected && (inspected.TargetCount > 0 || inspected.StrippedConfigKeys.Length > 0);
        ApplyCleanupButton.IsEnabled = canApplyCleanup;
        ApplyCleanupButton.ToolTip = _controller is null ? L10n.T("连接保护服务后可使用本地登录痕迹安全清理。", "Connect to the protection service to use safe login trace cleanup.", "Подключите службу защиты для безопасной очистки следов входа.")
            : canApplyCleanup ? L10n.T("退出 Claude Desktop 后清理已盘点的登录残留，完整保留 MCP 与工作文件", "Close Claude Desktop and clean audited traces while keeping MCP & work files", "Закройте Claude Desktop и очистите найденные следы, сохраняя MCP и файлы")
            : L10n.T("请先点击「盘点本地登录痕迹」并确认存在可清理项。", "Click \"Audit Local Login Traces\" first to confirm cleanable items.", "Сначала выполните «Проверить следы входа».");
        RefreshClaudeCode.IsEnabled = _controller is not null && !_busy && !_discoveringCode;
        AutoDetectProxyButton.IsEnabled = _controller is not null && !_busy && !_detectingProxy;
        AutoDetectProxyButton.ToolTip = _controller is null
            ? L10n.T("连接保护服务后可自动识别本机代理客户端、VPN 网卡或本地代理端口。", "Connect to the protection service to auto-detect running proxy clients or VPN adapters.", "Подключите службу защиты для автоопределения прокси или VPN.")
            : L10n.T("自动扫描当前运行的 v2rayN / Clash / sing-box、VPN 网卡或系统代理并一键填入", "Scan running v2rayN / Clash / sing-box, VPN adapters, or system proxy and apply automatically", "Найти запущенный v2rayN / Clash / sing-box, VPN-адаптер или системный прокси и применить");
        DetectLocalProxyButton.IsEnabled = _controller is not null && !_busy;
        RefreshAdaptersButton.IsEnabled = _controller is not null && !_busy && !_refreshingAdapters;
        SaveClient.IsEnabled = SelfTest.IsEnabled = !_busy;
        RefreshManagedRouteActions();
        bool disabled = _state.Issue == GuardIssue.ServiceDisabled;
        bool alreadyInstalled = _serviceInstalled || _state.RulesOk || disabled || NeedsDesktopRecovery(_state);
        ServiceSetupCard.Visibility = alreadyInstalled ? Visibility.Collapsed : Visibility.Visible;
        Install.Visibility = alreadyInstalled ? Visibility.Collapsed : Visibility.Visible;
        bool canInstall = _controller is { ServiceActionPending: false } && !_busy && !_blocking && !_updating && !_confirming && _hasLocalInstaller && !alreadyInstalled;
        Install.IsEnabled = HomeInstallService.IsEnabled = canInstall;
        ServiceCardNote.Text = disabled
            ? L10n.T("保护服务已停用。重新启用后，请等待首页确认保护状态再启动 Claude。",
                "Protection is off. After enabling it, wait for the dashboard to confirm protection before starting Claude.",
                "Защита отключена. После включения дождитесь подтверждения защиты на главной панели и только затем запускайте Claude.")
            : alreadyInstalled
                ? L10n.T("停用服务会解除本程序的网络阻断。客户端、设置和记录会保留，随时可以重新启用。",
                    "Disabling the service removes this app’s network blocks. You can enable it again without reinstalling or losing settings or history.",
                    "Отключение службы снимает сетевые блокировки. Приложение, настройки и журнал сохранятся. Службу можно включить снова.")
                : (string)FindResource("S_ServiceCardNote");
        Install.ToolTip = HomeInstallService.ToolTip = _controller is null
            ? L10n.T("运行已解压的程序后可一键安装后台保护服务。", "Extract and run the app to install the background protection service.", "Распакуйте и запустите приложение для установки фоновой службы.")
            : !_hasLocalInstaller
                    ? L10n.T("当前目录缺少 Install.ps1，请从完整安装程序或完整便携包安装服务。", "Install.ps1 is not present in this directory. Install the service using the full installer or portable package.", "В текущем каталоге отсутствует Install.ps1. Установите службу через полный установщик или портативный пакет.")
                    : L10n.T("请求管理员权限安装后台保护服务与 WFP 持久阻断规则", "Request administrator permission to install the protection service and persistent WFP rules", "Запросить права администратора для установки службы и правил WFP");
        ToggleService.Visibility = alreadyInstalled ? Visibility.Visible : Visibility.Collapsed;
        bool changing = _changingService || _controller?.ServiceActionPending == true;
        ToggleService.Content = changing ? L10n.T("正在处理…", "Working…", "Обработка…")
            : FindResource(disabled ? "S_EnableService" : "S_DisableService");
        ToggleService.IsEnabled = alreadyInstalled && _controller is not null && !_busy && !_blocking &&
            !_updating && !_confirming && !_exiting && !_exitPending && !_cleaningOrphans && !changing;
        ToggleService.ToolTip = disabled
            ? L10n.T("恢复服务自动启动，并重新检查保护状态。",
                "Restore automatic startup and check protection again.",
                "Восстановить автозапуск службы и проверить защиту.")
            : L10n.T("停用服务并解除本程序的网络阻断，保留客户端、设置和记录。",
                "Disable the service and remove its network blocks. Keep the app, settings and history.",
                "Отключить службу и снять её блокировки, сохранив приложение, настройки и журнал.");
        CheckUpdate.IsEnabled = ApplyUpdate.IsEnabled = SidebarUpdateButton.IsEnabled =
            !_updating && !_busy && !_blocking && !_exiting && !_exitPending && !_confirming && !_cleaningOrphans;
        if (!_installingUpdate && _pendingUpdate is { HasUpdate: true } pending)
            RenderUpdateAction(pending);
        RefreshProtection.IsEnabled = RefreshConnButton.IsEnabled = Compatibility.IsEnabled = TestActions.IsEnabled = ResultList.IsEnabled = Report.IsEnabled = !_busy && !_blocking;
        bool canManageClaude = canClean && !_exiting && !_confirming && !_updating;
        UpdateEndClaude.IsEnabled = DetailsEndClaude.IsEnabled = canManageClaude && !_exitPending;
        EndClaude.IsEnabled = canManageClaude && NeedsDesktopRecovery(_state) && (_state.ClaudeRunning || _state.ClaudeCodeRunning);
        RestartGuard.IsEnabled = !changing && canManageClaude && NeedsDesktopRecovery(_state) && !_state.ClaudeRunning && !_state.ClaudeCodeRunning;
        RouteAction.IsEnabled = disabled ? ToggleService.IsEnabled
            : _state.Issue == GuardIssue.HttpsProbe || NeedsDesktopRecovery(_state)
            ? _controller is not null && !_busy && !_blocking && !_exiting && !_confirming
            : !(_busy && !Block.IsEnabled);
    }

    private void UpdateHeroGuide(GuardState current, Dashboard next)
    {
        if (NeedsDesktopRecovery(next) || current is not (GuardState.Audit or GuardState.Blocked))
        {
            if (HeroGuideBar.Visibility == Visibility.Visible)
                HeroGuideToggle.IsChecked = false;
            HeroGuideBar.Visibility = Visibility.Collapsed;
            return;
        }
        if (current == GuardState.Audit)
        {
            HeroGuideBar.Background = WarnFill;
            HeroGuideBar.BorderBrush = WarnBorder;
            HeroGuideHint.Foreground = WarnInk;
            HeroGuideHint.Text = L10n.T(
                "当前处于「保护未验证」测试状态（橙色）",
                "Currently in Unverified Audit mode (Orange)",
                "Активен тестовый режим без верификации (оранжевый)");
            HeroGuideText.Text = L10n.T(
                "保护服务处于隔离测试模式，暂未确认完整保护。请仅使用测试账号。日常使用请恢复默认的自动签名核验模式。",
                "The service is in isolated test mode. Full protection is unconfirmed. Use a test account only and restore automatic signature verification before normal use.",
                "Служба работает в режиме изолированного тестирования. Полная защита не подтверждена. Используйте только тестовую учётную запись. Для обычной работы верните автоматическую проверку подписи.");
            HeroGuideProxyBtn.Visibility = Visibility.Collapsed;
            HeroGuideSettingsBtn.Visibility = Visibility.Visible;
        }
        else
        {
            HeroGuideBar.Background = ErrorFill;
            HeroGuideBar.BorderBrush = ErrorBorder;
            HeroGuideHint.Foreground = ErrorInk;
            HeroGuideProxyBtn.Visibility = Visibility.Visible;
            HeroGuideSettingsBtn.Visibility = Visibility.Collapsed;
            if (next.Issue is GuardIssue.PendingConnections or GuardIssue.OffTunnel)
            {
                bool waiting = next.Issue == GuardIssue.PendingConnections;
                HeroGuideHint.Text = waiting
                    ? L10n.T("正在等待旧连接关闭", "Waiting for old connections to close", "Ожидание закрытия старых соединений")
                    : L10n.T("检测到通道外连接", "Connection outside the tunnel", "Соединение вне туннеля");
                HeroGuideText.Text = waiting
                    ? L10n.T(
                        "Claude 仍有旧连接。程序会自动复查，待连接关闭并重新验证通道后恢复联网。若长时间没有变化，请保存工作并退出 Claude。",
                        "Claude still has open connections. Network access resumes once they close and the tunnel passes verification. If this persists, save your work and quit Claude.",
                        "Остались открытые соединения. Доступ возобновится после их закрытия и проверки туннеля. Если ожидание затянется, сохраните работу и закройте Claude.")
                    : L10n.T(
                        "请在进程连接列表中核对目标地址和端口。通道重新通过验证前，Claude 将保持阻断。",
                        "Review the destinations and ports in the connection list. Claude stays blocked until the tunnel passes verification.",
                        "Проверьте адреса и порты в списке соединений. Claude останется заблокированным до успешной проверки туннеля.");
                HeroGuideProxyBtn.Visibility = Visibility.Collapsed;
            }
            else if (next.Issue == GuardIssue.HttpsProbe)
            {
                HeroGuideHint.Text = L10n.T("专用通道的 HTTPS 检测失败", "Tunnel HTTPS check failed", "Ошибка проверки HTTPS через туннель");
                HeroGuideText.Text = L10n.T(
                    "无法通过专用通道确认与 claude.ai 的 HTTPS 连接。请检查所选代理或 VPN 的网络状态，恢复后可点击「立即重试」。",
                    "The HTTPS check for claude.ai failed through the dedicated tunnel. Check the selected proxy or VPN, then choose Retry now.",
                    "Не удалось проверить HTTPS-соединение с claude.ai через туннель. Проверьте выбранный прокси или VPN, затем нажмите «Повторить».");
            }
            else if (next.Issue == GuardIssue.ExitPolicy)
            {
                HeroGuideHint.Text = L10n.T(
                    "出口风控已触发自动熔断阻断（红色）",
                    "Exit Risk Circuit Breaker Triggered (Red)",
                    "Сработала автоблокировка контроля выхода (красный)");
                HeroGuideText.Text = L10n.T(
                    "原因：当前代理出口地区进入不支持区域，或偏离您设置的允许国家/锁定出口 IP 策略，WFP 已自动阻断 Claude 联网以保护账号安全。请在代理客户端切换到合规的住宅/ISP 节点，或在「设置 → 出口风控与自动熔断」中调整规则。",
                    "Why: Your proxy exit entered an unsupported region or violated your allowed-country / locked-IP policy, so WFP automatically blocked Claude. Switch to a supported residential/ISP node in your proxy client, or update rules in Settings → Exit Risk & Circuit Breaker.",
                    "Причина: выходной IP попал в неподдерживаемый регион или нарушил список стран / фиксированный IP, поэтому WFP заблокировал Claude. Переключитесь на подходящий резидентный/ISP-узел или измените правила в «Настройки → Контроль выхода».");
                HeroGuideSettingsBtn.Visibility = Visibility.Visible;
            }
            else
            {
                HeroGuideHint.Text = L10n.T(
                    "上游代理暂不可用，已阻断 Claude 联网",
                    "Upstream proxy unavailable. Claude network access is blocked.",
                    "Вышестоящий прокси недоступен — доступ Claude к сети заблокирован");
                HeroGuideText.Text = L10n.T(
                    "原因：未能连接到代理客户端配置的节点、本地代理端口或 VPN 虚拟网卡，WFP 已自动切断 Claude 出网以防止宿主机直连泄露。请检查代理客户端是否运行并选中可用节点，或在「代理管理」中核对配置文件/端口设置。",
                    "Why: Unable to reach the configured proxy node, local proxy port, or VPN adapter, so WFP keeps Claude blocked to prevent host-IP leaks. Check that your proxy client is running with a working node, or verify your config in Proxy Settings.",
                    "Причина: не удалось подключиться к узлу прокси, локальному порту или VPN-адаптеру, поэтому WFP блокирует Claude для защиты от утечки реального IP. Проверьте работу прокси-клиента и активный узел в «Настройках прокси».");
            }
        }
        HeroGuideBar.Visibility = Visibility.Visible;
    }

    private void RenderIp()
    {
        bool live = Verified(_state) is GuardState.Protected or GuardState.Audit;
        string querying = L10n.T("查询中…", "Querying…", "Запрос…");
        string unavailable = L10n.T("出口暂未核实", "Exit unverified", "Выход не проверен");
        if (_state.LastKnownExit.HasValue) querying = unavailable;
        Country.Text = !live ? L10n.T("未连接", "Disconnected", "Не подключено") : Display(LocationFormatter.CountryName(_state.Country), querying);
        Ip.Text = !live ? "—" :
            IPAddress.TryParse(_state.Ip, out var address) ? address.ToString() : querying;
        if (live)
        {
            string location = (_state.Location ?? "").Trim();
            string asnPart = _state.Asn > 0 && !string.IsNullOrWhiteSpace(_state.AsnOrg)
                ? $"AS{_state.Asn} {_state.AsnOrg.Trim()}"
                : _state.Asn > 0 ? $"AS{_state.Asn}"
                : !string.IsNullOrWhiteSpace(_state.AsnOrg) ? _state.AsnOrg.Trim()
                : "";
            if (_state.LastKnownExit is { } prior)
            {
                IpMetaText.Text = prior.Ip.Length > 0
                    ? L10n.T($"上次核实 {prior.Ip} · {prior.Country}", $"Last verified {prior.Ip} · {prior.Country}", $"Последняя проверка {prior.Ip} · {prior.Country}")
                    : L10n.T("稍后自动重试", "Will retry automatically", "Повторим автоматически");
                IpMetaText.ToolTip = IpMetaText.Text;
                IpMetaText.Visibility = Visibility.Visible;
            }
            else if (location.Length > 0 && asnPart.Length > 0)
            {
                IpMetaText.Text = $"{location}\n{asnPart}";
                IpMetaText.ToolTip = $"{location} · {asnPart}";
                IpMetaText.Visibility = Visibility.Visible;
            }
            else if (location.Length > 0 || asnPart.Length > 0)
            {
                string single = location.Length > 0 ? location : asnPart;
                IpMetaText.Text = single;
                IpMetaText.ToolTip = single;
                IpMetaText.Visibility = Visibility.Visible;
            }
            else if (Ip.Text == querying)
            {
                IpMetaText.Text = L10n.T("正在查询归属信息…", "Looking up ISP / ASN…", "Запрос геолокации и ASN…");
                IpMetaText.ToolTip = IpMetaText.Text;
                IpMetaText.Visibility = Visibility.Visible;
            }
            else
            {
                IpMetaText.Text = "";
                IpMetaText.ToolTip = null;
                IpMetaText.Visibility = Visibility.Collapsed;
            }
        }
        else
        {
            IpMetaText.Text = "";
            IpMetaText.ToolTip = null;
            IpMetaText.Visibility = Visibility.Collapsed;
        }
        if (live && !string.IsNullOrWhiteSpace(_state.AsnTier))
        {
            AsnTierText.Text = L10n.T(
                $"网络属性：{ExitPolicy.DisplayTier(_state.AsnTier)}",
                $"Network: {ExitPolicy.DisplayTier(_state.AsnTier)}",
                $"Сеть: {ExitPolicy.DisplayTier(_state.AsnTier)}");
            AsnTierText.Foreground = _state.AsnTier == ExitPolicy.TierHighRiskDatacenter ? WarnInk
                : _state.AsnTier == ExitPolicy.TierResidentialIsp ? OkInk
                : (Brush)FindResource("Secondary");
            AsnTierText.Visibility = Visibility.Visible;
        }
        else
        {
            AsnTierText.Text = "";
            AsnTierText.Visibility = Visibility.Collapsed;
        }
        if (live && !string.IsNullOrWhiteSpace(_state.Location))
        {
            NodeLocation.Text = _state.Location;
            NodeLocation.Foreground = (Brush)FindResource("Accent");
            NodeLocation.Visibility = Visibility.Visible;
        }
        else if (live)
        {
            NodeLocation.Text = _state.LastKnownExit.HasValue ? unavailable
                : L10n.T("正在查询节点位置…", "Looking up location…", "Поиск локации узла…");
            NodeLocation.Foreground = (Brush)FindResource("Secondary");
            NodeLocation.Visibility = Visibility.Visible;
        }
        else
        {
            NodeLocation.Text = "";
            NodeLocation.Visibility = Visibility.Collapsed;
        }
        if (!live || _state.LastKnownExit.HasValue)
        {
            NodeSuitabilityBadge.Visibility = Visibility.Collapsed;
            NodeSuitabilityBadge.ToolTip = null;
            NodeSuitabilityText.Text = "";
        }
        else
        {
            string badgeText = !string.IsNullOrWhiteSpace(_state.SuitabilityBadge)
                ? _state.SuitabilityBadge
                : L10n.T("正在评估节点…", "Evaluating node…", "Оценка узла…");
            var (suitFill, suitBorder, suitInk) = _state.SuitabilityLevel switch
            {
                NodeSuitabilityLevel.Optimal => (OkFill, SuitOptimalBorder, OkInk),
                NodeSuitabilityLevel.Good => (SuitGoodFill, SuitGoodBorder, SuitGoodInk),
                NodeSuitabilityLevel.Caution => (WarnFill, SuitCautionBorder, WarnInk),
                NodeSuitabilityLevel.Unsuitable => (SuitUnsuitableFill, SuitUnsuitableBorder, SuitUnsuitableInk),
                _ => (SuitUnknownFill, SuitUnknownBorder, SuitUnknownInk)
            };
            NodeSuitabilityBadge.Background = suitFill;
            NodeSuitabilityBadge.BorderBrush = suitBorder;
            NodeSuitabilityText.Foreground = suitInk;
            NodeSuitabilityText.Text = badgeText;
            NodeSuitabilityBadge.ToolTip = !string.IsNullOrWhiteSpace(_state.SuitabilityDetail)
                ? _state.SuitabilityDetail
                : badgeText;
            NodeSuitabilityBadge.Visibility = Visibility.Visible;
            AutomationProperties.SetName(NodeSuitabilityBadge, badgeText);
        }
        if (NodeNav.IsChecked == true) RenderNodeDetails();
    }

    private void OpenNodeAssessment(object sender, RoutedEventArgs e)
    {
        NodeNav.IsChecked = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (_exiting || NodeNav.IsChecked != true) return;
            var card = AssessmentCard.Visibility == Visibility.Visible ? AssessmentCard : NodeOverview;
            card.UpdateLayout();
            var offset = Viewport.VerticalOffset + card.TranslatePoint(new Point(0, 0), Viewport).Y - 12;
            Viewport.ScrollToVerticalOffset(Math.Max(0, offset));
            card.Focus();
        });
    }

    private void BackToConnection(object sender, RoutedEventArgs e) => JumpToHomeCard(ConnectionDetailsCard, highlight: false);

    private void RouteClicked(object sender, RoutedEventArgs e)
    {
        if (_state.Issue == GuardIssue.ServiceDisabled) ToggleServiceClicked(sender, e);
        else if (NeedsDesktopRecovery(_state)) RecheckDesktop();
        else if (!_state.RulesOk) JumpToSettingsCard(ServiceSettingsCard);
        else if (Verified(_state) == GuardState.Blocked && _state.Issue is GuardIssue.PendingConnections or GuardIssue.OffTunnel)
            JumpToHomeCard(CompStatusCard, highlight: true);
        else if (Verified(_state) == GuardState.Blocked && _state.Issue == GuardIssue.HttpsProbe)
            RefreshProtectionClicked(sender, e);
        else if (Verified(_state) == GuardState.Blocked && _state.ProcessOk) ProxyNav.IsChecked = true;
        else OpenChecks(sender, e);
    }

    private void ProxyClicked(object sender, RoutedEventArgs e) => ProxyNav.IsChecked = true;
    private void JumpToEnvRiskClicked(object sender, RoutedEventArgs e) => JumpToHomeCard(EnvRiskCard, highlight: true);
    private void SettingsClicked(object sender, RoutedEventArgs e)
    {
        if (sender == HeroGuideSettingsBtn && Verified(_state) == GuardState.Blocked && _state.Issue == GuardIssue.ExitPolicy)
            JumpToSettingsCard(ExitPolicyCard);
        else
            SettingsNav.IsChecked = true;
    }

    private void JumpToServiceSettingsClicked(object sender, RoutedEventArgs e) => JumpToSettingsCard(ServiceSettingsCard);

    private void JumpToSettingsCard(Border card, FrameworkElement? target = null)
    {
        if (_exiting) return;
        SettingsNav.IsChecked = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (_exiting || SettingsPage.Visibility != Visibility.Visible) return;
            card.UpdateLayout();
            double top = (target ?? card).TranslatePoint(new Point(0, 0), Viewport).Y;
            Viewport.ScrollToVerticalOffset(Math.Max(0, Viewport.VerticalOffset + top - 12));
            PulseHighlight(card);
            target?.Focus();
        });
    }
    private void OpenChecks(object sender, RoutedEventArgs e)
    {
        ProtectionDetails.IsExpanded = true;
        CheckNav.IsChecked = true;
    }
    private void CheckClicked(object sender, RoutedEventArgs e) => QuickCheck();
    private void RefreshProtectionClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is not null) Run(_controller.CheckAsync);
    }
    private void LaunchClicked(object sender, RoutedEventArgs e) => RequestLaunch();
    private void LaunchCodeClicked(object sender, RoutedEventArgs e) => RequestLaunchCode();
    private void LaunchBrowserClicked(object sender, RoutedEventArgs e) => RequestLaunchBrowser();

    private bool ConfirmAuditLaunch(string question)
    {
        Restore();
        _confirming = true;
        UpdateActions();
        try
        {
            string notice = L10n.T(
                "保护服务处于隔离测试模式，完整保护尚未确认。请仅在隔离环境中使用测试账号，避免打开真实会话或敏感数据。",
                "The guard service is in isolated test mode. Full protection is unconfirmed. Use a test account in an isolated environment and avoid live sessions or sensitive data.",
                "Служба защиты работает в тестовом режиме. Полная защита не подтверждена. Используйте тестовую учётную запись в изолированной среде и не открывайте рабочие сеансы или конфиденциальные данные.");
            return MessageBox.Show(this, notice + "\n\n" + question,
                L10n.T("仅供隔离测试", "Isolated test only", "Только для изолированного теста"),
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
        }
        finally { _confirming = false; UpdateActions(); }
    }

    private void RequestLaunch()
    {
        if (_controller is null || !Launch.IsEnabled || _confirming) return;
        var initial = Verified(_state);
        if (initial == GuardState.Audit && !ConfirmAuditLaunch(L10n.T(
            "启动 Claude Desktop 测试？", "Launch Claude Desktop for testing?", "Запустить Claude Desktop для тестирования?"))) return;
        var latest = _controller.Current;
        if (_exiting || !Launch.IsEnabled || initial != Verified(latest) || !latest.ClaudeInstalled || latest.ClaudeRunning)
        {
            Notify(L10n.T("保护状态已变化，请重新检测后启动。", "Protection state changed. Verify again before launching.", "Статус защиты изменился. Повторите проверку перед запуском."));
            return;
        }
        Run(_controller.LaunchAsync, appLaunch: true);
    }

    private void RequestLaunchCode()
    {
        if (_controller is null || !LaunchCode.IsEnabled || _confirming || !Saved.ProtectClaudeCode) return;
        var initial = Verified(_state);
        if (initial == GuardState.Audit && !ConfirmAuditLaunch(L10n.T(
            "启动 Claude Code 测试？", "Launch Claude Code for testing?", "Запустить Claude Code для тестирования?"))) return;
        var latest = _controller.Current;
        if (_exiting || !LaunchCode.IsEnabled || !Saved.ProtectClaudeCode || initial != Verified(latest))
        {
            Notify(L10n.T("保护状态已变化，请重新检测后启动。", "Protection state changed. Verify again before launching.", "Статус защиты изменился. Повторите проверку перед запуском."));
            return;
        }
        Run(_controller.LaunchClaudeCodeAsync, appLaunch: true);
    }

    private void RequestLaunchBrowser()
    {
        if (_controller is null || !LaunchBrowser.IsEnabled || _confirming) return;
        var initial = Verified(_state);
        if (initial == GuardState.Audit && !ConfirmAuditLaunch(L10n.T(
            "打开安全登录浏览器进行测试？", "Open the secure sign-in browser for testing?", "Открыть защищённый браузер для тестового входа?"))) return;
        var latest = _controller.Current;
        if (_exiting || !LaunchBrowser.IsEnabled || initial != Verified(latest))
        {
            Notify(L10n.T("保护状态已变化，请重新检测后再打开安全登录浏览器。", "Protection state changed. Verify again before opening Safe Browser.", "Статус защиты изменился. Повторите проверку перед открытием браузера."));
            return;
        }
        Run(_controller.LaunchProtectedBrowserAsync);
    }

    private async void CleanOrphansClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _cleaningOrphans || _busy || _blocking || _exiting) return;
        var controller = _controller;
        _cleaningOrphans = true;
        UpdateActions();
        try
        {
            var res = await Task.Run(controller.CleanOrphanClaudeProcesses);
            if (_exiting) return;
            try { await Task.Run(controller.RefreshClaudeProcesses); }
            catch (Exception) { }
            if (_exiting) return;
            Update(controller.Current);
            if (HomeNav.IsChecked == true) RefreshConnections();
            Notify(res.Message);
        }
        catch (Exception)
        {
            if (!_exiting) Notify(L10n.T("清理残留进程失败，请检查进程权限或重试。", "Failed to clean orphan processes. Check permissions and retry.", "Не удалось очистить зависшие процессы. Проверьте права и повторите."));
        }
        finally
        {
            _cleaningOrphans = false;
            if (!_exiting) UpdateActions();
        }
    }

    private void ApplyOfflineCliIntegration()
    {
        string notInstalled = L10n.T("未安装", "Not Installed", "Не уст.");
        string installBtn = L10n.T("安装", "Install", "Установить");
        SetBadge(PsIntegrationBadge, PsIntegrationBadgeText, notInstalled, BadgeTone.Muted);
        PsIntegrationDetail.Text = L10n.T(
            "在 PowerShell $PROFILE 中注入 claude 保护包装函数，直接运行 claude 自动走专用通道。",
            "Injects a protected claude wrapper into PowerShell $PROFILE so running claude routes automatically through the tunnel.",
            "Добавляет защищённую функцию claude в PowerShell $PROFILE для автоматического выхода через туннель.");
        PsIntegrationButton.Content = installBtn;
        SetBadge(HookIntegrationBadge, HookIntegrationBadgeText, notInstalled, BadgeTone.Muted);
        HookIntegrationDetail.Text = L10n.T(
            "在 ~/.claude/settings.json 中写入 SessionStart 与 UserPromptSubmit 双重门禁 Hook，通道未就绪时自动拦截。",
            "Installs SessionStart and UserPromptSubmit gate hooks in ~/.claude/settings.json to block requests if the tunnel is not ready.",
            "Добавляет хуки SessionStart и UserPromptSubmit в ~/.claude/settings.json для блокировки при неготовом туннеле.");
        HookIntegrationButton.Content = installBtn;
        SetBadge(IdeEnvBadge, IdeEnvBadgeText, notInstalled, BadgeTone.Muted);
        IdeEnvDetail.Text = L10n.T(
            "向 ~/.claude/settings.json 同步固定端口代理与 7 项网络与隐私环境变量，覆盖 VS Code / Cursor / JetBrains 扩展。",
            "Syncs fixed-port proxy and 7 network and privacy variables to ~/.claude/settings.json for VS Code, Cursor, and JetBrains.",
            "Синхронизирует фиксированный порт и 7 защитных переменных в ~/.claude/settings.json для VS Code, Cursor и JetBrains.");
        IdeEnvButton.Content = installBtn;
        SetBadge(WslIntegrationBadge, WslIntegrationBadgeText, L10n.T("离线预览", "Preview", "Предпросмотр"), BadgeTone.Muted);
        WslIntegrationDetail.Text = L10n.T(
            "连接保护服务后将只读检测 WSL2 镜像网络与代理配置状态。",
            "Detects WSL2 mirrored networking and proxy configuration read-only once connected to the protection service.",
            "Определяет состояние зеркальной сети и прокси WSL2 после подключения службы защиты.");
        WslIntegrationDetail.Foreground = (Brush)FindResource("Secondary");
    }

    private void ApplyCliIntegrationStatus(IntegrationStatus status)
    {
        _cliIntegration = status;
        string installed = L10n.T("已安装", "Installed", "Установлено");
        string notInstalled = L10n.T("未安装", "Not Installed", "Не уст.");
        string installBtn = L10n.T("安装", "Install", "Установить");
        string uninstallBtn = L10n.T("卸载", "Remove", "Удалить");
        SetBadge(PsIntegrationBadge, PsIntegrationBadgeText, status.PowerShellInstalled ? installed : notInstalled,
            status.PowerShellInstalled ? BadgeTone.Ok : BadgeTone.Muted);
        PsIntegrationDetail.Text = string.IsNullOrWhiteSpace(status.PowerShellProfilePath)
            ? L10n.T("在 PowerShell $PROFILE 中管理 claude 保护包装函数。", "Manage the protected claude wrapper in PowerShell $PROFILE.", "Управление защищённой обёрткой claude в PowerShell $PROFILE.")
            : L10n.T($"配置文件：{status.PowerShellProfilePath}", $"Config: {status.PowerShellProfilePath}", $"Файл: {status.PowerShellProfilePath}");
        PsIntegrationButton.Content = status.PowerShellInstalled ? uninstallBtn : installBtn;

        SetBadge(HookIntegrationBadge, HookIntegrationBadgeText, status.HookInstalled ? installed : notInstalled,
            status.HookInstalled ? BadgeTone.Ok : BadgeTone.Muted);
        HookIntegrationDetail.Text = string.IsNullOrWhiteSpace(status.ClaudeSettingsPath)
            ? L10n.T("在 ~/.claude/settings.json 中管理 SessionStart + UserPromptSubmit 双重门禁 Hook。", "Manage SessionStart + UserPromptSubmit gate hooks in ~/.claude/settings.json.", "Управление хуками SessionStart + UserPromptSubmit в ~/.claude/settings.json.")
            : L10n.T($"配置文件：{status.ClaudeSettingsPath}", $"Config: {status.ClaudeSettingsPath}", $"Файл: {status.ClaudeSettingsPath}");
        HookIntegrationButton.Content = status.HookInstalled ? uninstallBtn : installBtn;

        SetBadge(IdeEnvBadge, IdeEnvBadgeText, status.IdeEnvInstalled ? L10n.T("已同步", "Synced", "Синхр.") : notInstalled,
            status.IdeEnvInstalled ? BadgeTone.Ok : BadgeTone.Muted);
        IdeEnvDetail.Text = Display(status.IdeEnvDetail,
            L10n.T("向 ~/.claude/settings.json 同步固定端口代理与 7 项网络与隐私环境变量。", "Sync fixed-port proxy and 7 network and privacy variables to ~/.claude/settings.json.", "Синхронизация порта прокси и 7 защитных переменных в ~/.claude/settings.json."));
        IdeEnvButton.Content = status.IdeEnvInstalled ? uninstallBtn : installBtn;

        var (wslLabel, wslTone) = status.WslUnknown ? (L10n.T("未知", "Unknown", "Нет данных"), BadgeTone.Muted)
            : !status.WslInstalled ? (L10n.T("未检测到", "Not Found", "Не найдено"), BadgeTone.Muted)
            : status.WslProxyWarning ? (L10n.T("需注意", "Attention", "Внимание"), BadgeTone.Warn)
            : (L10n.T("出口未核实", "Route unverified", "Маршрут не проверен"), BadgeTone.Info);
        SetBadge(WslIntegrationBadge, WslIntegrationBadgeText, wslLabel, wslTone);
        WslIntegrationDetail.Text = Display(status.WslDetail, L10n.T("未检测到 WSL2。", "WSL2 not detected.", "WSL2 не обнаружена."));
        WslIntegrationDetail.Foreground = status.WslProxyWarning ? WarnInk : (Brush)FindResource("Secondary");
    }

    private void RefreshCliIntegrationClicked(object sender, RoutedEventArgs e) => RefreshCliIntegration(notify: true);

    private async void RefreshCliIntegration(bool notify = false)
    {
        if (_controller is null)
        {
            ApplyOfflineCliIntegration();
            return;
        }
        if (_refreshingCli || _exiting) return;
        var controller = _controller;
        _refreshingCli = true;
        if (_cliIntegration is null)
        {
            string checking = L10n.T("检测中", "Checking", "Проверка");
            SetBadge(PsIntegrationBadge, PsIntegrationBadgeText, checking, BadgeTone.Muted);
            SetBadge(HookIntegrationBadge, HookIntegrationBadgeText, checking, BadgeTone.Muted);
            SetBadge(IdeEnvBadge, IdeEnvBadgeText, checking, BadgeTone.Muted);
            SetBadge(WslIntegrationBadge, WslIntegrationBadgeText, checking, BadgeTone.Muted);
            WslIntegrationDetail.Text = L10n.T("正在检测 PowerShell、Claude Hook、IDE 环境与 WSL2 集成状态…", "Checking PowerShell, Claude Hook, IDE env, and WSL2 integration status…", "Проверка интеграции PowerShell, Claude Hook, IDE и WSL2…");
            WslIntegrationDetail.Foreground = (Brush)FindResource("Secondary");
        }
        UpdateActions();
        try
        {
            var status = await Task.Run(controller.GetCliIntegrationStatus);
            if (_exiting) return;
            ApplyCliIntegrationStatus(status);
            if (notify) Notify(L10n.T("已刷新 CLI / Shell 集成状态。", "CLI / Shell integration status refreshed.", "Статус интеграции CLI / Shell обновлён."));
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                WslIntegrationDetail.Text = L10n.T("检测 CLI / Shell 集成状态失败，请点击「刷新集成状态」重试。", "Failed to check CLI / Shell integration status. Click Refresh to retry.", "Не удалось проверить интеграцию CLI / Shell. Нажмите «Обновить».");
                if (notify) Notify(L10n.T("刷新 CLI / Shell 集成状态失败。", "Failed to refresh CLI / Shell integration status.", "Ошибка обновления статуса интеграции CLI / Shell."));
            }
        }
        finally
        {
            _refreshingCli = false;
            if (!_exiting) UpdateActions();
        }
    }

    private async void ToggleIdeEnvClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _cliIntegration is null || _togglingCli || _refreshingCli || _busy || _exiting) return;
        var controller = _controller;
        bool install = !_cliIntegration.IdeEnvInstalled;
        _togglingCli = true;
        UpdateActions();
        try
        {
            var res = await Task.Run(() => controller.ToggleClaudeIdeEnv(install));
            if (_exiting) return;
            Notify(res.Message);
        }
        catch (Exception)
        {
            if (!_exiting) Notify(install
                ? L10n.T("同步 IDE 代理与隐私设置失败。", "Failed to sync IDE proxy and privacy settings.", "Не удалось синхронизировать переменные среды IDE.")
                : L10n.T("移除 IDE 代理与隐私设置失败。", "Failed to remove IDE proxy and privacy settings.", "Не удалось удалить переменные среды IDE."));
        }
        finally
        {
            _togglingCli = false;
            if (!_exiting)
            {
                UpdateActions();
                RefreshCliIntegration();
            }
        }
    }

    private void CopyEcosystemRulesClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || sender is not Button { Tag: string format }) return;
        string snippet = _controller.EcosystemRulesSnippet(format);
        if (string.IsNullOrWhiteSpace(snippet))
        {
            Notify(L10n.T("无法生成代理规则片段。", "Unable to generate proxy rule snippet.", "Не удалось сформировать фрагмент правил прокси."));
            return;
        }
        string label = format switch
        {
            "clash" => "Clash",
            "singbox" => "sing-box",
            "v2rayn" => "v2rayN",
            _ => format
        };
        try
        {
            Clipboard.SetText(snippet);
            Notify(L10n.T(
                $"已复制 {label} 规则（含 12 个 Claude 生态与风控验证域名）。",
                $"Copied {label} rules (12 Claude ecosystem & verification domains).",
                $"Скопированы правила {label} (12 доменов экосистемы Claude)."));
        }
        catch (Exception) { Notify(L10n.T("无法写入剪贴板，请重试。", "Unable to write to clipboard. Please retry.", "Не удалось записать в буфер обмена.")); }
    }

    private async void InspectCleanupClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _cleaningDesktop || _busy || _blocking || _exiting) return;
        var controller = _controller;
        _cleaningDesktop = true;
        CleanupSummaryText.Text = L10n.T("正在只读盘点本机 Claude Desktop 本地登录痕迹与缓存目录…", "Scanning Claude Desktop login traces and cache directories read-only…", "Сканирование каталогов входа и кэша Claude Desktop…");
        UpdateActions();
        try
        {
            var report = await Task.Run(controller.InspectDesktopCleanup);
            if (_exiting) return;
            _lastCleanupInspect = report;
            CleanupSummaryText.Text = FormatCleanupReport(report);
            Notify(report.Summary);
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                _lastCleanupInspect = null;
                CleanupSummaryText.Text = L10n.T("盘点本地登录痕迹失败，请检查文件权限后重试。", "Failed to audit local login traces. Check file permissions and retry.", "Не удалось проверить следы входа. Проверьте права доступа.");
                Notify(L10n.T("盘点本地登录痕迹失败。", "Failed to audit local login traces.", "Ошибка проверки следов входа."));
            }
        }
        finally
        {
            _cleaningDesktop = false;
            if (!_exiting) UpdateActions();
        }
    }

    private async void ApplyCleanupClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _cleaningDesktop || _busy || _blocking || _exiting) return;
        if (_lastCleanupInspect is not { Root.Length: > 0 } report || (report.TargetCount == 0 && report.StrippedConfigKeys.Length == 0))
            return;
        string sep = L10n.T("、", ", ", ", ");
        string keysLine = report.StrippedConfigKeys.Length > 0
            ? L10n.T($"\n将移除 config.json 登录键：{string.Join(sep, report.StrippedConfigKeys)}",
                $"\nWill strip config.json login keys: {string.Join(sep, report.StrippedConfigKeys)}",
                $"\nБудут удалены ключи входа config.json: {string.Join(sep, report.StrippedConfigKeys)}")
            : "";
        string preservedLine = report.PreservedFiles.Length > 0
            ? string.Join(sep, report.PreservedFiles)
            : L10n.T("claude_desktop_config.json、git-worktrees.json、Local State、Preferences 与 Claude Code 会话",
                "claude_desktop_config.json, git-worktrees.json, Local State, Preferences, and Claude Code sessions",
                "claude_desktop_config.json, git-worktrees.json, Local State, Preferences и сессии Claude Code");
        var decision = MessageBox.Show(this,
            L10n.T(
                $"目标目录：{report.Root}\n将清理 {report.TargetCount} 项缓存/登录残留（约 {FormatBytes(report.BytesReclaimed)}）{keysLine}\n\n完整保留并校验 SHA-256：{preservedLine}。\n清理前请先完全退出 Claude Desktop。\n\n确认执行安全清理？",
                $"Target directory: {report.Root}\nWill clean {report.TargetCount} cache/login item(s) (~{FormatBytes(report.BytesReclaimed)}){keysLine}\n\nPreserved & SHA-256 verified: {preservedLine}.\nMake sure Claude Desktop is completely closed first.\n\nProceed with safe cleanup?",
                $"Каталог: {report.Root}\nБудет очищено элементов: {report.TargetCount} (~{FormatBytes(report.BytesReclaimed)}){keysLine}\n\nБудут сохранены и проверены по SHA-256: {preservedLine}.\nПолностью закройте Claude Desktop перед очисткой.\n\nВыполнить очистку?"),
            L10n.T("确认清理本地登录痕迹", "Confirm Safe Login Trace Cleanup", "Подтвердить очистку следов входа"),
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (decision != MessageBoxResult.Yes) return;

        var controller = _controller;
        string root = report.Root;
        _cleaningDesktop = true;
        CleanupSummaryText.Text = L10n.T("正在安全清理本地登录痕迹并校验保留文件完整性…", "Cleaning login traces safely and verifying preserved files…", "Выполняется безопасная очистка и проверка сохранённых файлов…");
        UpdateActions();
        try
        {
            var applied = await Task.Run(() => controller.RunDesktopCleanup(root));
            if (_exiting) return;
            _lastCleanupInspect = applied.Applied ? null : report;
            CleanupSummaryText.Text = FormatCleanupReport(applied);
            Notify(applied.Summary);
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                CleanupSummaryText.Text = L10n.T("清理本地登录痕迹失败，请确认 Claude Desktop 已完全退出后重试。", "Cleanup failed. Ensure Claude Desktop is fully closed and retry.", "Ошибка очистки. Убедитесь, что Claude Desktop полностью закрыт.");
                Notify(L10n.T("清理本地登录痕迹失败。", "Failed to clean local login traces.", "Не удалось очистить следы входа."));
            }
        }
        finally
        {
            _cleaningDesktop = false;
            if (!_exiting) UpdateActions();
        }
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):F2} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):F2} GB";
    }

    private static string FormatCleanupReport(DesktopCleanupReport report)
    {
        string sep = L10n.T("、", ", ", ", ");
        var lines = new List<string> { report.Summary };
        if (!string.IsNullOrWhiteSpace(report.Root))
            lines.Add(L10n.T($"目标目录：{report.Root}", $"Target directory: {report.Root}", $"Каталог: {report.Root}"));
        if (report.DiscoveredRoots.Length > 1)
            lines.Add(L10n.T(
                $"已发现候选目录（{report.DiscoveredRoots.Length} 个）：{string.Join("；", report.DiscoveredRoots)}",
                $"Candidate directories ({report.DiscoveredRoots.Length}): {string.Join("; ", report.DiscoveredRoots)}",
                $"Найденные каталоги ({report.DiscoveredRoots.Length}): {string.Join("; ", report.DiscoveredRoots)}"));
        if (report.TargetCount > 0 || report.BytesReclaimed > 0)
        {
            string sample = report.Targets.Length > 0
                ? L10n.T(
                    $"（含 {string.Join(sep, report.Targets.Take(6))}{(report.Targets.Length > 6 ? " 等" : "")}）",
                    $" ({string.Join(sep, report.Targets.Take(6))}{(report.Targets.Length > 6 ? ", etc." : "")})",
                    $" ({string.Join(sep, report.Targets.Take(6))}{(report.Targets.Length > 6 ? " и др." : "")})")
                : "";
            lines.Add(report.Applied
                ? L10n.T($"已清理：{report.TargetCount} 项，约 {FormatBytes(report.BytesReclaimed)}{sample}",
                    $"Cleaned: {report.TargetCount} item(s), ~{FormatBytes(report.BytesReclaimed)}{sample}",
                    $"Очищено: {report.TargetCount}, ~{FormatBytes(report.BytesReclaimed)}{sample}")
                : L10n.T($"预计清理：{report.TargetCount} 项，约 {FormatBytes(report.BytesReclaimed)}{sample}",
                    $"To clean: {report.TargetCount} item(s), ~{FormatBytes(report.BytesReclaimed)}{sample}",
                    $"К очистке: {report.TargetCount}, ~{FormatBytes(report.BytesReclaimed)}{sample}"));
        }
        if (report.StrippedConfigKeys.Length > 0)
            lines.Add(report.Applied
                ? L10n.T($"已移除 config.json 登录键：{string.Join(sep, report.StrippedConfigKeys)}",
                    $"Removed config.json login keys: {string.Join(sep, report.StrippedConfigKeys)}",
                    $"Удалены ключи config.json: {string.Join(sep, report.StrippedConfigKeys)}")
                : L10n.T($"将移除 config.json 登录键：{string.Join(sep, report.StrippedConfigKeys)}",
                    $"Will strip config.json login keys: {string.Join(sep, report.StrippedConfigKeys)}",
                    $"Будут удалены ключи config.json: {string.Join(sep, report.StrippedConfigKeys)}"));
        if (report.PreservedFiles.Length > 0)
            lines.Add(L10n.T($"已确认保留：{string.Join(sep, report.PreservedFiles)}",
                $"Preserved: {string.Join(sep, report.PreservedFiles)}",
                $"Сохранено: {string.Join(sep, report.PreservedFiles)}"));
        return string.Join("\n", lines);
    }

    private async void TogglePowerShellClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _cliIntegration is null || _togglingCli || _refreshingCli || _busy || _exiting) return;
        var controller = _controller;
        bool install = !_cliIntegration.PowerShellInstalled;
        _togglingCli = true;
        UpdateActions();
        try
        {
            var res = await Task.Run(() => controller.TogglePowerShellIntegration(install));
            if (_exiting) return;
            Notify(res.Message);
        }
        catch (Exception)
        {
            if (!_exiting) Notify(install
                ? L10n.T("安装 PowerShell 包装函数失败。", "Failed to install PowerShell wrapper function.", "Не удалось установить обёртку PowerShell.")
                : L10n.T("卸载 PowerShell 包装函数失败。", "Failed to remove PowerShell wrapper function.", "Не удалось удалить обёртку PowerShell."));
        }
        finally
        {
            _togglingCli = false;
            if (!_exiting)
            {
                UpdateActions();
                RefreshCliIntegration();
            }
        }
    }

    private async void ToggleClaudeHookClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _cliIntegration is null || _togglingCli || _refreshingCli || _busy || _exiting) return;
        var controller = _controller;
        bool install = !_cliIntegration.HookInstalled;
        _togglingCli = true;
        UpdateActions();
        try
        {
            var res = await Task.Run(() => controller.ToggleClaudeHookIntegration(install));
            if (_exiting) return;
            Notify(res.Message);
        }
        catch (Exception)
        {
            if (!_exiting) Notify(install
                ? L10n.T("安装 Claude Code Hook 门禁失败。", "Failed to install Claude Code gate hooks.", "Не удалось установить Hook-фильтры Claude Code.")
                : L10n.T("卸载 Claude Code Hook 门禁失败。", "Failed to remove Claude Code gate hooks.", "Не удалось удалить Hook-фильтры Claude Code."));
        }
        finally
        {
            _togglingCli = false;
            if (!_exiting)
            {
                UpdateActions();
                RefreshCliIntegration();
            }
        }
    }

    private void CopyWslSnippetClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        string snippet = _controller.Wsl2ProxySnippet();
        if (string.IsNullOrWhiteSpace(snippet))
        {
            Notify(L10n.T("当前专用通道未就绪，且未设置固定端口。", "Dedicated tunnel is not ready and no fixed port is set.", "Выделенный туннель не готов и фиксированный порт не задан."));
            return;
        }
        try
        {
            Clipboard.SetText(snippet);
            Notify(L10n.T("已复制 WSL2 代理环境变量片段。请在 WSL2 终端粘贴运行。", "Copied WSL2 proxy env snippet. Paste and run it in your WSL2 terminal.", "Скопирован фрагмент прокси WSL2. Вставьте и выполните в терминале WSL2."));
        }
        catch (Exception) { Notify(L10n.T("无法写入剪贴板，请重试。", "Unable to write to clipboard. Please retry.", "Не удалось записать в буфер обмена.")); }
    }

    private void CopyProxyEnvClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        string snippet = _controller.ProxyEnvSnippet();
        if (string.IsNullOrWhiteSpace(snippet))
        {
            Notify(L10n.T("当前专用通道未就绪，且未设置固定端口。", "Dedicated tunnel is not ready and no fixed port is set.", "Выделенный туннель не готов и фиксированный порт не задан."));
            return;
        }
        try
        {
            Clipboard.SetText(snippet);
            Notify(L10n.T("已复制 PowerShell 代理变量命令。请在终端粘贴后运行 claude。", "Copied PowerShell proxy env commands. Paste in terminal before running claude.", "Скопированы команды прокси для PowerShell. Вставьте в терминале перед запуском claude."));
        }
        catch (Exception) { Notify(L10n.T("无法写入剪贴板，请重试。", "Unable to write to clipboard. Please retry.", "Не удалось записать в буфер обмена.")); }
    }

    private void CopySettingsEnvClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        string snippet = _controller.ClaudeSettingsEnvSnippet();
        if (string.IsNullOrWhiteSpace(snippet))
        {
            Notify(L10n.T("当前专用通道未就绪，且未设置固定端口。", "Dedicated tunnel is not ready and no fixed port is set.", "Выделенный туннель не готов и фиксированный порт не задан."));
            return;
        }
        try
        {
            Clipboard.SetText(snippet);
            Notify(L10n.T("已复制 ~/.claude/settings.json 代理片段（含 HTTP_PROXY / HTTPS_PROXY / NO_PROXY）。", "Copied ~/.claude/settings.json proxy env snippet (HTTP_PROXY / HTTPS_PROXY / NO_PROXY).", "Скопирован фрагмент ~/.claude/settings.json (HTTP_PROXY / HTTPS_PROXY / NO_PROXY)."));
        }
        catch (Exception) { Notify(L10n.T("无法写入剪贴板，请重试。", "Unable to write to clipboard. Please retry.", "Не удалось записать в буфер обмена.")); }
    }

    private static string DesktopNotFound => L10n.T(
        "未检测到 Claude Desktop。安装后，保护服务会自动核验。",
        "Claude Desktop was not found. The service will verify it automatically after installation.",
        "Claude Desktop не обнаружен. Служба автоматически проверит его после установки.");

    // An unavailable service supplies zero counters, even when Claude is installed.
    private static (string Label, string Detail)? ProtectionNotice(Dashboard state)
    {
        if (state.Issue == GuardIssue.ServiceDisabled)
            return (L10n.T("保护已停用", "Protection off", "Отключено"),
                L10n.T("保护服务已停用，程序可能直接联网。", "Protection is off. The app may connect directly.",
                    "Служба отключена. Приложение может выйти в сеть напрямую."));
        if (!state.RulesOk && state.CheckedAt is null)
            return (L10n.T("待检测", "Pending", "Ожидание"),
                L10n.T("等待保护服务确认阻断规则。", "Waiting for the service to confirm blocking rules.",
                    "Ожидание подтверждения правил блокировки службой."));
        if (!state.RulesOk)
            return (L10n.T("保护待确认", "Unverified", "Не проверено"),
                L10n.T("尚未确认阻断规则，请检查保护服务。", "Blocking rules are unconfirmed. Check the guard service.",
                    "Правила блокировки не подтверждены. Проверьте службу защиты."));
        return null;
    }

    private void UpdateSidebarClaudeCode(Dashboard next)
    {
        var notice = ProtectionNotice(next);
        if (notice is not null || !Saved.ProtectClaudeCode)
        {
            ClaudeCodeStatus.Text = notice?.Label ?? L10n.T("已关闭", "Disabled", "Отключено");
            ClaudeCodeStatus.ToolTip = notice?.Detail ?? L10n.T("已在设置中关闭 Claude Code / CLI 保护", "Claude Code / CLI protection is disabled in Settings", "Защита Claude Code / CLI отключена в настройках");
            ClaudeCodeStatus.Visibility = Visibility.Visible;
            ClaudeCodeSep.Visibility = Visibility.Collapsed;
            ClaudeCodeInvalidButton.Visibility = Visibility.Collapsed;
            return;
        }
        if (next.ClaudeCodeInvalid > 0)
        {
            if (next.ClaudeCodeRunning)
            {
                ClaudeCodeStatus.Text = next.ClaudeCodeAllowed > 0
                    ? L10n.T($"运行中 · {next.ClaudeCodeAllowed}", $"Running · {next.ClaudeCodeAllowed}", $"Активен · {next.ClaudeCodeAllowed}")
                    : L10n.T("正在运行", "Running", "Запущен");
                ClaudeCodeStatus.ToolTip = next.ClaudeCodeAllowed > 0
                    ? L10n.T($"正在运行 · 已验签 {next.ClaudeCodeAllowed} 个，异常 {next.ClaudeCodeInvalid} 个", $"Running · {next.ClaudeCodeAllowed} verified, {next.ClaudeCodeInvalid} invalid", $"Активен · проверено: {next.ClaudeCodeAllowed}, ошибок: {next.ClaudeCodeInvalid}")
                    : L10n.T($"正在运行 · 签名异常 {next.ClaudeCodeInvalid} 个", $"Running · {next.ClaudeCodeInvalid} invalid signature(s)", $"Активен · ошибок подписи: {next.ClaudeCodeInvalid}");
                ClaudeCodeStatus.Visibility = Visibility.Visible;
                ClaudeCodeSep.Visibility = Visibility.Visible;
                ClaudeCodeInvalidLabel.Text = L10n.T($"异常 {next.ClaudeCodeInvalid} ›", $"Invalid {next.ClaudeCodeInvalid} ›", $"Ошибки {next.ClaudeCodeInvalid} ›");
            }
            else if (next.ClaudeCodeAllowed > 0)
            {
                ClaudeCodeStatus.Text = L10n.T($"已验签 {next.ClaudeCodeAllowed}", $"Verified {next.ClaudeCodeAllowed}", $"Пров. {next.ClaudeCodeAllowed}");
                ClaudeCodeStatus.ToolTip = L10n.T($"已验签 {next.ClaudeCodeAllowed} 个，异常 {next.ClaudeCodeInvalid} 个", $"{next.ClaudeCodeAllowed} verified, {next.ClaudeCodeInvalid} invalid", $"Проверено: {next.ClaudeCodeAllowed}, ошибок: {next.ClaudeCodeInvalid}");
                ClaudeCodeStatus.Visibility = Visibility.Visible;
                ClaudeCodeSep.Visibility = Visibility.Visible;
                ClaudeCodeInvalidLabel.Text = L10n.T($"异常 {next.ClaudeCodeInvalid} ›", $"Invalid {next.ClaudeCodeInvalid} ›", $"Ошибки {next.ClaudeCodeInvalid} ›");
            }
            else
            {
                ClaudeCodeStatus.Text = "";
                ClaudeCodeStatus.ToolTip = null;
                ClaudeCodeStatus.Visibility = Visibility.Collapsed;
                ClaudeCodeSep.Visibility = Visibility.Collapsed;
                ClaudeCodeInvalidLabel.Text = L10n.T($"签名异常 {next.ClaudeCodeInvalid} ›", $"Invalid {next.ClaudeCodeInvalid} ›", $"Ошибки {next.ClaudeCodeInvalid} ›");
            }
            ClaudeCodeInvalidButton.Visibility = Visibility.Visible;
            return;
        }
        ClaudeCodeStatus.Text = next.ClaudeCodeRunning ? L10n.T("正在运行", "Running", "Запущен")
            : next.CheckedAt is null && next.ClaudeCodeAllowed == 0 ? L10n.T("待检测", "Pending", "Ожидание")
            : next.ClaudeCodeAllowed > 0 ? L10n.T($"已验签 {next.ClaudeCodeAllowed} 个", $"{next.ClaudeCodeAllowed} verified", $"Проверено: {next.ClaudeCodeAllowed}")
            : L10n.T("未发现安装", "Not found", "Не найдено");
        ClaudeCodeStatus.ToolTip = ClaudeCodeStatus.Text;
        ClaudeCodeStatus.Visibility = Visibility.Visible;
        ClaudeCodeSep.Visibility = Visibility.Collapsed;
        ClaudeCodeInvalidButton.Visibility = Visibility.Collapsed;
    }

    private void ClearHighlightCard()
    {
        if (_highlightedCard is null) return;
        _highlightedCard.ClearValue(Border.BorderBrushProperty);
        _highlightedCard.ClearValue(Border.BorderThicknessProperty);
        _highlightedCard = null;
    }

    private void PulseHighlight(Border card)
    {
        _claudeHighlightTimer.Stop();
        ClearHighlightCard();
        _highlightedCard = card;
        card.BorderBrush = HighlightBorderBrush;
        card.BorderThickness = new Thickness(1.6);
        _claudeHighlightTimer.Start();
    }

    private void ClaudeCodeInvalidClicked(object sender, RoutedEventArgs e) => JumpToHomeCard(CompStatusCard, highlight: true);

    private void ClaudeCodeStatusClicked(object sender, MouseButtonEventArgs e)
    {
        if (_exiting) return;
        JumpToHomeCard(CompStatusCard, highlight: _state.ClaudeCodeInvalid > 0);
    }

    private void JumpToHomeCard(Border targetCard, bool highlight)
    {
        if (_exiting) return;
        bool alreadyOnHome = HomeNav.IsChecked == true;
        HomeNav.IsChecked = true;
        if (alreadyOnHome)
        {
            RefreshConnections();
            RefreshClaudeCodeSummary();
        }
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (_exiting || HomePage.Visibility != Visibility.Visible) return;
            targetCard.UpdateLayout();
            double relativeTop = targetCard.TranslatePoint(new Point(0, 0), Viewport).Y;
            double targetOffset = Math.Max(0, Viewport.VerticalOffset + relativeTop - 12);
            Viewport.ScrollToVerticalOffset(targetOffset);
            if (highlight) PulseHighlight(targetCard);
        });
    }

    private void JumpToClaudeCodeSettingsClicked(object sender, RoutedEventArgs e)
    {
        if (_exiting) return;
        bool alreadyOnSettings = SettingsNav.IsChecked == true;
        SettingsNav.IsChecked = true;
        if (alreadyOnSettings) RefreshClaudeCodeSummary();
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (_exiting || SettingsPage.Visibility != Visibility.Visible) return;
            ClaudeCodeCard.UpdateLayout();
            double relativeTop = ClaudeCodeCard.TranslatePoint(new Point(0, 0), Viewport).Y;
            double targetOffset = Math.Max(0, Viewport.VerticalOffset + relativeTop - 12);
            Viewport.ScrollToVerticalOffset(targetOffset);
            PulseHighlight(ClaudeCodeCard);
        });
    }

    private void JumpToCliIntegrationClicked(object sender, RoutedEventArgs e)
    {
        if (_exiting) return;
        bool alreadyOnSettings = SettingsNav.IsChecked == true;
        SettingsNav.IsChecked = true;
        if (alreadyOnSettings) RefreshCliIntegration();
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (_exiting || SettingsPage.Visibility != Visibility.Visible) return;
            CliIntegrationSection.UpdateLayout();
            double relativeTop = CliIntegrationSection.TranslatePoint(new Point(0, 0), Viewport).Y;
            double targetOffset = Math.Max(0, Viewport.VerticalOffset + relativeTop - 16);
            Viewport.ScrollToVerticalOffset(targetOffset);
            PulseHighlight(ClaudeCodeCard);
        });
    }

    private void JumpToMcpProxyClicked(object sender, RoutedEventArgs e)
    {
        if (_exiting) return;
        bool alreadyOnSettings = SettingsNav.IsChecked == true;
        SettingsNav.IsChecked = true;
        if (alreadyOnSettings) RefreshMcpServers();
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (_exiting || SettingsPage.Visibility != Visibility.Visible) return;
            McpProxyCard.UpdateLayout();
            double relativeTop = McpProxyCard.TranslatePoint(new Point(0, 0), Viewport).Y;
            double targetOffset = Math.Max(0, Viewport.VerticalOffset + relativeTop - 12);
            Viewport.ScrollToVerticalOffset(targetOffset);
            PulseHighlight(McpProxyCard);
        });
    }

    private void ApplyOfflineMcpServers()
    {
        _mcpServers = Array.Empty<McpServerEntry>();
        McpSummaryText.Text = L10n.T(
            "离线预览模式：连接保护服务后将自动扫描 Claude Desktop 与 ~/.claude.json 中的本地 MCP 服务列表，并支持按需勾选定向代理与无损还原。",
            "Offline preview: once connected to the guard service, local MCP servers in Claude Desktop and ~/.claude.json are scanned automatically for per-server proxy routing and lossless restore.",
            "Автономный предпросмотр: после подключения службы локальные MCP-серверы из Claude Desktop и ~/.claude.json сканируются автоматически с поддержкой проксирования и безопасного отката.");
        McpServerList.ItemsSource = null;
        McpServerList.Visibility = Visibility.Collapsed;
    }

    private void RenderMcpServerList(IReadOnlyList<McpServerEntry> entries, bool interactive = true)
    {
        _mcpServers = entries;
        if (entries.Count == 0)
        {
            McpSummaryText.Text = L10n.T(
                "未在 Claude Desktop 配置或 ~/.claude.json 中发现 mcpServers 配置。新增本地 MCP 后点击「刷新列表」即可按需配置定向代理。",
                "No mcpServers entries found in Claude Desktop config or ~/.claude.json. Click \"Refresh List\" after adding local MCP servers.",
                "Записи mcpServers не найдены в конфигурации Claude Desktop или ~/.claude.json. Нажмите «Обновить список» после добавления локальных MCP.");
            McpServerList.ItemsSource = null;
            McpServerList.Visibility = Visibility.Collapsed;
            return;
        }
        int enabledCount = entries.Count(e => e.ProxyEnabled);
        McpSummaryText.Text = enabledCount > 0
            ? L10n.T(
                $"共发现 {entries.Count} 个本地 MCP 服务：已为 {enabledCount} 个启用定向代理，其余保持原样不改动。",
                $"Found {entries.Count} local MCP servers: {enabledCount} routed through the dedicated proxy, others untouched.",
                $"Найдено локальных MCP-серверов: {entries.Count}; прокси включён для {enabledCount}, остальные без изменений.")
            : L10n.T(
                $"共发现 {entries.Count} 个本地 MCP 服务：当前全部保持原样（未注入代理）。仅需为要经专用通道出海的 MCP 勾选。",
                $"Found {entries.Count} local MCP servers: all untouched (no proxy injected). Enable only for MCP servers that need dedicated-tunnel egress.",
                $"Найдено локальных MCP-серверов: {entries.Count}; все без изменений (прокси не добавлен). Включайте только для серверов, которым нужен выход через туннель.");
        bool canToggle = interactive && _controller is not null && !_busy && !_togglingMcp && !_refreshingMcp;
        var rows = entries.Select(e =>
        {
            bool isDesktop = e.Source.Contains("Desktop", StringComparison.OrdinalIgnoreCase);
            string portLabel = ExtractProxyHostPort(e.CurrentProxyUrl);
            return new McpRowItem(
                e.Source, e.ConfigPath, e.Name,
                Display(e.CommandSummary, L10n.T("（未识别启动命令）", "(Unrecognized launch command)", "(Команда запуска не распознана)")),
                e.ProxyEnabled, canToggle,
                isDesktop ? "#EBF5F3" : "#E5F0FE",
                isDesktop ? "#0F6152" : "#215684",
                e.ProxyEnabled ? "#F4FAF8" : "#F8FAFB",
                e.ProxyEnabled ? "#BDE2D8" : "#E3ECEE",
                e.SuggestedRemote ? Visibility.Visible : Visibility.Collapsed,
                e.ProxyEnabled && portLabel.Length > 0 ? Visibility.Visible : Visibility.Collapsed,
                portLabel);
        }).ToArray();
        if (McpServerList.ItemsSource is not McpRowItem[] prev || !prev.SequenceEqual(rows))
            McpServerList.ItemsSource = rows;
        McpServerList.Visibility = Visibility.Visible;
    }

    private static string ExtractProxyHostPort(string? proxyUrl)
    {
        if (string.IsNullOrWhiteSpace(proxyUrl)) return "";
        if (Uri.TryCreate(proxyUrl.Trim(), UriKind.Absolute, out var uri) && uri.Port > 0)
            return $"{uri.Host}:{uri.Port}";
        return proxyUrl.Trim();
    }

    private void RefreshMcpClicked(object sender, RoutedEventArgs e) => RefreshMcpServers(notify: true);

    private async void RefreshMcpServers(bool notify = false)
    {
        if (_controller is null)
        {
            ApplyOfflineMcpServers();
            return;
        }
        if (_refreshingMcp || _exiting) return;
        var controller = _controller;
        _refreshingMcp = true;
        if (string.IsNullOrWhiteSpace(McpSummaryText.Text))
            McpSummaryText.Text = L10n.T("正在扫描 Claude Desktop 与 Claude Code 的本地 MCP 服务列表…", "Scanning local MCP servers from Claude Desktop and Claude Code…", "Сканирование локальных MCP-серверов Claude Desktop и Claude Code…");
        UpdateActions();
        try
        {
            var entries = await Task.Run(controller.DiscoverMcpServers);
            if (_exiting) return;
            RenderMcpServerList(entries);
            if (notify) Notify(L10n.T($"已刷新本地 MCP 列表（共 {entries.Count} 个）。", $"Refreshed local MCP list ({entries.Count} found).", $"Список локальных MCP обновлён (найдено: {entries.Count})."));
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                McpSummaryText.Text = L10n.T("读取本地 MCP 配置失败，请检查配置文件权限后重试。", "Failed to read local MCP configuration. Check file permissions and retry.", "Не удалось прочитать конфигурацию MCP. Проверьте права доступа и повторите.");
                if (notify) Notify(L10n.T("刷新本地 MCP 列表失败。", "Failed to refresh local MCP list.", "Не удалось обновить список локальных MCP."));
            }
        }
        finally
        {
            _refreshingMcp = false;
            if (!_exiting)
            {
                RenderMcpServerList(_mcpServers);
                UpdateActions();
            }
        }
    }

    private async void McpProxyToggled(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { Tag: McpRowItem row } || _controller is null || _togglingMcp || _refreshingMcp || _busy || _exiting)
            return;
        bool enable = !row.ProxyEnabled;
        var controller = _controller;
        _togglingMcp = true;
        RenderMcpServerList(_mcpServers);
        UpdateActions();
        try
        {
            var res = await controller.ToggleMcpServerProxyAsync(row.ConfigPath, row.Name, enable);
            if (_exiting) return;
            if (res.AssignedFixedPort is int assignedPort and >= 30000 and <= 46000)
            {
                bool prevLoading = _loading;
                _loading = true;
                try { FixedPortBox.Text = assignedPort.ToString(); }
                finally { _loading = prevLoading; }
            }
            var entries = await Task.Run(controller.DiscoverMcpServers);
            if (_exiting) return;
            RenderMcpServerList(entries);
            Notify(res.Message);
        }
        catch (Exception)
        {
            if (!_exiting) Notify(enable
                ? L10n.T("启用本地 MCP 定向代理失败。", "Failed to enable dedicated proxy for local MCP.", "Не удалось включить прокси для локального MCP.")
                : L10n.T("关闭本地 MCP 定向代理失败。", "Failed to disable dedicated proxy for local MCP.", "Не удалось отключить прокси для локального MCP."));
        }
        finally
        {
            _togglingMcp = false;
            if (!_exiting)
            {
                RenderMcpServerList(_mcpServers);
                UpdateActions();
            }
        }
    }

    private async void RestoreAllMcpClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _togglingMcp || _refreshingMcp || _busy || _exiting) return;
        if (MessageBox.Show(this,
            L10n.T(
                "将无损还原所有由 ProxyProtect-Claude 启用定向代理的 MCP 环境变量配置（保留您原有的其他环境变量与非代理 MCP）。修改后重启 Claude 客户端生效。\n\n确认全部还原？",
                "This will losslessly restore all MCP proxy env settings added by ProxyProtect-Claude (preserving your other env variables and non-proxied MCP servers). Restart Claude to apply.\n\nRestore all?",
                "Все настройки прокси MCP, добавленные ProxyProtect-Claude, будут безопасно удалены (остальные переменные и MCP-серверы не затронутся). Перезапустите Claude для применения.\n\nВосстановить все?"),
            L10n.T("还原全部 MCP 代理配置", "Restore All MCP Proxy Configs", "Восстановление прокси MCP"), MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
            return;
        var controller = _controller;
        _togglingMcp = true;
        RenderMcpServerList(_mcpServers);
        UpdateActions();
        try
        {
            var res = await Task.Run(controller.RestoreAllMcpProxies);
            if (_exiting) return;
            var entries = await Task.Run(controller.DiscoverMcpServers);
            if (_exiting) return;
            RenderMcpServerList(entries);
            Notify(res.Message);
        }
        catch (Exception)
        {
            if (!_exiting) Notify(L10n.T("还原本地 MCP 代理配置失败，请检查文件权限后重试。", "Failed to restore local MCP proxy settings. Check file permissions and retry.", "Не удалось откатить настройки прокси MCP. Проверьте права доступа и повторите."));
        }
        finally
        {
            _togglingMcp = false;
            if (!_exiting)
            {
                RenderMcpServerList(_mcpServers);
                UpdateActions();
            }
        }
    }

    private void OpenClaudeCodeFolderClicked(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string rawPath } || string.IsNullOrWhiteSpace(rawPath)) return;
        string path = rawPath.Trim();
        if (path.Contains('"') || path.Any(char.IsControl) || !Path.IsPathFullyQualified(path))
        {
            Notify(L10n.T("文件路径无效，无法打开所在目录。", "Invalid file path; cannot open folder.", "Недопустимый путь к файлу; невозможно открыть папку."));
            return;
        }
        try
        {
            string explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            if (File.Exists(path))
            {
                using var _ = Process.Start(new ProcessStartInfo(explorer)
                {
                    UseShellExecute = false,
                    Arguments = $"/select,\"{path}\""
                });
                return;
            }
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
            {
                using var _ = Process.Start(new ProcessStartInfo(explorer)
                {
                    UseShellExecute = false,
                    ArgumentList = { dir }
                });
                return;
            }
            Notify(L10n.T("目标文件或目录已不存在。", "Target file or folder no longer exists.", "Указанный файл или папка больше не существуют."));
        }
        catch (Exception)
        {
            Notify(L10n.T("无法在资源管理器中打开所在目录。", "Unable to open folder in File Explorer.", "Не удалось открыть папку в Проводнике."));
        }
    }

    private void CopyClaudeCodeFixClicked(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string rawCmd } || string.IsNullOrWhiteSpace(rawCmd)) return;
        string cmd = rawCmd.Trim();
        try
        {
            Clipboard.SetText(cmd);
            Notify(L10n.T($"已复制命令：{cmd}", $"Copied command: {cmd}", $"Команда скопирована: {cmd}"));
        }
        catch (Exception)
        {
            Notify(L10n.T("复制命令失败，请稍后重试。", "Failed to copy command. Please try again.", "Не удалось скопировать команду. Повторите попытку."));
        }
    }

    private static (string Explanation, string Advice, string Cmd1Label, string Cmd1, string Cmd2Label, string Cmd2) BuildClaudeCodeAdvice(
        ClaudeCodeBinary binary, int validCount)
    {
        string detail = binary.Detail ?? "";
        bool changedDuringVerify = detail.Contains("校验期间发生变化", StringComparison.Ordinal) ||
            detail.Contains("changed during", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("изменился во время", StringComparison.OrdinalIgnoreCase);
        bool revoked = detail.Contains("吊销", StringComparison.Ordinal) ||
            detail.Contains("明确拒绝", StringComparison.Ordinal) ||
            detail.Contains("revoked", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("distrusted", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("отозван", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("явно отклонён", StringComparison.OrdinalIgnoreCase);
        bool expiredOrUntrusted = detail.Contains("过期", StringComparison.Ordinal) ||
            detail.Contains("不受系统信任", StringComparison.Ordinal) ||
            detail.Contains("expired", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("untrusted", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("истёк", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("доверием", StringComparison.OrdinalIgnoreCase);
        bool hashMismatch = detail.Contains("哈希", StringComparison.Ordinal) ||
            detail.Contains("损坏", StringComparison.Ordinal) ||
            detail.Contains("受损", StringComparison.Ordinal) ||
            detail.Contains("无效", StringComparison.Ordinal) ||
            detail.Contains("hash", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("corrupt", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("invalid", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("хэш", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("повреждён", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("недействительн", StringComparison.OrdinalIgnoreCase);
        bool unsigned = detail.Contains("未包含有效的数字签名", StringComparison.Ordinal) ||
            detail.Contains("无签名", StringComparison.Ordinal) ||
            detail.Contains("未签名", StringComparison.Ordinal) ||
            detail.Contains("not signed", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("missing valid", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("no valid digital signature", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("отсутствует действительная", StringComparison.OrdinalIgnoreCase);
        bool wrongSigner = detail.Contains("Anthropic", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("签发", StringComparison.Ordinal) ||
            detail.Contains("签名者", StringComparison.Ordinal) ||
            detail.Contains("非 Claude", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("signed by", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("official Claude", StringComparison.OrdinalIgnoreCase) ||
            detail.Contains("официальным", StringComparison.OrdinalIgnoreCase);

        string cause =
            changedDuringVerify
                ? L10n.T(
                    "文件在校验期间发生变化，请等待写入完成后点击「刷新状态」复检",
                    "The file changed during verification. Select Refresh Status when the update finishes",
                    "Файл изменился во время проверки. После обновления нажмите «Обновить статус»")
            : revoked
                ? L10n.T(
                    "该文件的签名证书已被吊销或被系统策略明确拒绝",
                    "The signing certificate was revoked or explicitly rejected by system policy",
                    "Сертификат подписи отозван или отклонён системной политикой")
            : expiredOrUntrusted
                ? L10n.T(
                    "该文件的签名证书已过期或不受 Windows 信任，建议升级到官方最新版",
                    "The certificate has expired or is not trusted by Windows. Install the latest official version",
                    "Срок действия сертификата истёк или Windows ему не доверяет. Установите последнюю официальную версию")
            : hashMismatch
                ? L10n.T(
                    "文件未通过完整性校验，可能已损坏或被修改",
                    "The integrity check failed. The file may be damaged or modified",
                    "Проверка целостности не пройдена. Возможно, файл повреждён или изменён")
            : unsigned
                ? L10n.T(
                    "该文件缺少有效的数字签名",
                    "This file has no valid digital signature",
                    "У файла нет действительной цифровой подписи")
            : wrongSigner
                ? L10n.T(
                    "文件签名与 Anthropic, PBC 不匹配",
                    "The file signature does not match Anthropic, PBC",
                    "Подпись файла не соответствует Anthropic, PBC")
            : L10n.T(
                "该文件未通过 Windows 签名校验",
                "Windows could not verify the file signature",
                "Windows не удалось проверить подпись файла");

        string suffix = validCount > 0
            ? L10n.T("。请使用已通过签名校验的副本。", ". Use a verified copy.", ". Используйте проверенную копию.")
            : L10n.T("。请先修复或重装官方版本。", ". Repair or reinstall the official build first.", ". Сначала восстановите или переустановите официальную сборку.");
        string explanation = cause + suffix;

        string uninstallOld = L10n.T("卸载旧版", "Uninstall Old", "Удалить старую");
        string reinstallOver = L10n.T("重装覆盖", "Reinstall", "Переустановить");
        string forceUpgrade = L10n.T("强制升级", "Force Upgrade", "Обновить (--force)");
        string upgradeReplace = L10n.T("升级替换", "Upgrade", "Обновить");

        string src = (binary.Source ?? "").Trim();
        if (src.StartsWith("WinGet", StringComparison.OrdinalIgnoreCase))
        {
            string wingetAdvice = hashMismatch
                ? L10n.T(
                    "处理建议：因便携包文件哈希已变化，WinGet 默认会拒绝卸载，加 --force 即可卸载旧版或强制升级覆盖：",
                    "Recommended fix: WinGet refuses to uninstall when the portable hash changes; pass --force to remove or overwrite:",
                    "Рекомендация: из-за несовпадения хэша WinGet откажет без флага --force — используйте его для удаления или обновления:")
                : L10n.T(
                    "处理建议：如不再需要此旧版 WinGet 便携包，可在终端使用 --force 卸载旧版或强制升级覆盖：",
                    "Recommended fix: if you no longer need this WinGet copy, remove or force-upgrade it in terminal:",
                    "Рекомендация: если эта копия WinGet не нужна, удалите или принудительно обновите её в терминале:");
            return (explanation,
                wingetAdvice,
                uninstallOld, "winget uninstall Anthropic.ClaudeCode --force",
                forceUpgrade, "winget upgrade Anthropic.ClaudeCode --force");
        }
        if (src.Equals("npm", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("nvm", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("fnm", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：可在终端卸载该旧版全局包，或重装最新版本覆盖：", "Recommended fix: uninstall this old global package or reinstall latest in terminal:", "Рекомендация: удалите старый глобальный пакет или переустановите последнюю версию:"),
                uninstallOld, "npm uninstall -g @anthropic-ai/claude-code",
                reinstallOver, "npm install -g @anthropic-ai/claude-code@latest");
        if (src.Equals("pnpm", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：可在终端卸载该旧版全局包，或重装最新版本覆盖：", "Recommended fix: uninstall this old global package or reinstall latest in terminal:", "Рекомендация: удалите старый глобальный пакет или переустановите последнюю версию:"),
                uninstallOld, "pnpm remove -g @anthropic-ai/claude-code",
                reinstallOver, "pnpm add -g @anthropic-ai/claude-code@latest");
        if (src.Equals("Bun", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：可在终端卸载该旧版全局包，或重装最新版本覆盖：", "Recommended fix: uninstall this old global package or reinstall latest in terminal:", "Рекомендация: удалите старый глобальный пакет или переустановите последнюю версию:"),
                uninstallOld, "bun remove -g @anthropic-ai/claude-code",
                reinstallOver, "bun add -g @anthropic-ai/claude-code@latest");
        if (src.Equals("Volta", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：请在终端重装最新官方版本覆盖该文件：", "Recommended fix: reinstall the latest official version via Volta:", "Рекомендация: переустановите последнюю официальную версию через Volta:"),
                reinstallOver, "volta install @anthropic-ai/claude-code@latest",
                "", "");
        if (src.Equals("Scoop", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：如不再需要可卸载，或升级覆盖受损文件：", "Recommended fix: uninstall or upgrade via Scoop to replace the damaged file:", "Рекомендация: удалите или обновите пакет через Scoop:"),
                uninstallOld, "scoop uninstall claude-code",
                upgradeReplace, "scoop update claude-code");
        if (src.Equals("Desktop 内置", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：请在 Windows 中修复或重新安装最新版 Claude Desktop，替换受损的内置组件。", "Recommended fix: repair or reinstall the latest Claude Desktop in Windows to replace the bundled binary.", "Рекомендация: восстановите или переустановите последнюю версию Claude Desktop в Windows."),
                "", "", "", "");
        if (src.Equals("编辑器扩展", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("JetBrains 插件", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：请在对应编辑器的扩展/插件市场中更新或重新安装 Anthropic Claude Code 插件。", "Recommended fix: update or reinstall the Anthropic Claude Code extension/plugin inside your IDE marketplace.", "Рекомендация: обновите или переустановите расширение Anthropic Claude Code в вашей IDE."),
                "", "", "", "");
        if (src.Equals("原生安装", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("本地安装", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                L10n.T("处理建议：请重新运行 Anthropic 官方安装程序覆盖受损文件，或点击右上角「打开目录」检查/清理旧文件。", "Recommended fix: re-run the official Anthropic installer to overwrite this file, or click \"Open Folder\" to inspect/remove it.", "Рекомендация: перезапустите официальный установщик Anthropic или нажмите «Открыть папку» для проверки/удаления файла."),
                "", "", "", "");
        return (explanation,
            L10n.T("处理建议：请确认该文件来自 Anthropic 官方渠道；如不再使用，可点击「打开目录」核查，或在「设置 → 额外 claude.exe 路径」中删去该路径。", "Recommended fix: verify this binary comes from Anthropic; if unused, inspect via \"Open Folder\" or remove it from Settings → Extra claude.exe Paths.", "Рекомендация: убедитесь, что файл из официального источника Anthropic; при необходимости проверьте папку или удалите путь в «Настройки → Доп. пути claude.exe»."),
            "", "", "", "");
    }

    private void RenderClaudeCodeList(IReadOnlyList<ClaudeCodeBinary> discovered)
    {
        _claudeCodeBinaries = discovered;
        ClaudeCodeSummary.Text = FormatClaudeCodeSummary(discovered);
        if (discovered.Count == 0)
        {
            ClaudeCodeList.ItemsSource = ConnClaudeCodeList.ItemsSource = null;
            ClaudeCodeList.Visibility = ConnClaudeCodeList.Visibility = Visibility.Collapsed;
            return;
        }
        int validCount = discovered.Count(b => b.SignatureValid);
        var items = discovered
            .OrderBy(b => b.SignatureValid ? 1 : 0)
            .ThenBy(b => b.Source, StringComparer.OrdinalIgnoreCase)
            .ThenBy(b => b.Path, StringComparer.OrdinalIgnoreCase)
            .Select(b =>
            {
                string sourceLabel = ClaudeCode.FormatSource(b.Source);
                string title = string.IsNullOrWhiteSpace(b.Version) ? sourceLabel : $"{sourceLabel}  {b.Version}";
                if (b.SignatureValid)
                    return new ClaudeCodeRowItem(b.Path, title, L10n.T("已验签", "Verified", "Проверено"), "", Visibility.Collapsed,
                        "#F5F9FA", "#E3ECEE", "#DCF6EE", "#066A55",
                        Visibility.Collapsed, "", "", "", "", Visibility.Collapsed, "", "", Visibility.Collapsed);
                string detail = Display(b.Detail, L10n.T("未通过 Anthropic 官方签名校验。", "Anthropic signature verification failed.", "Подпись Anthropic не подтверждена."));
                var (explanation, advice, cmd1Label, cmd1, cmd2Label, cmd2) = BuildClaudeCodeAdvice(b, validCount);
                return new ClaudeCodeRowItem(b.Path, title, L10n.T("签名异常", "Invalid signature", "Ошибка подписи"), detail, Visibility.Visible,
                    "#FEF2F0", "#F4C7BF", "#FEE2DD", "#A82E22",
                    Visibility.Visible, explanation, advice,
                    cmd1Label, cmd1, string.IsNullOrEmpty(cmd1) ? Visibility.Collapsed : Visibility.Visible,
                    cmd2Label, cmd2, string.IsNullOrEmpty(cmd2) ? Visibility.Collapsed : Visibility.Visible);
            })
            .ToArray();
        if (ClaudeCodeList.ItemsSource is not ClaudeCodeRowItem[] prevSettings || !prevSettings.SequenceEqual(items))
            ClaudeCodeList.ItemsSource = items;
        if (ConnClaudeCodeList.ItemsSource is not ClaudeCodeRowItem[] prevConn || !prevConn.SequenceEqual(items))
            ConnClaudeCodeList.ItemsSource = items;
        ClaudeCodeList.Visibility = Visibility.Visible;
        ConnClaudeCodeList.Visibility = _state.RulesOk ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RefreshClaudeCodeClicked(object sender, RoutedEventArgs e)
    {
        _syncedCodeCounts = null;
        RefreshClaudeCodeSummary(notify: true);
    }

    private async void RefreshClaudeCodeSummary(bool notify = false)
    {
        if (_controller is null)
        {
            _claudeCodeBinaries = Array.Empty<ClaudeCodeBinary>();
            _syncedCodeCounts = null;
            ClaudeCodeSummary.Text = L10n.T(
                "离线预览模式：启动保护服务后将自动扫描本机 claude.exe 并离线校验 Anthropic 官方签名。",
                "Offline preview: once the guard service is running, local claude.exe binaries are scanned and verified offline against Anthropic's signature.",
                "Автономный предпросмотр: после запуска службы локальные claude.exe сканируются и проверяются по подписи Anthropic.");
            ClaudeCodeList.ItemsSource = ConnClaudeCodeList.ItemsSource = null;
            ClaudeCodeList.Visibility = ConnClaudeCodeList.Visibility = Visibility.Collapsed;
            return;
        }
        if (_exiting) return;
        if (_discoveringCode)
        {
            _pendingCodeRefresh = true;
            _pendingCodeNotify |= notify;
            return;
        }
        var controller = _controller;
        _discoveringCode = true;
        if (string.IsNullOrWhiteSpace(ClaudeCodeSummary.Text))
            ClaudeCodeSummary.Text = L10n.T("正在扫描本机 Claude Code 安装与官方签名…", "Scanning local Claude Code installs and signatures…", "Сканирование установок Claude Code и проверка подписей…");
        UpdateActions();
        try
        {
            var discovered = await Task.Run(controller.DiscoverClaudeCode);
            if (_exiting) return;
            RenderClaudeCodeList(discovered);
            int valid = discovered.Count(b => b.SignatureValid);
            _syncedCodeCounts ??= (valid, discovered.Count - valid);
            if (notify) Notify(L10n.T("已刷新 Claude Code 识别结果。", "Refreshed Claude Code discovery.", "Список Claude Code обновлён."));
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                ClaudeCodeSummary.Text = L10n.T("扫描 Claude Code 安装失败，请检查文件权限后重试。", "Failed to scan Claude Code installs. Check file permissions and retry.", "Не удалось просканировать Claude Code. Проверьте права доступа и повторите.");
                if (notify) Notify(L10n.T("刷新 Claude Code 识别失败。", "Failed to refresh Claude Code discovery.", "Не удалось обновить список Claude Code."));
            }
        }
        finally
        {
            _discoveringCode = false;
            if (!_exiting)
            {
                UpdateActions();
                if (_pendingCodeRefresh)
                {
                    bool replayNotify = _pendingCodeNotify;
                    _pendingCodeRefresh = false;
                    _pendingCodeNotify = false;
                    RefreshClaudeCodeSummary(notify: replayNotify);
                }
            }
        }
    }

    private static string FormatClaudeCodeSummary(IReadOnlyList<ClaudeCodeBinary> discovered)
    {
        if (discovered.Count == 0)
            return L10n.T(
                "未自动发现本机 claude.exe。如安装在自定义目录，可在下方添加完整路径。",
                "No local claude.exe binaries found automatically. Add full custom paths below if installed elsewhere.",
                "Локальные файлы claude.exe не обнаружены. При нестандартной установке укажите полные пути ниже.");
        int valid = discovered.Count(x => x.SignatureValid);
        int invalid = discovered.Count - valid;
        return invalid > 0
            ? L10n.T(
                $"共发现 {discovered.Count} 个 claude.exe，签名通过 {valid} 个，异常 {invalid} 个（异常项已置顶）。",
                $"Found {discovered.Count} copies of claude.exe. Verified signatures on {valid}. Invalid signatures appear first ({invalid}).",
                $"Найдено файлов claude.exe — {discovered.Count}. Подпись проверена у {valid}. Файлы с ошибками ({invalid}) показаны сверху.")
            : L10n.T(
                $"发现的 {valid} 个 claude.exe 均通过 Anthropic 官方签名校验。",
                $"All detected copies of claude.exe ({valid}) passed Anthropic signature verification.",
                $"Все найденные файлы claude.exe ({valid}) прошли проверку подписи Anthropic.");
    }
    private void BlockClicked(object sender, RoutedEventArgs e) => ToggleBlock();

    private void ToggleBlock()
    {
        if (!Block.IsEnabled || _controller is null) return;
        if (Verified(_state) == GuardState.Manual) Run(_controller.ResumeAsync, interrupt: _launchingApp);
        else Run(_controller.BlockAsync, interrupt: true);
    }

    private async void Run(Func<Task<string>> operation, bool interrupt = false, bool appLaunch = false)
    {
        if (_controller is null || _exiting || (interrupt ? _blocking : _busy)) return;
        if (interrupt) _blocking = true;
        else { _busy = true; _launchingApp = appLaunch; }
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
            if (!_exiting) Notify(L10n.T("操作未完成。请检查代理和服务状态，再运行自检。", "Action did not complete. Check your proxy and service status, then run diagnostics.", "Действие не завершено. Проверьте прокси и службу, затем выполните диагностику."));
        }
        finally
        {
            if (interrupt) _blocking = false;
            else { _busy = false; _launchingApp = false; }
            if (!_exiting)
            {
                UpdateActions();
                DrawThirdParty();
                if (!interrupt && _hasQueuedSave) DrainQueuedSettingsSave();
            }
        }
    }

    private async void RefreshServiceInstalledState()
    {
        if (_controller is null || _exiting || _refreshingServiceState) return;
        var controller = _controller;
        _refreshingServiceState = true;
        try
        {
            bool installed = await Task.Run(controller.HasInstalledGuardService);
            if (_exiting) return;
            if (_serviceInstalled != installed)
            {
                _serviceInstalled = installed;
                UpdateActions();
            }
        }
        catch (Exception) { }
        finally { _refreshingServiceState = false; }
    }

    private void InstallClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        var controller = _controller;
        if (MessageBox.Show(this,
            L10n.T(
                "安装需要管理员权限。服务会为本机所有用户的 Claude 和专用代理添加持久网络限制。退出程序时是否保留规则取决于你的退出设置。\n\n服务会自动核验 Claude Desktop 的 Anthropic 数字签名，并在核验通过后接管保护。安装后，请从托盘退出便携版，再从开始菜单启动已安装的程序。\n\n确认安装保护服务？",
                "Installation requires administrator rights. The service applies persistent network restrictions to Claude and the dedicated proxy for all users. Your exit settings determine whether the rules stay active when you quit.\n\nThe service automatically checks the Anthropic digital signature on Claude Desktop and protects verified builds. After installation, exit the portable app from the system tray and open the installed app from the Start menu.\n\nInstall the guard service?",
                "Для установки нужны права администратора. Служба установит постоянные сетевые ограничения для Claude и выделенного прокси для всех пользователей. Действие правил после выхода зависит от настроек.\n\nСлужба автоматически проверит цифровую подпись Anthropic у Claude Desktop и возьмёт проверенную версию под защиту. После установки закройте портативную версию через трей и запустите установленную версию из меню «Пуск».\n\nУстановить службу защиты?"),
            L10n.T("安装保护服务", "Install Guard Service", "Установка службы защиты"), MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes)
            RunServiceOperation(controller.InstallAsync);
    }

    private void ToggleServiceClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is not { } controller || !ToggleService.IsEnabled || _confirming || _exiting) return;
        bool enable = _state.Issue == GuardIssue.ServiceDisabled;
        string? title = ToggleService.Content.ToString();
        RunServiceOperation(() => ConfirmServiceChangeAsync(controller, enable, title));
    }

    private void RunServiceOperation(Func<Task<string>> operation)
    {
        Run(async () =>
        {
            _changingService = true;
            UpdateTrayLabels();
            UpdateActions();
            try { return await operation(); }
            finally
            {
                _changingService = false;
                UpdateTrayLabels();
                RefreshServiceInstalledState();
            }
        });
    }

    private void Browse(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = L10n.T("选择本机运行配置", "Select Local Runtime Config", "Выбор локальной конфигурации"),
            CheckFileExists = true,
            Filter = Client == "Mihomo"
                ? L10n.T("Mihomo 配置|*.yaml;*.yml", "Mihomo Config|*.yaml;*.yml", "Конфигурация Mihomo|*.yaml;*.yml")
                : L10n.T("JSON 配置|*.json", "JSON Config|*.json", "Конфигурация JSON|*.json")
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
                Notify(L10n.T("已找到配置。请核对文件路径后保存。", "Configuration found. Verify the file path and save.", "Конфигурация найдена. Проверьте путь и сохраните."));
            }
            else Notify(L10n.T("未找到当前配置。请先启动客户端，或手动选择文件。", "No active configuration found. Start your proxy client first or browse manually.", "Активная конфигурация не найдена. Запустите клиент или выберите файл вручную."));
        }
        catch (Exception) { Notify(L10n.T("查找失败，请手动选择运行配置文件。", "Search failed. Please select the runtime config file manually.", "Ошибка поиска. Выберите файл конфигурации вручную.")); }
    }

    private async void AutoDetectProxyClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _busy || _detectingProxy || _exiting) return;
        var controller = _controller;
        _detectingProxy = true;
        UpdateActions();
        DetectedProxyClient? detected;
        try
        {
            detected = await Task.Run(controller.AutoDetectProxyClient);
        }
        catch (Exception)
        {
            if (!_exiting)
                Notify(L10n.T("自动识别本机代理失败，请手动选择代理类型或填写配置。", "Auto-detection failed. Select your proxy client or enter settings manually.", "Сбой автоопределения. Выберите клиент или укажите настройки вручную."));
            return;
        }
        finally
        {
            _detectingProxy = false;
            if (!_exiting) UpdateActions();
        }
        if (_exiting) return;
        if (detected is null)
        {
            Notify(L10n.T(
                "未检测到运行中的代理客户端、VPN 网卡或本地代理端口，请先启动代理客户端后重试。",
                "No running proxy client, VPN adapter, or local proxy port was found. Start your proxy client and try again.",
                "Запущенный прокси-клиент, VPN-адаптер или локальный порт прокси не обнаружены. Запустите прокси-клиент и повторите попытку."));
            return;
        }

        string client = detected.Client is "Mihomo" or "SingBox" or "LocalProxy" or "VpnInterface" ? detected.Client : "v2rayN";
        string proto = string.Equals(detected.ProxyProtocol, "socks", StringComparison.OrdinalIgnoreCase) ? "socks" : "http";
        string endpoint = (detected.ProxyEndpoint ?? "").Trim();
        string adapter = (detected.VpnAdapter ?? "").Trim();
        string configPath = (detected.ConfigPath ?? "").Trim();
        string prevClient = _previousClient ?? Client;

        bool prevLoading = _loading;
        _loading = true;
        try
        {
            if (IsConfigClient(prevClient))
                _edited[prevClient] = (Config.Text, ControllerAddress.Text);
            if (prevClient == "Mihomo") _lastGroup = GroupName.Text;

            Clash.IsChecked = client == "Mihomo";
            SingBoxRadio.IsChecked = client == "SingBox";
            LocalProxyRadio.IsChecked = client == "LocalProxy";
            VpnRadio.IsChecked = client == "VpnInterface";
            V2.IsChecked = client == "v2rayN";

            if (IsConfigClient(client))
            {
                if (client != prevClient)
                {
                    if (_edited.TryGetValue(client, out var values))
                        ControllerAddress.Text = values.Address ?? "";
                    else if (Saved.Client == client)
                        ControllerAddress.Text = Saved.Controller;
                    else
                        ControllerAddress.Text = "";
                }
                Config.Text = configPath;
                GroupName.Text = client == "Mihomo" ? _lastGroup : "";
            }
            else if (client == "LocalProxy")
            {
                bool manual = !string.IsNullOrWhiteSpace(endpoint);
                LocalProxyManual.IsChecked = manual;
                LocalProxyAuto.IsChecked = !manual;
                LocalProxySocks.IsChecked = proto == "socks";
                LocalProxyHttp.IsChecked = proto != "socks";
                LocalProxyEndpointBox.Text = endpoint;
            }
            else if (client == "VpnInterface")
            {
                VpnAdapterBox.Text = adapter;
            }
            _previousClient = client;
            ShowConfigHint();
        }
        finally { _loading = prevLoading; }

        if (client == "VpnInterface") RefreshVirtualAdapters();

        Settings next = client switch
        {
            "LocalProxy" => BaseSettings with
            {
                Client = "LocalProxy",
                ProxyEndpoint = endpoint,
                ProxyProtocol = proto,
                Tun = false
            },
            "VpnInterface" => BaseSettings with
            {
                Client = "VpnInterface",
                VpnAdapter = adapter,
                Tun = false
            },
            _ => BaseSettings with
            {
                Client = client,
                ConfigPath = configPath,
                Controller = ControllerAddress.Text.Trim(),
                Group = client == "Mihomo" ? GroupName.Text.Trim() : "",
                Tun = Tun.IsChecked == true
            }
        };
        string summary = (detected.Summary ?? "").Trim();
        if (_busy)
        {
            EnqueueSettingsSave(next);
            if (!string.IsNullOrWhiteSpace(summary)) Notify(summary);
            return;
        }
        Run(async () =>
        {
            string savedMsg = await controller.SaveAsync(next);
            return string.IsNullOrWhiteSpace(summary) ? savedMsg : $"{summary} {savedMsg}";
        });
    }

    private async void DetectLocalProxyClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _exiting) return;
        try
        {
            var found = await Task.Run(_controller.DetectLocalProxy);
            if (_exiting || Client != "LocalProxy") return;
            if (found is { } proxy)
            {
                LocalProxyManual.IsChecked = true;
                LocalProxySocks.IsChecked = string.Equals(proxy.Protocol, "socks", StringComparison.OrdinalIgnoreCase);
                LocalProxyHttp.IsChecked = LocalProxySocks.IsChecked != true;
                LocalProxyEndpointBox.Text = proxy.Endpoint;
                string proc = string.IsNullOrWhiteSpace(proxy.ProcessName) ? "" : L10n.T($"（{proxy.ProcessName}）", $" ({proxy.ProcessName})", $" ({proxy.ProcessName})");
                Notify(L10n.T($"已检测到本地代理 {proxy.Endpoint}{proc}。请核对后保存。", $"Detected local proxy {proxy.Endpoint}{proc}. Verify and save.", $"Обнаружен локальный прокси {proxy.Endpoint}{proc}. Проверьте и сохраните."));
            }
            else Notify(L10n.T("未检测到运行中的本地代理端口，请先启动客户端或手动填写地址。", "No running local proxy port detected. Start your client or enter an address manually.", "Работающий локальный порт прокси не обнаружен. Запустите клиент или укажите адрес вручную."));
        }
        catch (Exception) { Notify(L10n.T("自动检测失败，请手动输入本地代理地址。", "Auto-detection failed. Enter the local proxy address manually.", "Ошибка автоопределения. Укажите адрес локального прокси вручную.")); }
    }

    private void RefreshAdaptersClicked(object sender, RoutedEventArgs e) => RefreshVirtualAdapters(notify: true);

    private async void RefreshVirtualAdapters(bool notify = false)
    {
        if (_controller is null)
        {
            VpnAdapterHint.Text = L10n.T(
                "离线预览模式：连接保护服务后将自动枚举本机活动中的 VPN 虚拟网卡。",
                "Offline preview: active VPN virtual adapters on this machine are enumerated automatically when connected.",
                "Автономный предпросмотр: активные виртуальные VPN-адаптеры определяются автоматически после подключения службы.");
            return;
        }
        if (_refreshingAdapters || _exiting) return;
        var controller = _controller;
        _refreshingAdapters = true;
        UpdateActions();
        try
        {
            var adapters = await Task.Run(controller.ListVirtualAdapters);
            if (_exiting) return;
            string typed = VpnAdapterBox.Text;
            VpnAdapterBox.ItemsSource = adapters.Select(a => a.Name).ToArray();
            VpnAdapterBox.Text = typed;
            if (adapters.Count == 0)
                VpnAdapterHint.Text = L10n.T(
                    "当前未检测到活动中的 VPN 虚拟网卡。请先连接 VPN 客户端，再点击「刷新虚拟网卡」。",
                    "No active VPN virtual adapters detected. Connect your VPN client first, then click \"Refresh Adapters\".",
                    "Активные виртуальные VPN-адаптеры не найдены. Подключите VPN-клиент и нажмите «Обновить адаптеры».");
            else
            {
                string defaultTag = L10n.T("（默认路由）", " (default route)", " (маршрут по умолчанию)");
                var names = adapters.Select(a => a.IsDefaultRoute ? $"{a.Name}{defaultTag}" : a.Name);
                VpnAdapterHint.Text = L10n.T(
                    $"已检测到 {adapters.Count} 个活动虚拟网卡：{string.Join("；", names)}。留空则自动识别默认路由 VPN 网卡。",
                    $"Detected {adapters.Count} active virtual adapter(s): {string.Join("; ", names)}. Leave empty to auto-select the default-route VPN adapter.",
                    $"Обнаружено активных виртуальных адаптеров: {adapters.Count} ({string.Join("; ", names)}). Оставьте пустым для автовыбора маршрута по умолчанию.");
            }
            if (notify) Notify(adapters.Count > 0
                ? L10n.T($"已刷新，检测到 {adapters.Count} 个活动虚拟网卡。", $"Refreshed: detected {adapters.Count} active virtual adapter(s).", $"Обновлено: найдено активных адаптеров — {adapters.Count}.")
                : L10n.T("当前未检测到活动中的 VPN 虚拟网卡。", "No active VPN virtual adapters detected.", "Активные виртуальные VPN-адаптеры не обнаружены."));
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                VpnAdapterHint.Text = L10n.T("枚举虚拟网卡失败，请手动填写网卡名称或重试。", "Failed to enumerate virtual adapters. Enter the adapter name manually or retry.", "Не удалось перечислить виртуальные адаптеры. Укажите имя вручную или повторите.");
                if (notify) Notify(L10n.T("刷新虚拟网卡失败。", "Failed to refresh virtual adapters.", "Не удалось обновить список адаптеров."));
            }
        }
        finally
        {
            _refreshingAdapters = false;
            if (!_exiting) UpdateActions();
        }
    }

    private System.Threading.CancellationTokenSource? _managedRouteCheck;
    private Settings? _managedRouteSettings;
    private bool CanInspectManagedRoute => _controller != null && _managedRouteCheck == null &&
        !_busy && !_blocking && !_confirming && !_exiting && !_exitPending && !_updating;

    private static bool LiveRouteReady(Dashboard state) =>
        ConnectionEvidence.Ready(state) && state.TunnelPort is >= 30000 and <= 46000;

    private string? _managedRouteReport;

    private void RefreshManagedRouteActions()
    {
        var settings = BaseSettings;
        bool compatible = settings.Client == "v2rayN" && !settings.SyncDesktopProxyPolicy;
        DesktopIngressCheck.IsEnabled = CanInspectManagedRoute && (settings.DesktopIngress || compatible);
        SyncDesktopProxyPolicyCheck.IsEnabled = !settings.DesktopIngress;
        int route = _controller?.Current.DesktopIngressPort ?? 0;
        DesktopIngressStatus.Text = settings.DesktopIngress
            ? route > 0
                ? L10n.T($"专用入口就绪 · 127.0.0.1:{route} · 请从仪表盘启动",
                    $"Route ready · 127.0.0.1:{route} · Launch from dashboard",
                    $"Маршрут готов · 127.0.0.1:{route} · Запускайте с главной страницы")
                : L10n.T("专用入口尚未就绪，请查看仪表盘。", "Route pending. Check the dashboard.", "Маршрут пока не готов. Проверьте главную страницу.")
            : compatible ? "" : L10n.T("请先保存 v2rayN 并关闭同步 Desktop 代理策略。",
                "Save v2rayN and disable Desktop proxy policy sync first.",
                "Сохраните v2rayN и отключите синхронизацию политики прокси Desktop.");
        DesktopIngressStatus.Visibility = DesktopIngressStatus.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        ManagedRouteButton.IsEnabled = ManagedRouteTestButton.IsEnabled = CanInspectManagedRoute;
        bool liveReady = _controller is not null && LiveRouteReady(_state);
        ManagedRouteLiveButton.IsEnabled = CanInspectManagedRoute && liveReady;
        ManagedRouteLiveButton.ToolTip = liveReady ? null : FindResource("S_ManagedRouteLiveRequires");
        ManagedRouteCancel.Visibility = _managedRouteCheck is { IsCancellationRequested: false }
            ? Visibility.Visible : Visibility.Collapsed;
        ManagedRouteCopy.Visibility = _managedRouteReport != null ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ClearManagedRouteCheck()
    {
        _managedRouteSettings = null;
        _managedRouteReport = null;
        // Wait until the child has exited before enabling a new run.
        _managedRouteCheck?.Cancel();
        if (_exiting) return;
        ManagedRouteResults.Visibility = Visibility.Collapsed;
        ManagedRouteDetails.ItemsSource = null;
        RefreshManagedRouteActions();
    }

    private void CancelManagedRoute(object sender, RoutedEventArgs e) => ClearManagedRouteCheck();

    private void CopyManagedRoute(object sender, RoutedEventArgs e)
    {
        if (_managedRouteReport == null) return;
        try
        {
            Clipboard.SetText(_managedRouteReport);
            Notify(L10n.T("已复制检查报告。", "Report copied.", "Отчёт скопирован."));
        }
        catch (Exception) { Notify(L10n.T("无法写入剪贴板，请重试。", "Unable to write to clipboard. Please retry.", "Не удалось записать в буфер обмена.")); }
    }

    private async void InspectManagedRoute(object sender, RoutedEventArgs e)
    {
        if (!CanInspectManagedRoute || _controller is not { } controller) return;
        bool selfTest = ReferenceEquals(sender, ManagedRouteTestButton);
        bool liveTest = ReferenceEquals(sender, ManagedRouteLiveButton);
        var settings = Saved;
        var before = controller.Current;
        if (liveTest)
        {
            if (!LiveRouteReady(before)) return;
            _confirming = true;
            UpdateActions();
            try
            {
                if (MessageBox.Show(this, (string)FindResource("S_ManagedRouteLiveConfirm"),
                    (string)FindResource("S_ManagedRouteLive"), MessageBoxButton.YesNo,
                    MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            }
            finally { _confirming = false; if (!_exiting) UpdateActions(); }

            // The notification loop can renew or replace the channel during the dialog.
            if (!CanInspectManagedRoute) return;
            var current = controller.Current;
            if (settings != Saved || !before.SameSystemRouteAs(current) || !LiveRouteReady(current))
            {
                Notify((string)FindResource("S_ManagedRouteLiveChanged"));
                return;
            }
        }
        using var request = new System.Threading.CancellationTokenSource();
        _managedRouteCheck = request;
        _managedRouteSettings = settings;
        _managedRouteReport = null;
        RefreshManagedRouteActions();
        ManagedRouteSummary.Text = (string)FindResource(liveTest ? "S_ManagedRouteLiveTesting"
            : selfTest ? "S_ManagedRouteTesting" : "S_ManagedRouteRunning");
        ManagedRouteDetails.ItemsSource = null;
        ManagedRouteResults.Visibility = Visibility.Visible;
        try
        {
            var token = request.Token;
            string summary;
            string[] details;
            if (selfTest || liveTest)
            {
                var report = liveTest ? await controller.TestLiveRouteAsync(token)
                    : await Task.Run(() => controller.TestSystemRouteAsync(token), token);
                summary = report.Summary;
                details = report.Details;
            }
            else
            {
                var report = await Task.Run(() => controller.InspectSystemRouteAsync(settings, token), token);
                summary = report.Summary;
                details = report.Details;
            }
            if (request.IsCancellationRequested || _exiting) return;
            var latest = controller.Current;
            if (settings != Saved || !before.SameSystemRouteAs(latest) || (liveTest && !LiveRouteReady(latest)))
            {
                ClearManagedRouteCheck();
                return;
            }
            ManagedRouteSummary.Text = summary;
            ManagedRouteDetails.ItemsSource = details;
            _managedRouteReport = string.Join(Environment.NewLine,
                [$"ProxyProtect-Claude {typeof(MainWindow).Assembly.GetName().Version} · {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}",
                 summary, .. details]);
        }
        catch (Exception)
        {
            if (!_exiting && !request.IsCancellationRequested)
                ManagedRouteSummary.Text = (string)FindResource("S_ManagedRouteFailed");
        }
        finally
        {
            if (ReferenceEquals(request, _managedRouteCheck)) _managedRouteCheck = null;
            if (!_exiting) RefreshManagedRouteActions();
        }
    }

    private void SaveProxy(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        string client = Client;
        if (client == "LocalProxy")
        {
            bool manualProxy = LocalProxyManual.IsChecked == true;
            string endpoint = manualProxy ? LocalProxyEndpointBox.Text.Trim() : "";
            string proto = LocalProxySocks.IsChecked == true ? "socks" : "http";
            if (manualProxy)
            {
                if (endpoint.Length == 0)
                {
                    Notify(L10n.T("请填写本机代理地址（例如 127.0.0.1:7890），或切换为自动跟随系统代理。", "Enter a loopback proxy address (e.g. 127.0.0.1:7890) or switch to Follow System Proxy.", "Укажите адрес локального прокси (напр. 127.0.0.1:7890) или выберите «Системный прокси»."));
                    return;
                }
                if (endpoint.Contains('@') || endpoint.Any(char.IsWhiteSpace))
                {
                    Notify(L10n.T("本地代理地址仅支持 127.0.0.1 或 localhost 与端口，不要包含凭据或空格。", "Local proxy address only supports 127.0.0.1 or localhost with a port—no credentials or spaces.", "Поддерживаются только 127.0.0.1 или localhost с портом, без учётных данных и пробелов."));
                    return;
                }
            }
            var localSettings = Saved with
            {
                Client = "LocalProxy",
                ProxyEndpoint = endpoint,
                ProxyProtocol = proto,
                Tun = false
            };
            Run(() => _controller.SaveAsync(localSettings));
            return;
        }
        if (client == "VpnInterface")
        {
            string adapter = VpnAdapterBox.Text.Trim();
            if (adapter.Length > 128 || adapter.Any(char.IsControl))
            {
                Notify(L10n.T("VPN 虚拟网卡名称无效，请核对后重试。", "Invalid VPN virtual adapter name. Please check and retry.", "Недопустимое имя виртуального VPN-адаптера."));
                return;
            }
            var vpnSettings = Saved with
            {
                Client = "VpnInterface",
                VpnAdapter = adapter,
                Tun = false
            };
            Run(() => _controller.SaveAsync(vpnSettings));
            return;
        }
        var path = Config.Text.Trim().Trim('"');
        if (path.Length > 0 && (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") ||
            path.StartsWith("//") || path.Contains("://", StringComparison.Ordinal) ||
            (client == "Mihomo"
                ? Path.GetExtension(path).ToLowerInvariant() is not (".yaml" or ".yml")
                : Path.GetExtension(path).ToLowerInvariant() != ".json")))
        {
            Notify(L10n.T("请选择本机运行配置文件。不要输入订阅链接、远程路径或节点凭据。", "Select a local runtime config file. Do not enter subscription URLs, UNC paths, or credentials.", "Выберите локальный файл конфигурации. Не вводите URL подписки, сетевые пути или учётные данные."));
            return;
        }
        var settings = Saved with
        {
            Client = client,
            ConfigPath = path,
            Controller = ControllerAddress.Text.Trim(),
            Group = client == "Mihomo" ? GroupName.Text.Trim() : "",
            Tun = Tun.IsChecked == true
        };
        Run(() => _controller.SaveAsync(settings));
    }

    private void SetRetentionRadios(int days)
    {
        bool prev = _loading;
        _loading = true;
        try
        {
            KeepOne.IsChecked = days == 1;
            KeepMonth.IsChecked = days == 30;
            KeepForever.IsChecked = days == 0;
            KeepWeek.IsChecked = days is not (0 or 1 or 30);
        }
        finally { _loading = prev; }
    }

    private void EnqueueSettingsSave(Settings next, bool refreshCode = false)
    {
        if (_controller is null || _exiting) return;
        _savingSettings = next;
        _hasQueuedSave = true;
        _queuedRefreshCode |= refreshCode;
        if (!_busy) DrainQueuedSettingsSave();
    }

    private void DrainQueuedSettingsSave()
    {
        if (_controller is null || _exiting || _busy || !_hasQueuedSave) return;
        Run(async () =>
        {
            string lastResult = "";
            try
            {
                while (!_exiting && _hasQueuedSave && _savingSettings is { } target)
                {
                    _hasQueuedSave = false;
                    bool refreshCode = _queuedRefreshCode;
                    _queuedRefreshCode = false;
                    lastResult = await _controller.SaveAsync(target);
                    // A rejected port change must not leave an empty or stale value on screen.
                    // The user may already be editing a different value while SaveAsync runs.
                    int savedPort = _controller.Settings.FixedPort;
                    if (!_hasQueuedSave && !_exiting && savedPort != target.FixedPort &&
                        FixedPortBox.Text == (target.FixedPort > 0 ? target.FixedPort.ToString() : ""))
                    {
                        bool wasLoading = _loading;
                        _loading = true;
                        try { FixedPortBox.Text = savedPort > 0 ? savedPort.ToString() : ""; }
                        finally { _loading = wasLoading; }
                    }
                    if (refreshCode && !_exiting)
                    {
                        _syncedCodeCounts = null;
                        RefreshClaudeCodeSummary();
                        RefreshMcpServers();
                    }
                }
            }
            finally
            {
                if (!_hasQueuedSave)
                {
                    _savingSettings = null;
                    DesktopIngressCheck.IsChecked = _controller.Settings.DesktopIngress;
                    SyncDesktopProxyPolicyCheck.IsChecked = _controller.Settings.SyncDesktopProxyPolicy;
                    RefreshManagedRouteActions();
                }
            }
            return lastResult;
        });
    }

    private void SettingsOptionToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _controller is null || _exiting) return;
        var current = BaseSettings;
        Settings next = sender == BootGuardCheck ? current with { BootGuard = BootGuardCheck.IsChecked == true, QueryIp = true }
            : sender == DesktopIngressCheck ? current with { DesktopIngress = DesktopIngressCheck.IsChecked == true, QueryIp = true }
            : sender == SyncDesktopProxyPolicyCheck ? current with { SyncDesktopProxyPolicy = SyncDesktopProxyPolicyCheck.IsChecked == true, QueryIp = true }
            : sender == ProtectClaudeCode ? current with { ProtectClaudeCode = ProtectClaudeCode.IsChecked == true, QueryIp = true }
            : sender == AutoStart ? current with { AutoStart = AutoStart.IsChecked == true, QueryIp = true }
            : sender == Notifications ? current with { Notifications = Notifications.IsChecked == true, QueryIp = true }
            : sender == BlockOnExit ? current with { BlockOnExit = BlockOnExit.IsChecked == true, QueryIp = true }
            : sender == AutoBlockUnsafeExit ? current with { AutoBlockUnsafeExit = AutoBlockUnsafeExit.IsChecked == true, QueryIp = true }
            : current;
        if (next == current) return;
        EnqueueSettingsSave(next, refreshCode: sender == ProtectClaudeCode);
    }

    private void RetentionChanged(object sender, RoutedEventArgs e)
    {
        if (_loading || _controller is null || _exiting) return;
        int nextDays = KeepOne.IsChecked == true ? 1
            : KeepMonth.IsChecked == true ? 30
            : KeepForever.IsChecked == true ? 0
            : 7;
        var current = BaseSettings;
        if (nextDays == current.RetentionDays) return;
        static int Span(int days) => days == 0 ? int.MaxValue : days;
        if (nextDays > 0 && Span(nextDays) < Span(current.RetentionDays) && MessageBox.Show(this,
            L10n.T(
                $"修改后将清理超过 {nextDays} 天的本机记录，清理后无法恢复。确认缩短保留时间吗？",
                $"Local logs older than {nextDays} day(s) will be deleted permanently. Shorten retention period?",
                $"Локальные записи старше {nextDays} дн. будут безвозвратно удалены. Сократить срок хранения?"),
            L10n.T("缩短保留时间", "Shorten Retention", "Сократить срок хранения"), MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            SetRetentionRadios(current.RetentionDays);
            return;
        }
        EnqueueSettingsSave(current with { RetentionDays = nextDays, QueryIp = true });
    }

    private void SettingsFieldCommitted(object sender, RoutedEventArgs e) => CommitSettingsField(sender);

    private void SettingsSingleLineKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        CommitSettingsField(sender);
    }

    private void SettingsMultiLineKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || (Keyboard.Modifiers & ModifierKeys.Control) != ModifierKeys.Control) return;
        e.Handled = true;
        CommitSettingsField(sender);
    }

    private void FlushFocusedSettingsField()
    {
        var focused = Keyboard.FocusedElement;
        if (focused == FixedPortBox || focused == ExtraCodePaths || focused == AllowedCountriesBox || focused == LockedExitIpBox)
            CommitSettingsField(focused);
    }

    private void CommitSettingsField(object? source)
    {
        if (_loading || _controller is null || _exiting) return;
        var current = BaseSettings;
        if (source == FixedPortBox)
        {
            int fixedPort = 0;
            var rawPort = FixedPortBox.Text.Trim();
            if (rawPort.Length > 0 && (!int.TryParse(rawPort, out fixedPort) || fixedPort is < 30000 or > 46000))
            {
                Notify(L10n.T("固定专用代理端口需留空或填写 30000–46000 之间的整数。", "Fixed dedicated proxy port must be empty or an integer between 30000 and 46000.", "Фиксированный порт должен быть пустым или целым числом от 30000 до 46000."));
                return;
            }
            var normalized = fixedPort > 0 ? fixedPort.ToString() : "";
            if (FixedPortBox.Text != normalized) FixedPortBox.Text = normalized;
            if (fixedPort == current.FixedPort) return;
            EnqueueSettingsSave(current with { FixedPort = fixedPort, QueryIp = true }, refreshCode: true);
            return;
        }
        if (source == ExtraCodePaths)
        {
            var rawPaths = ExtraCodePaths.Text.Trim();
            var extraEntries = rawPaths.Split(['\r', '\n', ';'], StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();
            if (extraEntries.Length > ClaudeCode.MaxExtraPaths)
            {
                Notify(L10n.T($"额外 claude.exe 路径最多填写 {ClaudeCode.MaxExtraPaths} 个。", $"At most {ClaudeCode.MaxExtraPaths} extra claude.exe paths are supported.", $"Допускается не более {ClaudeCode.MaxExtraPaths} дополнительных путей claude.exe."));
                return;
            }
            if (!ClaudeCode.ValidExtraPathsText(rawPaths))
            {
                Notify(L10n.T("额外路径须为本机固定磁盘上的完整 claude.exe 文件路径，每行一个。", "Extra paths must be full claude.exe paths on local fixed drives, one per line.", "Укажите полные пути к claude.exe на локальных дисках (по одному в строке)."));
                return;
            }
            var normalizedPaths = string.Join(Environment.NewLine, ClaudeCode.ParseExtraPaths(rawPaths));
            if (ExtraCodePaths.Text != normalizedPaths) ExtraCodePaths.Text = normalizedPaths;
            if (normalizedPaths == current.ClaudeCodePaths) return;
            EnqueueSettingsSave(current with { ClaudeCodePaths = normalizedPaths, QueryIp = true }, refreshCode: true);
            return;
        }
        if (source == AllowedCountriesBox)
        {
            var rawCountries = AllowedCountriesBox.Text.Trim();
            if (!ExitPolicy.ValidAllowedCountries(rawCountries))
            {
                Notify(L10n.T("允许出口国家/地区格式无效，请使用逗号分隔的两位 ISO 代码（如 US,JP,TW）。", "Invalid allowed countries format. Use comma-separated 2-letter ISO codes (e.g. US,JP,TW).", "Неверный формат стран. Используйте двухбуквенные коды ISO через запятую (напр. US,JP,TW)."));
                return;
            }
            var normalizedCountries = string.Join(",", ExitPolicy.ParseAllowedCountries(rawCountries));
            if (AllowedCountriesBox.Text != normalizedCountries) AllowedCountriesBox.Text = normalizedCountries;
            if (normalizedCountries == current.AllowedCountries) return;
            EnqueueSettingsSave(current with { AllowedCountries = normalizedCountries, QueryIp = true });
            return;
        }
        if (source == LockedExitIpBox)
        {
            var rawLockedIp = LockedExitIpBox.Text.Trim();
            if (!ExitPolicy.ValidLockedExitIp(rawLockedIp))
            {
                Notify(L10n.T("锁定出口 IP 或 CIDR 格式无效（示例：203.0.113.10 或 203.0.113.0/24）。", "Invalid locked exit IP or CIDR format (e.g. 203.0.113.10 or 203.0.113.0/24).", "Неверный формат IP или CIDR выхода (напр. 203.0.113.10 или 203.0.113.0/24)."));
                return;
            }
            if (LockedExitIpBox.Text != rawLockedIp) LockedExitIpBox.Text = rawLockedIp;
            if (rawLockedIp == current.LockedExitIp) return;
            EnqueueSettingsSave(current with { LockedExitIp = rawLockedIp, QueryIp = true });
        }
    }

    private void AutoCheckUpdatesToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _controller is null || _exiting) return;
        bool enabled = AutoCheckUpdates.IsChecked == true;
        if (enabled)
        {
            if (!_autoCheckedOk)
            {
                _autoUpdateTimer.Stop();
                _autoUpdateTimer.Interval = TimeSpan.FromSeconds(2);
                _autoUpdateTimer.Start();
            }
            else if (!_autoUpdateTimer.IsEnabled)
            {
                _autoUpdateTimer.Interval = TimeSpan.FromHours(6);
                _autoUpdateTimer.Start();
            }
        }
        else
        {
            _autoUpdateTimer.Stop();
        }
        var current = BaseSettings;
        if (current.AutoCheckUpdates == enabled) return;
        EnqueueSettingsSave(current with { AutoCheckUpdates = enabled, QueryIp = true });
    }

    private static bool IsAlreadyLatestMessage(string? message) =>
        !string.IsNullOrWhiteSpace(message) && (
            message.StartsWith("当前已是最新", StringComparison.Ordinal) ||
            message.StartsWith("Already up to date", StringComparison.OrdinalIgnoreCase) ||
            message.StartsWith("Установлена последняя версия", StringComparison.OrdinalIgnoreCase));

    private async void AutoUpdateTick(object? sender, EventArgs e)
    {
        _autoUpdateTimer.Stop();
        if (_exiting || _controller is null || !Saved.AutoCheckUpdates) return;
        if (_updating)
        {
            _autoUpdateTimer.Interval = TimeSpan.FromSeconds(30);
            _autoUpdateTimer.Start();
            return;
        }
        _updating = true;
        UpdateActions();
        bool succeeded = false;
        try
        {
            var result = await _controller.CheckUpdateAsync();
            if (_exiting) return;
            succeeded = result.HasUpdate ||
                IsAlreadyLatestMessage(result.Message) ||
                !string.IsNullOrWhiteSpace(result.LatestVersion);
            if (succeeded) _autoCheckedOk = true;
            ApplyUpdateResult(result, userInitiated: false);
        }
        catch (Exception) { }
        finally
        {
            _updating = false;
            if (!_exiting)
            {
                UpdateActions();
                if (Saved.AutoCheckUpdates)
                {
                    _autoUpdateTimer.Interval = succeeded ? TimeSpan.FromHours(6) : TimeSpan.FromMinutes(3);
                    _autoUpdateTimer.Start();
                }
            }
        }
    }

    private void ApplyUpdateResult(UpdateCheckResult result, bool userInitiated)
    {
        if (result.HasUpdate)
        {
            _pendingUpdate = result;
            SidebarUpdateText.Text = L10n.T("有新版本，点击更新", "Update available", "Доступно обновление");
            SidebarUpdateVersion.Text = $"v{result.LatestVersion}";
            RenderUpdateAction(result);
            SidebarUpdatePanel.Visibility = Visibility.Visible;

            UpdateStatus.Text = L10n.T($"发现新版本 v{result.LatestVersion}。安装前会检查 Claude 是否仍在后台运行。",
                $"Version {result.LatestVersion} is available. Claude will be checked for background processes before installation.",
                $"Доступна версия {result.LatestVersion}. Перед установкой программа проверит, запущен ли Claude в фоне.");
            ApplyUpdate.Visibility = Visibility.Visible;
            if (!string.IsNullOrWhiteSpace(result.ReleaseUrl))
            {
                ReleaseNotes.Tag = result.ReleaseUrl;
                ReleaseNotes.Visibility = Visibility.Visible;
            }
            else
            {
                ReleaseNotes.Visibility = Visibility.Collapsed;
            }

            if (!userInitiated && Saved.Notifications && _tray is not null &&
                !string.Equals(_notifiedUpdateVersion, result.LatestVersion, StringComparison.Ordinal))
            {
                _notifiedUpdateVersion = result.LatestVersion;
                _protectionTips.Show(_tray, 5000,
                    L10n.T($"发现新版本 v{result.LatestVersion}", $"New Version v{result.LatestVersion} Available", $"Доступна версия v{result.LatestVersion}"),
                    L10n.T("点击左下角「更新」按钮或在设置中自动更新。", "Click Update in the bottom-left sidebar or update from Settings.", "Нажмите «Обновить» внизу слева или обновите в Настройках."),
                    ProtectionIcon.Protected);
            }
            return;
        }

        bool isLatest = IsAlreadyLatestMessage(result.Message);
        if (userInitiated || isLatest)
        {
            _pendingUpdate = null;
            SidebarUpdatePanel.Visibility = Visibility.Collapsed;
            ApplyUpdate.Visibility = Visibility.Collapsed;
            UpdateStatus.Text = result.Message;
            if (!string.IsNullOrWhiteSpace(result.ReleaseUrl) && !isLatest)
            {
                ReleaseNotes.Tag = result.ReleaseUrl;
                ReleaseNotes.Visibility = Visibility.Visible;
            }
            else
            {
                ReleaseNotes.Visibility = Visibility.Collapsed;
            }
        }
    }

    private void SidebarUpdateClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _pendingUpdate is not { HasUpdate: true } || _updating || _exiting) return;
        SettingsNav.IsChecked = true;
        Viewport.ScrollToEnd();
        ApplyUpdateClicked(sender, e);
    }

    private async void CheckUpdateClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _updating || _exiting) return;
        _updating = true;
        _pendingUpdate = null;
        ApplyUpdate.Visibility = ReleaseNotes.Visibility = SidebarUpdatePanel.Visibility = Visibility.Collapsed;
        UpdateProgress.IsIndeterminate = true;
        UpdateProgress.Value = 0;
        UpdateProgress.Visibility = Visibility.Visible;
        UpdateStatus.Text = L10n.T("正在检查更新…", "Checking for updates…", "Проверка обновлений…");
        UpdateActions();
        try
        {
            var result = await _controller.CheckUpdateAsync();
            if (_exiting) return;
            bool succeeded = result.HasUpdate ||
                IsAlreadyLatestMessage(result.Message) ||
                !string.IsNullOrWhiteSpace(result.LatestVersion);
            if (succeeded)
            {
                _autoCheckedOk = true;
                if (Saved.AutoCheckUpdates)
                {
                    _autoUpdateTimer.Stop();
                    _autoUpdateTimer.Interval = TimeSpan.FromHours(6);
                    _autoUpdateTimer.Start();
                }
            }
            ApplyUpdateResult(result, userInitiated: true);
        }
        catch (Exception)
        {
            if (!_exiting)
                UpdateStatus.Text = L10n.T("检查更新失败，请检查网络连接后重试。", "Update check failed. Check your network connection and retry.", "Не удалось проверить обновления. Проверьте сеть и повторите.");
        }
        finally
        {
            _updating = false;
            UpdateProgress.Visibility = Visibility.Collapsed;
            UpdateProgress.IsIndeterminate = true;
            UpdateProgress.Value = 0;
            if (!_exiting) UpdateActions();
        }
    }

    private async void ApplyUpdateClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is not { } controller || _pendingUpdate is not { HasUpdate: true } update ||
            _updating || !CanContinueUpdate()) return;

        _installingUpdate = _updating = true;
        UpdateProgress.Value = 0;
        UpdateProgress.IsIndeterminate = true;
        UpdateProgress.Visibility = Visibility.Visible;
        SidebarUpdateButton.Content = L10n.T("更新中…", "Updating…", "Обновл…");
        string previous = UpdateStatus.Text;
        bool downloading = false;
        PreparedUpdate? prepared = null;
        UpdateActions();
        try
        {
            await Task.Run(controller.EnsureThirdPartyAppsClosed);
            var confirmed = await ScanUpdateProcessesAsync();
            if (!ConfirmUpdate(update, confirmed, downloaded: false))
            {
                UpdateStatus.Text = previous;
                return;
            }

            downloading = true;
            UpdateStatus.Text = L10n.T("正在准备下载更新…", "Preparing update download…", "Подготовка к загрузке обновления…");
            prepared = await controller.PrepareUpdateAsync(update,
                (UpdateProgress p) => Dispatcher.InvokeAsync(() =>
                {
                    if (_exiting || !downloading) return;
                    UpdateStatus.Text = p.Status;
                    UpdateProgress.IsIndeterminate = !p.Percent.HasValue;
                    if (p.Percent is double pct) UpdateProgress.Value = Math.Clamp(pct, 0, 100);
                }));
            downloading = false;
            await Task.Run(controller.EnsureThirdPartyAppsClosed);
            if (!CanContinueUpdate() || !await CloseClaudeForUpdateAsync(controller, update, confirmed))
            {
                UpdateStatus.Text = L10n.T("已取消安装。", "Installation cancelled.", "Установка отменена.");
                return;
            }
            UpdateStatus.Text = L10n.T("Claude 已退出，正在启动安装程序…", "Claude is closed. Starting installation…",
                "Claude закрыт. Запуск установки…");
            controller.LaunchUpdate(prepared);
            prepared = null; // The update runner now owns the staging directory.
            ShutdownClient();
        }
        catch (InvalidOperationException ex)
        {
            if (!_exiting) UpdateStatus.Text = ex.Message;
        }
        catch (Exception)
        {
            if (!_exiting)
                UpdateStatus.Text = L10n.T("更新未完成，请检查网络或管理员授权后重试。",
                    "Update did not finish. Check network or admin permission and retry.",
                    "Обновление не завершено. Проверьте сеть или права администратора.");
        }
        finally
        {
            downloading = false;
            if (prepared != null) await Task.Run(prepared.Discard);
            _installingUpdate = _updating = false;
            if (!_exiting)
            {
                UpdateProgress.Visibility = Visibility.Collapsed;
                UpdateProgress.IsIndeterminate = true;
                UpdateProgress.Value = 0;
                UpdateActions();
            }
        }
    }

    private void ReleaseNotesClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || ReleaseNotes.Tag is not string url || string.IsNullOrWhiteSpace(url)) return;
        try { _controller.OpenReleasePage(url); }
        catch (Exception) { Notify(L10n.T("无法打开浏览器查看发行说明。", "Unable to open browser to view release notes.", "Не удалось открыть браузер для просмотра описания релиза.")); }
    }

    private static void SetBadge(Border pill, TextBlock label, string text, BadgeTone tone)
    {
        var (fill, ink) = tone switch
        {
            BadgeTone.Ok => (OkFill, OkInk),
            BadgeTone.Error => (ErrorFill, ErrorInk),
            BadgeTone.Warn => (WarnFill, WarnInk),
            BadgeTone.Info => (InfoFill, InfoInk),
            _ => (MutedFill, MutedInk)
        };
        pill.Background = fill;
        label.Foreground = ink;
        label.Text = text;
    }

    private static bool IsProtectedLoopbackVerdict(string? v) =>
        v is "受控回环" or "Protected Loopback" or "Защищ. loopback";

    private static bool IsInfoVerdict(string? v) =>
        v is "上游节点" or "回环监听" or "上级代理" or "VPN 网卡"
          or "Upstream Node" or "Loopback Listener" or "Local Proxy" or "VPN Adapter"
          or "Узел прокси" or "Прослушивание" or "Лок. прокси" or "VPN-адаптер";

    private void RefreshConnectionsClicked(object sender, RoutedEventArgs e)
    {
        _syncedCodeCounts = null;
        RefreshConnections();
        RefreshClaudeCodeSummary();
        if (_controller is not null) Notify(L10n.T("已刷新连接与组件状态。", "Refreshed connection and component status.", "Состояние соединений и компонентов обновлено."));
    }

    private void RefreshConnections()
    {
        LiveStatusSnapshot snapshot;
        if (_controller is null)
        {
            snapshot = new LiveStatusSnapshot(false,
                L10n.T("离线预览模式：连接保护服务后可实时查看受保护进程的双栈 TCP 连接。", "Offline preview: connect the guard service to view live IPv4/IPv6 TCP connections of protected processes.", "Автономный предпросмотр: подключите службу защиты для просмотра IPv4/IPv6 TCP-соединений защищённых процессов."),
                L10n.T("IPv6 连接表将在运行态自动核实。", "IPv6 connection table is verified automatically at runtime.", "Таблица соединений IPv6 проверяется автоматически при работе."), 0, 0, "", Array.Empty<ConnectionRow>(),
                0, Array.Empty<WfpDropEvent>(), false, false, 0,
                L10n.T("离线预览模式：连接保护服务后将实时检查 Claude 进程树与孤儿残留进程。", "Offline preview: connect the guard service to audit Claude process trees and orphan processes.", "Автономный предпросмотр: после подключения службы проверяется дерево процессов Claude и зависшие процессы."),
                Array.Empty<ChildConnectionAlert>(), null,
                false, L10n.T("离线预览模式：未启用官方 Claude Desktop 代理策略同步。", "Offline preview: official Claude Desktop proxy policy sync is not enabled.", "Автономный предпросмотр: синхронизация политики прокси Claude Desktop отключена."),
                L10n.T("离线预览模式：连接保护服务后将审计 Claude Code 环境变量污染状态。", "Offline preview: connect the guard service to audit Claude Code environment pollution.", "Автономный предпросмотр: после подключения службы выполняется аудит переменных среды Claude Code."),
                L10n.T("离线预览模式：连接保护服务后将统计 48 小时与 30 天出口 IP 稳定度。", "Offline preview: connect the guard service to track 48-hour and 30-day exit IP stability.", "Автономный предпросмотр: после подключения службы ведётся статистика стабильности выходного IP за 48 ч и 30 дн."));
        }
        else
        {
            try { snapshot = _controller.LiveStatus(); }
            catch (Exception)
            {
                snapshot = new LiveStatusSnapshot(false,
                    L10n.T("读取双栈 TCP 连接表失败，请检查权限或保护服务状态。", "Failed to read IPv4/IPv6 TCP tables. Check permissions or guard service status.", "Не удалось прочитать таблицы TCP IPv4/IPv6. Проверьте права и службу защиты."),
                    L10n.T("IPv6 连接表未核实。", "IPv6 connection table unverified.", "Таблица IPv6 не проверена."), 0, 0, "", Array.Empty<ConnectionRow>(),
                    _state.BlockedDropsTotal, Array.Empty<WfpDropEvent>(),
                    _state.EventsSubscribed, _state.BootGuardActive, _state.OrphanCount,
                    L10n.T("读取进程树状态失败，请稍后刷新重试。", "Failed to read process tree status. Refresh and retry.", "Не удалось получить состояние дерева процессов. Повторите позже."),
                    Array.Empty<ChildConnectionAlert>(), CoworkVmStatus.Unknown,
                    _state.DesktopPolicyActive, L10n.T("读取官方桌面代理策略状态失败。", "Failed to read Claude Desktop proxy policy status.", "Не удалось прочитать политику прокси Claude Desktop."),
                    L10n.T("读取环境变量污染状态失败。", "Failed to read environment pollution audit.", "Не удалось выполнить аудит переменных среды."),
                    L10n.T("读取出口 IP 稳定度失败。", "Failed to read exit IP stability.", "Не удалось получить статистику стабильности IP."));
            }
        }
        UpdateConnectionOverview(_state, snapshot);
        ConnCountLabel.Text = snapshot.Available
            ? L10n.T($"共 {snapshot.Rows.Count} 条", $"{snapshot.Rows.Count} total", $"Всего: {snapshot.Rows.Count}")
            : L10n.T("数据不可用", "Unavailable", "Нет данных");
        ConnSummary.Text = snapshot.Summary;
        ConnIpv6.Text = snapshot.IPv6Summary;
        var items = snapshot.Rows.Select(row =>
        {
            var (fill, ink) = row.Unsafe ? ("#FEEAE7", "#9D3026")
                : IsProtectedLoopbackVerdict(row.Verdict) ? ("#DCF6EE", "#066A55")
                : IsInfoVerdict(row.Verdict) ? ("#E5F0FE", "#215684")
                : ("#EDF2F5", "#526477");
            return new ConnRowItem(row.Subject, row.Family, $"{row.Local}  →  {row.Remote}",
                row.TcpState, row.Verdict, fill, ink);
        }).ToArray();
        if (ConnectionList.ItemsSource is not ConnRowItem[] previous || !previous.SequenceEqual(items))
            ConnectionList.ItemsSource = items;
        NoConnections.Visibility = snapshot.Available && items.Length == 0 ? Visibility.Visible : Visibility.Collapsed;

        var drops = (snapshot.RecentDrops ?? Array.Empty<WfpDropEvent>()).Select(ev =>
        {
            string time = ev.TimestampMs > 0
                ? DateTimeOffset.FromUnixTimeMilliseconds(ev.TimestampMs).ToLocalTime().ToString("HH:mm:ss")
                : "--:--:--";
            string target = ev.RemotePort > 0
                ? $"{Display(ev.RemoteKind, "-")}:{ev.RemotePort}"
                : Display(ev.RemoteKind, "-");
            return new DropRowItem(time,
                Display(ev.Subject, L10n.T("未知进程", "Unknown process", "Неизвестный процесс")),
                Display(ev.Protocol, "-"),
                target,
                Display(ev.Reason, L10n.T("已阻断违规直连", "Blocked unauthorized direct connection", "Заблокировано прямое соединение")));
        }).ToArray();
        if (DropEventList.ItemsSource is not DropRowItem[] prevDrops || !prevDrops.SequenceEqual(drops))
            DropEventList.ItemsSource = drops;
        NoDrops.Visibility = drops.Length == 0 && snapshot.EventsSubscribed && snapshot.RecentDrops is not null
            ? Visibility.Visible : Visibility.Collapsed;

        var childAlerts = snapshot.ChildAlerts ?? Array.Empty<ChildConnectionAlert>();
        var childItems = childAlerts.Select(c =>
        {
            string remote = c.RemotePort > 0 ? $"{Display(c.RemoteAddress, "-")}:{c.RemotePort}" : Display(c.RemoteAddress, "-");
            string reason = (c.RiskReason ?? "").Trim();
            string proc = Display(c.ProcessName, L10n.T("未知进程", "Unknown process", "Неизвестный процесс"));
            string role = Display(c.ParentRole, L10n.T("派生进程", "Child process", "Дочерний процесс"));
            if (c.HighRisk)
                return new ChildRowItem(
                    proc, $"PID {c.Pid}", role, remote,
                    L10n.T("高危外连", "High Risk", "Высокий риск"), "#FEE2DD", "#A82E22", "#FEF2F0", "#F4C7BF", "#9D3026",
                    reason, "#8E3328", string.IsNullOrEmpty(reason) ? Visibility.Collapsed : Visibility.Visible);
            return new ChildRowItem(
                proc, $"PID {c.Pid}", role, remote,
                L10n.T("第三方外连", "Third-Party", "Сторонний"), "#E5F0FE", "#215684", "#F4F8FC", "#D4E4F5", "#1F4B73",
                reason, "#4A647A", string.IsNullOrEmpty(reason) ? Visibility.Collapsed : Visibility.Visible);
        }).ToArray();
        if (ChildLeakList.ItemsSource is not ChildRowItem[] prevChildren || !prevChildren.SequenceEqual(childItems))
            ChildLeakList.ItemsSource = childItems;
        int highRiskCount = childAlerts.Count(c => c.HighRisk);
        bool hasChildLeaks = childItems.Length > 0;
        bool childrenChecked = snapshot.Available && snapshot.ChildAlerts is not null &&
            (_state.ClaudeRunning || _state.ClaudeCodeRunning);
        ChildLeakOkBanner.Visibility = !hasChildLeaks && childrenChecked ? Visibility.Visible : Visibility.Collapsed;
        ChildLeakList.Visibility = hasChildLeaks ? Visibility.Visible : Visibility.Collapsed;
        SetGuideToggleVisibility(ChildLeakGuideToggle, hasChildLeaks);
        if (highRiskCount > 0)
            SetBadge(ChildLeakBadge, ChildLeakBadgeText,
                highRiskCount == childItems.Length
                    ? L10n.T($"发现 {highRiskCount} 个高危外连", $"{highRiskCount} High-Risk Direct", $"Высокий риск: {highRiskCount}")
                    : L10n.T($"高危 {highRiskCount} / 共 {childItems.Length} 个", $"{highRiskCount} High / {childItems.Length} Total", $"Риск {highRiskCount} / всего {childItems.Length}"),
                BadgeTone.Error);
        else if (hasChildLeaks)
            SetBadge(ChildLeakBadge, ChildLeakBadgeText, L10n.T($"第三方外连 {childItems.Length} 个", $"{childItems.Length} Third-Party", $"Сторонних: {childItems.Length}"), BadgeTone.Info);
        else if (childrenChecked)
            SetBadge(ChildLeakBadge, ChildLeakBadgeText, L10n.T("未发现外连", "None observed", "Не обнаружено"), BadgeTone.Ok);
        else
            SetBadge(ChildLeakBadge, ChildLeakBadgeText, L10n.T("待观测", "Awaiting data", "Нет данных"), BadgeTone.Muted);
    }

    private static void SetGuideToggleVisibility(System.Windows.Controls.Primitives.ToggleButton toggle, bool visible)
    {
        if (!visible && toggle.Visibility == Visibility.Visible)
            toggle.IsChecked = false;
        toggle.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
    }

    private (CoworkVmStatus? Status, AppLanguage Language)? _coworkView;

    private void RenderCowork(CoworkVmStatus? status)
    {
        var view = (status, L10n.Current);
        if (_coworkView == view) return;
        _coworkView = view;
        var tone = status?.State switch
        {
            CoworkState.External => BadgeTone.Error,
            CoworkState.Active => BadgeTone.Warn,
            CoworkState.Standby or CoworkState.Cached => BadgeTone.Info,
            _ => BadgeTone.Muted
        };
        SetBadge(EnvCoworkBadge, EnvCoworkBadgeText,
            status?.Label ?? L10n.T("待检测", "Pending", "Ожидание"), tone);
        EnvCoworkDetail.Text = status?.Summary ?? L10n.T("等待本机检测结果。", "Waiting for local checks.", "Ожидание результатов проверки.");
        EnvCoworkDetail.Foreground = tone == BadgeTone.Error ? ErrorInk :
            tone == BadgeTone.Warn ? WarnInk : (Brush)FindResource("Secondary");
        CoworkDetails.ItemsSource = status?.Details().Select(row => new { row.Name, row.Value }).ToArray();
        SetGuideToggleVisibility(CoworkGuideToggle, status != null);
    }

    private void UpdateConnectionOverview(Dashboard next, LiveStatusSnapshot? liveSnapshot)
    {
        bool portReady = next.TunnelOk && next.TunnelPort is >= 30000 and <= 46000;

        // Reevaluate on every sample, even when the guard state and its artwork stay unchanged.
        bool desktopIdle = false;
        if (ConnectionEvidence.Ready(next))
        {
            var live = _controller is null ? null : liveSnapshot;
            var banner = ConnectionEvidence.Banner(next, live, out desktopIdle);
            Headline.Text = banner.Title;
            Reason.Text = banner.Detail;
            if (live is not null) Connection.Text = live.Summary;
        }
        DesktopPathCheck.Visibility = desktopIdle ? Visibility.Visible : Visibility.Collapsed;
        RouteAction.Visibility = desktopIdle ? Visibility.Collapsed : Visibility.Visible;

        var notice = ProtectionNotice(next);
        ConnClaudeCodeList.Visibility = notice is null && _claudeCodeBinaries.Count != 0
            ? Visibility.Visible : Visibility.Collapsed;
        if (notice is { } desktopNotice)
        {
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, desktopNotice.Label, BadgeTone.Warn);
            CompDesktopDetail.Text = desktopNotice.Detail;
        }
        else if (next.ClaudeRunning)
        {
            bool confirmed = next.RulesOk && next.ProcessOk;
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, L10n.T("运行中", "Running", "Запущен"), confirmed ? BadgeTone.Ok : BadgeTone.Warn);
            CompDesktopDetail.Text = !confirmed
                ? L10n.T("应用正在运行，尚未确认身份或系统规则。", "App running. Identity or WFP rules remain unverified.",
                    "Приложение запущено. Подлинность или правила WFP ещё не подтверждены.")
                : next.TunnelOk
                ? L10n.T("已纳入 WFP 约束，流量仅允许访问专用回环端口。", "Enforced by WFP; traffic is restricted to the dedicated loopback port.", "Под контролем WFP; трафик разрешён только на выделенный loopback-порт.")
                : L10n.T("正在运行，受本机阻断规则约束。", "Running under local firewall block rules.", "Запущен под действием локальных правил блокировки.");
        }
        else if (!next.ClaudeInstalled && next.RulesOk)
        {
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, L10n.T("未安装", "Not Installed", "Не уст."), BadgeTone.Info);
            CompDesktopDetail.Text = DesktopNotFound;
        }
        else if (next.CheckedAt is null)
        {
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, L10n.T("待检测", "Pending", "Ожидание"), BadgeTone.Muted);
            CompDesktopDetail.Text = L10n.T("尚未连接保护服务或未完成检测。", "Not connected to the guard service or check not finished.", "Служба защиты не подключена или проверка не завершена.");
        }
        else
        {
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, L10n.T("未运行", "Stopped", "Не запущен"), BadgeTone.Muted);
            CompDesktopDetail.Text = next.RulesOk
                ? L10n.T("持久 WFP 阻断规则已就位，启动后自动受控。", "Persistent WFP block rules are active; enforced automatically on launch.", "Постоянные правила WFP активны и применятся автоматически при запуске.")
                : L10n.T("未运行，请先确认系统保护服务。", "Not running. Verify the system guard service first.", "Не запущен. Сначала проверьте системную службу защиты.");
        }

        if (notice is { } codeNotice)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, codeNotice.Label, BadgeTone.Warn);
            CompCodeDetail.Text = codeNotice.Detail;
        }
        else if (!Saved.ProtectClaudeCode)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, L10n.T("已关闭", "Disabled", "Отключено"), BadgeTone.Muted);
            CompCodeDetail.Text = L10n.T("已在设置中关闭 Claude Code / CLI 保护放行。", "Claude Code / CLI protection is disabled in Settings.", "Защита Claude Code / CLI отключена в Настройках.");
        }
        else if (next.ClaudeCodeRunning && next.ClaudeCodeAllowed == 0 && next.ClaudeCodeInvalid == 0)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, L10n.T("待核验", "Unverified", "Не проверено"), BadgeTone.Warn);
            CompCodeDetail.Text = L10n.T("检测到 Claude Code 进程，保护服务尚未确认其路径。",
                "Claude Code is running. The service has not confirmed its path.",
                "Claude Code запущен. Служба ещё не подтвердила путь к нему.");
        }
        else if (next.ClaudeCodeRunning)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, L10n.T("运行中", "Running", "Запущен"), next.ClaudeCodeInvalid > 0 ? BadgeTone.Warn : BadgeTone.Ok);
            CompCodeDetail.Text = next.ClaudeCodeInvalid > 0
                ? L10n.T($"正在运行；已验签 {next.ClaudeCodeAllowed} 个，另有 {next.ClaudeCodeInvalid} 个签名异常已阻断。", $"Running; {next.ClaudeCodeAllowed} verified, {next.ClaudeCodeInvalid} invalid blocked.", $"Работает; проверено {next.ClaudeCodeAllowed}, заблокировано с ошибкой подписи: {next.ClaudeCodeInvalid}.")
                : L10n.T($"正在运行；已验签 {next.ClaudeCodeAllowed} 个 Anthropic 官方二进制。", $"Running; {next.ClaudeCodeAllowed} official Anthropic binary(ies) verified.", $"Работает; проверено официальных бинарников Anthropic: {next.ClaudeCodeAllowed}.");
        }
        else if (next.ClaudeCodeAllowed > 0)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText,
                next.ClaudeCodeInvalid > 0 ? L10n.T("部分异常", "Partial", "Частично") : L10n.T("已验签", "Verified", "Проверено"),
                next.ClaudeCodeInvalid > 0 ? BadgeTone.Warn : BadgeTone.Ok);
            CompCodeDetail.Text = next.ClaudeCodeInvalid > 0
                ? L10n.T($"已验签 {next.ClaudeCodeAllowed} 个，{next.ClaudeCodeInvalid} 个签名异常已阻断。可使用 ppc.exe claude 启动。", $"{next.ClaudeCodeAllowed} verified, {next.ClaudeCodeInvalid} invalid blocked. Launch with ppc.exe claude.", $"Проверено {next.ClaudeCodeAllowed}, заблокировано {next.ClaudeCodeInvalid}. Запускайте через ppc.exe claude.")
                : L10n.T($"已验签 {next.ClaudeCodeAllowed} 个 Anthropic 官方二进制，可使用 ppc.exe claude 或固定端口启动。", $"{next.ClaudeCodeAllowed} official Anthropic binary(ies) verified. Launch via ppc.exe claude or fixed port.", $"Проверено бинарников Anthropic: {next.ClaudeCodeAllowed}. Запускайте через ppc.exe claude или фиксированный порт.");
        }
        else if (next.ClaudeCodeInvalid > 0)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, L10n.T("签名异常", "Invalid Sig", "Ошибка подп."), BadgeTone.Error);
            CompCodeDetail.Text = L10n.T($"发现 {next.ClaudeCodeInvalid} 个未通过 Anthropic 签名的 claude.exe，已保持阻断。", $"Found {next.ClaudeCodeInvalid} claude.exe failing Anthropic signature verification; kept blocked.", $"Найдено {next.ClaudeCodeInvalid} claude.exe без действительной подписи Anthropic; остаются заблокированы.");
        }
        else if (next.CheckedAt is null)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, L10n.T("待检测", "Pending", "Ожидание"), BadgeTone.Muted);
            CompCodeDetail.Text = L10n.T("等待扫描并离线校验本机 claude.exe 的 Anthropic 官方签名。", "Waiting to scan and verify local claude.exe Anthropic signatures offline.", "Ожидание сканирования и проверки подписей локальных claude.exe.");
        }
        else
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, L10n.T("未发现", "Not Found", "Не найден"), BadgeTone.Muted);
            CompCodeDetail.Text = L10n.T("未发现本机 claude.exe 安装，可在设置中添加自定义路径。", "No local claude.exe found. Add custom paths in Settings.", "Локальный claude.exe не найден. Пользовательские пути можно добавить в Настройках.");
        }

        if (liveSnapshot is { WorkerPid: > 0 })
        {
            SetBadge(CompWorkerBadge, CompWorkerBadgeText, L10n.T("运行中", "Running", "Запущен"), BadgeTone.Ok);
            string portInfo = liveSnapshot.LocalPort > 0 ? $"127.0.0.1:{liveSnapshot.LocalPort}" : L10n.T("未知端口", "unknown port", "неизвестный порт");
            bool isVpnUpstream = !string.IsNullOrWhiteSpace(liveSnapshot.UpstreamEndpoint) && (
                liveSnapshot.UpstreamEndpoint.StartsWith("VPN 网卡", StringComparison.Ordinal) ||
                liveSnapshot.UpstreamEndpoint.StartsWith("VPN Adapter", StringComparison.OrdinalIgnoreCase) ||
                liveSnapshot.UpstreamEndpoint.StartsWith("VPN-адаптер", StringComparison.OrdinalIgnoreCase));
            string upInfo = string.IsNullOrWhiteSpace(liveSnapshot.UpstreamEndpoint) ? ""
                : isVpnUpstream ? L10n.T($" → 经 {liveSnapshot.UpstreamEndpoint}", $" → via {liveSnapshot.UpstreamEndpoint}", $" → через {liveSnapshot.UpstreamEndpoint}")
                : L10n.T($" → 上游 {liveSnapshot.UpstreamEndpoint}", $" → upstream {liveSnapshot.UpstreamEndpoint}", $" → апстрим {liveSnapshot.UpstreamEndpoint}");
            CompWorkerDetail.Text = L10n.T($"PID {liveSnapshot.WorkerPid} · 监听 {portInfo}{upInfo}", $"PID {liveSnapshot.WorkerPid} · listening on {portInfo}{upInfo}", $"PID {liveSnapshot.WorkerPid} · слушает {portInfo}{upInfo}");
        }
        else if (next.TunnelOk)
        {
            SetBadge(CompWorkerBadge, CompWorkerBadgeText, L10n.T("运行中", "Running", "Запущен"), BadgeTone.Ok);
            CompWorkerDetail.Text = portReady
                ? L10n.T($"监听 127.0.0.1:{next.TunnelPort}，专用通道已就绪。", $"Listening on 127.0.0.1:{next.TunnelPort}; dedicated tunnel ready.", $"Слушает 127.0.0.1:{next.TunnelPort}; выделенный туннель готов.")
                : L10n.T("专用通道已就绪。", "Dedicated tunnel ready.", "Выделенный туннель готов.");
        }
        else
        {
            SetBadge(CompWorkerBadge, CompWorkerBadgeText, L10n.T("未启动", "Stopped", "Остановлен"), BadgeTone.Muted);
            CompWorkerDetail.Text = L10n.T("专用通道未建立或已暂停，当前无活跃 sing-box 工作进程。", "Dedicated tunnel is not established or paused; no active sing-box worker.", "Выделенный туннель не создан или приостановлен; рабочий процесс sing-box не запущен.");
        }

        bool eventsSubscribed = liveSnapshot?.EventsSubscribed ?? next.EventsSubscribed;
        bool bootGuardActive = liveSnapshot?.BootGuardActive ?? next.BootGuardActive;
        long totalDrops = liveSnapshot?.TotalDrops ?? next.BlockedDropsTotal;
        int orphanCount = liveSnapshot?.OrphanCount ?? next.OrphanCount;
        string hygieneSummary = !string.IsNullOrWhiteSpace(liveSnapshot?.HygieneSummary)
            ? liveSnapshot!.HygieneSummary
            : !string.IsNullOrWhiteSpace(next.HygieneAlert)
                ? next.HygieneAlert
                : orphanCount > 0
                    ? L10n.T($"检测到 {orphanCount} 个残留 Claude 后台进程，建议立即清理。", $"Detected {orphanCount} orphan Claude background process(es); clean immediately.", $"Обнаружено зависших фоновых процессов Claude: {orphanCount}; рекомендуется очистка.")
                    : L10n.T("等待检查 Claude 后台进程。", "Waiting for the background process check.", "Ожидание проверки фоновых процессов Claude.");
        SetBadge(ConnEventsBadge, ConnEventsBadgeText,
            eventsSubscribed ? L10n.T("内核实时订阅已启用", "Kernel Events: Active", "События ядра: Активно") : L10n.T("内核实时订阅：未订阅", "Kernel Events: Off", "События ядра: Выкл."),
            eventsSubscribed ? BadgeTone.Ok : BadgeTone.Muted);
        SetBadge(ConnBootGuardBadge, ConnBootGuardBadgeText,
            bootGuardActive ? L10n.T("开机保护已启用", "Boot Guard: On", "Защита при старте: Вкл.") : L10n.T("开机保护未启用", "Boot Guard: Off", "Защита при старте: Выкл."),
            bootGuardActive ? BadgeTone.Ok : BadgeTone.Muted);
        SetBadge(ConnDropsBadge, ConnDropsBadgeText,
            !eventsSubscribed && totalDrops == 0
                ? L10n.T("暂无拦截数据", "No drop data", "Нет данных о блокировках")
                : L10n.T($"累计拦截 {totalDrops} 次", $"Blocked {totalDrops} total", $"Блокировок: {totalDrops}"),
            totalDrops > 0 ? BadgeTone.Warn : BadgeTone.Muted);
        ConnHygieneText.Text = hygieneSummary;
        if (orphanCount > 0)
        {
            ConnHygieneBanner.Background = WarnFill;
            ConnHygieneText.Foreground = WarnInk;
            ConnCleanOrphansButton.Background = ConnCleanOrphansButton.BorderBrush = AuditBrush;
            ConnCleanOrphansButton.Foreground = Brushes.White;
            ConnCleanOrphansButton.Content = L10n.T($"清理残留进程 ({orphanCount})", $"Clean Orphans ({orphanCount})", $"Очистить ({orphanCount})");
        }
        else
        {
            ConnHygieneBanner.Background = SoftSurface;
            ConnHygieneText.Foreground = (Brush)FindResource("Ink");
            ConnCleanOrphansButton.ClearValue(Control.BackgroundProperty);
            ConnCleanOrphansButton.ClearValue(Control.BorderBrushProperty);
            ConnCleanOrphansButton.ClearValue(Control.ForegroundProperty);
            ConnCleanOrphansButton.Content = L10n.T("清理残留进程", "Clean Orphans", "Очистить процессы");
        }

        if (liveSnapshot is null)
        {
            if (next.HighRiskChildLeakCount > 0)
                SetBadge(ChildLeakBadge, ChildLeakBadgeText,
                    next.ChildLeakCount > next.HighRiskChildLeakCount
                        ? L10n.T($"高危 {next.HighRiskChildLeakCount} / 共 {next.ChildLeakCount} 个", $"{next.HighRiskChildLeakCount} High / {next.ChildLeakCount} Total", $"Риск {next.HighRiskChildLeakCount} / всего {next.ChildLeakCount}")
                        : L10n.T($"发现 {next.HighRiskChildLeakCount} 个高危外连", $"{next.HighRiskChildLeakCount} High-Risk Direct", $"Высокий риск: {next.HighRiskChildLeakCount}"),
                    BadgeTone.Error);
            else if (next.ChildLeakCount > 0)
                SetBadge(ChildLeakBadge, ChildLeakBadgeText, L10n.T($"第三方外连 {next.ChildLeakCount} 个", $"{next.ChildLeakCount} Third-Party", $"Сторонних: {next.ChildLeakCount}"), BadgeTone.Info);
            else
                SetBadge(ChildLeakBadge, ChildLeakBadgeText, L10n.T("未发现派生外网", "No Child Leaks", "Утечек нет"), BadgeTone.Ok);
            SetGuideToggleVisibility(ChildLeakGuideToggle, next.ChildLeakCount > 0);
        }

        RenderCowork(liveSnapshot?.Cowork ?? next.Cowork);

        bool policyActive = liveSnapshot?.DesktopPolicyActive ?? next.DesktopPolicyActive;
        string policyDetail = Display(liveSnapshot?.DesktopPolicyDetail,
            policyActive
                ? L10n.T("已同步官方 Claude Desktop 代理策略。", "Official Claude Desktop proxy policy is synced.", "Политика прокси Claude Desktop синхронизирована.")
                : L10n.T("未启用官方 Claude Desktop 代理策略同步。", "Official Claude Desktop proxy policy sync is not enabled.", "Синхронизация политики прокси Claude Desktop отключена."));
        bool policyConflict = !policyActive && (
            policyDetail.Contains("冲突", StringComparison.Ordinal) ||
            policyDetail.Contains("管理员", StringComparison.Ordinal) ||
            policyDetail.Contains("PAC", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("外部", StringComparison.Ordinal) ||
            policyDetail.Contains("conflict", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("admin", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("enterprise", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("externally", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("конфликт", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("корпоративн", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("извне", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("администратор", StringComparison.OrdinalIgnoreCase));
        SetBadge(EnvPolicyBadge, EnvPolicyBadgeText,
            policyActive ? L10n.T("已同步", "Synced", "Синхрон.") : policyConflict ? L10n.T("冲突提示", "Conflict", "Конфликт") : L10n.T("未启用", "Off", "Выкл."),
            policyActive ? BadgeTone.Ok : policyConflict ? BadgeTone.Warn : BadgeTone.Muted);
        EnvPolicyDetail.Text = policyDetail;
        EnvPolicyDetail.Foreground = policyConflict ? WarnInk : (Brush)FindResource("Secondary");

        string stabilitySummary = Display(liveSnapshot?.IpStabilitySummary,
            !string.IsNullOrWhiteSpace(next.IpStabilityAlert) ? next.IpStabilityAlert : L10n.T("尚无足够出口 IP 历史记录。", "Not enough exit IP history yet.", "Недостаточно истории выходных IP."));
        bool stabUnknown = _controller is null ||
            stabilitySummary.Contains("离线预览", StringComparison.Ordinal) ||
            stabilitySummary.Contains("Offline preview", StringComparison.OrdinalIgnoreCase) ||
            stabilitySummary.Contains("Автономный предпросмотр", StringComparison.OrdinalIgnoreCase) ||
            stabilitySummary.Contains("失败", StringComparison.Ordinal) ||
            stabilitySummary.Contains("Failed", StringComparison.OrdinalIgnoreCase) ||
            stabilitySummary.Contains("Не удалось", StringComparison.OrdinalIgnoreCase);
        var (stabLabel, stabTone) = stabUnknown
            ? (L10n.T("待观测", "Observing", "Наблюдение"), BadgeTone.Muted)
            : stabilitySummary.Contains("（严重）", StringComparison.Ordinal) || stabilitySummary.Contains("(Severe)", StringComparison.OrdinalIgnoreCase) || stabilitySummary.Contains("(Критично)", StringComparison.OrdinalIgnoreCase)
                ? (L10n.T("严重", "Severe", "Критично"), BadgeTone.Error)
            : !string.IsNullOrWhiteSpace(next.IpStabilityAlert) || stabilitySummary.Contains("（警告）", StringComparison.Ordinal) || stabilitySummary.Contains("(Warning)", StringComparison.OrdinalIgnoreCase) || stabilitySummary.Contains("(Предупреждение)", StringComparison.OrdinalIgnoreCase)
                ? (L10n.T("警告", "Warning", "Внимание"), BadgeTone.Warn)
            : stabilitySummary.Contains("（注意）", StringComparison.Ordinal) || stabilitySummary.Contains("(Notice)", StringComparison.OrdinalIgnoreCase) || stabilitySummary.Contains("(Умеренно)", StringComparison.OrdinalIgnoreCase)
                ? (L10n.T("注意", "Notice", "Замечание"), BadgeTone.Info)
            : stabilitySummary.Contains("（稳定）", StringComparison.Ordinal) || stabilitySummary.Contains("(Stable)", StringComparison.OrdinalIgnoreCase) || stabilitySummary.Contains("(Стабильно)", StringComparison.OrdinalIgnoreCase)
                ? (L10n.T("稳定", "Stable", "Стабильно"), BadgeTone.Ok)
            : (L10n.T("待观测", "Observing", "Наблюдение"), BadgeTone.Muted);
        SetBadge(EnvStabilityBadge, EnvStabilityBadgeText, stabLabel, stabTone);
        EnvStabilityDetail.Text = stabilitySummary;
        EnvStabilityDetail.Foreground = stabTone == BadgeTone.Error ? ErrorInk
            : stabTone == BadgeTone.Warn ? WarnInk : (Brush)FindResource("Secondary");
        SetGuideToggleVisibility(StabilityGuideToggle, stabTone is BadgeTone.Warn or BadgeTone.Error or BadgeTone.Info);

        string envSummary = Display(liveSnapshot?.EnvPollutionSummary, L10n.T("等待检测 Claude Code 环境变量污染状态。", "Waiting to audit Claude Code environment variables.", "Ожидание проверки переменных среды Claude Code."));
        bool envPending = _controller is null ||
            envSummary.Contains("离线预览", StringComparison.Ordinal) ||
            envSummary.Contains("Offline preview", StringComparison.OrdinalIgnoreCase) ||
            envSummary.Contains("Автономный предпросмотр", StringComparison.OrdinalIgnoreCase) ||
            envSummary.Contains("等待检测", StringComparison.Ordinal) ||
            envSummary.Contains("Waiting to audit", StringComparison.OrdinalIgnoreCase) ||
            envSummary.Contains("Ожидание проверки", StringComparison.OrdinalIgnoreCase);
        bool envClean =
            envSummary.Contains("未检测到", StringComparison.Ordinal) ||
            envSummary.Contains("未发现", StringComparison.Ordinal) ||
            envSummary.Contains("正常", StringComparison.Ordinal) ||
            envSummary.Contains("No env pollution", StringComparison.OrdinalIgnoreCase) ||
            envSummary.Contains("not detected", StringComparison.OrdinalIgnoreCase) ||
            envSummary.Contains("Normal", StringComparison.OrdinalIgnoreCase) ||
            envSummary.Contains("не обнаружен", StringComparison.OrdinalIgnoreCase) ||
            envSummary.Contains("Норма", StringComparison.OrdinalIgnoreCase);
        var (envLabel, envTone) = envPending
            ? (L10n.T("待检测", "Pending", "Ожидание"), BadgeTone.Muted)
            : envClean
                ? (L10n.T("正常", "Clean", "Норма"), BadgeTone.Ok)
                : (L10n.T("需关注", "Attention", "Внимание"), BadgeTone.Warn);
        SetBadge(EnvPollutionBadge, EnvPollutionBadgeText, envLabel, envTone);
        EnvPollutionDetail.Text = envSummary;
        EnvPollutionDetail.Foreground = envTone == BadgeTone.Warn ? WarnInk : (Brush)FindResource("Secondary");
        SetGuideToggleVisibility(PollutionGuideToggle, envTone == BadgeTone.Warn);
    }

    private void RefreshHistory()
    {
        try
        {
            var logs = _controller?.Logs ?? Array.Empty<LogEntry>();
            if (History.ItemsSource is not LogEntry[] previous || !previous.SequenceEqual(logs))
                History.ItemsSource = logs.ToArray();
            string tzOffset = FormatUtcOffset(DateTime.Now);
            string tzCity = FormatLocalTimeZoneCity();
            string tzLabel = tzCity.Length > 0 ? $"{tzOffset} · {tzCity}" : tzOffset;
            HistoryHint.Text = Saved.RetentionDays == 0
                ? L10n.T(
                    $"永不按时间清理（最多 500 条），共 {logs.Count} 条。新记录包含完整出口 IP，本机时区：{tzLabel}。",
                    $"Keep forever (up to 500 entries), {logs.Count} total. New entries include full exit IP. Local TZ: {tzLabel}.",
                    $"Хранить всегда (до 500 записей), всего: {logs.Count}. Новые записи содержат полный выходной IP. Часовой пояс: {tzLabel}.")
                : L10n.T(
                    $"保留 {Saved.RetentionDays} 天，共 {logs.Count} 条。新记录包含完整出口 IP，本机时区：{tzLabel}。",
                    $"Retained for {Saved.RetentionDays} day(s), {logs.Count} total. New entries include full exit IP. Local TZ: {tzLabel}.",
                    $"Хранение {Saved.RetentionDays} дн., всего: {logs.Count}. Новые записи содержат полный выходной IP. Часовой пояс: {tzLabel}.");
            ClearLogs.IsEnabled = ExportLogs.IsEnabled = logs.Count > 0;
            NoLogs.Text = L10n.T("暂无保护记录", "No protection history yet", "Записей пока нет");
            NoLogs.Visibility = logs.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        catch (Exception)
        {
            History.ItemsSource = null;
            ClearLogs.IsEnabled = ExportLogs.IsEnabled = false;
            NoLogs.Text = L10n.T("读取记录失败", "Failed to read history", "Ошибка чтения истории");
            NoLogs.Visibility = Visibility.Visible;
        }
    }

    private void Export(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        var save = new SaveFileDialog
        {
            FileName = $"ProxyProtect-Claude-{DateTime.Now:yyyyMMdd-HHmmss}",
            DefaultExt = ".csv",
            Filter = L10n.T("CSV 文件|*.csv", "CSV Files|*.csv", "Файлы CSV|*.csv"),
            OverwritePrompt = true
        };
        if (save.ShowDialog(this) != true) return;
        try
        {
            if (save.FileName.StartsWith(@"\\", StringComparison.Ordinal) ||
                new DriveInfo(Path.GetPathRoot(save.FileName)!).DriveType == DriveType.Network)
            {
                Notify(L10n.T("请选择本机磁盘上的保存位置。", "Choose a save location on a local disk.", "Выберите расположение на локальном диске."));
                return;
            }
            _controller.Export(save.FileName);
            Notify(L10n.T("已导出保护记录，文件可能含完整 IP 地址。", "Protection history exported. The file may contain full IP addresses.", "История экспортирована. Файл может содержать полные IP-адреса."));
        }
        catch (Exception) { Notify(L10n.T("导出失败，请选择可写的位置。", "Export failed. Choose a writable location.", "Ошибка экспорта. Выберите доступную для записи папку.")); }
    }

    private void Notify(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        if (!IsVisible && _tray is not null)
        {
            if (Saved.Notifications)
                _protectionTips.Show(_tray, 4000, "ProxyProtect-Claude", text, ProtectionNotifications.ForState(Verified(_state)));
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
        double scrollOffset = 0;
        if (!string.IsNullOrWhiteSpace(tab) && tab.IndexOf('@') is int at && at > 0)
        {
            double.TryParse(tab[(at + 1)..], out scrollOffset);
            tab = tab[..at];
        }
        if (tab is "0-store" or "0-dual" or "0-ready" or "0-idle")
        {
            _tabs[0].IsChecked = true;
            bool observed = tab is "0-store" or "0-dual";
            Update(_state with
            {
                State = GuardState.Protected, ProcessOk = true, RulesOk = true, TunnelOk = true,
                ClaudeInstalled = true, ClaudeRunning = tab != "0-ready", StoreDesktopVerified = tab != "0-idle", TunnelPort = 34567,
                ProtectedConnectionObserved = observed, DesktopConnectionObserved = observed, ClaudeCodeRunning = false,
                Connection = !observed ? L10n.T("暂无应用连接", "No app connections", "Пока нет соединений")
                    : L10n.T("Claude 至专用端口 2 条。", "2 Claude connections to the dedicated port.", "Соединений Claude с выделенным портом — 2."),
                DirectDesktopVerified = tab is "0-dual" or "0-idle", CheckedAt = DateTime.Now,
                Reason = L10n.T("当前节点、专用通道与系统规则已通过检查。", "Active node, dedicated tunnel, and WFP rules verified.",
                    "Узел, выделенный туннель и правила WFP проверены.")
            });
        }
        else if (tab is "0-disabled" or "4-disabled" or "4-installed")
        {
            _serviceInstalled = true;
            _tabs[tab == "0-disabled" ? 0 : 4].IsChecked = true;
            Update(tab == "4-installed" ? _state : _state with
            {
                Issue = GuardIssue.ServiceDisabled,
                Reason = DesktopController.ServiceDisabledReason
            });
            ToggleService.IsEnabled = RouteAction.IsEnabled = true;
        }
        else if (tab is "0-update" or "0-closed" or "2-update" or "0-pending")
        {
            Update(_state with
            {
                State = GuardState.Unknown, Issue = GuardIssue.AppUpdate, ClaudeRunning = tab is not ("0-closed" or "0-pending"), ClaudeCodeRunning = false,
                PendingUpdate = tab == "0-pending" ? new("Claude_19.9903.1.0_x64__pzs8sxrjxfjjc", "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc", "CoworkVMService") : null,
                InstalledDesktopVersion = tab == "0-pending" ? "19.9903.1.0" : "19.39161.1.0",
                ServiceDesktopVersion = tab == "0-pending" ? "19.39161.1.0" : "19.9903.1.0",
                Reason = L10n.T("当前 Claude 与保护服务记录的安装路径不一致。请先暂停使用，等待重新核验。",
                    "The installed Claude path differs from the service record. Wait for verification before using Claude.",
                    "Путь к Claude не совпадает с записью службы. Дождитесь проверки, прежде чем использовать Claude.")
            });
            if (tab == "2-update") CheckNav.IsChecked = true;
            RouteAction.IsEnabled = true;
            EndClaude.IsEnabled = _state.ClaudeRunning;
            RestartGuard.IsEnabled = !_state.ClaudeRunning;
        }
        else if (tab is "0-risk" or "5-login" or "5-mismatch" or "2-risk" or "5" or "5-pending" or "5-error" or "5-risk")
        {
            var stamp = new DateTimeOffset(2026, 12, 18, 14, 26, 0, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 12, 18)));
            var intel = new ExitIntelSnapshot("JP", "Residential", Hosting: false, Proxy: false, Vpn: false, Tor: false,
                Compromised: false, Scraper: false, RiskScore: 15, AbuseCount: 0, HasProfile: true)
            {
                Country = "Japan", Continent = "Asia", Region = "Tokyo", RegionCode = "13", City = "Tokyo",
                Latitude = 35.68, Longitude = 139.69, TimeZone = "Asia/Tokyo", CurrencyCode = "JPY", PostalCode = "100-0001",
                NetworkRange = "198.51.100.0/24", Provider = "Example ISP", Organisation = "Example Telecommunications",
                Hostname = "node.example.org", AddressDevices = 12, SubnetDevices = 523, LastUpdated = stamp.AddMinutes(-12),
                Delisted = true, DelistTime = stamp.AddDays(-1), TimesSeen = 2, FirstSeen = stamp.AddDays(-5), LastSeen = stamp.AddDays(-3)
            };
            bool flagged = tab == "5-risk";
            if (flagged)
                intel = intel with
                {
                    RawGeoCountryCode = "TR", Proxy = true, Scraper = true, RiskScore = 100, Delisted = false, DelistTime = null,
                    Country = "Turkey", Region = "Istanbul", RegionCode = "34", City = "Istanbul", Latitude = 41.01,
                    Longitude = 28.98, TimeZone = "Europe/Istanbul", CurrencyCode = "TRY", PostalCode = "34000"
                };
            var risk = ExitPolicy.EvaluateSuitability("198.51.100.42", intel.RawGeoCountryCode, "AS64512", "Example ISP", 200, "",
                intel, flagged ? "" : ExitPolicy.CheckGeoVelocity([(DateTime.UtcNow.AddMinutes(-45), "SG")], "JP"), false);
            Update(_state with
            {
                State = GuardState.Protected, RulesOk = true, TunnelOk = true, ProcessOk = true, TunnelPort = 34567,
                Node = flagged ? "Istanbul 01" : "Tokyo 02", Ip = "198.51.100.42", Country = intel.RawGeoCountryCode, CheckedAt = DateTime.Now,
                Location = flagged ? L10n.T("土耳其 · 伊斯坦布尔", "Turkey · Istanbul", "Турция · Стамбул") :
                    L10n.T("日本 · 东京", "Japan · Tokyo", "Япония · Токио"),
                Mode = "Shadowsocks", Asn = 64512, AsnOrg = "Example ISP",
                ExitIntel = intel, ReputationCheckedAt = stamp,
                Ratings = tab switch
                {
                    "5-pending" => new(RatingState.Pending),
                    "5-error" => new(RatingState.Limited),
                    _ => new(RatingState.Ready, "198.51.100.0/24", "AS64512", stamp)
                },
                IpStability = new(2, 3, "", "", false) { FirstRecordUtc = stamp.UtcDateTime.AddDays(-2),
                    LastRecordUtc = stamp.UtcDateTime, CurrentIpRecords = 3 },
                AsnTier = ExitPolicy.TierResidentialIsp,
                Reason = L10n.T("专用通道已就绪，应用和保护规则已通过核验。", "The tunnel is ready. The app and rules were verified.", "Туннель готов. Приложение и правила проверены."),
                SuitabilityLevel = risk.Level, SuitabilityBadge = risk.BadgeText, SuitabilityDetail = risk.DetailTooltip,
                SuitabilityFactors = risk.Factors
            });
            if (tab is "5-login" or "5-mismatch")
            {
                bool same = tab == "5-login";
                _loginReport = new(new(same ? _state.Ip : "203.0.113.12", 10808, "", "icanhazip.com"),
                    new(_state.Ip, 34567, "", "icanhazip.com"), same, DateTimeOffset.Now);
                RenderLoginCheck();
            }
            if (tab != "0-risk") NodeNav.IsChecked = true;
        }
        else if (tab == "2-changes")
        {
            CheckNav.IsChecked = true;
            var now = DateTime.Now;
            var change = new Finding("11", "提醒", L10n.T("节点有变化，建议重测保护状态与通道。",
                "Proxy node changed. Recheck protection and the tunnel.", "Узел прокси изменился. Проверьте защиту и туннель ещё раз."),
                L10n.T("本机连接记录", "Local connection history", "Локальный журнал подключений"))
            {
                CheckedAt = now, ExpiresAt = now.AddMinutes(5),
                EnvironmentReport = new(now.AddMinutes(-45), now, [new(L10n.T("节点", "Proxy node", "Узел прокси"), "Singapore 01", "Tokyo 02")])
            };
            ResultList.ItemsSource = CheckCatalog.Empty.Select(item => CheckRow.From(item.Id == "11" ? change : item)).ToArray();
            AttentionFilter.Content = L10n.T("需关注  1", "Attention  1", "Внимание  1");
            PendingFilter.Content = L10n.T("待检测  20", "Pending  20", "Ожидают  20");
        }
        else if (tab == "4-harness")
        {
            _tabs[4].IsChecked = true;
            HarnessFilter.IsChecked = true;
            const string python = @"C:\Users\Demo\AppData\Local\hermes\tools\python-3.14.9+20261021-win32-x64\python.exe";
            const string launcher = @"C:\Users\Demo\AppData\Local\hermes\bin\hermes.exe";
            const string opencode = @"C:\Users\Demo\.opencode\bin\opencode.exe";
            _apps = [new("hermes", "Hermes Agent", [python, launcher], python), new("opencode", "OpenCode CLI", [opencode], opencode)];
            _observations = [new("hermes", true, false, 0, 1, false, true, false), new("opencode", false, false, 0, 0, false, false, false)];
            _observedPort = 41234;
            Update(_state with
            {
                State = GuardState.Protected, RulesOk = true, TunnelOk = true, ProcessOk = true, TunnelPort = 41234,
                ThirdPartySelection = ["hermes"], ThirdPartyApps = ["hermes"], ThirdPartyPaths = [python, launcher]
            });
        }
        else if (tab is "0-apps" or "4-apps" or "4-orca" or "4-empty")
        {
            _tabs[tab[0] - '0'].IsChecked = true;
            const string orca = @"C:\Users\Demo\AppData\Local\Programs\orca\Orca.exe";
            const string cursor = @"C:\Users\Demo\AppData\Local\Programs\cursor\Cursor.exe";
            _apps = [new("orca", "Orca", [orca], orca), new("cursor", "Cursor", [cursor], cursor)];
            _observations = [new("orca", true, true, 0, 2, false, true, false), new("cursor", false, false, 0, 0, false, false, false)];
            bool unselected = tab is "4-orca" or "4-empty";
            if (unselected)
            {
                _apps = tab == "4-orca" ? [_apps[0]] : [];
                _observations = [];
            }
            _observedPort = 41234;
            Update(_state with
            {
                State = GuardState.Protected, RulesOk = true, TunnelOk = true, ProcessOk = true, TunnelPort = 41234,
                Reason = L10n.T("预览 · 专用通道与应用规则已通过检查。", "Preview · Tunnel and app rules verified.",
                    "Пример · Канал и правила приложений проверены."),
                ThirdPartySelection = unselected ? [] : ["orca"], ThirdPartyApps = unselected ? [] : ["orca"],
                ThirdPartyPaths = unselected ? [] : [orca]
            });
        }
        else if (tab is "4-update" or "4-update-closed")
        {
            _tabs[4].IsChecked = true;
            Update(_state with { ClaudeRunning = tab == "4-update", ClaudeCodeRunning = false });
            ApplyUpdateResult(new UpdateCheckResult(true, AppUpdater.CurrentVersion(), "1.2.3", "v1.2.3",
                "https://github.com/GarGarfie/ProxyProtect-Claude/releases", "", "", ""), userInitiated: true);
            UpdateEndClaude.IsEnabled = true;
        }
        else if (tab is "0-cowork" or "0-cowork-active" or "0-cowork-external" or "0-cowork-unknown" or "0-cowork-store" or "0-cowork-both")
        {
            _tabs[0].IsChecked = true;
            bool active = tab == "0-cowork-active";
            var sample = new CoworkVmStatus(CoworkServiceState.Running, active, 21 * 1024 * 1024, 4L * 1024 * 1024 * 1024, active,
                tab == "0-cowork-external" ? 2 : 0, new DateTime(2026, 8, 10, 9, 0, 0),
                active ? null : new DateTime(2026, 8, 10, 10, 15, 0))
            {
                Channels = tab switch
                {
                    "0-cowork-store" => (CoworkServiceState.Missing, CoworkServiceState.Running),
                    "0-cowork-both" => (CoworkServiceState.Stopped, CoworkServiceState.Running),
                    _ => (CoworkServiceState.Running, CoworkServiceState.Missing)
                }
            };
            RenderCowork(tab == "0-cowork-unknown" ? CoworkVmStatus.Unknown : sample);
            CoworkGuideToggle.IsChecked = true;
        }
        else if (string.Equals(tab, "0-v104", StringComparison.OrdinalIgnoreCase))
        {
            _tabs[0].IsChecked = true;
            Update(_state with
            {
                State = GuardState.Protected,
                Reason = L10n.T("专用通道已就绪，应用和保护规则已通过核验。", "The tunnel is ready. The app and guard rules have been verified.", "Туннель готов. Приложение и правила защиты проверены."),
                Mode = "",
                Node = "Demo-Residential-Node",
                Country = "JP",
                Ip = "198.51.100.42",
                CheckedAt = DateTime.UtcNow,
                RulesOk = true,
                TunnelOk = true,
                ProcessOk = true,
                TunnelPort = 34567,
                Location = L10n.T("日本 · 东京", "Japan · Tokyo", "Япония · Токио"),
                AsnTier = ExitPolicy.TierResidentialIsp,
                Asn = 64512,
                AsnOrg = "Example Telecommunications Inc.",
                SuitabilityLevel = NodeSuitabilityLevel.Optimal,
                SuitabilityBadge = L10n.T("适合使用 · 原生住宅", "Recommended · Native Residential", "Подходит · Нативный резидентный"),
                SuitabilityDetail = L10n.T("Claude 节点适用度评估：适合使用 · 原生住宅", "Claude Node Suitability: Recommended · Native Residential", "Пригодность узла для Claude: Подходит · Нативный резидентный"),
                ClaudeCodeAllowed = 4,
                ClaudeCodeInvalid = 1,
                ChildLeakCount = 2,
                HighRiskChildLeakCount = 1
            });
            ChildLeakList.ItemsSource = new ChildRowItem[]
            {
                new("chrome.exe", "PID 14208", L10n.T("MCP 浏览器", "MCP Browser", "MCP-браузер"), "160.79.104.10:443", L10n.T("高危外连", "High Risk", "Высокий риск"), "#FEE2DD", "#A82E22", "#FEF2F0", "#F4C7BF", "#9D3026",
                    L10n.T("浏览器子进程直连外网，若在其中打开 claude.ai 会暴露宿主机 IP", "Browser child process connected directly; opening claude.ai exposes host IP", "Дочерний браузер подключился напрямую; открытие claude.ai раскроет IP хоста"), "#8E3328", Visibility.Visible),
                new("node.exe", "PID 18924", L10n.T("MCP 工具", "MCP Tool", "MCP-инструмент"), "140.82.121.4:443", L10n.T("第三方外连", "Third-Party", "Сторонний"), "#E5F0FE", "#215684", "#F4F8FC", "#D4E4F5", "#1F4B73",
                    L10n.T("第三方服务外连（一般不影响 Anthropic 封号；如需加速出海可为其启用定向 MCP 代理）", "Third-party egress (typically safe; enable per-MCP proxy if tunnel routing is needed)", "Внешнее соединение к стороннему сервису (при необходимости включите прокси для MCP)"), "#4A647A", Visibility.Visible)
            };
            ChildLeakOkBanner.Visibility = Visibility.Collapsed;
            ChildLeakList.Visibility = Visibility.Visible;
            SetBadge(ChildLeakBadge, ChildLeakBadgeText, L10n.T("高危 1 / 共 2 个", "1 High / 2 Total", "Риск 1 / всего 2"), BadgeTone.Error);
            SetGuideToggleVisibility(ChildLeakGuideToggle, true);
            ChildLeakGuideToggle.IsChecked = true;
            RenderCowork(new(CoworkServiceState.Running, false, 21 * 1024 * 1024, 4L * 1024 * 1024 * 1024, false, 0, null, null));
        }
        else if (string.Equals(tab, "0-audit", StringComparison.OrdinalIgnoreCase))
        {
            _tabs[0].IsChecked = true;
            Update(_state with
            {
                State = GuardState.Audit,
                Reason = L10n.T("保护服务处于隔离测试模式，完整保护尚未确认。", "The service is in isolated test mode. Full protection is unconfirmed.", "Служба в режиме изолированного тестирования. Полная защита не подтверждена."),
                RulesOk = true,
                TunnelOk = true,
                ProcessOk = false,
                TunnelPort = 34567
            });
            HeroGuideToggle.IsChecked = true;
        }
        else if (string.Equals(tab, "4-mcp", StringComparison.OrdinalIgnoreCase))
        {
            _tabs[4].IsChecked = true;
            Update(_state with { State = GuardState.Protected, RulesOk = true, TunnelOk = true, ProcessOk = true, TunnelPort = 34567 });
            RenderMcpServerList(
            [
                new("Claude Desktop", @"C:\Users\Demo\AppData\Roaming\Claude\claude_desktop_config.json", "playwright", "npx -y @playwright/mcp@latest", true, "http://127.0.0.1:34567", true),
                new("Claude Code", @"C:\Users\Demo\.claude.json", "fetch", "uvx mcp-server-fetch", false, "", true),
                new("Claude Desktop", @"C:\Users\Demo\AppData\Roaming\Claude\claude_desktop_config.json", "filesystem", "npx -y @modelcontextprotocol/server-filesystem", false, "", false)
            ], interactive: false);
            McpProxyCard.BorderBrush = HighlightBorderBrush;
            McpProxyCard.BorderThickness = new Thickness(1.6);
        }
        else if (string.Equals(tab, "0-invalid", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(tab, "0-highlight", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(tab, "0-expanded", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(tab, "4-invalid", StringComparison.OrdinalIgnoreCase))
        {
            int idx = tab!.StartsWith('4') ? 4 : 0;
            _tabs[idx].IsChecked = true;
            Update(_state with { State = GuardState.Protected, RulesOk = true, TunnelOk = true, ProcessOk = true, TunnelPort = 41234, ClaudeCodeAllowed = 4, ClaudeCodeInvalid = 1 });
            RenderClaudeCodeList(
            [
                new(@"C:\Users\Demo\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe\claude.exe", false, "WinGet", "2.1.128.0", L10n.T("签名无效或文件已损坏", "Invalid signature or corrupted file", "Недействительная подпись или файл повреждён")),
                new(@"C:\Users\Demo\AppData\Local\Claude\claude.exe", true, "原生安装", "2.1.159", "Anthropic, PBC"),
                new(@"C:\Users\Demo\AppData\Local\Packages\Claude\claude.exe", true, "Desktop 内置", "2.1.325.0", "Anthropic, PBC")
            ]);
            if (string.Equals(tab, "0-highlight", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(tab, "0-expanded", StringComparison.OrdinalIgnoreCase))
            {
                CompStatusCard.BorderBrush = HighlightBorderBrush;
                CompStatusCard.BorderThickness = new Thickness(1.6);
            }
            else if (idx == 4)
            {
                ClaudeCodeCard.BorderBrush = HighlightBorderBrush;
                ClaudeCodeCard.BorderThickness = new Thickness(1.6);
            }
        }
        else if (int.TryParse(tab, out int index) && index >= 0 && index < _tabs.Length)
        {
            _tabs[index].IsChecked = true;
        }
        var size = new Size(1040, 712);
        Shell.Measure(size);
        Shell.Arrange(new Rect(size));
        Shell.UpdateLayout();
        if (tab == "2-changes")
        {
            ExpandAdviceToggles(ResultList, "ChangeToggle");
            Shell.UpdateLayout();
            if (scrollOffset == 0 && ResultList.ItemContainerGenerator.ContainerFromIndex(10) is FrameworkElement row)
                scrollOffset = row.TranslatePoint(new Point(0, 0), Viewport).Y - 12;
        }
        if (string.Equals(tab, "0-expanded", StringComparison.OrdinalIgnoreCase))
        {
            ExpandAdviceToggles(ConnClaudeCodeList);
            Shell.UpdateLayout();
        }
        if (tab?.StartsWith("0-cowork", StringComparison.Ordinal) == true && scrollOffset == 0)
            scrollOffset = EnvCoworkBadge.TranslatePoint(new Point(0, 0), Viewport).Y - 35;
        if ((tab is "4-apps" or "4-harness" or "4-orca" or "4-empty") && scrollOffset == 0)
            scrollOffset = ThirdPartyCard.TranslatePoint(new Point(0, 0), Viewport).Y - 12;
        if (tab is "4-update" or "4-update-closed")
            scrollOffset = Viewport.ScrollableHeight;
        if (scrollOffset > 0)
        {
            Viewport.ScrollToVerticalOffset(scrollOffset);
            Shell.UpdateLayout();
        }
        var render = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32);
        render.Render(Shell);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(render));
        using var output = File.Open(fileName, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        encoder.Save(output);
    }

    private static void ExpandAdviceToggles(DependencyObject root, string toggleName = "AdviceToggle")
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is System.Windows.Controls.Primitives.ToggleButton { Visibility: Visibility.Visible } toggle && toggle.Name == toggleName)
                toggle.IsChecked = true;
            ExpandAdviceToggles(child, toggleName);
        }
    }
}
