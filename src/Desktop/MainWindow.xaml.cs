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
        public string AccessibleName => $"{Name}（{Source}）定向代理";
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
    private Dashboard _state = new(GuardState.Unknown, "尚未连接保护服务。请先安装服务，并选择代理运行配置。",
        "", "", "", "", null, false, false, false, false);
    private Settings Saved => _controller?.Settings ?? _offlineSettings;
    private Settings BaseSettings => _savingSettings ?? Saved;
    private Settings? _savingSettings;
    private bool _hasQueuedSave;
    private bool _queuedRefreshCode;
    private bool _exiting;
    private bool _loading;
    private bool _notifiedHide;
    private bool _confirming;
    private bool _busy;
    private bool _blocking;
    private bool _discoveringCode;
    private bool _pendingCodeRefresh;
    private bool _pendingCodeNotify;
    private IReadOnlyList<ClaudeCodeBinary> _claudeCodeBinaries = Array.Empty<ClaudeCodeBinary>();
    private (int Allowed, int Invalid)? _syncedCodeCounts;
    private bool _refreshingAdapters;
    private bool _cleaningOrphans;
    private bool _cleaningDesktop;
    private bool _refreshingCli;
    private bool _togglingCli;
    private bool _refreshingMcp;
    private bool _togglingMcp;
    private bool _updating;
    private bool _autoCheckedOk;
    private bool _tunnelRetryScheduled;
    private string? _notifiedUpdateVersion;
    private UpdateCheckResult? _pendingUpdate;
    private IntegrationStatus? _cliIntegration;
    private IReadOnlyList<McpServerEntry> _mcpServers = Array.Empty<McpServerEntry>();
    private DesktopCleanupReport? _lastCleanupInspect;
    private Forms.NotifyIcon? _tray;
    private Forms.ToolStripMenuItem? _trayLaunch;
    private Forms.ToolStripMenuItem? _trayLaunchCode;
    private Forms.ToolStripMenuItem? _trayLaunchBrowser;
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
        if (controller is not null && Saved.AutoCheckUpdates)
            _autoUpdateTimer.Start();
    }

    private void CreateTray()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("打开 ProxyProtect-Claude", null, (_, _) => Restore());
        _trayLaunch = new Forms.ToolStripMenuItem("启动 Claude", null, (_, _) => RequestLaunch());
        menu.Items.Add(_trayLaunch);
        _trayLaunchCode = new Forms.ToolStripMenuItem("启动 Claude Code", null, (_, _) => RequestLaunchCode());
        menu.Items.Add(_trayLaunchCode);
        _trayLaunchBrowser = new Forms.ToolStripMenuItem("安全登录浏览器", null, (_, _) => RequestLaunchBrowser());
        menu.Items.Add(_trayLaunchBrowser);
        menu.Items.Add("本机快检", null, (_, _) => { Restore(); StartChecks("local"); });
        menu.Items.Add(new Forms.ToolStripSeparator());
        _trayBlock = new Forms.ToolStripMenuItem("阻断 Claude 联网", null, (_, _) => ToggleBlock());
        menu.Items.Add(_trayBlock);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("退出程序", null, (_, _) => RequestExit());
        _tray = new Forms.NotifyIcon
        {
            // Ask Windows for the small frame so the tray uses the simplified portrait.
            Icon = TrayIcon.ExtractIcon(Environment.ProcessPath!, 0, smallIcon: true) ?? (TrayIcon)System.Drawing.SystemIcons.Application.Clone(),
            ContextMenuStrip = menu,
            Visible = true
        };
        _tray.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) Restore(); };
        _tray.BalloonTipClicked += (_, _) => Restore();
    }

    private async void RequestExit()
    {
        if (_exiting || _confirming) return;
        FlushFocusedSettingsField();
        _confirming = true;
        UpdateActions();
        try
        {
            bool keepBlocked = BaseSettings.BlockOnExit;
            string prompt = keepBlocked
                ? "退出后将停止节点跟随并关闭专用通道。已安装的持久阻断规则会保留（可在「设置 → 启动、退出与通知」中关闭“退出后保持持久阻断规则”，改为退出时自动解除阻断）。是否退出？"
                : "退出后将停止节点跟随并关闭专用通道，并自动解除本机持久阻断规则（可在「设置 → 启动、退出与通知」中重新开启“退出后保持持久阻断规则”）。是否退出？";
            if (MessageBox.Show(prompt, "退出 ProxyProtect-Claude", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            if (!keepBlocked && _controller is not null)
            {
                ExitReleaseResult res;
                try { res = await _controller.ReleaseOnExitAsync(); }
                catch (Exception) { res = new ExitReleaseResult(false, false, "未能自动解除系统阻断规则。"); }
                if (_exiting) return;
                if (!res.Ok && MessageBox.Show(
                    "未能自动解除系统阻断规则，请检查 ProxyProtectClaude 服务状态。\n\n是否仍要退出程序？",
                    "退出 ProxyProtect-Claude", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
                    return;
            }
            _exiting = true;
            Application.Current.Shutdown();
        }
        finally
        {
            if (!_exiting)
            {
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
        if (_exiting) return;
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
            _tray.ShowBalloonTip(3000, "ProxyProtect-Claude 正在后台运行", "从系统托盘重新打开窗口，或右键选择退出程序。", Forms.ToolTipIcon.Info);
            _notifiedHide = true;
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _claudeHighlightTimer.Stop();
        base.OnClosed(e);
    }

    public void Cleanup()
    {
        _exiting = true;
        _notice.Stop();
        _autoUpdateTimer.Stop();
        _claudeHighlightTimer.Stop();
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
        if (SettingsPage.Visibility == Visibility.Visible && index != 4)
            FlushFocusedSettingsField();
        for (var i = 0; i < _pages.Length; i++)
            _pages[i].Visibility = i == index ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = _tabs[index].Content?.ToString();
        Report.Visibility = index == 2 ? Visibility.Visible : Visibility.Collapsed;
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
            AutoBlockUnsafeExit.IsChecked = settings.AutoBlockUnsafeExit;
            AllowedCountriesBox.Text = settings.AllowedCountries;
            LockedExitIpBox.Text = settings.LockedExitIp;
            _previousClient = Client;
            ShowConfigHint();
        }
        finally { _loading = false; }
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
        "SingBox" => "sing-box 通用",
        "LocalProxy" => "通用本地代理",
        "VpnInterface" => "通用 VPN 网卡",
        _ => "v2rayN"
    };

    private static string ModeLabel(Settings settings, string mode) => settings.Client switch
    {
        "VpnInterface" => Display(mode, "VPN 网卡"),
        "LocalProxy" => Display(mode, "本地代理"),
        _ => (settings.Tun ? "TUN" : "系统代理") + (string.IsNullOrEmpty(mode) ? "" : " · " + mode)
    };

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
            "Mihomo" => "支持 Clash Verge Rev、Mihomo Party、FlClash、Clash Nyanpasu 等 Mihomo 内核 YAML 配置。节点级强隔离：WFP 仅放行专用通道访问单一节点公网 IP 与端口。",
            "SingBox" => "支持 Hiddify、NekoBox、Karing、sfm 等通用 sing-box 内核 JSON 配置（需开启本地 Clash API）。节点级强隔离：WFP 仅放行专用通道访问单一节点公网 IP 与端口。",
            "LocalProxy" => "通用本地代理模式：兼容 Shadowrocket、Shadowsocks、V2Ray、Proxifier 等任意提供本地 HTTP / SOCKS5 代理的客户端。回环隔离：WFP 仅放行专用通道访问本机上游代理端口，禁止直连外网。",
            "VpnInterface" => "通用 VPN 虚拟网卡模式：兼容 WireGuard、OpenVPN、Tailscale、ZeroTier、NordVPN、Mullvad、ProtonVPN 等纯 VPN 客户端。网卡级 Kill-Switch：WFP 通过 NET_LUID 锁定虚拟网卡并启用 DoH，断连即阻断。",
            _ => "支持 v2rayN 的 sing-box 与 Xray 内核配置（SS / VLESS+Reality / Trojan / VMess / Hysteria2 / TUIC）。节点级强隔离：WFP 仅放行专用通道访问单一节点公网 IP 与端口。"
        };
        ConfigHint.Text = client switch
        {
            "Mihomo" => "选择 Mihomo / Clash 客户端实际加载的 YAML 文件。不要选择订阅链接或订阅列表。",
            "SingBox" => "选择 sing-box 内核当前加载的 JSON 配置文件（需包含 experimental.clash_api）。",
            _ => @"选择 v2rayN 当前使用的 binConfigs\config.json（自动兼容 sing-box 与 Xray 内核）。"
        };
        if (client == "VpnInterface" && string.IsNullOrWhiteSpace(VpnAdapterHint.Text))
            VpnAdapterHint.Text = _controller is null
                ? "离线预览模式：连接保护服务后将自动枚举本机活动中的 VPN 虚拟网卡。"
                : "点击「刷新虚拟网卡」查看当前活动中的 VPN 虚拟网卡；留空则自动识别默认路由 VPN 网卡。";
    }

    private static string Display(string? value, string fallback = "待检测")
        => string.IsNullOrWhiteSpace(value) ? fallback : value;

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
            "China Standard Time" => "北京",
            "Taipei Standard Time" => "台北",
            "Ekaterinburg Standard Time" => "叶卡捷琳堡",
            "Russian Standard Time" => "莫斯科",
            "Russia Time Zone 3" => "萨马拉",
            "Kaliningrad Standard Time" => "加里宁格勒",
            "N. Central Asia Standard Time" => "新西伯利亚",
            "North Asia Standard Time" => "克拉斯诺亚尔斯克",
            "North Asia East Standard Time" => "伊尔库茨克",
            "Yakutsk Standard Time" => "雅库茨克",
            "Vladivostok Standard Time" => "符拉迪沃斯托克",
            "Turkey Standard Time" => "伊斯坦布尔",
            "Tokyo Standard Time" => "东京",
            "Korea Standard Time" => "首尔",
            "Singapore Standard Time" => "新加坡",
            "SE Asia Standard Time" => "曼谷",
            "West Asia Standard Time" => "塔什干",
            "Central Asia Standard Time" => "阿拉木图",
            "Pakistan Standard Time" => "伊斯兰堡",
            "India Standard Time" => "新德里",
            "Sri Lanka Standard Time" => "科伦坡",
            "Nepal Standard Time" => "加德满都",
            "Bangladesh Standard Time" => "达卡",
            "Myanmar Standard Time" => "仰光",
            "Ulaanbaatar Standard Time" => "乌兰巴托",
            "Arabian Standard Time" => "迪拜",
            "Arab Standard Time" => "利雅得",
            "Arabic Standard Time" => "巴格达",
            "Iran Standard Time" => "德黑兰",
            "Israel Standard Time" => "耶路撒冷",
            "Azerbaijan Standard Time" => "巴库",
            "Georgian Standard Time" => "第比利斯",
            "Caucasus Standard Time" => "埃里温",
            "Egypt Standard Time" => "开罗",
            "South Africa Standard Time" => "约翰内斯堡",
            "E. Africa Standard Time" => "内罗毕",
            "W. Central Africa Standard Time" => "拉各斯",
            "GMT Standard Time" => "伦敦",
            "Greenwich Standard Time" => "雷克雅未克",
            "W. Europe Standard Time" => "柏林",
            "Romance Standard Time" => "巴黎",
            "Central Europe Standard Time" => "布拉格",
            "Central European Standard Time" => "华沙",
            "E. Europe Standard Time" or "FLE Standard Time" => "赫尔辛基",
            "GTB Standard Time" => "雅典",
            "Eastern Standard Time" => "纽约",
            "US Eastern Standard Time" => "印第安纳",
            "Central Standard Time" => "芝加哥",
            "Central Standard Time (Mexico)" => "墨西哥城",
            "Mountain Standard Time" => "丹佛",
            "US Mountain Standard Time" => "菲尼克斯",
            "Pacific Standard Time" => "洛杉矶",
            "Alaskan Standard Time" => "安克雷奇",
            "Hawaiian Standard Time" => "檀香山",
            "Atlantic Standard Time" => "哈利法克斯",
            "Newfoundland Standard Time" => "圣约翰斯",
            "E. South America Standard Time" => "圣保罗",
            "Argentina Standard Time" => "布宜诺斯艾利斯",
            "SA Pacific Standard Time" => "波哥大",
            "Pacific SA Standard Time" => "圣地亚哥",
            "AUS Eastern Standard Time" => "悉尼",
            "E. Australia Standard Time" => "布里斯班",
            "Cen. Australia Standard Time" => "阿德莱德",
            "AUS Central Standard Time" => "达尔文",
            "W. Australia Standard Time" => "珀斯",
            "Tasmania Standard Time" => "霍巴特",
            "New Zealand Standard Time" => "奥克兰",
            "UTC" => "协调世界时",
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
        ClientName.Text = ClientLabel(Saved.Client);
        Mode.Text = ModeLabel(Saved, next.Mode);
        Node.Text = Display(next.Node, "未检测到");
        ClaudeStatus.Text = next.ClaudeRunning ? "正在运行" : (next.CheckedAt is null ? "待检测" : "未运行");
        UpdateSidebarClaudeCode(next);
        bool portReady = next.TunnelOk && next.TunnelPort is >= 30000 and <= 46000;
        LocalProxy.Text = portReady ? $"127.0.0.1:{next.TunnelPort}"
            : Saved.FixedPort is >= 30000 and <= 46000 ? $"固定 127.0.0.1:{Saved.FixedPort}（未就绪）"
            : "未就绪";
        if (next.CheckedAt is DateTime checkedAt)
        {
            var local = checkedAt.ToLocalTime();
            LastCheck.Text = $"{local:MM-dd HH:mm:ss} {FormatUtcOffset(local)}";
            string city = FormatLocalTimeZoneCity();
            LastCheckZone.Text = city.Length > 0 ? $"时区：{city}" : "";
            LastCheckZone.Visibility = city.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        else
        {
            LastCheck.Text = "尚未检测";
            LastCheckZone.Text = "";
            LastCheckZone.Visibility = Visibility.Collapsed;
        }
        Connection.Text = Display(next.Connection, "未观测");
        UpdateHeroGuide(current, next);
        ServiceSetupCard.Visibility = next.RulesOk ? Visibility.Collapsed : Visibility.Visible;
        ServiceRunningBadge.Visibility = next.RulesOk ? Visibility.Visible : Visibility.Collapsed;
        bool showHygiene = !string.IsNullOrWhiteSpace(next.HygieneAlert) || next.OrphanCount > 0;
        HygieneAlertBar.Visibility = showHygiene ? Visibility.Visible : Visibility.Collapsed;
        HygieneAlertText.Text = !string.IsNullOrWhiteSpace(next.HygieneAlert)
            ? next.HygieneAlert
            : next.OrphanCount > 0
                ? $"检测到 {next.OrphanCount} 个残留 Claude 后台进程，建议清理后再启动。"
                : "";
        if (next.BlockedDropsTotal > 0)
        {
            BlockedDropsLabel.Text = $"已拦截 {next.BlockedDropsTotal} 次直连";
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
            riskMessages.Add($"发现 {next.HighRiskChildLeakCount} 个高危 Claude 派生子进程直连外网，请查看下方「运行环境与防漏风险」。");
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
            Result(next.RulesOk ? "规则已确认" : "规则待确认", next.RulesOk, "已确认持久阻断规则。", "无法确认规则有效，请检查本机服务。"),
            Result(next.TunnelOk ? "专用通道已就绪" : "专用通道未就绪", next.TunnelOk, "已建立当前节点的专用代理通道。", "专用通道尚未通过验证或已关闭。"),
            Result(next.ProcessOk ? "版本验收已通过" : "版本验收待确认", next.ProcessOk, "当前 Claude 版本的验收记录有效。", "未确认当前 Claude 版本的抓包验收记录。")
        };
        if (CheckSummary.ItemsSource is not Item[] last || !last.SequenceEqual(summary))
            CheckSummary.ItemsSource = CheckDetails.ItemsSource = summary;
        DiagnosticStatus.Text = heading + "  ·  " + Reason.Text;
        if (HomeNav.IsChecked == true && (_controller is null || (IsVisible && WindowState != WindowState.Minimized)))
            RefreshConnections();
        else
            UpdateConnectionOverview(next, null);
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
        UpdateActions();
        if (_tray is not null)
        {
            _tray.Text = "ProxyProtect-Claude · " + (current == GuardState.Audit ? "仅供隔离测试 · 保护未验证" : heading);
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

    private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private void UpdateActions()
    {
        var state = Verified(_state);
        var testing = state == GuardState.Audit;
        Launch.IsEnabled = !_busy && !_blocking && !_confirming && (state is GuardState.Protected or GuardState.Audit) && !_state.ClaudeRunning;
        Launch.Content = testing ? "隔离测试启动" : "启动 Claude";
        Launch.Background = Launch.BorderBrush = testing ? AuditBrush : (Brush)FindResource("Accent");
        Launch.ToolTip = _state.ClaudeRunning ? "Claude 正在运行。" : testing ? "保护未验证，仅供隔离环境测试。" :
            state == GuardState.Protected ? "使用专用代理启动 Claude" : "网络保护通过验证后才能启动。";
        LaunchCode.IsEnabled = !_busy && !_blocking && !_confirming && Saved.ProtectClaudeCode && (state is GuardState.Protected or GuardState.Audit);
        LaunchCode.Content = testing ? "隔离测试 Code" : "启动 Claude Code";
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
        LaunchCode.ToolTip = !Saved.ProtectClaudeCode ? "已在设置中关闭 Claude Code 保护。" :
            testing ? "保护未验证，仅供隔离环境测试 Claude Code。" :
            state == GuardState.Protected ? "打开已配置专用代理的 Claude Code 终端" : "网络保护通过验证后才能启动 Claude Code。";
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
        LaunchBrowser.ToolTip = testing ? "保护未验证，仅供隔离环境测试安全登录浏览器。" :
            state == GuardState.Protected ? "通过专用代理启动隔离浏览器登录 claude.ai（不影响日常浏览器配置）" :
            "专用代理通道就绪后才能打开安全登录浏览器。";
        Block.Content = state == GuardState.Manual ? "恢复联网" : "阻断 Claude 联网";
        Block.IsEnabled = !_blocking && (_state.RulesOk || state != GuardState.Unknown);
        Block.ToolTip = Block.IsEnabled ? null : "请先确认系统保护服务和阻断规则。";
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
            ? "复制 PowerShell 代理环境变量命令（HTTP_PROXY / HTTPS_PROXY / NO_PROXY）"
            : "专用通道就绪或设置固定端口后可复制代理变量。";
        CopyProxyEnv.ToolTip = SettingsCopyProxyEnv.ToolTip = copyTip;
        SettingsCopyJsonEnv.ToolTip = hasProxySnippet
            ? "复制 ~/.claude/settings.json 代理 env 片段（供 Claude Desktop 内置 Code 与编辑器扩展使用）"
            : "专用通道就绪或设置固定端口后可复制 settings.json 片段。";
        CopyWslSnippetButton.ToolTip = hasProxySnippet
            ? "复制 WSL2 代理环境变量片段（适用于 WSL2 镜像网络模式）"
            : "专用通道就绪或设置固定端口后可复制 WSL2 代理片段。";
        bool canClean = _controller is not null && !_busy && !_blocking && !_cleaningOrphans;
        CleanOrphansButton.IsEnabled = ConnCleanOrphansButton.IsEnabled = canClean;
        CleanOrphansButton.ToolTip = ConnCleanOrphansButton.ToolTip = _controller is null
            ? "连接保护服务后可清理残留 Claude 辅助进程。"
            : "安全结束残留的 Claude Desktop 孤儿辅助进程";
        RefreshCliIntegrationButton.IsEnabled = _controller is not null && !_busy && !_refreshingCli && !_togglingCli;
        RefreshMcpButton.IsEnabled = _controller is not null && !_busy && !_refreshingMcp && !_togglingMcp;
        RestoreAllMcpButton.IsEnabled = _controller is not null && !_busy && !_refreshingMcp && !_togglingMcp && _mcpServers.Any(m => m.ProxyEnabled);
        RestoreAllMcpButton.ToolTip = _controller is null ? "连接保护服务后可管理本地 MCP 定向代理。"
            : _mcpServers.Any(m => m.ProxyEnabled) ? "无损还原所有由本工具启用定向代理的 MCP 配置"
            : "当前尚未对任何本地 MCP 启用定向代理。";
        bool cliToggleReady = _controller is not null && !_busy && !_refreshingCli && !_togglingCli && _cliIntegration is not null;
        PsIntegrationButton.IsEnabled = HookIntegrationButton.IsEnabled = IdeEnvButton.IsEnabled = cliToggleReady;
        PsIntegrationButton.ToolTip = _controller is null ? "连接保护服务后可管理 PowerShell 集成。"
            : _cliIntegration is null ? "正在读取 PowerShell 集成状态…"
            : _cliIntegration.PowerShellInstalled ? "从 PowerShell $PROFILE 移除 claude 包装函数" : "向 PowerShell $PROFILE 安装 claude 包装函数";
        HookIntegrationButton.ToolTip = _controller is null ? "连接保护服务后可管理 Claude Code Hook 集成。"
            : _cliIntegration is null ? "正在读取 Claude Code Hook 状态…"
            : _cliIntegration.HookInstalled ? "从 ~/.claude/settings.json 移除 SessionStart 与 UserPromptSubmit 门禁 Hook" : "向 ~/.claude/settings.json 安装 SessionStart 与 UserPromptSubmit 门禁 Hook";
        IdeEnvButton.ToolTip = _controller is null ? "连接保护服务后可管理 IDE 防漏环境同步。"
            : _cliIntegration is null ? "正在读取 IDE 环境变量同步状态…"
            : _cliIntegration.IdeEnvInstalled ? "从 ~/.claude/settings.json 移除 ProxyProtect-Claude IDE 防漏环境变量" : "向 ~/.claude/settings.json 写入固定端口代理与 7 项官方防泄露环境变量";
        CopyClashRulesButton.IsEnabled = CopySingBoxRulesButton.IsEnabled = CopyV2rayRulesButton.IsEnabled = _controller is not null;
        InspectCleanupButton.IsEnabled = _controller is not null && !_busy && !_blocking && !_cleaningDesktop;
        InspectCleanupButton.ToolTip = _controller is null ? "连接保护服务后可只读盘点本机 Claude Desktop 登录痕迹。" : "只读扫描本机 Claude Desktop 登录残留与缓存目录（不删除任何文件）";
        bool canApplyCleanup = _controller is not null && !_busy && !_blocking && !_cleaningDesktop &&
            _lastCleanupInspect is { Root.Length: > 0 } inspected && (inspected.TargetCount > 0 || inspected.StrippedConfigKeys.Length > 0);
        ApplyCleanupButton.IsEnabled = canApplyCleanup;
        ApplyCleanupButton.ToolTip = _controller is null ? "连接保护服务后可使用本地登录痕迹安全清理。"
            : canApplyCleanup ? "退出 Claude Desktop 后清理已盘点的登录残留，完整保留 MCP 与工作文件"
            : "请先点击「盘点本地登录痕迹」并确认存在可清理项。";
        RefreshClaudeCode.IsEnabled = _controller is not null && !_busy && !_discoveringCode;
        DetectLocalProxyButton.IsEnabled = _controller is not null && !_busy;
        RefreshAdaptersButton.IsEnabled = _controller is not null && !_busy && !_refreshingAdapters;
        SaveClient.IsEnabled = SelfTest.IsEnabled = !_busy;
        Install.IsEnabled = HomeInstallService.IsEnabled = _controller is not null && !_busy && !_updating;
        HomeInstallService.ToolTip = _controller is null
            ? "运行已解压的程序后可一键安装后台保护服务。"
            : "请求管理员权限安装后台保护服务与 WFP 持久防漏规则";
        CheckUpdate.IsEnabled = ApplyUpdate.IsEnabled = SidebarUpdateButton.IsEnabled = !_updating && !_busy && !_blocking;
        RefreshProtection.IsEnabled = RefreshConnButton.IsEnabled = Compatibility.IsEnabled = TestActions.IsEnabled = ResultList.IsEnabled = Report.IsEnabled = !_busy && !_blocking;
        RouteAction.IsEnabled = !(_busy && !Block.IsEnabled);
    }

    private void UpdateHeroGuide(GuardState current, Dashboard next)
    {
        if (current is not (GuardState.Audit or GuardState.Blocked))
        {
            if (HeroGuideBar.Visibility == Visibility.Visible)
                HeroGuideToggle.IsChecked = false;
            HeroGuideBar.Visibility = Visibility.Collapsed;
            return;
        }
        string reason = next.Reason ?? "";
        if (current == GuardState.Audit)
        {
            HeroGuideBar.Background = WarnFill;
            HeroGuideBar.BorderBrush = WarnBorder;
            HeroGuideHint.Foreground = WarnInk;
            HeroGuideHint.Text = "当前处于「保护未验证」测试状态（橙色）";
            HeroGuideText.Text = "原因：当前安装的 Claude Desktop 版本尚未完成本机抓包验收（常见于首次安装服务，或 Claude Desktop 自动更新到新版本）。橙色状态仅供隔离环境抓包测试使用；请点击下方「查看验证指南」完成验收后再正常使用。";
            HeroGuideProxyBtn.Visibility = Visibility.Collapsed;
            HeroGuideSettingsBtn.Visibility = Visibility.Visible;
            HeroGuideDocBtn.Visibility = Visibility.Visible;
        }
        else
        {
            bool exitPolicyBlock = reason.Contains("禁区", StringComparison.Ordinal) ||
                reason.Contains("不支持", StringComparison.Ordinal) ||
                reason.Contains("白名单", StringComparison.Ordinal) ||
                reason.Contains("锁定", StringComparison.Ordinal) ||
                reason.Contains("出口", StringComparison.Ordinal) ||
                reason.Contains("熔断", StringComparison.Ordinal);
            HeroGuideBar.Background = ErrorFill;
            HeroGuideBar.BorderBrush = ErrorBorder;
            HeroGuideHint.Foreground = ErrorInk;
            if (exitPolicyBlock)
            {
                HeroGuideHint.Text = "出口风控已触发自动熔断阻断（红色）";
                HeroGuideText.Text = "原因：当前代理出口地区进入不支持区域，或偏离您设置的允许国家/锁定出口 IP 策略，WFP 已自动阻断 Claude 联网以保护账号安全。请在代理客户端切换到合规的住宅/ISP 节点，或在「设置 → 出口风控与自动熔断」中调整规则。";
                HeroGuideProxyBtn.Visibility = Visibility.Visible;
                HeroGuideSettingsBtn.Visibility = Visibility.Visible;
                HeroGuideDocBtn.Visibility = Visibility.Collapsed;
            }
            else
            {
                HeroGuideHint.Text = "上游代理暂不可达，已保持防漏阻断（红色）";
                HeroGuideText.Text = "原因：未能连接到代理客户端配置的节点、本地代理端口或 VPN 虚拟网卡，WFP 已自动切断 Claude 出网以防止宿主机直连泄露。请检查代理客户端是否运行并选中可用节点，或在「代理管理」中核对配置文件/端口设置。";
                HeroGuideProxyBtn.Visibility = Visibility.Visible;
                HeroGuideSettingsBtn.Visibility = Visibility.Collapsed;
                HeroGuideDocBtn.Visibility = Visibility.Collapsed;
            }
        }
        HeroGuideBar.Visibility = Visibility.Visible;
    }

    private void RenderIp()
    {
        bool live = Verified(_state) is GuardState.Protected or GuardState.Audit;
        Country.Text = !live ? "未连接" : Display(LocationFormatter.CountryName(_state.Country), "查询中…");
        Ip.Text = !live ? "—" :
            IPAddress.TryParse(_state.Ip, out var address) ? address.ToString() : "查询中…";
        if (live)
        {
            string location = (_state.Location ?? "").Trim();
            string asnPart = _state.Asn > 0 && !string.IsNullOrWhiteSpace(_state.AsnOrg)
                ? $"AS{_state.Asn} {_state.AsnOrg.Trim()}"
                : _state.Asn > 0 ? $"AS{_state.Asn}"
                : !string.IsNullOrWhiteSpace(_state.AsnOrg) ? _state.AsnOrg.Trim()
                : "";
            if (location.Length > 0 && asnPart.Length > 0)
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
            else if (Ip.Text == "查询中…")
            {
                IpMetaText.Text = "正在查询归属信息…";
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
            AsnTierText.Text = $"网络属性：{_state.AsnTier}";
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
            NodeLocation.Text = "正在查询节点位置…";
            NodeLocation.Foreground = (Brush)FindResource("Secondary");
            NodeLocation.Visibility = Visibility.Visible;
        }
        else
        {
            NodeLocation.Text = "";
            NodeLocation.Visibility = Visibility.Collapsed;
        }
    }

    private void RouteClicked(object sender, RoutedEventArgs e)
    {
        if (!_state.RulesOk) SettingsNav.IsChecked = true;
        else if (Verified(_state) == GuardState.Blocked && _state.ProcessOk) ProxyNav.IsChecked = true;
        else OpenChecks(sender, e);
    }

    private void ProxyClicked(object sender, RoutedEventArgs e) => ProxyNav.IsChecked = true;
    private void JumpToEnvRiskClicked(object sender, RoutedEventArgs e) => JumpToHomeCard(EnvRiskCard, highlight: true);
    private void SettingsClicked(object sender, RoutedEventArgs e) => SettingsNav.IsChecked = true;
    private void JumpToServiceSettingsClicked(object sender, RoutedEventArgs e)
    {
        SettingsNav.IsChecked = true;
        Viewport.ScrollToHome();
    }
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
    private void LaunchCodeClicked(object sender, RoutedEventArgs e) => RequestLaunchCode();
    private void LaunchBrowserClicked(object sender, RoutedEventArgs e) => RequestLaunchBrowser();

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

    private void RequestLaunchCode()
    {
        if (_controller is null || !LaunchCode.IsEnabled || _confirming || !Saved.ProtectClaudeCode) return;
        var initial = Verified(_state);
        if (initial == GuardState.Audit)
        {
            Restore();
            _confirming = true;
            UpdateActions();
            try
            {
                var decision = MessageBox.Show(this,
                    "本机尚未通过抓包验证，无法保证所有连接都经过专用代理。\n\n仅限隔离测试环境。请使用测试账号，不要使用真实会话或敏感数据。\n\n确认已准备好隔离环境并启动 Claude Code 测试？",
                    "仅供隔离测试 · 保护未验证", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                if (decision != MessageBoxResult.Yes) return;
            }
            finally { _confirming = false; UpdateActions(); }
        }
        var latest = _controller.Current;
        if (_exiting || !LaunchCode.IsEnabled || !Saved.ProtectClaudeCode || initial != Verified(latest))
        {
            Notify("保护状态已变化，请重新检测后启动。");
            return;
        }
        Run(_controller.LaunchClaudeCodeAsync);
    }

    private void RequestLaunchBrowser()
    {
        if (_controller is null || !LaunchBrowser.IsEnabled || _confirming) return;
        var initial = Verified(_state);
        if (initial == GuardState.Audit)
        {
            Restore();
            _confirming = true;
            UpdateActions();
            try
            {
                var decision = MessageBox.Show(this,
                    "本机尚未通过抓包验证，无法保证所有连接都经过专用代理。\n\n仅限隔离测试环境。请使用测试账号，不要使用真实会话或敏感数据。\n\n确认已准备好隔离环境并打开安全登录浏览器？",
                    "仅供隔离测试 · 保护未验证", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                if (decision != MessageBoxResult.Yes) return;
            }
            finally { _confirming = false; UpdateActions(); }
        }
        var latest = _controller.Current;
        if (_exiting || !LaunchBrowser.IsEnabled || initial != Verified(latest))
        {
            Notify("保护状态已变化，请重新检测后再打开安全登录浏览器。");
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
            try { await controller.CheckAsync(); }
            catch (Exception) { }
            if (_exiting) return;
            Update(controller.Current);
            if (HomeNav.IsChecked == true) RefreshConnections();
            Notify(res.Message);
        }
        catch (Exception)
        {
            if (!_exiting) Notify("清理残留进程失败，请检查进程权限或重试。");
        }
        finally
        {
            _cleaningOrphans = false;
            if (!_exiting) UpdateActions();
        }
    }

    private void ApplyOfflineCliIntegration()
    {
        SetBadge(PsIntegrationBadge, PsIntegrationBadgeText, "未安装", BadgeTone.Muted);
        PsIntegrationDetail.Text = "在 PowerShell $PROFILE 中注入 claude 保护包装函数，直接运行 claude 自动走专用通道。";
        PsIntegrationButton.Content = "安装";
        SetBadge(HookIntegrationBadge, HookIntegrationBadgeText, "未安装", BadgeTone.Muted);
        HookIntegrationDetail.Text = "在 ~/.claude/settings.json 中写入 SessionStart 与 UserPromptSubmit 双重门禁 Hook，通道未就绪时自动拦截。";
        HookIntegrationButton.Content = "安装";
        SetBadge(IdeEnvBadge, IdeEnvBadgeText, "未安装", BadgeTone.Muted);
        IdeEnvDetail.Text = "向 ~/.claude/settings.json 同步固定端口代理与 7 项官方防泄露环境变量，覆盖 VS Code / Cursor / JetBrains 扩展。";
        IdeEnvButton.Content = "安装";
        SetBadge(WslIntegrationBadge, WslIntegrationBadgeText, "离线预览", BadgeTone.Muted);
        WslIntegrationDetail.Text = "连接保护服务后将只读检测 WSL2 镜像网络与代理配置状态。";
        WslIntegrationDetail.Foreground = (Brush)FindResource("Secondary");
    }

    private void ApplyCliIntegrationStatus(IntegrationStatus status)
    {
        _cliIntegration = status;
        SetBadge(PsIntegrationBadge, PsIntegrationBadgeText, status.PowerShellInstalled ? "已安装" : "未安装",
            status.PowerShellInstalled ? BadgeTone.Ok : BadgeTone.Muted);
        PsIntegrationDetail.Text = string.IsNullOrWhiteSpace(status.PowerShellProfilePath)
            ? "在 PowerShell $PROFILE 中管理 claude 保护包装函数。"
            : $"配置文件：{status.PowerShellProfilePath}";
        PsIntegrationButton.Content = status.PowerShellInstalled ? "卸载" : "安装";

        SetBadge(HookIntegrationBadge, HookIntegrationBadgeText, status.HookInstalled ? "已安装" : "未安装",
            status.HookInstalled ? BadgeTone.Ok : BadgeTone.Muted);
        HookIntegrationDetail.Text = string.IsNullOrWhiteSpace(status.ClaudeSettingsPath)
            ? "在 ~/.claude/settings.json 中管理 SessionStart + UserPromptSubmit 双重门禁 Hook。"
            : $"配置文件：{status.ClaudeSettingsPath}";
        HookIntegrationButton.Content = status.HookInstalled ? "卸载" : "安装";

        SetBadge(IdeEnvBadge, IdeEnvBadgeText, status.IdeEnvInstalled ? "已同步" : "未安装",
            status.IdeEnvInstalled ? BadgeTone.Ok : BadgeTone.Muted);
        IdeEnvDetail.Text = Display(status.IdeEnvDetail,
            "向 ~/.claude/settings.json 同步固定端口代理与 7 项官方防泄露环境变量。");
        IdeEnvButton.Content = status.IdeEnvInstalled ? "卸载" : "安装";

        var (wslLabel, wslTone) = !status.WslInstalled ? ("未检测到", BadgeTone.Muted)
            : status.WslProxyWarning ? ("需注意", BadgeTone.Warn)
            : ("正常", BadgeTone.Ok);
        SetBadge(WslIntegrationBadge, WslIntegrationBadgeText, wslLabel, wslTone);
        WslIntegrationDetail.Text = Display(status.WslDetail, "未检测到 WSL2。");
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
            SetBadge(PsIntegrationBadge, PsIntegrationBadgeText, "检测中", BadgeTone.Muted);
            SetBadge(HookIntegrationBadge, HookIntegrationBadgeText, "检测中", BadgeTone.Muted);
            SetBadge(IdeEnvBadge, IdeEnvBadgeText, "检测中", BadgeTone.Muted);
            SetBadge(WslIntegrationBadge, WslIntegrationBadgeText, "检测中", BadgeTone.Muted);
            WslIntegrationDetail.Text = "正在检测 PowerShell、Claude Hook、IDE 环境与 WSL2 集成状态…";
            WslIntegrationDetail.Foreground = (Brush)FindResource("Secondary");
        }
        UpdateActions();
        try
        {
            var status = await Task.Run(controller.GetCliIntegrationStatus);
            if (_exiting) return;
            ApplyCliIntegrationStatus(status);
            if (notify) Notify("已刷新 CLI / Shell 集成状态。");
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                WslIntegrationDetail.Text = "检测 CLI / Shell 集成状态失败，请点击「刷新集成状态」重试。";
                if (notify) Notify("刷新 CLI / Shell 集成状态失败。");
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
            if (!_exiting) Notify(install ? "同步 IDE 防漏环境变量失败。" : "移除 IDE 防漏环境变量失败。");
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
            Notify("无法生成代理规则片段。");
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
            Notify($"已复制 {label} 规则（含 12 个 Claude 生态与风控验证域名）。");
        }
        catch (Exception) { Notify("无法写入剪贴板，请重试。"); }
    }

    private async void InspectCleanupClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _cleaningDesktop || _busy || _blocking || _exiting) return;
        var controller = _controller;
        _cleaningDesktop = true;
        CleanupSummaryText.Text = "正在只读盘点本机 Claude Desktop 本地登录痕迹与缓存目录…";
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
                CleanupSummaryText.Text = "盘点本地登录痕迹失败，请检查文件权限后重试。";
                Notify("盘点本地登录痕迹失败。");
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
        string keysLine = report.StrippedConfigKeys.Length > 0
            ? $"\n将移除 config.json 登录键：{string.Join("、", report.StrippedConfigKeys)}"
            : "";
        string preservedLine = report.PreservedFiles.Length > 0
            ? string.Join("、", report.PreservedFiles)
            : "claude_desktop_config.json、git-worktrees.json、Local State、Preferences 与 Claude Code 会话";
        var decision = MessageBox.Show(this,
            $"目标目录：{report.Root}\n将清理 {report.TargetCount} 项缓存/登录残留（约 {FormatBytes(report.BytesReclaimed)}）{keysLine}\n\n完整保留并校验 SHA-256：{preservedLine}。\n清理前请先完全退出 Claude Desktop。\n\n确认执行安全清理？",
            "确认清理本地登录痕迹", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (decision != MessageBoxResult.Yes) return;

        var controller = _controller;
        string root = report.Root;
        _cleaningDesktop = true;
        CleanupSummaryText.Text = "正在安全清理本地登录痕迹并校验保留文件完整性…";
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
                CleanupSummaryText.Text = "清理本地登录痕迹失败，请确认 Claude Desktop 已完全退出后重试。";
                Notify("清理本地登录痕迹失败。");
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
        var lines = new List<string> { report.Summary };
        if (!string.IsNullOrWhiteSpace(report.Root))
            lines.Add($"目标目录：{report.Root}");
        if (report.DiscoveredRoots.Length > 1)
            lines.Add($"已发现候选目录（{report.DiscoveredRoots.Length} 个）：{string.Join("；", report.DiscoveredRoots)}");
        string verb = report.Applied ? "已清理" : "预计清理";
        if (report.TargetCount > 0 || report.BytesReclaimed > 0)
        {
            string sample = report.Targets.Length > 0
                ? $"（含 {string.Join("、", report.Targets.Take(6))}{(report.Targets.Length > 6 ? " 等" : "")}）"
                : "";
            lines.Add($"{verb}：{report.TargetCount} 项，约 {FormatBytes(report.BytesReclaimed)}{sample}");
        }
        if (report.StrippedConfigKeys.Length > 0)
            lines.Add($"{(report.Applied ? "已移除" : "将移除")} config.json 登录键：{string.Join("、", report.StrippedConfigKeys)}");
        if (report.PreservedFiles.Length > 0)
            lines.Add($"已确认保留：{string.Join("、", report.PreservedFiles)}");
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
            if (!_exiting) Notify(install ? "安装 PowerShell 包装函数失败。" : "卸载 PowerShell 包装函数失败。");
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
            if (!_exiting) Notify(install ? "安装 Claude Code Hook 门禁失败。" : "卸载 Claude Code Hook 门禁失败。");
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
            Notify("当前专用通道未就绪，且未设置固定端口。");
            return;
        }
        try
        {
            Clipboard.SetText(snippet);
            Notify("已复制 WSL2 代理环境变量片段。请在 WSL2 终端粘贴运行。");
        }
        catch (Exception) { Notify("无法写入剪贴板，请重试。"); }
    }

    private void CopyProxyEnvClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        string snippet = _controller.ProxyEnvSnippet();
        if (string.IsNullOrWhiteSpace(snippet))
        {
            Notify("当前专用通道未就绪，且未设置固定端口。");
            return;
        }
        try
        {
            Clipboard.SetText(snippet);
            Notify("已复制 PowerShell 代理变量命令。请在终端粘贴后运行 claude。");
        }
        catch (Exception) { Notify("无法写入剪贴板，请重试。"); }
    }

    private void CopySettingsEnvClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        string snippet = _controller.ClaudeSettingsEnvSnippet();
        if (string.IsNullOrWhiteSpace(snippet))
        {
            Notify("当前专用通道未就绪，且未设置固定端口。");
            return;
        }
        try
        {
            Clipboard.SetText(snippet);
            Notify("已复制 ~/.claude/settings.json 代理片段（含 HTTP_PROXY / HTTPS_PROXY / NO_PROXY）。");
        }
        catch (Exception) { Notify("无法写入剪贴板，请重试。"); }
    }

    private void UpdateSidebarClaudeCode(Dashboard next)
    {
        if (!Saved.ProtectClaudeCode)
        {
            ClaudeCodeStatus.Text = "已关闭";
            ClaudeCodeStatus.ToolTip = "已在设置中关闭 Claude Code / CLI 保护";
            ClaudeCodeStatus.Visibility = Visibility.Visible;
            ClaudeCodeSep.Visibility = Visibility.Collapsed;
            ClaudeCodeInvalidButton.Visibility = Visibility.Collapsed;
            return;
        }
        if (next.ClaudeCodeInvalid > 0)
        {
            if (next.ClaudeCodeRunning)
            {
                ClaudeCodeStatus.Text = next.ClaudeCodeAllowed > 0 ? $"运行中 · {next.ClaudeCodeAllowed}" : "正在运行";
                ClaudeCodeStatus.ToolTip = next.ClaudeCodeAllowed > 0
                    ? $"正在运行 · 已验签 {next.ClaudeCodeAllowed} 个，异常 {next.ClaudeCodeInvalid} 个"
                    : $"正在运行 · 签名异常 {next.ClaudeCodeInvalid} 个";
                ClaudeCodeStatus.Visibility = Visibility.Visible;
                ClaudeCodeSep.Visibility = Visibility.Visible;
                ClaudeCodeInvalidLabel.Text = $"异常 {next.ClaudeCodeInvalid} ›";
            }
            else if (next.ClaudeCodeAllowed > 0)
            {
                ClaudeCodeStatus.Text = $"已验签 {next.ClaudeCodeAllowed}";
                ClaudeCodeStatus.ToolTip = $"已验签 {next.ClaudeCodeAllowed} 个，异常 {next.ClaudeCodeInvalid} 个";
                ClaudeCodeStatus.Visibility = Visibility.Visible;
                ClaudeCodeSep.Visibility = Visibility.Visible;
                ClaudeCodeInvalidLabel.Text = $"异常 {next.ClaudeCodeInvalid} ›";
            }
            else
            {
                ClaudeCodeStatus.Text = "";
                ClaudeCodeStatus.ToolTip = null;
                ClaudeCodeStatus.Visibility = Visibility.Collapsed;
                ClaudeCodeSep.Visibility = Visibility.Collapsed;
                ClaudeCodeInvalidLabel.Text = $"签名异常 {next.ClaudeCodeInvalid} ›";
            }
            ClaudeCodeInvalidButton.Visibility = Visibility.Visible;
            return;
        }
        ClaudeCodeStatus.Text = next.ClaudeCodeRunning ? "正在运行"
            : next.CheckedAt is null && next.ClaudeCodeAllowed == 0 ? "待检测"
            : next.ClaudeCodeAllowed > 0 ? $"已验签 {next.ClaudeCodeAllowed} 个"
            : "未发现安装";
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
        McpSummaryText.Text = "离线预览模式：连接保护服务后将自动扫描 Claude Desktop 与 ~/.claude.json 中的本地 MCP 服务列表，并支持按需勾选定向代理与无损还原。";
        McpServerList.ItemsSource = null;
        McpServerList.Visibility = Visibility.Collapsed;
    }

    private void RenderMcpServerList(IReadOnlyList<McpServerEntry> entries, bool interactive = true)
    {
        _mcpServers = entries;
        if (entries.Count == 0)
        {
            McpSummaryText.Text = "未在 Claude Desktop 配置或 ~/.claude.json 中发现 mcpServers 配置。新增本地 MCP 后点击「刷新列表」即可按需配置定向代理。";
            McpServerList.ItemsSource = null;
            McpServerList.Visibility = Visibility.Collapsed;
            return;
        }
        int enabledCount = entries.Count(e => e.ProxyEnabled);
        McpSummaryText.Text = enabledCount > 0
            ? $"共发现 {entries.Count} 个本地 MCP 服务：已为 {enabledCount} 个启用定向代理，其余保持原样不改动。"
            : $"共发现 {entries.Count} 个本地 MCP 服务：当前全部保持原样（未注入代理）。仅需为要经专用通道出海的 MCP 勾选。";
        bool canToggle = interactive && _controller is not null && !_busy && !_togglingMcp && !_refreshingMcp;
        var rows = entries.Select(e =>
        {
            bool isDesktop = e.Source.Contains("Desktop", StringComparison.OrdinalIgnoreCase);
            string portLabel = ExtractProxyHostPort(e.CurrentProxyUrl);
            return new McpRowItem(
                e.Source, e.ConfigPath, e.Name,
                Display(e.CommandSummary, "（未识别启动命令）"),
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
            McpSummaryText.Text = "正在扫描 Claude Desktop 与 Claude Code 的本地 MCP 服务列表…";
        UpdateActions();
        try
        {
            var entries = await Task.Run(controller.DiscoverMcpServers);
            if (_exiting) return;
            RenderMcpServerList(entries);
            if (notify) Notify($"已刷新本地 MCP 列表（共 {entries.Count} 个）。");
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                McpSummaryText.Text = "读取本地 MCP 配置失败，请检查配置文件权限后重试。";
                if (notify) Notify("刷新本地 MCP 列表失败。");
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
            if (!_exiting) Notify(enable ? "启用本地 MCP 定向代理失败。" : "关闭本地 MCP 定向代理失败。");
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
            "将无损还原所有由 ProxyProtect-Claude 启用定向代理的 MCP 环境变量配置（保留您原有的其他环境变量与非代理 MCP）。修改后重启 Claude 客户端生效。\n\n确认全部还原？",
            "还原全部 MCP 代理配置", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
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
            if (!_exiting) Notify("还原本地 MCP 代理配置失败，请检查文件权限后重试。");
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
            Notify("文件路径无效，无法打开所在目录。");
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
            Notify("目标文件或目录已不存在。");
        }
        catch (Exception)
        {
            Notify("无法在资源管理器中打开所在目录。");
        }
    }

    private void CopyClaudeCodeFixClicked(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string rawCmd } || string.IsNullOrWhiteSpace(rawCmd)) return;
        string cmd = rawCmd.Trim();
        try
        {
            Clipboard.SetText(cmd);
            Notify($"已复制命令：{cmd}");
        }
        catch (Exception)
        {
            Notify("复制命令失败，请稍后重试。");
        }
    }

    private static (string Explanation, string Advice, string Cmd1Label, string Cmd1, string Cmd2Label, string Cmd2) BuildClaudeCodeAdvice(
        ClaudeCodeBinary binary, int validCount)
    {
        string detail = binary.Detail ?? "";
        string cause =
            detail.Contains("校验期间发生变化", StringComparison.Ordinal)
                ? "该文件在签名校验期间发生变化（可能正在更新或被其他进程写入），请待写入完成后点击右上角「刷新状态」复检；目前已被单独阻断"
            : detail.Contains("吊销", StringComparison.Ordinal) ||
              detail.Contains("明确拒绝", StringComparison.Ordinal)
                ? "该文件的签名证书已被吊销或被系统策略明确拒绝，存在安全风险，已被单独阻断"
            : detail.Contains("过期", StringComparison.Ordinal) ||
              detail.Contains("不受系统信任", StringComparison.Ordinal)
                ? "该文件的签名证书已过期或未被当前 Windows 证书信任链认可，建议升级到官方最新版，目前已被单独阻断"
            : detail.Contains("哈希不匹配", StringComparison.Ordinal) ||
              detail.Contains("损坏", StringComparison.Ordinal) ||
              detail.Contains("无效", StringComparison.Ordinal) ||
              detail.Contains("哈希", StringComparison.Ordinal)
                ? "该文件未通过签名完整性校验（常见于旧版下载/写入受损、旧包签名瑕疵或曾被修改），已被单独阻断"
            : detail.Contains("未包含有效的数字签名", StringComparison.Ordinal) ||
              detail.Contains("无签名", StringComparison.Ordinal) ||
              detail.Contains("未签名", StringComparison.Ordinal)
                ? "该文件未包含有效数字签名，已被单独阻断"
            : detail.Contains("Anthropic", StringComparison.OrdinalIgnoreCase) ||
              detail.Contains("签发", StringComparison.Ordinal) ||
              detail.Contains("签名者", StringComparison.Ordinal) ||
              detail.Contains("非 Claude", StringComparison.OrdinalIgnoreCase)
                ? "该文件并非由 Anthropic, PBC 官方签发，已被单独阻断"
            : "该文件未通过 Windows 官方签名校验，已被单独阻断";
        string suffix = validCount > 0 ? "；其余已验签副本不受影响。" : "，请先修复或重装官方版本。";
        string explanation = "为什么会阻断：为防止伪造或受损的同名 claude.exe 绕过防漏规则，仅放行通过 Anthropic, PBC 官方数字签名且文件完整的副本。" + cause + suffix;

        string src = (binary.Source ?? "").Trim();
        if (src.StartsWith("WinGet", StringComparison.OrdinalIgnoreCase))
        {
            bool hashMismatch = detail.Contains("哈希", StringComparison.Ordinal) ||
                detail.Contains("损坏", StringComparison.Ordinal) ||
                detail.Contains("受损", StringComparison.Ordinal) ||
                detail.Contains("无效", StringComparison.Ordinal);
            string wingetAdvice = hashMismatch
                ? "处理建议：因便携包文件哈希已变化，WinGet 默认会拒绝卸载，加 --force 即可卸载旧版或强制升级覆盖："
                : "处理建议：如不再需要此旧版 WinGet 便携包，可在终端使用 --force 卸载旧版或强制升级覆盖：";
            return (explanation,
                wingetAdvice,
                "卸载旧版", "winget uninstall Anthropic.ClaudeCode --force",
                "强制升级", "winget upgrade Anthropic.ClaudeCode --force");
        }
        if (src.Equals("npm", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("nvm", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("fnm", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：可在终端卸载该旧版全局包，或重装最新版本覆盖：",
                "卸载旧版", "npm uninstall -g @anthropic-ai/claude-code",
                "重装覆盖", "npm install -g @anthropic-ai/claude-code@latest");
        if (src.Equals("pnpm", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：可在终端卸载该旧版全局包，或重装最新版本覆盖：",
                "卸载旧版", "pnpm remove -g @anthropic-ai/claude-code",
                "重装覆盖", "pnpm add -g @anthropic-ai/claude-code@latest");
        if (src.Equals("Bun", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：可在终端卸载该旧版全局包，或重装最新版本覆盖：",
                "卸载旧版", "bun remove -g @anthropic-ai/claude-code",
                "重装覆盖", "bun add -g @anthropic-ai/claude-code@latest");
        if (src.Equals("Volta", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：请在终端重装最新官方版本覆盖该文件：",
                "重装覆盖", "volta install @anthropic-ai/claude-code@latest",
                "", "");
        if (src.Equals("Scoop", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：如不再需要可卸载，或升级覆盖受损文件：",
                "卸载旧版", "scoop uninstall claude-code",
                "升级替换", "scoop update claude-code");
        if (src.Equals("Desktop 内置", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：请在 Windows 中修复或重新安装最新版 Claude Desktop，替换受损的内置组件。",
                "", "", "", "");
        if (src.Equals("编辑器扩展", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("JetBrains 插件", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：请在对应编辑器的扩展/插件市场中更新或重新安装 Anthropic Claude Code 插件。",
                "", "", "", "");
        if (src.Equals("原生安装", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("本地安装", StringComparison.OrdinalIgnoreCase))
            return (explanation,
                "处理建议：请重新运行 Anthropic 官方安装程序覆盖受损文件，或点击右上角「打开目录」检查/清理旧文件。",
                "", "", "", "");
        return (explanation,
            "处理建议：请确认该文件来自 Anthropic 官方渠道；如不再使用，可点击「打开目录」核查，或在「设置 → 额外 claude.exe 路径」中删去该路径。",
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
                string title = string.IsNullOrWhiteSpace(b.Version) ? b.Source : $"{b.Source}  {b.Version}";
                if (b.SignatureValid)
                    return new ClaudeCodeRowItem(b.Path, title, "已验签", "", Visibility.Collapsed,
                        "#F5F9FA", "#E3ECEE", "#DCF6EE", "#066A55",
                        Visibility.Collapsed, "", "", "", "", Visibility.Collapsed, "", "", Visibility.Collapsed);
                string detail = Display(b.Detail, "未通过 Anthropic 官方签名校验，已阻断联网。");
                var (explanation, advice, cmd1Label, cmd1, cmd2Label, cmd2) = BuildClaudeCodeAdvice(b, validCount);
                return new ClaudeCodeRowItem(b.Path, title, "签名异常 · 已阻断", detail, Visibility.Visible,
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
        ClaudeCodeList.Visibility = ConnClaudeCodeList.Visibility = Visibility.Visible;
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
            ClaudeCodeSummary.Text = "离线预览模式：启动保护服务后将自动扫描本机 claude.exe 并离线校验 Anthropic 官方签名。";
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
            ClaudeCodeSummary.Text = "正在扫描本机 Claude Code 安装与官方签名…";
        UpdateActions();
        try
        {
            var discovered = await Task.Run(controller.DiscoverClaudeCode);
            if (_exiting) return;
            RenderClaudeCodeList(discovered);
            int valid = discovered.Count(b => b.SignatureValid);
            _syncedCodeCounts ??= (valid, discovered.Count - valid);
            if (notify) Notify("已刷新 Claude Code 识别结果。");
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                ClaudeCodeSummary.Text = "扫描 Claude Code 安装失败，请检查文件权限后重试。";
                if (notify) Notify("刷新 Claude Code 识别失败。");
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
            return "未自动发现本机 claude.exe。如安装在自定义目录，可在下方添加完整路径。";
        int valid = discovered.Count(x => x.SignatureValid);
        int invalid = discovered.Count - valid;
        return invalid > 0
            ? $"共发现 {discovered.Count} 个 claude.exe：已验签放行 {valid} 个，签名异常已阻断 {invalid} 个（异常项已置顶）。"
            : $"共发现 {discovered.Count} 个 claude.exe：已验签放行 {valid} 个，均通过 Anthropic 官方签名校验。";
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
            if (!_exiting)
            {
                UpdateActions();
                if (!interrupt && _hasQueuedSave) DrainQueuedSettingsSave();
            }
        }
    }

    private void InstallClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null) return;
        if (MessageBox.Show(this,
            "安装需要管理员权限，将给本机所有用户的 Claude 软件包和专用代理添加持久联网限制。即使退出程序，这些规则仍会保留。\n\n安装后请从已安装目录启动并按说明完成抓包验证。未验证前，Claude 可能无法联网。\n\n确认安装保护服务？",
            "安装保护服务", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes)
            Run(_controller.InstallAsync);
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
            Filter = Client == "Mihomo" ? "Mihomo 配置|*.yaml;*.yml" : "JSON 配置|*.json"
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
                string proc = string.IsNullOrWhiteSpace(proxy.ProcessName) ? "" : $"（{proxy.ProcessName}）";
                Notify($"已检测到本地代理 {proxy.Endpoint}{proc}。请核对后保存。");
            }
            else Notify("未检测到运行中的本地代理端口，请先启动客户端或手动填写地址。");
        }
        catch (Exception) { Notify("自动检测失败，请手动输入本地代理地址。"); }
    }

    private void RefreshAdaptersClicked(object sender, RoutedEventArgs e) => RefreshVirtualAdapters(notify: true);

    private async void RefreshVirtualAdapters(bool notify = false)
    {
        if (_controller is null)
        {
            VpnAdapterHint.Text = "离线预览模式：连接保护服务后将自动枚举本机活动中的 VPN 虚拟网卡。";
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
                VpnAdapterHint.Text = "当前未检测到活动中的 VPN 虚拟网卡。请先连接 VPN 客户端，再点击「刷新虚拟网卡」。";
            else
            {
                var names = adapters.Select(a => a.IsDefaultRoute ? $"{a.Name}（默认路由）" : a.Name);
                VpnAdapterHint.Text = $"已检测到 {adapters.Count} 个活动虚拟网卡：{string.Join("；", names)}。留空则自动识别默认路由 VPN 网卡。";
            }
            if (notify) Notify(adapters.Count > 0 ? $"已刷新，检测到 {adapters.Count} 个活动虚拟网卡。" : "当前未检测到活动中的 VPN 虚拟网卡。");
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                VpnAdapterHint.Text = "枚举虚拟网卡失败，请手动填写网卡名称或重试。";
                if (notify) Notify("刷新虚拟网卡失败。");
            }
        }
        finally
        {
            _refreshingAdapters = false;
            if (!_exiting) UpdateActions();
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
                    Notify("请填写本机代理地址（例如 127.0.0.1:7890），或切换为自动跟随系统代理。");
                    return;
                }
                if (endpoint.Contains('@') || endpoint.Any(char.IsWhiteSpace))
                {
                    Notify("本地代理地址仅支持 127.0.0.1 或 localhost 与端口，不要包含凭据或空格。");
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
                Notify("VPN 虚拟网卡名称无效，请核对后重试。");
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
            Notify("请选择本机运行配置文件。不要输入订阅链接、远程路径或节点凭据。");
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
                if (!_hasQueuedSave) _savingSettings = null;
            }
            return lastResult;
        });
    }

    private void SettingsOptionToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _controller is null || _exiting) return;
        var current = BaseSettings;
        Settings next = sender == BootGuardCheck ? current with { BootGuard = BootGuardCheck.IsChecked == true, QueryIp = true }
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
            $"修改后将清理超过 {nextDays} 天的本机记录，清理后无法恢复。确认缩短保留时间吗？",
            "缩短保留时间", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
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
                Notify("固定专用代理端口需留空或填写 30000–46000 之间的整数。");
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
                Notify($"额外 claude.exe 路径最多填写 {ClaudeCode.MaxExtraPaths} 个。");
                return;
            }
            if (!ClaudeCode.ValidExtraPathsText(rawPaths))
            {
                Notify("额外路径须为本机固定磁盘上的完整 claude.exe 文件路径，每行一个。");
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
                Notify("允许出口国家/地区格式无效，请使用逗号分隔的两位 ISO 代码（如 US,JP,TW）。");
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
                Notify("锁定出口 IP 或 CIDR 格式无效（示例：203.0.113.10 或 203.0.113.0/24）。");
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
                result.Message.StartsWith("当前已是最新", StringComparison.Ordinal) ||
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
            SidebarUpdateText.Text = "有新版本，点击更新";
            SidebarUpdateVersion.Text = $"v{result.LatestVersion}";
            SidebarUpdateButton.Content = "更新";
            SidebarUpdateButton.ToolTip = $"发现新版本 v{result.LatestVersion}，点击下载校验并自动更新";
            SidebarUpdatePanel.Visibility = Visibility.Visible;

            UpdateStatus.Text = result.Message;
            ApplyUpdate.Content = $"更新到 v{result.LatestVersion}";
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
                _tray.ShowBalloonTip(5000, $"发现新版本 v{result.LatestVersion}",
                    "点击左下角「更新」按钮或在设置中自动更新。", Forms.ToolTipIcon.Info);
            }
            return;
        }

        bool isLatest = result.Message.StartsWith("当前已是最新", StringComparison.Ordinal);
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
        UpdateProgress.Visibility = Visibility.Visible;
        UpdateStatus.Text = "正在检查更新…";
        UpdateActions();
        try
        {
            var result = await _controller.CheckUpdateAsync();
            if (_exiting) return;
            bool succeeded = result.HasUpdate ||
                result.Message.StartsWith("当前已是最新", StringComparison.Ordinal) ||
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
                UpdateStatus.Text = "检查更新失败，请检查网络连接后重试。";
        }
        finally
        {
            _updating = false;
            UpdateProgress.Visibility = Visibility.Collapsed;
            if (!_exiting) UpdateActions();
        }
    }

    private async void ApplyUpdateClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || _pendingUpdate is not { HasUpdate: true } update || _updating || _exiting) return;
        if (MessageBox.Show(this,
            $"将从 GitHub 下载 v{update.LatestVersion} 并校验 SHA-256 摘要，校验通过后自动关闭当前程序并完成更新（已安装服务模式将请求管理员授权）。\n\n更新前请确保 Claude Desktop 与 Claude Code 已完全退出。确认立即更新？",
            "自动更新", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
            return;
        _updating = true;
        UpdateProgress.Visibility = Visibility.Visible;
        UpdateStatus.Text = "正在准备下载更新…";
        if (SidebarUpdatePanel.Visibility == Visibility.Visible) SidebarUpdateButton.Content = "更新中…";
        UpdateActions();
        try
        {
            var prepared = await _controller.PrepareUpdateAsync(update,
                status => Dispatcher.InvokeAsync(() => { if (!_exiting) UpdateStatus.Text = status; }));
            if (_exiting) return;
            _controller.LaunchUpdate(prepared);
            _exiting = true;
            Application.Current.Shutdown();
        }
        catch (InvalidOperationException ex)
        {
            if (!_exiting)
            {
                UpdateStatus.Text = ex.Message;
                Notify(ex.Message);
            }
        }
        catch (Exception)
        {
            if (!_exiting)
            {
                UpdateStatus.Text = "下载或更新未完成，请检查网络或管理员授权后重试。";
                Notify(UpdateStatus.Text);
            }
        }
        finally
        {
            if (!_exiting)
            {
                _updating = false;
                UpdateProgress.Visibility = Visibility.Collapsed;
                SidebarUpdateButton.Content = "更新";
                UpdateActions();
            }
        }
    }

    private void ReleaseNotesClicked(object sender, RoutedEventArgs e)
    {
        if (_controller is null || ReleaseNotes.Tag is not string url || string.IsNullOrWhiteSpace(url)) return;
        try { _controller.OpenReleasePage(url); }
        catch (Exception) { Notify("无法打开浏览器查看发行说明。"); }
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

    private void RefreshConnectionsClicked(object sender, RoutedEventArgs e)
    {
        _syncedCodeCounts = null;
        RefreshConnections();
        RefreshClaudeCodeSummary();
        if (_controller is not null) Notify("已刷新连接与组件状态。");
    }

    private void RefreshConnections()
    {
        LiveStatusSnapshot snapshot;
        if (_controller is null)
        {
            snapshot = new LiveStatusSnapshot(false,
                "离线预览模式：连接保护服务后可实时查看受保护进程的双栈 TCP 连接。",
                "IPv6 连接表将在运行态自动核实。", 0, 0, "", Array.Empty<ConnectionRow>(),
                0, Array.Empty<WfpDropEvent>(), false, false, 0,
                "离线预览模式：连接保护服务后将实时检查 Claude 进程树与孤儿残留进程。",
                Array.Empty<ChildConnectionAlert>(), false,
                "离线预览模式：连接保护服务后将检测 Cowork 虚拟机与 WinNAT 状态。",
                false, "离线预览模式：未启用官方 Claude Desktop 代理策略同步。",
                "离线预览模式：连接保护服务后将审计 Claude Code 环境变量污染状态。",
                "离线预览模式：连接保护服务后将统计 48 小时与 30 天出口 IP 稳定度。");
        }
        else
        {
            try { snapshot = _controller.LiveStatus(); }
            catch (Exception)
            {
                snapshot = new LiveStatusSnapshot(false,
                    "读取双栈 TCP 连接表失败，请检查权限或保护服务状态。",
                    "IPv6 连接表未核实。", 0, 0, "", Array.Empty<ConnectionRow>(),
                    _state.BlockedDropsTotal, Array.Empty<WfpDropEvent>(),
                    _state.EventsSubscribed, _state.BootGuardActive, _state.OrphanCount,
                    "读取进程树状态失败，请稍后刷新重试。",
                    Array.Empty<ChildConnectionAlert>(), false, "读取 Cowork VM 状态失败。",
                    _state.DesktopPolicyActive, "读取官方桌面代理策略状态失败。",
                    "读取环境变量污染状态失败。", "读取出口 IP 稳定度失败。");
            }
        }
        UpdateConnectionOverview(_state, snapshot);
        ConnCountLabel.Text = $"共 {snapshot.Rows.Count} 条";
        ConnSummary.Text = snapshot.Summary;
        ConnIpv6.Text = snapshot.IPv6Summary;
        var items = snapshot.Rows.Select(row =>
        {
            var (fill, ink) = row.Unsafe ? ("#FEEAE7", "#9D3026")
                : row.Verdict == "受控回环" ? ("#DCF6EE", "#066A55")
                : row.Verdict is "上游节点" or "回环监听" or "上级代理" or "VPN 网卡" ? ("#E5F0FE", "#215684")
                : ("#EDF2F5", "#526477");
            return new ConnRowItem(row.Subject, row.Family, $"{row.Local}  →  {row.Remote}",
                row.TcpState, row.Verdict, fill, ink);
        }).ToArray();
        if (ConnectionList.ItemsSource is not ConnRowItem[] previous || !previous.SequenceEqual(items))
            ConnectionList.ItemsSource = items;
        NoConnections.Visibility = items.Length == 0 ? Visibility.Visible : Visibility.Collapsed;

        var drops = (snapshot.RecentDrops ?? Array.Empty<WfpDropEvent>()).Select(ev =>
        {
            string time = ev.TimestampMs > 0
                ? DateTimeOffset.FromUnixTimeMilliseconds(ev.TimestampMs).ToLocalTime().ToString("HH:mm:ss")
                : "--:--:--";
            string target = ev.RemotePort > 0
                ? $"{Display(ev.RemoteKind, "-")}:{ev.RemotePort}"
                : Display(ev.RemoteKind, "-");
            return new DropRowItem(time, Display(ev.Subject, "未知进程"), Display(ev.Protocol, "-"),
                target, Display(ev.Reason, "已阻断违规直连"));
        }).ToArray();
        if (DropEventList.ItemsSource is not DropRowItem[] prevDrops || !prevDrops.SequenceEqual(drops))
            DropEventList.ItemsSource = drops;
        NoDrops.Visibility = drops.Length == 0 ? Visibility.Visible : Visibility.Collapsed;

        var childAlerts = snapshot.ChildAlerts ?? Array.Empty<ChildConnectionAlert>();
        var childItems = childAlerts.Select(c =>
        {
            string remote = c.RemotePort > 0 ? $"{Display(c.RemoteAddress, "-")}:{c.RemotePort}" : Display(c.RemoteAddress, "-");
            string reason = (c.RiskReason ?? "").Trim();
            if (c.HighRisk)
                return new ChildRowItem(
                    Display(c.ProcessName, "未知进程"), $"PID {c.Pid}", Display(c.ParentRole, "派生进程"), remote,
                    "高危外连", "#FEE2DD", "#A82E22", "#FEF2F0", "#F4C7BF", "#9D3026",
                    reason, "#8E3328", string.IsNullOrEmpty(reason) ? Visibility.Collapsed : Visibility.Visible);
            return new ChildRowItem(
                Display(c.ProcessName, "未知进程"), $"PID {c.Pid}", Display(c.ParentRole, "派生进程"), remote,
                "第三方外连", "#E5F0FE", "#215684", "#F4F8FC", "#D4E4F5", "#1F4B73",
                reason, "#4A647A", string.IsNullOrEmpty(reason) ? Visibility.Collapsed : Visibility.Visible);
        }).ToArray();
        if (ChildLeakList.ItemsSource is not ChildRowItem[] prevChildren || !prevChildren.SequenceEqual(childItems))
            ChildLeakList.ItemsSource = childItems;
        int highRiskCount = childAlerts.Count(c => c.HighRisk);
        bool hasChildLeaks = childItems.Length > 0;
        ChildLeakOkBanner.Visibility = hasChildLeaks ? Visibility.Collapsed : Visibility.Visible;
        ChildLeakList.Visibility = hasChildLeaks ? Visibility.Visible : Visibility.Collapsed;
        SetGuideToggleVisibility(ChildLeakGuideToggle, hasChildLeaks);
        if (highRiskCount > 0)
            SetBadge(ChildLeakBadge, ChildLeakBadgeText,
                highRiskCount == childItems.Length ? $"发现 {highRiskCount} 个高危外连" : $"高危 {highRiskCount} / 共 {childItems.Length} 个",
                BadgeTone.Error);
        else if (hasChildLeaks)
            SetBadge(ChildLeakBadge, ChildLeakBadgeText, $"第三方外连 {childItems.Length} 个", BadgeTone.Info);
        else
            SetBadge(ChildLeakBadge, ChildLeakBadgeText, "未发现派生外网", BadgeTone.Ok);
    }

    private static void SetGuideToggleVisibility(System.Windows.Controls.Primitives.ToggleButton toggle, bool visible)
    {
        if (!visible && toggle.Visibility == Visibility.Visible)
            toggle.IsChecked = false;
        toggle.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateConnectionOverview(Dashboard next, LiveStatusSnapshot? liveSnapshot)
    {
        bool portReady = next.TunnelOk && next.TunnelPort is >= 30000 and <= 46000;

        if (next.ClaudeRunning)
        {
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, "运行中", BadgeTone.Ok);
            CompDesktopDetail.Text = next.TunnelOk ? "已纳入 WFP 约束，流量仅允许访问专用回环端口。" : "正在运行，受本机阻断规则约束。";
        }
        else if (next.CheckedAt is null)
        {
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, "待检测", BadgeTone.Muted);
            CompDesktopDetail.Text = "尚未连接保护服务或未完成检测。";
        }
        else
        {
            SetBadge(CompDesktopBadge, CompDesktopBadgeText, "未运行", BadgeTone.Muted);
            CompDesktopDetail.Text = next.RulesOk ? "持久 WFP 阻断规则已就位，启动后自动受控。" : "未运行，请先确认系统保护服务。";
        }

        if (!Saved.ProtectClaudeCode)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, "已关闭", BadgeTone.Muted);
            CompCodeDetail.Text = "已在设置中关闭 Claude Code / CLI 保护放行。";
        }
        else if (next.ClaudeCodeRunning)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, "运行中", next.ClaudeCodeInvalid > 0 ? BadgeTone.Warn : BadgeTone.Ok);
            CompCodeDetail.Text = next.ClaudeCodeInvalid > 0
                ? $"正在运行；已验签 {next.ClaudeCodeAllowed} 个，另有 {next.ClaudeCodeInvalid} 个签名异常已阻断。"
                : $"正在运行；已验签 {next.ClaudeCodeAllowed} 个 Anthropic 官方二进制。";
        }
        else if (next.ClaudeCodeAllowed > 0)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, next.ClaudeCodeInvalid > 0 ? "部分异常" : "已验签",
                next.ClaudeCodeInvalid > 0 ? BadgeTone.Warn : BadgeTone.Ok);
            CompCodeDetail.Text = next.ClaudeCodeInvalid > 0
                ? $"已验签 {next.ClaudeCodeAllowed} 个，{next.ClaudeCodeInvalid} 个签名异常已阻断。可使用 ppc.exe claude 启动。"
                : $"已验签 {next.ClaudeCodeAllowed} 个 Anthropic 官方二进制，可使用 ppc.exe claude 或固定端口启动。";
        }
        else if (next.ClaudeCodeInvalid > 0)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, "签名异常", BadgeTone.Error);
            CompCodeDetail.Text = $"发现 {next.ClaudeCodeInvalid} 个未通过 Anthropic 签名的 claude.exe，已保持阻断。";
        }
        else if (next.CheckedAt is null)
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, "待检测", BadgeTone.Muted);
            CompCodeDetail.Text = "等待扫描并离线校验本机 claude.exe 的 Anthropic 官方签名。";
        }
        else
        {
            SetBadge(CompCodeBadge, CompCodeBadgeText, "未发现", BadgeTone.Muted);
            CompCodeDetail.Text = "未发现本机 claude.exe 安装，可在设置中添加自定义路径。";
        }

        if (liveSnapshot is { WorkerPid: > 0 })
        {
            SetBadge(CompWorkerBadge, CompWorkerBadgeText, "运行中", BadgeTone.Ok);
            string portInfo = liveSnapshot.LocalPort > 0 ? $"127.0.0.1:{liveSnapshot.LocalPort}" : "未知端口";
            string upInfo = string.IsNullOrWhiteSpace(liveSnapshot.UpstreamEndpoint) ? ""
                : liveSnapshot.UpstreamEndpoint.StartsWith("VPN 网卡", StringComparison.Ordinal) ? $" → 经 {liveSnapshot.UpstreamEndpoint}"
                : $" → 上游 {liveSnapshot.UpstreamEndpoint}";
            CompWorkerDetail.Text = $"PID {liveSnapshot.WorkerPid} · 监听 {portInfo}{upInfo}";
        }
        else if (next.TunnelOk)
        {
            SetBadge(CompWorkerBadge, CompWorkerBadgeText, "运行中", BadgeTone.Ok);
            CompWorkerDetail.Text = portReady ? $"监听 127.0.0.1:{next.TunnelPort}，专用通道已就绪。" : "专用通道已就绪。";
        }
        else
        {
            SetBadge(CompWorkerBadge, CompWorkerBadgeText, "未启动", BadgeTone.Muted);
            CompWorkerDetail.Text = "专用通道未建立或已暂停，当前无活跃 sing-box 工作进程。";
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
                    ? $"检测到 {orphanCount} 个残留 Claude 后台进程，建议立即清理。"
                    : "未检测到残留 Claude 后台孤儿进程。";
        SetBadge(ConnEventsBadge, ConnEventsBadgeText,
            eventsSubscribed ? "内核实时订阅已启用" : "内核实时订阅：未订阅",
            eventsSubscribed ? BadgeTone.Ok : BadgeTone.Muted);
        SetBadge(ConnBootGuardBadge, ConnBootGuardBadgeText,
            bootGuardActive ? "开机防漏已启用" : "开机防漏：未启用",
            bootGuardActive ? BadgeTone.Ok : BadgeTone.Muted);
        SetBadge(ConnDropsBadge, ConnDropsBadgeText,
            $"累计拦截 {totalDrops} 次",
            totalDrops > 0 ? BadgeTone.Warn : BadgeTone.Muted);
        ConnHygieneText.Text = hygieneSummary;
        if (orphanCount > 0)
        {
            ConnHygieneBanner.Background = WarnFill;
            ConnHygieneText.Foreground = WarnInk;
            ConnCleanOrphansButton.Background = ConnCleanOrphansButton.BorderBrush = AuditBrush;
            ConnCleanOrphansButton.Foreground = Brushes.White;
            ConnCleanOrphansButton.Content = $"清理残留进程 ({orphanCount})";
        }
        else
        {
            ConnHygieneBanner.Background = SoftSurface;
            ConnHygieneText.Foreground = (Brush)FindResource("Ink");
            ConnCleanOrphansButton.ClearValue(Control.BackgroundProperty);
            ConnCleanOrphansButton.ClearValue(Control.BorderBrushProperty);
            ConnCleanOrphansButton.ClearValue(Control.ForegroundProperty);
            ConnCleanOrphansButton.Content = "清理残留进程";
        }

        if (liveSnapshot is null)
        {
            if (next.HighRiskChildLeakCount > 0)
                SetBadge(ChildLeakBadge, ChildLeakBadgeText,
                    next.ChildLeakCount > next.HighRiskChildLeakCount
                        ? $"高危 {next.HighRiskChildLeakCount} / 共 {next.ChildLeakCount} 个"
                        : $"发现 {next.HighRiskChildLeakCount} 个高危外连",
                    BadgeTone.Error);
            else if (next.ChildLeakCount > 0)
                SetBadge(ChildLeakBadge, ChildLeakBadgeText, $"第三方外连 {next.ChildLeakCount} 个", BadgeTone.Info);
            else
                SetBadge(ChildLeakBadge, ChildLeakBadgeText, "未发现派生外网", BadgeTone.Ok);
            SetGuideToggleVisibility(ChildLeakGuideToggle, next.ChildLeakCount > 0);
        }

        bool coworkRunning = liveSnapshot?.CoworkVmRunning ?? next.CoworkVmWarning;
        bool coworkWarn = next.CoworkVmWarning || (coworkRunning && !Saved.Tun);
        string coworkDetail = Display(liveSnapshot?.CoworkVmDetail,
            coworkRunning ? "CoworkVMService 后台服务待命中。" : "未检测到运行中的 Cowork 虚拟机。");
        SetBadge(EnvCoworkBadge, EnvCoworkBadgeText,
            coworkWarn ? "需关注" : coworkRunning ? "运行中" : "未运行",
            coworkWarn ? BadgeTone.Warn : coworkRunning ? BadgeTone.Info : BadgeTone.Muted);
        EnvCoworkDetail.Text = coworkDetail;
        EnvCoworkDetail.Foreground = coworkWarn ? WarnInk : (Brush)FindResource("Secondary");
        SetGuideToggleVisibility(CoworkGuideToggle, coworkRunning || coworkWarn);

        bool policyActive = liveSnapshot?.DesktopPolicyActive ?? next.DesktopPolicyActive;
        string policyDetail = Display(liveSnapshot?.DesktopPolicyDetail,
            policyActive ? "已同步官方 Claude Desktop 代理策略。" : "未启用官方 Claude Desktop 代理策略同步。");
        bool policyConflict = !policyActive && (policyDetail.Contains("冲突", StringComparison.Ordinal) ||
            policyDetail.Contains("管理员", StringComparison.Ordinal) || policyDetail.Contains("PAC", StringComparison.OrdinalIgnoreCase) ||
            policyDetail.Contains("外部", StringComparison.Ordinal));
        SetBadge(EnvPolicyBadge, EnvPolicyBadgeText,
            policyActive ? "已同步" : policyConflict ? "冲突提示" : "未启用",
            policyActive ? BadgeTone.Ok : policyConflict ? BadgeTone.Warn : BadgeTone.Muted);
        EnvPolicyDetail.Text = policyDetail;
        EnvPolicyDetail.Foreground = policyConflict ? WarnInk : (Brush)FindResource("Secondary");

        string stabilitySummary = Display(liveSnapshot?.IpStabilitySummary,
            !string.IsNullOrWhiteSpace(next.IpStabilityAlert) ? next.IpStabilityAlert : "尚无足够出口 IP 历史记录。");
        var (stabLabel, stabTone) = _controller is null || stabilitySummary.Contains("离线预览", StringComparison.Ordinal) || stabilitySummary.Contains("失败", StringComparison.Ordinal)
            ? ("待观测", BadgeTone.Muted)
            : stabilitySummary.Contains("（严重）", StringComparison.Ordinal) ? ("严重", BadgeTone.Error)
            : !string.IsNullOrWhiteSpace(next.IpStabilityAlert) || stabilitySummary.Contains("（警告）", StringComparison.Ordinal) ? ("警告", BadgeTone.Warn)
            : stabilitySummary.Contains("（注意）", StringComparison.Ordinal) ? ("注意", BadgeTone.Info)
            : stabilitySummary.Contains("（稳定）", StringComparison.Ordinal) ? ("稳定", BadgeTone.Ok)
            : ("待观测", BadgeTone.Muted);
        SetBadge(EnvStabilityBadge, EnvStabilityBadgeText, stabLabel, stabTone);
        EnvStabilityDetail.Text = stabilitySummary;
        EnvStabilityDetail.Foreground = stabTone == BadgeTone.Error ? ErrorInk
            : stabTone == BadgeTone.Warn ? WarnInk : (Brush)FindResource("Secondary");
        SetGuideToggleVisibility(StabilityGuideToggle, stabTone is BadgeTone.Warn or BadgeTone.Error or BadgeTone.Info);

        string envSummary = Display(liveSnapshot?.EnvPollutionSummary, "等待检测 Claude Code 环境变量污染状态。");
        var (envLabel, envTone) = _controller is null || envSummary.Contains("离线预览", StringComparison.Ordinal) || envSummary.Contains("等待检测", StringComparison.Ordinal)
            ? ("待检测", BadgeTone.Muted)
            : envSummary.Contains("未检测到", StringComparison.Ordinal) || envSummary.Contains("未发现", StringComparison.Ordinal) || envSummary.Contains("正常", StringComparison.Ordinal)
                ? ("正常", BadgeTone.Ok)
                : ("需关注", BadgeTone.Warn);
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
                ? $"永不按时间清理（最多 500 条），共 {logs.Count} 条。新记录包含完整出口 IP，本机时区：{tzLabel}。"
                : $"保留 {Saved.RetentionDays} 天，共 {logs.Count} 条。新记录包含完整出口 IP，本机时区：{tzLabel}。";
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
            FileName = $"ProxyProtect-Claude-{DateTime.Now:yyyyMMdd-HHmmss}",
            DefaultExt = ".csv", Filter = "CSV 文件|*.csv", OverwritePrompt = true
        };
        if (save.ShowDialog(this) != true) return;
        try
        {
            if (save.FileName.StartsWith(@"\\", StringComparison.Ordinal) ||
                new DriveInfo(Path.GetPathRoot(save.FileName)!).DriveType == DriveType.Network)
            {
                Notify("请选择本机磁盘上的保存位置。");
                return;
            }
            _controller.Export(save.FileName);
            Notify("已导出保护记录，文件可能含完整 IP 地址。");
        }
        catch (Exception) { Notify("导出失败，请选择可写的位置。"); }
    }

    private void Notify(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        if (!IsVisible && _tray is not null)
        {
            if (Saved.Notifications) _tray.ShowBalloonTip(4000, "ProxyProtect-Claude", text, Forms.ToolTipIcon.Info);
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
        if (string.Equals(tab, "0-update", StringComparison.OrdinalIgnoreCase))
        {
            _tabs[0].IsChecked = true;
            ApplyUpdateResult(new UpdateCheckResult(true, AppUpdater.CurrentVersion(), "1.1.0", "v1.1.0",
                "https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0", "", "",
                "发现新版本 v1.1.0，点击「立即更新」将下载校验并自动更新。"), userInitiated: true);
        }
        else if (string.Equals(tab, "0-v104", StringComparison.OrdinalIgnoreCase))
        {
            _tabs[0].IsChecked = true;
            Update(_state with
            {
                State = GuardState.Protected,
                Reason = "当前由专用代理通道保护，已确认阻断规则与版本验收。",
                Mode = "系统代理",
                Node = "Demo-Residential-Node",
                Country = "JP",
                Ip = "198.51.100.42",
                CheckedAt = DateTime.UtcNow,
                RulesOk = true,
                TunnelOk = true,
                ProcessOk = true,
                TunnelPort = 34567,
                Location = "日本 · 东京",
                AsnTier = ExitPolicy.TierResidentialIsp,
                Asn = 64512,
                AsnOrg = "Example Telecommunications Inc.",
                ClaudeCodeAllowed = 4,
                ClaudeCodeInvalid = 1,
                ChildLeakCount = 2,
                HighRiskChildLeakCount = 1
            });
            ChildLeakList.ItemsSource = new ChildRowItem[]
            {
                new("chrome.exe", "PID 14208", "MCP 浏览器", "160.79.104.10:443", "高危外连", "#FEE2DD", "#A82E22", "#FEF2F0", "#F4C7BF", "#9D3026",
                    "浏览器子进程直连外网，若在其中打开 claude.ai 会暴露宿主机 IP", "#8E3328", Visibility.Visible),
                new("node.exe", "PID 18924", "MCP 工具", "140.82.121.4:443", "第三方外连", "#E5F0FE", "#215684", "#F4F8FC", "#D4E4F5", "#1F4B73",
                    "第三方服务外连（一般不影响 Anthropic 封号；如需加速出海可为其启用定向 MCP 代理）", "#4A647A", Visibility.Visible)
            };
            ChildLeakOkBanner.Visibility = Visibility.Collapsed;
            ChildLeakList.Visibility = Visibility.Visible;
            SetBadge(ChildLeakBadge, ChildLeakBadgeText, "高危 1 / 共 2 个", BadgeTone.Error);
            SetGuideToggleVisibility(ChildLeakGuideToggle, true);
            ChildLeakGuideToggle.IsChecked = true;
            SetBadge(EnvCoworkBadge, EnvCoworkBadgeText, "运行中", BadgeTone.Info);
            EnvCoworkDetail.Text = "CoworkVMService 后台服务待命中。";
            SetGuideToggleVisibility(CoworkGuideToggle, true);
        }
        else if (string.Equals(tab, "0-audit", StringComparison.OrdinalIgnoreCase))
        {
            _tabs[0].IsChecked = true;
            Update(_state with
            {
                State = GuardState.Audit,
                Reason = "当前 Claude Desktop 版本尚未完成抓包验收，仅限隔离测试。",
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
                new(@"C:\Users\Demo\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe\claude.exe", false, "WinGet", "2.1.128.0", "签名无效或文件已损坏"),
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
        if (string.Equals(tab, "0-expanded", StringComparison.OrdinalIgnoreCase))
        {
            ExpandAdviceToggles(ConnClaudeCodeList);
            Shell.UpdateLayout();
        }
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

    private static void ExpandAdviceToggles(DependencyObject root)
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is System.Windows.Controls.Primitives.ToggleButton { Name: "AdviceToggle", Visibility: Visibility.Visible } toggle)
                toggle.IsChecked = true;
            ExpandAdviceToggles(child);
        }
    }
}
