using System;
using System.Collections.Generic;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using RouteProtect.Core;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private GuardState? _shownBanner;
    private GuardIssue _shownIssue;
    private AppLanguage? _shownBannerLang;
    private readonly Dictionary<GuardState, BitmapImage> _portraits = new();

    private BitmapImage Portrait(GuardState state)
    {
        if (_portraits.TryGetValue(state, out var image)) return image;
        // Pack resources work from any launch directory. Decode each illustration once,
        // even when the controller publishes a fresh snapshot every half second.
        image = new BitmapImage();
        image.BeginInit();
        image.UriSource = new Uri($"pack://application:,,,/ProxyProtect-Claude;component/Artwork/{state}.png");
        image.CacheOption = BitmapCacheOption.OnLoad;
        image.DecodePixelWidth = 1280;
        image.EndInit();
        image.Freeze();
        _portraits.Add(state, image);
        return image;
    }

    private void ResizeBanner(object sender, SizeChangedEventArgs e)
    {
        if (e.WidthChanged)
            HeroPanel.MinHeight = Math.Clamp(224 + (e.NewSize.Width - 760) * .16, 224, 304);
        // Keep the portrait anchored to the right. At narrow widths only the dark
        // left edge of the artwork is cropped, leaving the eyes and gesture visible.
        HeroBanner.Width = Math.Min(e.NewSize.Width * .66, e.NewSize.Height * 2);
    }

    private void ShowBanner(GuardState state)
    {
        var lang = L10n.Current;
        if (_shownBanner == state && _shownBannerLang == lang && _shownIssue == _state.Issue) return;
        _shownIssue = _state.Issue;
        bool stateChanged = _shownBanner != state;
        _shownBanner = state;
        _shownBannerLang = lang;

        var (label, title, tint, shade, accent, mark) = state switch
        {
            GuardState.Protected => (
                L10n.T("自动保护", "Automatic protection", "Автозащита"),
                L10n.T("保护已就绪", "Protection ready", "Защита готова"),
                "#182E25", "#354C32", "#C4E5AE", "M5 9 L8 12 L13 6"),
            GuardState.Switching => (
                L10n.T("节点验证中", "Verifying Node", "Проверка узла"),
                L10n.T("已暂停 Claude 联网", "Claude Traffic Paused", "Сеть Claude на паузе"),
                "#172B31", "#26494B", "#B1DFDC", "M9 4.5 V9 L12.2 11"),
            GuardState.Blocked => (
                L10n.T("自动阻断", "Auto-Blocked", "Автоблокировка"),
                L10n.T("已阻断 Claude 联网", "Claude Access Blocked", "Claude заблокирован"),
                "#361D1D", "#602D26", "#FFB3A1", "M5.2 9 H12.8"),
            GuardState.Manual => (
                L10n.T("手动阻断", "Manually Blocked", "Ручная блокировка"),
                L10n.T("已手动阻断 Claude 联网", "Claude Blocked Manually", "Ручная блокировка Claude"),
                "#33231C", "#56391E", "#FFDBA4", "M7 5.8 V12.2 M11 5.8 V12.2"),
            GuardState.Audit => (
                L10n.T("仅供隔离测试", "Isolated Test Only", "Только для теста"),
                L10n.T("保护未验证", "Protection Unverified", "Защита не подтверждена"),
                "#2F2638", "#4F3957", "#E6CDEF", "M9 5 V9.4 M9 12.5 V12.6"),
            _ => (
                L10n.T("待确认", "Unconfirmed", "Не подтверждено"),
                L10n.T("保护状态未知", "Protection Status Unknown", "Статус защиты неизвестен"),
                "#202B39", "#374A62", "#C1D9F2",
                "M6.5 6.8 C6.9 3.8 11.6 4.5 11.5 7 Q11.5 8.1 10 8.9 Q9 9.3 9 10.2 M9 12.8 V12.9")
        };

        if (_state.Issue == GuardIssue.ServiceDisabled)
        {
            label = L10n.T("未保护", "Unprotected", "Нет защиты");
            title = L10n.T("保护服务已停用", "Protection service disabled", "Служба защиты отключена");
        }
        else if (_state.Issue == GuardIssue.AppUpdate)
        {
            label = L10n.T("保护待确认", "Protection unverified", "Защита не подтверждена");
            title = _state.PendingUpdate is not null
                ? L10n.T("等待 Claude 更新完成", "Waiting for the Claude update", "Ожидание обновления Claude")
                : L10n.T("需要重新核验 Claude", "Verify Claude again", "Проверьте Claude ещё раз");
        }
        StatusLabel.Text = label;
        Headline.Text = title;
        if (!stateChanged) return;

        static Color Parse(string hex) => (Color)ColorConverter.ConvertFromString(hex);
        var highlight = new SolidColorBrush(Parse(accent));
        StatusRing.Stroke = StatusGlyph.Stroke = StatusLabel.Foreground = RouteAction.Background = highlight;
        StatusGlyph.Data = Geometry.Parse(mark);
        Headline.Foreground = state == GuardState.Audit ? Brushes.LightGoldenrodYellow : Brushes.White;
        HeroTint.Background = new LinearGradientBrush(Parse(tint), Parse(shade), 15);

        // On failure remove the previous artwork. The textual safety state must
        // remain current even if an image cannot be decoded.
        HeroBanner.Background = HeroAtmosphere.Background = null;
        try
        {
            var art = Portrait(state);
            HeroBanner.Background = new ImageBrush(art) { Stretch = Stretch.UniformToFill, AlignmentX = AlignmentX.Right };
            HeroAtmosphere.Background = new ImageBrush(art)
            {
                ViewboxUnits = BrushMappingMode.RelativeToBoundingBox,
                Viewbox = new Rect(0, 0, .24, 1),
                Stretch = Stretch.UniformToFill
            };
        }
        catch (Exception error) when (error is IOException or NotSupportedException or InvalidOperationException or FormatException)
        {
            System.Diagnostics.Trace.TraceWarning("Banner unavailable for {0}.", state);
        }
    }
}
