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
        if (_shownBanner == state) return;
        _shownBanner = state;

        var (label, title, tint, shade, accent, mark) = state switch
        {
            GuardState.Protected => ("已保护", "Claude 可通过代理联网", "#182E25", "#354C32", "#C4E5AE",
                "M5 9 L8 12 L13 6"),
            GuardState.Switching => ("节点验证中", "已暂停 Claude 联网", "#172B31", "#26494B", "#B1DFDC",
                "M9 4.5 V9 L12.2 11"),
            GuardState.Blocked => ("自动阻断", "已阻断 Claude 联网", "#361D1D", "#602D26", "#FFB3A1",
                "M5.2 9 H12.8"),
            GuardState.Manual => ("手动阻断", "已手动阻断 Claude 联网", "#33231C", "#56391E", "#FFDBA4",
                "M7 5.8 V12.2 M11 5.8 V12.2"),
            GuardState.Audit => ("仅供隔离测试", "保护未验证", "#2F2638", "#4F3957", "#E6CDEF",
                "M9 5 V9.4 M9 12.5 V12.6"),
            _ => ("待确认", "保护状态未知", "#202B39", "#374A62", "#C1D9F2",
                "M6.5 6.8 C6.9 3.8 11.6 4.5 11.5 7 Q11.5 8.1 10 8.9 Q9 9.3 9 10.2 M9 12.8 V12.9")
        };

        static Color Parse(string hex) => (Color)ColorConverter.ConvertFromString(hex);
        var highlight = new SolidColorBrush(Parse(accent));
        StatusRing.Stroke = StatusGlyph.Stroke = StatusLabel.Foreground = RouteAction.Background = highlight;
        StatusGlyph.Data = Geometry.Parse(mark);
        StatusLabel.Text = label;
        Headline.Text = title;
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
