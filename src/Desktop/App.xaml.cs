using System;
using System.Linq;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using RouteProtect.Core;

namespace RouteProtect.Desktop;

public partial class App : Application
{
    private EventWaitHandle? _activate;
    private RegisteredWaitHandle? _listener;
    private DesktopController? _controller;
    private static AppLanguage? _appliedLanguage;

    internal static void ApplyLanguage(AppLanguage language)
    {
        if (Current is null) return;
        if (_appliedLanguage == language) return;
        var merged = Current.Resources.MergedDictionaries;
        var uri = new Uri($"pack://application:,,,/ProxyProtect-Claude;component/Localization/Strings.{L10n.Code(language)}.xaml", UriKind.Absolute);
        var dict = new ResourceDictionary { Source = uri };
        for (int i = merged.Count - 1; i >= 0; i--)
        {
            if (merged[i].Source?.OriginalString.Contains("Localization/Strings.", StringComparison.OrdinalIgnoreCase) == true)
                merged.RemoveAt(i);
        }
        merged.Add(dict);
        _appliedLanguage = language;
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Render only the offline view. Never start services or access a user's settings for screenshots.
        if (e.Args.Length >= 2 && e.Args[0] == "--screenshot")
        {
            try
            {
                string? langArg = e.Args.ElementAtOrDefault(3);
                var lang = string.IsNullOrWhiteSpace(langArg) ? AppLanguage.Zh : L10n.Resolve(langArg);
                L10n.SetLanguage(lang);
                ApplyLanguage(lang);
                var preview = new MainWindow(null);
                preview.RenderPreview(e.Args[1], e.Args.ElementAtOrDefault(2));
                Shutdown();
            }
            catch (Exception exception)
            {
                Console.Error.WriteLine($"Preview failed: {exception.Message}");
                Shutdown(1);
            }
            return;
        }

        var silent = e.Args.Contains("--tray") || e.Args.Contains("--minimized");
        using var identity = WindowsIdentity.GetCurrent();
        var eventName = @"Local\ProxyProtect.Claude.Show." + identity.User?.Value;
        _activate = new EventWaitHandle(false, EventResetMode.AutoReset, eventName, out bool first);
        if (!first)
        {
            if (!silent) _activate.Set();
            Shutdown();
            return;
        }

        try
        {
            _controller = new DesktopController();
            ApplyLanguage(L10n.Current);
            var window = new MainWindow(_controller);
            MainWindow = window;
            _listener = ThreadPool.RegisterWaitForSingleObject(_activate,
                (_, _) => Dispatcher.InvokeAsync(window.Restore), null, Timeout.Infinite, false);
            if (!silent) window.Show();
            _controller.Start();
            _ = AppUpdater.CleanUpdateCacheAfterStartupAsync();
        }
        catch (Exception)
        {
            ApplyLanguage(L10n.Current);
            MessageBox.Show(L10n.T(
                "无法启动 ProxyProtect-Claude，保护状态未知。请检查本机设置和程序目录。",
                "Unable to start ProxyProtect-Claude; protection status is unknown. Check local settings and application directory.",
                "Не удалось запустить ProxyProtect-Claude; статус защиты неизвестен. Проверьте локальные настройки и каталог программы."),
                "ProxyProtect-Claude", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _listener?.Unregister(null);
        _activate?.Dispose();
        if (MainWindow is MainWindow window) window.Cleanup();
        _controller?.Dispose();
        base.OnExit(e);
    }
}
