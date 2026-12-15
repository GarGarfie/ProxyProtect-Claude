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

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Render only the offline view. Never start services or access a user's settings for screenshots.
        if (e.Args.Length >= 2 && e.Args[0] == "--screenshot")
        {
            try
            {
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
            var window = new MainWindow(_controller);
            MainWindow = window;
            _listener = ThreadPool.RegisterWaitForSingleObject(_activate,
                (_, _) => Dispatcher.InvokeAsync(window.Restore), null, Timeout.Infinite, false);
            if (!silent) window.Show();
            _controller.Start();
        }
        catch (Exception)
        {
            MessageBox.Show("无法启动 ProxyProtect-Claude，保护状态未知。请检查本机设置和程序目录。", "ProxyProtect-Claude",
                MessageBoxButton.OK, MessageBoxImage.Error);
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
