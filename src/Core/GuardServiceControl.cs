using System.Diagnostics;

namespace RouteProtect.Core;

public sealed partial class DesktopController
{
    public static string ServiceDisabledReason => L10n.T(
        "自动阻断已停用，Claude 可能直接联网。请重新启用保护服务并等待检查通过。",
        "Automatic blocking is off. Claude may connect directly. Enable the service and wait for the checks to pass.",
        "Автоблокировка отключена. Claude может выйти в сеть напрямую. Включите службу и дождитесь проверки.");

    internal static Dashboard DisabledServiceStatus() =>
        Session.Unknown(ServiceDisabledReason) with { Issue = GuardIssue.ServiceDisabled };

    private static string ServiceScript => Path.Combine(GuardProtocol.Home, "ProxyProtect-Claude.Common.ps1");

    private static bool CanRunServiceScript() => ClaudeCode.IsSafeLocalFile(ServiceScript) &&
        string.Equals(Environment.ProcessPath, Path.Combine(GuardProtocol.Home, "app", "ProxyProtect-Claude.exe"),
            StringComparison.OrdinalIgnoreCase);

    private static ProcessStartInfo ElevatedServiceScript()
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = Environment.SystemDirectory
        };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", ServiceScript })
            info.ArgumentList.Add(arg);
        return info;
    }

    internal static ProcessStartInfo ServiceActionCommand(bool enable)
    {
        var info = ElevatedServiceScript();
        info.ArgumentList.Add("-ServiceAction");
        info.ArgumentList.Add(enable ? "Enable" : "Disable");
        return info;
    }

    private int serviceActionPending;
    public bool ServiceActionPending => Volatile.Read(ref serviceActionPending) != 0;
    private static string ServiceChangeInProgress => L10n.T("正在更改保护服务状态，请稍候。",
        "A service change is still in progress. Please wait.",
        "Изменение состояния службы ещё выполняется. Подождите.");

    // ShellExecute can block while Windows waits for the user. Call it on a
    // worker thread, outside the gate used for protection lease renewals.
    private static Task<int> StartServiceAction(ProcessStartInfo info)
    {
        var process = Process.Start(info) ?? throw new InvalidOperationException();
        return WaitForHelper(process);

        static async Task<int> WaitForHelper(Process process)
        {
            using (process)
            {
                await process.WaitForExitAsync();
                return process.ExitCode;
            }
        }
    }

    private static string ServiceChangeTimeout => L10n.T(
        "等待操作超时，后台可能仍在处理。已恢复状态检查，请等操作结束后再试。",
        "The operation timed out and may still be running. Monitoring has resumed. Wait for it to finish before retrying.",
        "Время ожидания истекло. Операция может ещё выполняться. Проверка состояния возобновлена. Дождитесь завершения и повторите попытку.");

    internal async Task<int> ChangeServiceAsync(Func<Task<int>> launch, TimeSpan timeout, bool disconnect = true)
    {
        if (Interlocked.CompareExchange(ref serviceActionPending, 1, 0) != 0)
            throw new InvalidOperationException(ServiceChangeInProgress);
        Task<int>? helper = null;
        bool acquired = false;
        try
        {
            stop.Token.ThrowIfCancellationRequested();
            helper = launch(); // Returns only after UAC has succeeded.
            if (helper.IsCompletedSuccessfully && helper.Result != 0) return helper.Result;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            deadline.CancelAfter(timeout);
            // Package recovery already owns the gate and has verified there is
            // no live channel. A first-time install has no guard to disconnect.
            if (!disconnect) return await helper.WaitAsync(deadline.Token);
            Interrupt();
            await gate.WaitAsync(deadline.Token);
            acquired = true;
            session.Dispose();
            Publish(Session.Unknown(ServiceChangeInProgress));
            return await helper.WaitAsync(deadline.Token);
        }
        finally
        {
            try
            {
                if (acquired && WindowsGuard.IsServiceDisabled()) Publish(DisabledServiceStatus());
            }
            finally
            {
                if (acquired) gate.Release();
                if (helper is { IsCompleted: false })
                {
                    // Never kill a privileged helper mid-transaction. Resume monitoring
                    // after timeout, but reject another change until the first finishes.
                    _ = ObserveLateHelper(helper);
                }
                else Volatile.Write(ref serviceActionPending, 0);
                Wake();
            }
        }
    }

    private async Task ObserveLateHelper(Task<int> helper)
    {
        try { await helper; }
        catch { /* No success notification after timeout. Recheck actual service state. */ }
        finally
        {
            Volatile.Write(ref serviceActionPending, 0);
            Wake();
        }
    }

    public Task<string> SetGuardServiceEnabledAsync(bool enable) => Task.Run(async () =>
    {
        if (!WindowsGuard.IsServiceInstalled() || WindowsGuard.IsServiceDisabled() != enable)
        {
            Wake();
            return L10n.T("服务状态已变化，请重新检查。", "The service state changed. Check again.",
                "Состояние службы изменилось. Повторите проверку.");
        }
        if (ServiceActionPending) return ServiceChangeInProgress;
        try { EnsureThirdPartyAppsClosed(); }
        catch (InvalidOperationException ex) { return ex.Message; }
        ProcessTableCache.Invalidate();
        if (ClaudePackage.Running() || ClaudePackage.CodeRunning(ClaudeCode.ParseExtraPaths(Settings.ClaudeCodePaths)))
            return L10n.T("请先完全退出 Claude Desktop 和 Claude Code。", "Quit Claude Desktop and Claude Code first.",
                "Сначала полностью закройте Claude Desktop и Claude Code.");

        var info = ServiceActionCommand(enable);
        if (!CanRunServiceScript())
            return L10n.T("请使用开始菜单中的已安装版本管理保护服务。",
                "Manage the service from the installed app in the Start menu.",
                "Управляйте службой из установленной программы в меню «Пуск».");

        bool completed;
        try
        {
            int result = await ChangeServiceAsync(() => StartServiceAction(info), TimeSpan.FromSeconds(60));
            if (result == 12)
                return L10n.T("检测到受保护的第三方应用仍在运行。请完全退出后重试。",
                    "A protected third-party app is running. Quit it completely and retry.",
                    "Защищённое стороннее приложение запущено. Полностью закройте его и повторите попытку.");
            completed = result == 0 &&
                (enable ? WindowsGuard.IsServiceRunning() : WindowsGuard.IsServiceDisabled());
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return L10n.T("操作已取消。", "Operation cancelled.", "Действие отменено.");
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested)
        {
            return ServiceChangeTimeout;
        }

        if (!completed)
            return L10n.T("服务操作未完成，请检查服务和阻断规则状态。", "Action incomplete. Check the service and blocking rules.",
                "Действие не завершено. Проверьте службу и правила блокировки.");
        return enable
            ? L10n.T("服务已启动，正在核验保护状态。", "Service started. Checking protection.",
                "Служба запущена. Идёт проверка защиты.")
            : L10n.T("保护服务已停用，已解除本程序的网络阻断。", "Service disabled. This app’s blocking rules were removed.",
                "Служба отключена. Правила блокировки этой программы сняты.");
    });
}
