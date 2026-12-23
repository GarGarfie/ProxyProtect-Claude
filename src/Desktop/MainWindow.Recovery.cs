using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using RouteProtect.Core;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private static bool NeedsDesktopRecovery(Dashboard d) =>
        d.Issue is GuardIssue.AppVerification or GuardIssue.AppUpdate;

    private void RenderDesktopRecovery(Dashboard d)
    {
        bool show = NeedsDesktopRecovery(d);
        RecoveryPanel.Visibility = CheckRecovery.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        if (!show) return;

        bool update = d.Issue == GuardIssue.AppUpdate;
        RecoveryTitle.Text = update
            ? T("保护服务尚未接管当前版本", "The service has not adopted this version", "Служба ещё не распознала эту версию")
            : T("Claude Desktop 身份核验未通过", "Claude Desktop verification failed", "Проверка Claude Desktop не пройдена");
        var installed = Display(d.InstalledDesktopVersion, "—");
        var recorded = Display(d.ServiceDesktopVersion, "—");
        RecoveryVersions.Visibility = update && (installed != "—" || recorded != "—") ? Visibility.Visible : Visibility.Collapsed;
        RecoveryVersions.Text = T($"本机版本 {installed}     服务记录 {recorded}",
            $"Installed {installed}     Service record {recorded}", $"Установлено {installed}     В службе {recorded}");
        bool running = d.ClaudeRunning || d.ClaudeCodeRunning;
        EndClaude.Visibility = running ? Visibility.Visible : Visibility.Collapsed;
        RecoveryHelp.Text = running
            ? T("请先保存工作。可从托盘退出 Claude 并结束 Claude Code 会话，或点击下方按钮一次结束。程序会自动重新核验。",
                "Save your work. Quit Claude from the tray and end Claude Code sessions, or use the button below to close both. Verification will retry automatically.",
                "Сохраните работу. Выйдите из Claude через трей и завершите сеансы Claude Code или закройте всё кнопкой ниже. Проверка повторится автоматически.")
            : update
                ? T("请确认 Claude 已完成更新。若仍未接管，可直接重启保护服务。等首页显示「保护已就绪」后，再从这里启动 Claude。",
                    "Make sure Claude has finished updating. If verification is still pending, restart the guard service. Launch Claude here once Protection ready appears.",
                    "Дождитесь завершения обновления Claude. Если проверка ещё не пройдена, перезапустите службу. Запустите Claude отсюда после появления статуса «Защита готова».")
                : T("请确认已安装官方版本，再点「重新核验」。若仍未通过，可重启保护服务。",
                    "Make sure you have the official app, then select Verify again. If verification still fails, restart the guard service.",
                    "Убедитесь, что установлена официальная версия, и нажмите «Проверить снова». Если это не помогло, перезапустите службу.");
        RestartGuard.Content = T("重启保护服务", "Restart guard service", "Перезапустить службу");
        RestartGuard.ToolTip = running
            ? T("请先退出 Claude 和 Claude Code", "Quit Claude and Claude Code first", "Сначала закройте Claude и Claude Code")
            : T("需要管理员权限", "Requires administrator rights", "Нужны права администратора");
        RecoverySettings.Content = T("服务设置", "Service settings", "Настройки службы");
        if (d.PendingUpdate is { } pending)
        {
            RecoveryTitle.Text = T("Claude 更新尚未完成", "Claude update pending", "Обновление Claude не завершено");
            RecoveryHelp.Text = running
                ? T("请保存工作并退出 Claude Desktop 和 Claude Code，然后点「完成 Claude 更新」。退出应用不会停止 Cowork 后台服务。",
                    "Save your work and quit Claude Desktop and Claude Code, then select Finish Claude update. Quitting the apps leaves the Cowork service running.",
                    "Сохраните работу и закройте Claude Desktop и Claude Code. Затем завершите обновление. При выходе из приложений служба Cowork не останавливается.")
                : T($"Windows 仍在使用旧版。请先结束 Cowork 任务，再点「完成 Claude 更新」。若 {pending.ServiceName} 占用旧版，将检查它能否安全暂停。",
                    $"Windows is still using the older version. Finish any Cowork tasks, then select Finish Claude update. If {pending.ServiceName} holds the old package, the app will check whether it can pause safely.",
                    $"Windows всё ещё использует старую версию. Завершите задачи Cowork и нажмите «Завершить обновление Claude». Если пакет занят службой {pending.ServiceName}, программа проверит, можно ли её приостановить.");
            RestartGuard.Content = T("完成 Claude 更新", "Finish Claude update", "Завершить обновление Claude");
        }
        RecoveryNotice.Text = T("Claude 身份核验尚未通过。第 11 项只对比历史记录，重测不会更新保护规则。",
            "Claude verification is incomplete. Check 11 compares history only. Retesting it cannot update protection rules.",
            "Проверка Claude не завершена. Пункт 11 только сравнивает историю и не обновляет правила защиты.");
        RecoveryLink.Content = T("查看解决步骤", "View steps", "Как исправить");
    }

    private void OpenRecovery(object sender, RoutedEventArgs args)
    {
        HomeNav.IsChecked = true;
        Viewport.ScrollToHome();
        RouteAction.Focus();
    }

    private void QuickCheck()
    {
        if (NeedsDesktopRecovery(_state)) RecheckDesktop();
        else StartChecks("local");
    }

    private void RecheckDesktop()
    {
        if (_controller is null || _busy || _blocking) return;
        HomeNav.IsChecked = true;
        Viewport.ScrollToHome();
        Run(VerifyDesktopAgain);
    }

    private async Task<string> VerifyDesktopAgain()
    {
        var reason = await _controller!.CheckAsync();
        if (!NeedsDesktopRecovery(_controller.Current)) return reason;
        if (_controller.Current.PendingUpdate is not null) return _controller.Current.Reason;
        return _controller.Current.ClaudeRunning || _controller.Current.ClaudeCodeRunning
            ? T("请彻底退出 Claude 和 Claude Code，服务会自动重试。", "Quit Claude and Claude Code to allow a retry.",
                "Полностью закройте Claude и Claude Code для повторной проверки.")
            : T("核验仍未通过。可尝试重启保护服务。", "Verification failed. Try restarting the guard service.",
                "Проверка не пройдена. Попробуйте перезапустить службу.");
    }

    private void EndClaudeClicked(object sender, RoutedEventArgs args)
    {
        bool recovery = sender == EndClaude;
        if (_controller is null || sender is not System.Windows.Controls.Button { IsEnabled: true } || _updating) return;
        Run(() => EndClaudeAsync(recovery));
    }

    private static string ClaudeExitWarning(ClaudeExitPlan plan) => T(
        $"将退出当前 Windows 会话中的 Claude Desktop（{plan.DesktopCount} 个进程）和 Claude Code（{plan.CodeCount} 个进程）。\n\n请先保存工作。未退出的进程会被强制结束，正在执行的任务会中断，未保存的内容可能丢失。",
        $"Claude Desktop ({plan.DesktopCount} processes) and Claude Code ({plan.CodeCount} processes) in your Windows session will close.\n\nSave your work first. Remaining processes will be forced to stop. Running tasks will be interrupted and unsaved work may be lost.",
        $"Будут закрыты Claude Desktop ({plan.DesktopCount} процессов) и Claude Code ({plan.CodeCount} процессов) в этом сеансе Windows.\n\nСохраните работу. Оставшиеся процессы будут завершены принудительно. Задачи прервутся, несохранённые данные могут быть потеряны.");

    private async Task<string> EndClaudeAsync(bool recovery)
    {
        var controller = _controller!;
        bool CanContinue() => !_exiting && !_blocking && !_updating && !_confirming &&
            (!recovery || NeedsDesktopRecovery(controller.Current));
        try
        {
            var plan = await Task.Run(ClaudeExitPlan.Capture);
            if (!CanContinue()) return "";
            if (plan.Count > 0)
            {
                string prompt = ClaudeExitWarning(plan) + "\n\n" + T("是否继续？", "Continue?", "Продолжить?");
                if (plan.Skipped > 0) prompt += "\n\n" + UnverifiedProcesses(plan.Skipped);
                if (MessageBox.Show(this, prompt, EndClaude.Content.ToString(), MessageBoxButton.YesNo,
                    MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes || !CanContinue()) return "";
            }

            var remaining = plan.Count == 0 ? plan : await Task.Run(plan.EndConfirmedAsync);
            if (_exiting) return "";
            await Task.Run(controller.RefreshClaudeProcesses);
            if (_exiting) return "";
            if (remaining.Count > 0)
                return T($"仍有 {remaining.Count} 个 Claude 进程运行。请检查是否有程序重新启动了 Claude。",
                    $"{remaining.Count} Claude processes are still running. Check whether another app restarted Claude.",
                    $"Осталось процессов Claude: {remaining.Count}. Проверьте, не запустило ли Claude другое приложение.");
            // The normal monitoring tick may still be pending. Use the fresh
            // process scan, not the previous dashboard's running flags.
            if (remaining.Skipped > 0) return UnverifiedProcesses(remaining.Skipped);
            if (controller.Current.PendingUpdate is not null)
                return T("应用进程已退出。请检查 Cowork 任务，再点「完成 Claude 更新」。",
                    "App processes exited. Check Cowork tasks, then select Finish Claude update.",
                    "Приложения закрыты. Проверьте задачи Cowork и завершите обновление Claude.");
            if (NeedsDesktopRecovery(controller.Current))
                return T("Claude 未运行，正在重新核验。若仍未通过，请按首页提示操作。",
                    "Claude is not running. Verification is pending. If it fails, follow the dashboard instructions.",
                    "Claude не запущен. Идёт проверка. Если она не пройдена, следуйте инструкциям на главной странице.");
            return plan.Count == 0
                ? T("没有正在运行的 Claude 进程。", "No Claude processes are running.", "Нет запущенных процессов Claude.")
                : T("Claude 进程已退出。", "Claude processes have exited.", "Процессы Claude завершены.");
        }
        catch (Exception)
        {
            return T("无法确认 Claude 是否已退出。请保存工作，关闭正在使用 Claude 的工具后重试。",
                "Could not confirm that Claude exited. Save your work, close tools using Claude and retry.",
                "Не удалось подтвердить выход из Claude. Сохраните работу, закройте использующие Claude программы и повторите попытку.");
        }
    }

    private async Task<string> ConfirmServiceChangeAsync(DesktopController controller, bool enable, string? title)
    {
        bool CanContinue() => !_exiting && !_exitPending && !_blocking && !_updating &&
            enable == (controller.Current.Issue == GuardIssue.ServiceDisabled);
        try
        {
            await Task.Run(controller.EnsureThirdPartyAppsClosed);
            var plan = await Task.Run(ClaudeExitPlan.Capture);
            if (!CanContinue()) return "";
            if (plan.Skipped != 0) return UnverifiedProcesses(plan.Skipped);
            string prompt = enable
                ? T("将恢复保护服务的自动启动并重新检查网络规则。",
                    "The service will start automatically again and recheck network rules.",
                    "Автозапуск службы будет восстановлен, сетевые правила будут проверены.")
                : T("停用后，本机所有用户的自动阻断都会关闭，Claude 和受保护应用可能直接联网。重启电脑后服务仍会保持停用。\n\n客户端、快捷方式、设置和记录都会保留。",
                    "Disabling the service removes automatic blocking for all users, even after a restart. Claude and other protected apps may connect directly.\n\nThe app, shortcuts, settings and history will remain.",
                    "Блокировка отключится для всех пользователей и не возобновится после перезагрузки. Claude и другие приложения смогут выходить в сеть напрямую.\n\nПриложение, ярлыки, настройки и журнал сохранятся.");
            if (plan.Count > 0) prompt += "\n\n" + ClaudeExitWarning(plan);
            prompt += "\n\n" + (enable
                ? T("是否继续启用保护服务？", "Enable the guard service?", "Включить службу защиты?")
                : T("是否继续停用保护服务？", "Disable the guard service?", "Отключить службу защиты?"));
            if (MessageBox.Show(this, prompt, title ?? "", MessageBoxButton.YesNo,
                enable && plan.IsClear ? MessageBoxImage.Question : MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes ||
                !CanContinue()) return "";

            if (!plan.IsClear)
            {
                await Task.Run(controller.EnsureThirdPartyAppsClosed);
                var current = await Task.Run(ClaudeExitPlan.Capture);
                if (!CanContinue()) return "";
                if (current.Skipped > 0) return UnverifiedProcesses(current.Skipped);
                if (!plan.Covers(current))
                    return T("确认期间有新的 Claude 进程启动，服务未更改。请重试。",
                        "Claude started new processes during confirmation. The service was not changed. Retry.",
                        "Во время подтверждения запущены новые процессы Claude. Служба не изменена. Повторите попытку.");
                var remaining = await Task.Run(current.EndConfirmedAsync);
                await Task.Run(controller.RefreshClaudeProcesses);
                if (remaining.Skipped > 0) return UnverifiedProcesses(remaining.Skipped);
                if (remaining.Count > 0) return T("仍有 Claude 进程运行，服务未更改。请关闭可能自动启动 Claude 的应用后重试。",
                    "Claude is still running. The service was not changed. Close any apps that restart Claude and retry.",
                    "Claude всё ещё запущен. Служба не изменена. Закройте приложения, перезапускающие Claude, и повторите попытку.");
            }
            return CanContinue() ? await controller.SetGuardServiceEnabledAsync(enable) : "";
        }
        catch (InvalidOperationException ex) { return ex.Message; }
    }

    private void RestartGuardClicked(object sender, RoutedEventArgs args)
    {
        if (_controller is null || !RestartGuard.IsEnabled || _exiting) return;
        if (_state.PendingUpdate is { } pending)
        {
            string prompt = T(
                $"将为当前用户完成 Windows 已下载的 Claude {_state.ServiceDesktopVersion} 更新。\n\n请先保存工作并结束 Cowork 任务。如果旧版仍被占用，程序仅在确认 {pending.ServiceName} 空闲后尝试临时停止它，随后恢复。此操作会短暂影响本机所有用户。是否继续？",
                $"Finish registering the downloaded Claude {_state.ServiceDesktopVersion} update for this Windows account?\n\nSave your work and finish Cowork tasks first. If the old package is busy, the app may briefly stop and restart {pending.ServiceName} after checking it is idle. This affects all users on this PC.",
                $"Завершить регистрацию загруженного обновления Claude {_state.ServiceDesktopVersion} для текущего пользователя?\n\nСохраните работу и завершите задачи Cowork. Если старый пакет занят, программа может временно остановить и снова запустить {pending.ServiceName} после проверки отсутствия активности. Это затронет всех пользователей компьютера.");
            if (MessageBox.Show(this, prompt, RestartGuard.Content.ToString(), MessageBoxButton.YesNo,
                    MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes &&
                RestartGuard.IsEnabled && !_exiting && _state.PendingUpdate == pending)
                RunServiceOperation(() => _controller.FinishDesktopUpdateAsync(pending));
            return;
        }
        if (MessageBox.Show(this, T(
                "将以管理员权限重启 ProxyProtectClaude 服务，重新识别 Claude 并核验签名。所有用户的专用通道会短暂中断。确定继续吗？",
                "Restart ProxyProtectClaude as administrator to detect Claude and verify its signature again? This briefly interrupts dedicated tunnels for all users.",
                "Перезапустить ProxyProtectClaude с правами администратора для повторного обнаружения Claude и проверки подписи? Туннели всех пользователей временно прервутся."),
            RestartGuard.Content.ToString(), MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
            return;
        if (!RestartGuard.IsEnabled || _exiting) return;
        RunServiceOperation(async () =>
        {
            try
            {
                try { await Task.Run(_controller.EnsureThirdPartyAppsClosed); }
                catch (InvalidOperationException ex) { return ex.Message; }
                var active = await Task.Run(ClaudeExitPlan.Capture);
                var current = _controller.Current;
                if (_exiting || _blocking || _confirming || _updating || !NeedsDesktopRecovery(current) || current.PendingUpdate is not null) return "";
                if (active.Count != 0 || active.Skipped != 0 || current.ClaudeRunning || current.ClaudeCodeRunning)
                    return T("仍有 Claude 进程运行，未重启服务。请先结束进程。",
                        "Claude is still running. End its processes before restarting the service.",
                        "Claude всё ещё запущен. Завершите его процессы перед перезапуском службы.");
                // Elevate only a fixed service operation after an explicit user action.
                // Recheck processes at the point of use, including after the UAC prompt.
                var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
                var start = new ProcessStartInfo(Path.Combine(system, @"WindowsPowerShell\v1.0\powershell.exe"))
                {
                    UseShellExecute = true, Verb = "runas", WorkingDirectory = system,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    Arguments = "-NoProfile -NonInteractive -Command \"if ([Diagnostics.Process]::GetProcessesByName('claude').Length) { exit 2 }; " +
                        "Microsoft.PowerShell.Management\\Restart-Service -Name 'ProxyProtectClaude' -ErrorAction Stop\""
                };
                using var process = await Task.Run(() => Process.Start(start));
                if (process is null) throw new InvalidOperationException();
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(45));
                if (process.ExitCode == 2)
                    return T("仍有 Claude 进程运行，未重启服务。", "Claude is still running. Service restart skipped.",
                        "Claude всё ещё запущен. Служба не перезапущена.");
                if (process.ExitCode != 0) throw new InvalidOperationException();
                if (_exiting) return "";
                return await VerifyDesktopAgain();
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                return T("已取消重启。", "Restart cancelled.", "Перезапуск отменён.");
            }
            catch (Exception)
            {
                return T("未能确认服务重启。请检查后台保护服务，确认已保护后再启动 Claude。",
                    "Restart not confirmed. Check the guard service before launching Claude.",
                    "Не удалось подтвердить перезапуск. Проверьте службу перед запуском Claude.");
            }
        });
    }
}
