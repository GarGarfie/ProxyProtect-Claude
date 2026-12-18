using System;
using System.Threading.Tasks;
using System.Windows;
using RouteProtect.Core;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private void RenderUpdateAction(UpdateCheckResult update)
    {
        bool running = _state.ClaudeRunning || _state.ClaudeCodeRunning;
        ApplyUpdate.Content = running
            ? T("退出 Claude 并更新", "Quit Claude and update", "Закрыть Claude и обновить")
            : T($"更新到 v{update.LatestVersion}", $"Update to v{update.LatestVersion}", $"Обновить до v{update.LatestVersion}");
        SidebarUpdateButton.Content = running
            ? T("退出 Claude 并更新", "Quit & update", "Закрыть и обновить")
            : T("更新", "Update", "Обновить");
        SidebarUpdateButton.ToolTip = ApplyUpdate.ToolTip = T(
            "下载并校验更新包。需要退出 Claude 时会先征求你的同意。",
            "Download and verify the update. You will be asked before Claude is closed.",
            "Скачать и проверить обновление. Закрытие Claude требует вашего согласия.");
    }

    private bool CanContinueUpdate() =>
        !_exiting && !_exitPending && !_confirming && !_blocking && !_busy && !_cleaningOrphans;

    private static string UnverifiedProcesses(int count) => T(
        $"有 {count} 个进程无法核实身份或不属于当前会话。请在启动 Claude 的 Windows 账户中退出，或用相同权限重试。",
        $"{count} processes could not be verified or belong to another session. Quit Claude in the original Windows account or retry with matching privileges.",
        $"Не удалось проверить процессы ({count}) или они принадлежат другому сеансу. Закройте Claude в исходной учётной записи Windows или повторите с теми же правами.");

    private async Task<ClaudeExitPlan> ScanUpdateProcessesAsync()
    {
        UpdateProgress.IsIndeterminate = true;
        UpdateStatus.Text = T("正在检查 Claude 后台进程…", "Checking for Claude processes…", "Проверка процессов Claude…");
        try { return await Task.Run(ClaudeExitPlan.Capture); }
        catch (Exception)
        {
            throw new InvalidOperationException(T("无法确认 Claude 的运行状态，未开始安装。请重试。",
                "Could not verify Claude processes. Installation has not started. Please retry.",
                "Не удалось проверить процессы Claude. Установка не началась. Повторите попытку."));
        }
    }

    private bool ConfirmUpdate(UpdateCheckResult update, ClaudeExitPlan plan, bool downloaded)
    {
        if (plan.Skipped > 0) throw new InvalidOperationException(UnverifiedProcesses(plan.Skipped));
        if (!CanContinueUpdate()) return false;
        bool closing = plan.Count > 0;
        string intro = downloaded
            ? T("更新包已校验，但检测到新启动的 Claude 进程。请重新确认。",
                "The update is verified. New Claude processes started. Please confirm again.",
                "Обновление проверено. Обнаружены новые процессы Claude. Подтвердите действие ещё раз.")
            : T($"将从 GitHub 下载 v{update.LatestVersion} 并校验 SHA-256。校验通过后才会继续。",
                $"Download v{update.LatestVersion} from GitHub and verify SHA-256 before proceeding.",
                $"Версия v{update.LatestVersion} будет загружена с GitHub. Перед продолжением будет проверена сумма SHA-256.");
        string warning = closing ? "\n\n" + T(
            $"将退出当前会话中的 Claude Desktop（{plan.DesktopCount} 个进程）和 Claude Code（{plan.CodeCount} 个进程）。\n请先保存工作。仍在后台运行的进程会被强制结束，任务将中断，未保存的内容可能丢失。",
            $"Claude Desktop ({plan.DesktopCount} processes) and Claude Code ({plan.CodeCount} processes) in your session will close.\nSave your work first. Remaining processes will be forced to stop. Tasks will be interrupted and unsaved work may be lost.",
            $"Будут закрыты Claude Desktop ({plan.DesktopCount}) и Claude Code ({plan.CodeCount}) текущего сеанса.\nСохраните работу. Оставшиеся процессы будут завершены принудительно. Задачи прервутся, несохранённые данные могут быть потеряны.") : "";
        string title = closing
            ? T("退出 Claude 并更新", "Quit Claude and update", "Закрыть Claude и обновить")
            : T("安装更新", "Install update", "Установить обновление");
        string question = T("安装时本程序会重启，服务版需要管理员授权。是否继续？",
            "The app will restart. Service installations require administrator approval. Continue?",
            "Программа перезапустится. Для версии со службой нужны права администратора. Продолжить?");
        return MessageBox.Show(this, intro + warning + "\n\n" + question, title, MessageBoxButton.YesNo,
            closing ? MessageBoxImage.Warning : MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes
            && CanContinueUpdate();
    }

    private async Task<bool> CloseClaudeForUpdateAsync(DesktopController controller, UpdateCheckResult update,
        ClaudeExitPlan confirmed)
    {
        var current = await ScanUpdateProcessesAsync();
        if (!CanContinueUpdate()) return false;
        if (!confirmed.Covers(current) && !ConfirmUpdate(update, current, downloaded: true)) return false;
        if (current.IsClear) return true;

        UpdateStatus.Text = T("正在退出 Claude 并检查后台进程…", "Closing Claude and checking background processes…",
            "Закрытие Claude и проверка фоновых процессов…");
        ClaudeExitPlan remaining;
        try { remaining = await Task.Run(current.EndConfirmedAsync); }
        catch (Exception)
        {
            throw new InvalidOperationException(T("退出后无法核实 Claude 进程，已取消安装。请点击「完全退出 Claude」重试。",
                "Could not verify that Claude exited. Installation cancelled. Select “Quit Claude completely” and retry.",
                "Не удалось подтвердить выход из Claude. Установка отменена. Нажмите «Полностью закрыть Claude» и повторите."));
        }
        await Task.Run(controller.RefreshClaudeProcesses);
        if (!CanContinueUpdate()) return false;
        if (remaining.Skipped > 0) throw new InvalidOperationException(UnverifiedProcesses(remaining.Skipped));
        if (remaining.Count > 0)
            throw new InvalidOperationException(T(
                $"仍有 {remaining.Count} 个 Claude 进程在运行。请先关闭可能自动启动 Claude 的工具，再点击「完全退出 Claude」重试。",
                $"{remaining.Count} Claude processes are still running. Close tools that restart Claude, then select “Quit Claude completely”.",
                $"Запущено процессов Claude: {remaining.Count}. Закройте приложения, запускающие Claude, затем нажмите «Полностью закрыть Claude»."));
        return true;
    }
}
