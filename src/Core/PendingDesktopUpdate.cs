using System.ComponentModel;
using System.Diagnostics;

namespace RouteProtect.Core;

// A newer signed path is a hint, not proof of deferred registration. The installed
// helper requires Windows' own deployment event for this exact pair before acting.
public sealed record PendingDesktopUpdate(string CurrentPackage, string TargetPackage, string ServiceName)
{
    internal static PendingDesktopUpdate? Detect(string? installed, string? candidate)
    {
        var family = GuardProtocol.DesktopFamilyForPath(installed);
        if (family is null || family != GuardProtocol.DesktopFamilyForPath(candidate)) return null;
        string old = Path.GetFileName(GuardProtocol.DesktopPackageRoot(installed))!;
        string next = Path.GetFileName(GuardProtocol.DesktopPackageRoot(candidate))!;
        GuardProtocol.DesktopFamilyForPackage(old, out var from);
        GuardProtocol.DesktopFamilyForPackage(next, out var to);
        return to > from ? new(old, next,
            family == GuardProtocol.StoreFamily ? "CoworkVMServiceStore" : "CoworkVMService") : null;
    }
}

public sealed partial class DesktopController
{
    internal static ProcessStartInfo FinishUpdateCommand(PendingDesktopUpdate update)
    {
        var info = ElevatedServiceScript();
        info.ArgumentList.Add("-FinishDesktopUpdate");
        info.ArgumentList.Add(update.TargetPackage);
        info.ArgumentList.Add("-ExpectedPackage");
        info.ArgumentList.Add(update.CurrentPackage);
        return info;
    }

    public Task<string> FinishDesktopUpdateAsync(PendingDesktopUpdate confirmed) => Serialized(async () =>
    {
        string retry = L10n.T("未确认更新完成。请在 Windows 中检查 Claude 更新，再重新核验。",
            "Update not confirmed. Check the Claude update in Windows and verify again.",
            "Обновление не подтверждено. Проверьте обновление Claude в Windows и повторите проверку.");
        try
        {
            // Never carry a confirmation over to a different installation or a new lease.
            await Check(true);
            if (Current is not { State: GuardState.Unknown, Issue: GuardIssue.AppUpdate, ClaudeRunning: false,
                    ClaudeCodeRunning: false, PendingUpdate: { } current } || current != confirmed ||
                !session.Connected || session.Live || !WindowsGuard.IsServiceRunning() ||
                !CanRunServiceScript() || !ClaudeExitPlan.Capture().IsClear)
                return L10n.T("状态已变化，未执行更新。请检查首页。", "State changed. Update skipped. Check the dashboard.",
                    "Состояние изменилось. Обновление пропущено. Проверьте главную страницу.");

            int result = await ChangeServiceAsync(() => StartServiceAction(FinishUpdateCommand(current)),
                TimeSpan.FromMinutes(2), disconnect: false);
            if (result == 4)
                return L10n.T("未找到这两个版本之间的 Windows 延迟更新记录。未停止 Cowork，请检查 Claude 的更新状态。",
                    "Windows did not confirm a pending update between these versions. Cowork was left running. Check Claude for updates.",
                    "Windows не подтвердила отложенное обновление между этими версиями. Службу Cowork не останавливали. Проверьте обновления Claude.");
            if (result == 3)
                return L10n.T($"未能确认 {current.ServiceName} 已恢复。请检查 Windows 服务。",
                    $"Could not confirm that {current.ServiceName} restarted. Check Windows Services.",
                    $"Не удалось подтвердить перезапуск {current.ServiceName}. Проверьте службы Windows.");
            if (result == 2)
                return L10n.T("仍有程序占用旧版，或无法确认 Cowork 空闲。请保存工作并结束相关任务后重试。",
                    "The old package may still be in use. Save your work, finish any Cowork tasks and retry.",
                    "Старая версия может использоваться. Сохраните работу, завершите задачи Cowork и повторите попытку.");
            if (result != 0) return retry;
            return await Check(true);
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            return L10n.T("已取消更新。", "Update cancelled.", "Обновление отменено.");
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested) { return ServiceChangeTimeout; }
        catch { return retry; }
        finally { Wake(); }
    });
}
