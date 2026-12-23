using static RouteProtect.Core.L10n;

namespace RouteProtect.Core;

internal static class CoverageChecks
{
    internal static Finding Wsl(CliIntegration.WslStatus status) =>
        new("28", status.Unknown ? "未知" : status.ProxyWarning ? "提醒" : "信息", status.Detail,
            T("本机发行版与 .wslconfig", "Local distributions and .wslconfig", "Дистрибутивы и .wslconfig"));

    internal static Finding Cowork(CoworkVmStatus vm, PendingDesktopUpdate? update)
    {
        string detail = $"{vm.Label} · {vm.Summary}";
        string level = vm.State switch
        {
            CoworkState.External => "异常",
            CoworkState.Active => "提醒",
            CoworkState.Unknown => "未知",
            _ => "信息"
        };
        if (update != null)
        {
            if (level != "异常") level = "提醒";
            detail += T(" 有待确认的 Claude 更新。保存工作后可在首页选择「完成 Claude 更新」。",
                " A Claude update is pending. Save your work and use Finish Claude update on the dashboard.",
                " Обнаружено обновление Claude. Сохраните работу и завершите обновление на главной странице.");
        }
        string source = T("本机服务与虚拟机", "Local services and VM", "Локальные службы и ВМ");
        if (vm.Channels is { } channels)
        {
            if (channels.Direct == CoworkServiceState.Running) source += " · CoworkVMService";
            if (channels.Store == CoworkServiceState.Running) source += " · CoworkVMServiceStore";
            if (level == "信息" && (channels.Direct == CoworkServiceState.Unknown || channels.Store == CoworkServiceState.Unknown))
            {
                level = "未知";
                detail += T(" 部分渠道无法核实。", " Some channels could not be verified.", " Часть каналов не проверена.");
            }
        }
        return new("29", level, detail, source);
    }

    internal static Finding Desktop(Dashboard state, string[] installed, string[]? servicePaths)
    {
        string source = T("当前用户安装路径与服务记录", "Current user installations and service records", "Установки пользователя и данные службы");
        if (installed.Length == 0)
            return new("30", "信息", T("当前用户未安装 Claude Desktop。", "No Claude Desktop installation for this user.",
                "Для этого пользователя Claude Desktop не установлен."), source);
        bool ready = ConnectionEvidence.Ready(state);
        bool mismatch = false;
        List<string> rows = [];
        foreach (var path in installed)
        {
            var family = GuardProtocol.DesktopFamilyForPath(path);
            string label = family switch
            {
                GuardProtocol.StoreFamily => "Microsoft Store",
                GuardProtocol.Family => T("官网版", "Direct download", "С сайта"),
                _ => T("传统安装版", "Classic", "Обычная установка")
            };
            bool verified = ready && servicePaths?.Contains(path, StringComparer.OrdinalIgnoreCase) == true &&
                (family == GuardProtocol.StoreFamily ? state.StoreDesktopVerified :
                 family == GuardProtocol.Family ? state.DirectDesktopVerified : state.ProcessOk);
            if (!verified) mismatch = true;
            rows.Add(label + " · " + (verified ? T("服务已核验", "Service verified", "Подтверждено службой") :
                T("尚未确认覆盖", "Coverage unverified", "Защита не подтверждена")));
        }
        return new("30", !mismatch ? "通过" : ready || state.Issue == GuardIssue.AppVerification ? "提醒" : "未知",
            string.Join("   /   ", rows), source);
    }
}
