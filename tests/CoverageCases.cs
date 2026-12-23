using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class CoverageCases
{
    internal static void Run()
    {
        static void Check(bool value, string message)
        {
            if (!value) throw new InvalidOperationException("Coverage: " + message);
        }

        foreach (string id in new[] { "28", "29", "30" })
            Check(CheckCatalog.Select("local").Contains(id) && !CheckCatalog.Remote(id) &&
                CheckCatalog.Notice(id) == "", "local-only " + id);
        Check(CliIntegration.HasVersionTwo(null) is null && CliIntegration.HasVersionTwo("invalid response") is null &&
            CliIntegration.HasVersionTwo("") == false, "inconclusive WSL probe");
        Check(CliIntegration.HasVersionTwo("NAME STATE VERSION\r\n* Ubuntu Stopped 1") == false &&
            CliIntegration.HasVersionTwo("名称 状态 版本\n* Ubuntu 运行中 1\n  Local Dev 已停止 2") == true, "version column");
        Check(CoverageChecks.Wsl(CliIntegration.EvaluateWsl2Status(true, true, false, false)).Level == "信息" &&
            CoverageChecks.Wsl(CliIntegration.EvaluateWsl2Status(true, false, true, true)).Level == "信息" &&
            CoverageChecks.Wsl(CliIntegration.EvaluateWsl2Status(true, false, false, false)).Level == "提醒" &&
            CoverageChecks.Wsl(new(false, false, "", true)).Level == "未知", "Windows rules cannot verify a guest");

        var vm = new CoworkVmStatus(CoworkServiceState.Running, false, null, 0, false, 0, null, null)
            { Channels = (CoworkServiceState.Missing, CoworkServiceState.Running) };
        Check(CoverageChecks.Cowork(vm, null) is { Level: "信息" } standby &&
            standby.Source.Contains("CoworkVMServiceStore"), "Store idle");
        Check(CoverageChecks.Cowork(vm, new("old", "new", "CoworkVMServiceStore")).Level == "提醒" &&
            CoverageChecks.Cowork(vm with { VmRunning = true }, null).Level == "提醒" &&
            CoverageChecks.Cowork(vm with { PublicTcp = 1 }, null).Level == "异常" &&
            CoverageChecks.Cowork(CoworkVmStatus.Unknown, null).Level == "未知", "Cowork observations");

        var store = Path.Combine(GuardProtocol.WindowsAppsRoot, "AnthropicPBC.Claude_19.39161.4.0_x64__fnn82j28hfe8t", "app", "Claude.exe");
        var direct = Path.Combine(GuardProtocol.WindowsAppsRoot, "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc", "app", "Claude.exe");
        string[] both = [direct,store];
        var ready = new Dashboard(GuardState.Protected, "", "", "", "", "", DateTime.Now, true, true, true, true)
            { StoreDesktopVerified = true, DirectDesktopVerified = true };
        Check(CoverageChecks.Desktop(ready, both, both).Level == "通过" &&
            CoverageChecks.Desktop(ready, [store], [store]).Level == "通过" &&
            CoverageChecks.Desktop(ready, both, [direct]).Level == "提醒" &&
            CoverageChecks.Desktop(ready, both, [direct, store.Replace(".4.0_", ".5.0_")]).Level == "提醒" &&
            CoverageChecks.Desktop(ready with { StoreDesktopVerified = false }, both, both).Level == "提醒" &&
            CoverageChecks.Desktop(ready with { TunnelOk = false }, both, both).Level == "未知", "path, channel and live state independently verified");
    }
}
