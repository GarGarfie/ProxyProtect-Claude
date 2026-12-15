using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed record DesktopPolicyStatus(
    bool Active,
    string CurrentUrl,
    bool MachineManaged,
    bool ExternalConflict,
    string Detail);

public static class DesktopProxyPolicy
{
    private const string PolicySubKey = @"SOFTWARE\Policies\Claude";
    private const string OwnershipSubKey = @"SOFTWARE\ProxyProtect-Claude\DesktopProxyPolicy";
    private const string ValueEgressProxyUrl = "egressProxyUrl";
    private const string ValueEgressProxyPacUrl = "egressProxyPacUrl";
    private const string MarkerExisted = "existed";
    private const string MarkerPrevious = "previous";
    private const string MarkerUrl = "url";

    public static (bool Applied, bool Conflict, string Detail) Apply(int port) =>
        ApplyAt(port, Registry.CurrentUser, PolicySubKey, OwnershipSubKey, Registry.LocalMachine, PolicySubKey);

    public static (bool Restored, bool Conflict, string Detail) Restore() =>
        RestoreAt(Registry.CurrentUser, PolicySubKey, OwnershipSubKey);

    public static DesktopPolicyStatus Inspect() =>
        InspectAt(Registry.CurrentUser, PolicySubKey, OwnershipSubKey, Registry.LocalMachine, PolicySubKey);

    internal static (bool Applied, bool Conflict, string Detail) ApplyAt(
        int port,
        RegistryKey userHive,
        string userPolicySubKey,
        string ownershipSubKey,
        RegistryKey? machineHive = null,
        string? machinePolicySubKey = null)
    {
        if (port is < 30000 or > 46000)
            return (false, false, "专用通道端口无效（需位于 30000-46000）。");

        string targetUrl = $"http://127.0.0.1:{port}";

        try
        {
            if (HasMachinePolicy(machineHive, machinePolicySubKey))
                return (false, true, "检测到 HKLM\\SOFTWARE\\Policies\\Claude 存在管理员代理策略，已放弃覆盖。");

            string? userPac = ReadStringValue(userHive, userPolicySubKey, ValueEgressProxyPacUrl);
            if (!string.IsNullOrWhiteSpace(userPac))
                return (false, true, "检测到用户策略已配置 egressProxyPacUrl，已放弃覆盖以免冲突。");

            var (hasCurrent, currentUrl) = ReadOptionalStringValue(userHive, userPolicySubKey, ValueEgressProxyUrl);
            var (hasMarker, _, _, ownedUrl) = ReadOwnership(userHive, ownershipSubKey);

            if (hasMarker)
            {
                if (!string.Equals(currentUrl ?? "", ownedUrl, StringComparison.OrdinalIgnoreCase))
                    return (false, true, "检测到 egressProxyUrl 已被外部修改，已放弃覆盖。");

                using var policyKey = userHive.CreateSubKey(userPolicySubKey, writable: true);
                using var markerKey = userHive.CreateSubKey(ownershipSubKey, writable: true);
                policyKey.SetValue(ValueEgressProxyUrl, targetUrl, RegistryValueKind.String);
                markerKey.SetValue(MarkerUrl, targetUrl, RegistryValueKind.String);
                return (true, false, $"已更新 Claude Desktop 注册表出口策略至 {targetUrl}。");
            }

            using (var markerKey = userHive.CreateSubKey(ownershipSubKey, writable: true))
            {
                markerKey.SetValue(MarkerExisted, hasCurrent ? 1 : 0, RegistryValueKind.DWord);
                markerKey.SetValue(MarkerPrevious, currentUrl ?? "", RegistryValueKind.String);
                markerKey.SetValue(MarkerUrl, targetUrl, RegistryValueKind.String);
            }

            using (var policyKey = userHive.CreateSubKey(userPolicySubKey, writable: true))
            {
                policyKey.SetValue(ValueEgressProxyUrl, targetUrl, RegistryValueKind.String);
            }

            return (true, false, $"已通过官方注册表策略将 Claude Desktop 出口锁定至 {targetUrl}。");
        }
        catch
        {
            return (false, false, "写入 Claude Desktop 注册表代理策略失败，请检查当前用户注册表权限。");
        }
    }

    internal static (bool Restored, bool Conflict, string Detail) RestoreAt(
        RegistryKey userHive,
        string userPolicySubKey,
        string ownershipSubKey)
    {
        try
        {
            var (hasMarker, existed, previous, ownedUrl) = ReadOwnership(userHive, ownershipSubKey);
            if (!hasMarker)
                return (true, false, "未检测到由 ProxyProtect-Claude 写入的 Claude Desktop 注册表策略。");

            var (hasCurrent, currentUrl) = ReadOptionalStringValue(userHive, userPolicySubKey, ValueEgressProxyUrl);
            if (!hasCurrent && !existed)
            {
                TryDeleteEmptySubKey(userHive, userPolicySubKey);
                userHive.DeleteSubKeyTree(ownershipSubKey, throwOnMissingSubKey: false);
                return (true, false, "Claude Desktop 注册表策略已为空，已清理所有权标记。");
            }

            if (!string.Equals(currentUrl ?? "", ownedUrl, StringComparison.OrdinalIgnoreCase))
                return (false, true, "检测到 egressProxyUrl 已被外部修改，已保留外部配置未强制回滚。");

            if (existed)
            {
                using var policyKey = userHive.CreateSubKey(userPolicySubKey, writable: true);
                policyKey.SetValue(ValueEgressProxyUrl, previous, RegistryValueKind.String);
            }
            else
            {
                using (var policyKey = userHive.OpenSubKey(userPolicySubKey, writable: true))
                {
                    policyKey?.DeleteValue(ValueEgressProxyUrl, throwOnMissingValue: false);
                }
                TryDeleteEmptySubKey(userHive, userPolicySubKey);
            }

            userHive.DeleteSubKeyTree(ownershipSubKey, throwOnMissingSubKey: false);
            return (true, false, existed
                ? "已恢复原有的 Claude Desktop 注册表代理策略。"
                : "已移除 ProxyProtect-Claude 写入的 Claude Desktop 注册表代理策略。");
        }
        catch
        {
            return (false, false, "恢复 Claude Desktop 注册表代理策略失败，请检查权限。");
        }
    }

    internal static DesktopPolicyStatus InspectAt(
        RegistryKey userHive,
        string userPolicySubKey,
        string ownershipSubKey,
        RegistryKey? machineHive = null,
        string? machinePolicySubKey = null)
    {
        try
        {
            bool machineManaged = HasMachinePolicy(machineHive, machinePolicySubKey);
            string? machineUrl = ReadStringValue(machineHive, machinePolicySubKey, ValueEgressProxyUrl);
            string? userPac = ReadStringValue(userHive, userPolicySubKey, ValueEgressProxyPacUrl);
            var (_, currentUserUrl) = ReadOptionalStringValue(userHive, userPolicySubKey, ValueEgressProxyUrl);
            var (hasMarker, _, _, ownedUrl) = ReadOwnership(userHive, ownershipSubKey);

            bool pacConflict = !string.IsNullOrWhiteSpace(userPac);
            bool ownedMismatch = hasMarker && !string.Equals(currentUserUrl ?? "", ownedUrl, StringComparison.OrdinalIgnoreCase);
            bool externalConflict = machineManaged || pacConflict || ownedMismatch;
            string current = machineManaged ? (machineUrl ?? "") : (currentUserUrl ?? "");
            bool active = hasMarker && !externalConflict && !string.IsNullOrWhiteSpace(currentUserUrl);

            string detail;
            if (machineManaged)
                detail = "检测到 HKLM 企业级 Claude 代理策略生效，ProxyProtect-Claude 不会覆盖管理员策略。";
            else if (pacConflict)
                detail = "检测到用户级 egressProxyPacUrl 策略，存在 PAC 冲突，已跳过自动覆盖。";
            else if (ownedMismatch)
                detail = "检测到 HKCU egressProxyUrl 已被外部修改，与 ProxyProtect-Claude 接管值不一致。";
            else if (active)
                detail = $"官方注册表出口策略已启用（{currentUserUrl}）。";
            else if (!string.IsNullOrWhiteSpace(currentUserUrl))
                detail = $"检测到外部设置的 HKCU egressProxyUrl（{currentUserUrl}），尚未由本工具接管。";
            else
                detail = "未启用 Claude Desktop 注册表出口策略。";

            return new DesktopPolicyStatus(active, current, machineManaged, externalConflict, detail);
        }
        catch
        {
            return new DesktopPolicyStatus(false, "", false, false, "无法读取 Claude Desktop 注册表策略状态。");
        }
    }

    private static void TryDeleteEmptySubKey(RegistryKey hive, string subKey)
    {
        try
        {
            bool empty;
            using (var key = hive.OpenSubKey(subKey, writable: false))
            {
                empty = key is not null && key.ValueCount == 0 && key.SubKeyCount == 0;
            }
            if (empty)
                hive.DeleteSubKey(subKey, throwOnMissingSubKey: false);
        }
        catch { }
    }

    private static bool HasMachinePolicy(RegistryKey? machineHive, string? machinePolicySubKey)
    {
        if (machineHive is null || string.IsNullOrWhiteSpace(machinePolicySubKey)) return false;
        string? url = ReadStringValue(machineHive, machinePolicySubKey, ValueEgressProxyUrl);
        string? pac = ReadStringValue(machineHive, machinePolicySubKey, ValueEgressProxyPacUrl);
        return !string.IsNullOrWhiteSpace(url) || !string.IsNullOrWhiteSpace(pac);
    }

    private static string? ReadStringValue(RegistryKey? hive, string? subKey, string name)
    {
        if (hive is null || string.IsNullOrWhiteSpace(subKey)) return null;
        try
        {
            using var key = hive.OpenSubKey(subKey, writable: false);
            return key?.GetValue(name) as string;
        }
        catch
        {
            return null;
        }
    }

    private static (bool Exists, string? Value) ReadOptionalStringValue(RegistryKey hive, string subKey, string name)
    {
        try
        {
            using var key = hive.OpenSubKey(subKey, writable: false);
            if (key is null) return (false, null);
            object? raw = key.GetValue(name);
            return raw is null ? (false, null) : (true, raw as string ?? raw.ToString());
        }
        catch
        {
            return (false, null);
        }
    }

    private static (bool HasMarker, bool Existed, string Previous, string OwnedUrl) ReadOwnership(RegistryKey hive, string ownershipSubKey)
    {
        try
        {
            using var key = hive.OpenSubKey(ownershipSubKey, writable: false);
            if (key is null) return (false, false, "", "");
            string url = key.GetValue(MarkerUrl) as string ?? "";
            if (string.IsNullOrWhiteSpace(url)) return (false, false, "", "");
            int existed = key.GetValue(MarkerExisted) is int i ? i : 0;
            string previous = key.GetValue(MarkerPrevious) as string ?? "";
            return (true, existed != 0, previous, url);
        }
        catch
        {
            return (false, false, "", "");
        }
    }
}
