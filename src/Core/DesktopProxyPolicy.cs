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

    // Do not infer ownership from the session's last successful write.
    internal static bool MatchesCurrentPort(int port) =>
        MatchesCurrentPortAt(port, Registry.CurrentUser, PolicySubKey, OwnershipSubKey, Registry.LocalMachine, PolicySubKey);

    internal static bool MatchesCurrentPortAt(int port, RegistryKey userHive, string userPolicySubKey,
        string ownershipSubKey, RegistryKey machineHive, string machinePolicySubKey)
    {
        try
        {
            using var user = userHive.OpenSubKey(userPolicySubKey, writable: false);
            using var machine = machineHive.OpenSubKey(machinePolicySubKey, writable: false);
            var (hasMarker, _, _, ownedUrl) = ReadOwnership(userHive, ownershipSubKey);
            return hasMarker && MatchesCurrentPort(port, ReadPolicyString(user, ValueEgressProxyUrl),
                ReadPolicyString(user, ValueEgressProxyPacUrl), ownedUrl, machine?.ValueCount ?? 0);
        }
        catch { return false; }
    }

    internal static bool MatchesCurrentPort(int port, object? url, object? pac, object? owned, int machineValues) =>
        port is >= 30000 and <= 46000 && machineValues == 0 && (pac == null || pac is string { Length: 0 }) &&
        url is string current && owned is string expected && current == expected && current == $"http://127.0.0.1:{port}";

    // Path diagnostics include unmanaged settings as well as our own.
    internal static bool? HasProxyConfiguration()
    {
        using var user = Registry.CurrentUser.OpenSubKey(PolicySubKey, writable: false);
        using var machine = Registry.LocalMachine.OpenSubKey(PolicySubKey, writable: false);
        return HasProxyConfiguration(name => user?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames),
            name => machine?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
    }

    internal static bool? HasProxyConfiguration(Func<string, object?> user, Func<string, object?> machine)
    {
        bool configured = false;
        foreach (var read in new[] { user, machine })
        {
            foreach (string name in new[] { ValueEgressProxyUrl, ValueEgressProxyPacUrl })
            {
                object? value = read(name);
                if (value is null) continue;
                if (value is not string text) return null;
                configured |= !string.IsNullOrWhiteSpace(text);
            }
        }
        return configured;
    }

    internal static (bool Applied, bool Conflict, string Detail) ApplyAt(
        int port,
        RegistryKey userHive,
        string userPolicySubKey,
        string ownershipSubKey,
        RegistryKey? machineHive = null,
        string? machinePolicySubKey = null)
    {
        if (port is < 30000 or > 46000)
            return (false, false, L10n.T("专用通道端口无效（需位于 30000-46000）。", "Invalid dedicated tunnel port (must be 30000-46000).", "Неверный порт выделенного туннеля (30000–46000)."));

        string targetUrl = $"http://127.0.0.1:{port}";

        try
        {
            if (HasMachinePolicy(machineHive, machinePolicySubKey))
                return (false, true, L10n.T("检测到 HKLM\\SOFTWARE\\Policies\\Claude 存在管理员代理策略，已放弃覆盖。", "Machine-wide HKLM\\SOFTWARE\\Policies\\Claude policy detected; skipping override.", "Обнаружена политика администратора HKLM\\SOFTWARE\\Policies\\Claude; перезапись отменена."));

            string? userPac = ReadStringValue(userHive, userPolicySubKey, ValueEgressProxyPacUrl);
            if (!string.IsNullOrEmpty(userPac))
                return (false, true, L10n.T("检测到用户策略已配置 egressProxyPacUrl，已放弃覆盖以免冲突。", "Existing egressProxyPacUrl policy detected; skipping override to avoid conflict.", "Обнаружена политика egressProxyPacUrl; перезапись пропущена во избежание конфликта."));

            var (hasCurrent, currentUrl) = ReadOptionalStringValue(userHive, userPolicySubKey, ValueEgressProxyUrl);
            var (hasMarker, _, _, ownedUrl) = ReadOwnership(userHive, ownershipSubKey);

            if (hasMarker)
            {
                if (!string.Equals(currentUrl ?? "", ownedUrl, StringComparison.OrdinalIgnoreCase))
                    return (false, true, L10n.T("检测到 egressProxyUrl 已被外部修改，已放弃覆盖。", "egressProxyUrl was modified externally; skipping override.", "Параметр egressProxyUrl изменён извне; перезапись пропущена."));

                using var policyKey = userHive.CreateSubKey(userPolicySubKey, writable: true);
                using var markerKey = userHive.CreateSubKey(ownershipSubKey, writable: true);
                policyKey.SetValue(ValueEgressProxyUrl, targetUrl, RegistryValueKind.String);
                markerKey.SetValue(MarkerUrl, targetUrl, RegistryValueKind.String);
                return (true, false, L10n.T($"已更新 Claude Desktop 注册表出口策略至 {targetUrl}。", $"Updated Claude Desktop registry egress policy to {targetUrl}.", $"Политика выхода реестра Claude Desktop обновлена на {targetUrl}."));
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

            return (true, false, L10n.T($"已通过官方注册表策略将 Claude Desktop 出口锁定至 {targetUrl}。", $"Locked Claude Desktop egress to {targetUrl} via official registry policy.", $"Выход Claude Desktop зафиксирован на {targetUrl} через политику реестра."));
        }
        catch
        {
            return (false, false, L10n.T("写入 Claude Desktop 注册表代理策略失败，请检查当前用户注册表权限。", "Failed to write Claude Desktop registry proxy policy; check HKCU permissions.", "Ошибка записи политики реестра Claude Desktop; проверьте права доступа."));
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
                return (true, false, L10n.T("未检测到由 ProxyProtect-Claude 写入的 Claude Desktop 注册表策略。", "No ProxyProtect-Claude registry policy found to restore.", "Политика реестра от ProxyProtect-Claude не обнаружена."));

            var (hasCurrent, currentUrl) = ReadOptionalStringValue(userHive, userPolicySubKey, ValueEgressProxyUrl);
            if (!hasCurrent && !existed)
            {
                TryDeleteEmptySubKey(userHive, userPolicySubKey);
                userHive.DeleteSubKeyTree(ownershipSubKey, throwOnMissingSubKey: false);
                return (true, false, L10n.T("Claude Desktop 注册表策略已为空，已清理所有权标记。", "Claude Desktop registry policy is already empty; ownership marker cleared.", "Политика реестра Claude Desktop уже пуста; метка владения очищена."));
            }

            if (!string.Equals(currentUrl ?? "", ownedUrl, StringComparison.OrdinalIgnoreCase))
                return (false, true, L10n.T("检测到 egressProxyUrl 已被外部修改，已保留外部配置未强制回滚。", "egressProxyUrl was modified externally; keeping external value without forced rollback.", "egressProxyUrl изменён извне; внешнее значение сохранено."));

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
                ? L10n.T("已恢复原有的 Claude Desktop 注册表代理策略。", "Restored previous Claude Desktop registry proxy policy.", "Предыдущая политика реестра Claude Desktop восстановлена.")
                : L10n.T("已移除 ProxyProtect-Claude 写入的 Claude Desktop 注册表代理策略。", "Removed ProxyProtect-Claude registry proxy policy.", "Политика реестра ProxyProtect-Claude удалена."));
        }
        catch
        {
            return (false, false, L10n.T("恢复 Claude Desktop 注册表代理策略失败，请检查权限。", "Failed to restore Claude Desktop registry proxy policy; check permissions.", "Ошибка восстановления политики реестра Claude Desktop; проверьте права."));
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

            bool pacConflict = !string.IsNullOrEmpty(userPac);
            bool ownedMismatch = hasMarker && !string.Equals(currentUserUrl ?? "", ownedUrl, StringComparison.OrdinalIgnoreCase);
            bool externalConflict = machineManaged || pacConflict || ownedMismatch;
            string current = machineManaged ? (machineUrl ?? "") : (currentUserUrl ?? "");
            bool active = hasMarker && !externalConflict && !string.IsNullOrWhiteSpace(currentUserUrl);

            string detail;
            if (machineManaged)
                detail = L10n.T("检测到 HKLM 企业级 Claude 代理策略生效，ProxyProtect-Claude 不会覆盖管理员策略。", "HKLM enterprise Claude proxy policy active; ProxyProtect-Claude will not override admin policy.", "Активна корпоративная политика HKLM; ProxyProtect-Claude не перезаписывает её.");
            else if (pacConflict)
                detail = L10n.T("检测到用户级 egressProxyPacUrl 策略，存在 PAC 冲突，已跳过自动覆盖。", "User egressProxyPacUrl PAC conflict detected; auto-override skipped.", "Обнаружен конфликт с пользовательским egressProxyPacUrl; перезапись пропущена.");
            else if (ownedMismatch)
                detail = L10n.T("检测到 HKCU egressProxyUrl 已被外部修改，与 ProxyProtect-Claude 接管值不一致。", "HKCU egressProxyUrl was modified externally and differs from ProxyProtect-Claude's value.", "HKCU egressProxyUrl изменён извне и отличается от значения ProxyProtect-Claude.");
            else if (active)
                detail = L10n.T($"官方注册表出口策略已启用（{currentUserUrl}）。", $"Official registry egress policy active ({currentUserUrl}).", $"Официальная политика реестра активна ({currentUserUrl}).");
            else if (!string.IsNullOrWhiteSpace(currentUserUrl))
                detail = L10n.T($"检测到外部设置的 HKCU egressProxyUrl（{currentUserUrl}），尚未由本工具接管。", $"External HKCU egressProxyUrl detected ({currentUserUrl}); not managed by ProxyProtect-Claude.", $"Обнаружен внешний HKCU egressProxyUrl ({currentUserUrl}); не управляется приложением.");
            else
                detail = L10n.T("未启用 Claude Desktop 注册表出口策略。", "Claude Desktop registry egress policy is not enabled.", "Политика реестра Claude Desktop не включена.");

            return new DesktopPolicyStatus(active, current, machineManaged, externalConflict, detail);
        }
        catch
        {
            return new DesktopPolicyStatus(false, "", false, true, L10n.T("无法核实 Claude Desktop 注册表策略状态。", "Could not verify the Claude Desktop registry policy.", "Не удалось проверить политику реестра Claude Desktop."));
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
        return !string.IsNullOrEmpty(url) || !string.IsNullOrEmpty(pac);
    }

    // Missing, malformed and unreadable keys have different consequences. Only a
    // genuinely missing value may be treated as absent when saving or restoring.
    private static string? ReadPolicyString(RegistryKey? key, string name)
    {
        if (key == null) return null;
        object? value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value == null) return null;
        if (value is not string text || key.GetValueKind(name) != RegistryValueKind.String)
            throw new InvalidDataException("Unexpected policy value type.");
        return text;
    }

    private static string? ReadStringValue(RegistryKey? hive, string? subKey, string name)
    {
        if (hive is null || string.IsNullOrWhiteSpace(subKey)) return null;
        using var key = hive.OpenSubKey(subKey, writable: false);
        return ReadPolicyString(key, name);
    }

    private static (bool Exists, string? Value) ReadOptionalStringValue(RegistryKey hive, string subKey, string name)
    {
        var value = ReadStringValue(hive, subKey, name);
        return (value != null, value);
    }

    private static (bool HasMarker, bool Existed, string Previous, string OwnedUrl) ReadOwnership(RegistryKey hive, string ownershipSubKey)
    {
        using var key = hive.OpenSubKey(ownershipSubKey, writable: false);
        if (key == null || key.ValueCount == 0) return (false, false, "", "");
        var url = ReadPolicyString(key, MarkerUrl);
        var previous = ReadPolicyString(key, MarkerPrevious);
        if (url == null || previous == null || !Uri.TryCreate(url, UriKind.Absolute, out var endpoint) ||
            endpoint.Port is < 30000 or > 46000 || url != $"http://127.0.0.1:{endpoint.Port}" ||
            key.GetValue(MarkerExisted) is not int existed || existed is not (0 or 1))
            throw new InvalidDataException("Invalid Desktop policy ownership record.");
        return (true, existed != 0, previous, url);
    }
}
