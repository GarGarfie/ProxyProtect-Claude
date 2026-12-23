namespace RouteProtect.Core;

internal sealed record ProviderObservation(string Code, string Detail)
{
    internal RouteInspectionResult? Result { get; init; }
    internal string Source { get; init; } = "none";
}

internal static class WindowsRouteProvider
{
    // A second, broader candidate can conflict with the sole exact match.
    // Both partitions must be readable, with exactly one containing candidates.
    internal static bool HasUniqueFilters(string source, string profile, string user, string device,
        int candidates, int exact, int expected, int? conflicts) =>
        source == "service" && profile == "candidate" && candidates == 1 && exact == 1 && conflicts == 0 && expected is 1 or 2 &&
        (user, device) is ("candidate", "no_profiles" or "rule_mismatch") or ("no_profiles" or "rule_mismatch", "candidate");

    internal static string Summary(ManagedRouteReport report)
    {
        string inactive = report.WindowsProfile switch
        {
            "no_profiles" when report.RuleSource == "service" => L10n.T(
                "原生选路未启用 · 未发现 Windows VPNv2 配置。",
                "Native routing inactive · No Windows VPNv2 profiles found.",
                "Системная маршрутизация не активна · Профили VPNv2 Windows не найдены."),
            "candidate" when report.ConflictingProfiles is > 0 => L10n.T(
                "原生选路未启用 · 其他 VPN 配置可能同时覆盖 Desktop。",
                "Native routing inactive · Other VPN profiles may also cover Desktop.",
                "Системная маршрутизация не активна · Другие профили VPN могут охватывать Desktop."),
            "candidate" when report.CandidateProfiles > 1 || report.NativeVpnConnection == "ambiguous" => L10n.T(
                "原生选路未启用 · 多个 VPN 配置或连接同时匹配。",
                "Native routing inactive · Multiple matching VPN profiles or connections.",
                "Системная маршрутизация не активна · Подходит несколько профилей или подключений VPN."),
            "access_denied" or "pipe_denied" => L10n.T(
                "原生选路未启用 · 无权读取 VPNv2 规则。",
                "Native routing inactive · Access to VPNv2 rules denied.",
                "Системная маршрутизация не активна · Нет доступа к правилам VPNv2."),
            "partial" => L10n.T("原生选路未启用 · VPNv2 规则读取不完整。",
                "Native routing inactive · Incomplete VPNv2 inspection.",
                "Системная маршрутизация не активна · Проверены не все правила VPNv2."),
            _ => report.Summary
        };
        return report.CurrentChannelEndpointVerified
            ? inactive + L10n.T(" 当前专用通道的节点地址已核验。", " Current channel endpoint verified.",
                " Адрес узла текущего канала подтверждён.")
            : inactive;
    }

    // A stuck COM call must not queue new calls or affect the protection lease.
    private static readonly SemaphoreSlim Reader = new(1);

    internal static async Task<ProviderObservation> InspectAsync(string[] desktopPaths, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindowsVersionAtLeast(10)) return Failure("unsupported");
        var result = await RouteInspectionClient.TryReadAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (result != null) return FromService(desktopPaths, result);

        // Portable or pre-upgrade client. Only query what this user can see.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        var ct = deadline.Token;
        try
        {
            return await Task.Run(() =>
            {
                if (!Reader.Wait(0, ct)) return Failure("unavailable");
                try { return Inspect(desktopPaths, () => RouteInspection.Query(null, ct), ct); }
                finally { Reader.Release(); }
            }, ct).WaitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return Failure("timeout"); }
    }

    internal static ProviderObservation Inspect(string[] paths, Func<IEnumerable<string?>> profiles, CancellationToken token)
    {
        var result = RouteInspection.Inspect(paths, profiles, token);
        return Describe(result) with { Source = "caller", Result = result };
    }

    internal static ProviderObservation FromService(string[] paths, RouteInspectionResult result)
    {
        if (string.IsNullOrEmpty(result.DesktopScope) &&
            result.Code is ("unavailable" or "busy" or "timeout" or "stale" or "pipe_denied"))
            return Failure(result.Code) with { Source = "service" };
        if (paths.Length == 0 || result.DesktopScope != RouteInspection.Scope(paths))
            return Failure("stale") with { Source = "service" };
        if (result.Code == "access_denied") return new(result.Code, L10n.T(
            "保护服务已连接，但 Windows 拒绝了用户和设备两项 VPNv2 查询。请检查本机设备管理策略。",
            "Service connected. Windows denied both VPNv2 queries. Check local device management policy.",
            "Служба подключена, но Windows отклонила оба запроса VPNv2. Проверьте политику управления устройством."))
            { Source = "service", Result = result };
        return Describe(result) with { Source = "service", Result = result };
    }

    private static ProviderObservation Describe(RouteInspectionResult result)
    {
        if (result.Code == "partial") return new("partial", L10n.T(
            "VPNv2 规则只读到部分范围，无法确认完整策略。",
            "Only part of the VPNv2 policy was readable. Full scope is unknown.",
            "Правила VPNv2 прочитаны частично. Политика подтверждена не полностью."));
        if (result.Code == "no_profiles") return new(result.Code, L10n.T(
            "已完成查询，未发现 VPNv2 配置。",
            "Query complete. No visible VPNv2 profiles.",
            "Проверка завершена. Видимых профилей VPNv2 нет."));
        if (result.Code == "rule_mismatch") return new(result.Code, L10n.T(
            $"已读取 {result.Profiles} 份 VPNv2 配置，未发现覆盖所选 Claude Desktop 的专用规则。",
            $"Read {result.Profiles} VPNv2 profiles. No dedicated rule matches the selected Claude Desktop apps.",
            $"Проверено профилей VPNv2: {result.Profiles}. Нет выделенных правил для выбранных приложений Claude Desktop."));
        if (result.Code == "candidate" && result.ConflictingProfiles == null)
            return new(result.Code, L10n.T("缺少 VPN 规则冲突检查结果。请同步更新保护服务和客户端。",
                "VPN rule conflict check unavailable. Update the service and client together.",
                "Нет результата проверки конфликтов VPN. Обновите службу и клиент вместе."));
        if (result.Code == "candidate" && result.ConflictingProfiles is > 0)
            return new(result.Code, L10n.T(
                $"另有 {result.ConflictingProfiles} 份配置可能匹配 Desktop 的出站 TCP 443，无法唯一确认应用规则。",
                $"{result.ConflictingProfiles} other profile(s) may cover Desktop outbound TCP 443. A unique app rule cannot be confirmed.",
                $"Другие профили ({result.ConflictingProfiles}) могут охватывать исходящий TCP 443 для Desktop. Однозначное правило не подтверждено."));
        if (result.Code == "candidate") return new(result.Code, L10n.T(
            $"VPNv2 候选配置 {result.Candidates} 份，严格匹配主程序 TCP 443 的配置 {result.ExactProfiles} 份。仍需验证实际路径。",
            $"VPNv2 candidates: {result.Candidates}. Exact main executable TCP 443 matches: {result.ExactProfiles}. Live routing is unverified.",
            $"Кандидатов VPNv2: {result.Candidates}. Точных совпадений для главного процесса по TCP 443: {result.ExactProfiles}. Маршрут ещё не проверен."));
        return Failure(result.Code);
    }

    internal static string? ConnectionDetail(string code) => code switch
    {
        "no_profile" => L10n.T("专用通道与 Windows 按应用 VPN 分别核验。本次检查未测试应用联网。",
            "The dedicated channel and Windows per-app VPN are checked separately. App connectivity was not tested.",
            "Выделенный канал и VPN Windows для приложений проверяются отдельно. Доступ приложения к сети не проверялся."),
        "no_exact_match" => L10n.T("没有精确匹配 Desktop 的 VPNv2 规则，已跳过连接核对。",
            "No exact Desktop rule. VPN connection check skipped.",
            "Нет точного правила для Desktop. Проверка подключения VPN пропущена."),
        "not_visible" => L10n.T("保护服务未看到与配置同名的 Windows VPN 连接。",
            "The service cannot see a Windows VPN connection with the profile name.",
            "Служба не видит подключения VPN Windows с именем профиля."),
        "connected" => L10n.T("Windows 中同名的 VPN 已连接。尚未验证 Desktop 经过该连接。",
            "A Windows VPN with the profile name is connected. Desktop traffic on it is unverified.",
            "VPN Windows с именем профиля подключён. Трафик Desktop через него не подтверждён."),
        "inactive" => L10n.T("同名 VPN 尚未连通或正在重连。", "The matching VPN is inactive or reconnecting.",
            "Соответствующий VPN неактивен или переподключается."),
        "ambiguous" => L10n.T("多个配置或连接同时匹配，无法确定应用的 VPN。",
            "Multiple profiles or connections match. The app VPN is ambiguous.",
            "Найдено несколько профилей или подключений. VPN приложения не определён."),
        "changed" => L10n.T("检查期间 VPN 连接发生变化，请重测。", "VPN connection changed. Retry the check.",
            "Подключение VPN изменилось. Повторите проверку."),
        "unavailable" => L10n.T("无法核对 Windows VPN 连接。", "Cannot verify the Windows VPN connection.",
            "Не удалось проверить подключение VPN Windows."),
        _ => null
    };

    internal static string PartitionStatus(string code) => code switch
    {
        "no_profiles" => L10n.T("无配置", "no profiles", "нет профилей"),
        "candidate" => L10n.T("发现候选规则", "candidate", "есть кандидат"),
        "rule_mismatch" => L10n.T("未匹配", "no match", "нет совпадений"),
        "access_denied" => L10n.T("无读取权限", "access denied", "нет доступа"),
        "timeout" => L10n.T("读取超时", "timed out", "тайм-аут"),
        "unsupported" => L10n.T("系统不支持", "unsupported", "не поддерживается"),
        "unreadable" => L10n.T("解析失败", "parse error", "ошибка разбора"),
        _ => L10n.T("未确认", "unverified", "не проверено")
    };

    private static ProviderObservation Failure(string code) => new(code, code switch
    {
        "pipe_denied" => L10n.T("当前账户无法访问保护服务的检查接口，请使用安装服务时的 Windows 账户。",
            "Access to the inspection endpoint was denied. Use the Windows account that installed the service.",
            "Нет доступа к проверке службы. Войдите в учётную запись Windows, из которой установлена служба."),
        "stale" => L10n.T("服务与当前 Claude 的身份不一致或已变化，请重新核验。",
            "The verified Claude identity changed or does not match. Retry the check.",
            "Идентификатор Claude изменился или не совпадает. Повторите проверку."),
        "busy" => L10n.T("上一次 Windows 规则查询仍在完成，请稍后重试。",
            "A previous Windows policy query is still finishing. Retry later.",
            "Предыдущая проверка ещё не завершена. Повторите позже."),
        "access_denied" => L10n.T("Windows 拒绝读取 VPNv2 规则。请确认已安装并运行配套版本的保护服务。",
            "Windows denied VPNv2 access. Check that the matching protection service is installed and running.",
            "Windows запретила доступ к VPNv2. Проверьте установку и запуск соответствующей версии службы."),
        "unsupported" => L10n.T("系统不支持读取 VPNv2 应用规则。", "VPNv2 rule inspection is unsupported.",
            "Система не поддерживает чтение правил VPNv2."),
        "unreadable" => L10n.T("无法完整解析 VPNv2 配置。", "VPNv2 profiles could not be fully parsed.",
            "Не удалось полностью разобрать профили VPNv2."),
        "timeout" => L10n.T("读取 VPNv2 规则超时，请稍后重试。", "VPNv2 inspection timed out. Retry later.",
            "Истекло время чтения правил VPNv2. Повторите попытку позже."),
        _ => L10n.T("暂时无法读取 VPNv2 规则。", "VPNv2 rules temporarily unavailable.", "Правила VPNv2 временно недоступны.")
    });
}
