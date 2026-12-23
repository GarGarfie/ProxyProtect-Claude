using System.Diagnostics;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Unicode;
using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed record IntegrationStatus(
    bool PowerShellInstalled,
    string PowerShellProfilePath,
    bool HookInstalled,
    string ClaudeSettingsPath,
    bool WslInstalled,
    bool WslProxyWarning,
    string WslDetail,
    bool IdeEnvInstalled = false,
    string IdeEnvDetail = "",
    bool WslUnknown = false);

public sealed record EnvPollutionReport(bool HasWarnings, string[] Findings, string Summary);

public static class CliIntegration
{
    internal const string BeginMarker = "# >>> ProxyProtect-Claude >>>";
    internal const string EndMarker = "# <<< ProxyProtect-Claude <<<";
    internal const string SessionStartMatcher = "startup|resume";
    private const int MaxConfigBytes = 2 * 1024 * 1024;
    private static readonly char[] InvalidPathChars = ['*', '?', '<', '>', '|', '"'];

    public static bool SameClaudeCodeChannel(ChannelInfo before, ChannelInfo after) =>
        before.Ready && after.Ready && before.ProtectClaudeCode && after.ProtectClaudeCode &&
        !string.IsNullOrEmpty(before.ChannelId) && before.ChannelId == after.ChannelId &&
        before.Port is >= 30000 and <= 46000 && before.Port == after.Port &&
        before.State == after.State && before.ExtraPaths == after.ExtraPaths;

    public static bool CanLaunchCode(ChannelInfo before, ChannelInfo after, string path) =>
        SameClaudeCodeChannel(before, after) && !string.IsNullOrWhiteSpace(path) &&
        before.CoveredCodePaths?.Contains(path, StringComparer.OrdinalIgnoreCase) == true &&
        after.CoveredCodePaths?.Contains(path, StringComparer.OrdinalIgnoreCase) == true;

    public static readonly (string Key, string Value)[] AntiLeakEnvDefaults =
    [
        ("CLAUDE_CODE_PROXY_RESOLVES_HOSTS", "1"),
        ("NODE_USE_ENV_PROXY", "1"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
        ("DISABLE_TELEMETRY", "1"),
        ("DISABLE_ERROR_REPORTING", "1"),
        ("DISABLE_AUTOUPDATER", "1"),
        ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1")
    ];

    private static readonly string[] CloudBackendEnvKeys =
    [
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY"
    ];

    private static readonly JsonSerializerOptions JsonFormat = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.Create(
            UnicodeRanges.BasicLatin,
            UnicodeRanges.CjkUnifiedIdeographs,
            UnicodeRanges.CjkSymbolsandPunctuation,
            UnicodeRanges.HalfwidthandFullwidthForms,
            UnicodeRanges.GeneralPunctuation)
    };

    private static readonly JsonDocumentOptions StrictJson = new()
    {
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false
    };

    public static IntegrationStatus GetStatus(bool hostUsesTun = false)
    {
        string psProfile = ResolvePrimaryPowerShellProfilePath();
        bool psInstalled = HasPowerShellWrapper(psProfile);
        string settingsPath = ResolveClaudeSettingsPath();
        bool hookInstalled = HasClaudeHook(settingsPath);
        bool ideEnvInstalled = HasClaudeIdeEnvAt(settingsPath);
        string ideEnvDetail = ideEnvInstalled
            ? L10n.T("已同步 IDE 代理与隐私设置。", "IDE proxy and privacy settings synced.", "Переменные среды прокси и анти-телеметрии IDE синхронизированы.")
            : L10n.T("尚未向 ~/.claude/settings.json 同步 IDE 代理与隐私设置。", "IDE proxy and privacy settings not yet synced to ~/.claude/settings.json.", "Защитные переменные IDE ещё не записаны в ~/.claude/settings.json.");
        var wsl = InspectWsl2(hostUsesTun);
        return new IntegrationStatus(
            psInstalled, psProfile, hookInstalled, settingsPath,
            wsl.Installed, wsl.ProxyWarning, wsl.Detail,
            ideEnvInstalled, ideEnvDetail, wsl.Unknown);
    }

    public static string ResolveDocumentsPath()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
            if (key?.GetValue("Personal") is string raw && !string.IsNullOrWhiteSpace(raw))
            {
                string expanded = Environment.ExpandEnvironmentVariables(raw).Trim();
                if (TryNormalizeFixedLocalPath(expanded, out string full))
                    return full;
            }
        }
        catch { }

        string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (TryNormalizeFixedLocalPath(docs, out string normalizedDocs))
            return normalizedDocs;

        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(profile, "Documents");
    }

    public static string ResolvePrimaryPowerShellProfilePath() =>
        Path.Combine(ResolveDocumentsPath(), "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1");

    public static string ResolveClaudeSettingsPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude", "settings.json");

    public static (bool Ok, string Message) InstallPowerShellWrapper(string cliPath)
    {
        string docs = ResolveDocumentsPath();
        var targets = new List<string>
        {
            Path.Combine(docs, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1")
        };
        string ps7Dir = Path.Combine(docs, "PowerShell");
        if (Directory.Exists(ps7Dir))
            targets.Add(Path.Combine(ps7Dir, "Microsoft.PowerShell_profile.ps1"));

        return InstallPowerShellWrapperAt(cliPath, targets);
    }

    public static (bool Ok, string Message) UninstallPowerShellWrapper()
    {
        string docs = ResolveDocumentsPath();
        var targets = new List<string>
        {
            Path.Combine(docs, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1")
        };
        string ps7Profile = Path.Combine(docs, "PowerShell", "Microsoft.PowerShell_profile.ps1");
        if (File.Exists(ps7Profile))
            targets.Add(ps7Profile);

        return UninstallPowerShellWrapperAt(targets);
    }

    public static (bool Ok, string Message) InstallClaudeHook(string cliPath, int? fixedPort = null) =>
        InstallClaudeHookAt(ResolveClaudeSettingsPath(), cliPath, fixedPort);

    public static (bool Ok, string Message) UninstallClaudeHook(bool removeLoopbackProxyEnv = false) =>
        UninstallClaudeHookAt(ResolveClaudeSettingsPath(), removeLoopbackProxyEnv);

    public static (bool Ok, string Message) InstallClaudeIdeEnv(int fixedPort) =>
        InstallClaudeIdeEnvAt(ResolveClaudeSettingsPath(), fixedPort);

    public static (bool Ok, string Message) UninstallClaudeIdeEnv() =>
        UninstallClaudeIdeEnvAt(ResolveClaudeSettingsPath());

    public static bool HasClaudeIdeEnv() =>
        HasClaudeIdeEnvAt(ResolveClaudeSettingsPath());

    public static string EcosystemProxyRulesSnippet(string format)
    {
        string mode = (format ?? "").Trim().ToLowerInvariant();
        return mode switch
        {
            "clash" or "mihomo" => "rules:\n" + string.Join("\n",
                ExitPolicy.EcosystemDomains.Select(d => $"  - DOMAIN-SUFFIX,{d},PROXY")),
            "singbox" or "sing-box" => new JsonObject
            {
                ["domain_suffix"] = new JsonArray(ExitPolicy.EcosystemDomains.Select(d => (JsonNode)JsonValue.Create(d)!).ToArray()),
                ["outbound"] = "proxy"
            }.ToJsonString(JsonFormat),
            "v2rayn" or "v2ray" => string.Join("\n", ExitPolicy.EcosystemDomains.Select(d => $"domain:{d}")),
            _ => throw new ArgumentException(L10n.T("仅支持 clash、singbox 或 v2rayn 规则格式。", "Only clash, singbox, or v2rayn rule formats are supported.", "Поддерживаются только форматы правил clash, singbox или v2rayn."), nameof(format))
        };
    }

    public static EnvPollutionReport AuditClaudeEnvPollution(
        string? cwd = null,
        Func<string, string?>? envReader = null,
        string? settingsPath = null)
    {
        var findings = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        void AddFinding(string msg)
        {
            if (seen.Add(msg)) findings.Add(msg);
        }

        Func<string, string?> readEnv = envReader ?? Environment.GetEnvironmentVariable;
        var processVars = new Dictionary<string, string>(StringComparer.Ordinal);
        string[] keysToInspect =
        [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "NO_PROXY",
            "no_proxy",
            .. CloudBackendEnvKeys
        ];
        foreach (var k in keysToInspect)
        {
            string? val = readEnv(k);
            if (!string.IsNullOrEmpty(val))
                processVars[k] = val;
        }
        InspectEnvMap(processVars, L10n.T("环境变量", "Environment variables", "Переменные среды"), AddFinding);

        string userSettings = string.IsNullOrWhiteSpace(settingsPath) ? ResolveClaudeSettingsPath() : settingsPath;
        InspectSettingsFileEnv(userSettings, L10n.T("用户 settings.json", "User settings.json", "Пользовательский settings.json"), AddFinding);

        if (!string.IsNullOrWhiteSpace(cwd) && TryNormalizeFixedLocalPath(cwd, out string normalizedCwd))
        {
            string projectSettings = Path.Combine(normalizedCwd, ".claude", "settings.json");
            if (!projectSettings.Equals(userSettings, StringComparison.OrdinalIgnoreCase))
                InspectSettingsFileEnv(projectSettings, L10n.T("项目 .claude/settings.json", "Project .claude/settings.json", "Проектный .claude/settings.json"), AddFinding);

            string projectLocal = Path.Combine(normalizedCwd, ".claude", "settings.local.json");
            if (!projectLocal.Equals(userSettings, StringComparison.OrdinalIgnoreCase))
                InspectSettingsFileEnv(projectLocal, L10n.T("项目 .claude/settings.local.json", "Project .claude/settings.local.json", "Проектный .claude/settings.local.json"), AddFinding);
        }

        string summary = findings.Count == 0
            ? L10n.T("未检测到环境变量污染、第三方中转或受保护域名 NO_PROXY 绕过。", "No env pollution, third-party relay, or NO_PROXY bypass detected.", "Загрязнение среды, сторонние прокси-релеи и обходы NO_PROXY не обнаружены.")
            : L10n.T($"检测到 {findings.Count} 项 Claude Code 环境变量污染或代理绕过风险，建议清理后重启终端。", $"Detected {findings.Count} Claude Code env pollution or proxy bypass risk(s); clean up and restart terminal.", $"Обнаружено рисков среды Claude Code: {findings.Count}; очистите настройки и перезапустите терминал.");
        return new EnvPollutionReport(findings.Count > 0, [.. findings], summary);
    }

    public readonly record struct WslStatus(bool Installed, bool ProxyWarning, string Detail, bool Unknown = false);

    // Only the final version column is stable across localized WSL list views.
    // A registered WSL1 distribution or a system-wide default version is not evidence of WSL2.
    internal static bool? HasVersionTwo(string? output)
    {
        if (output is null) return null;
        string clean = output.Replace("\0", "").TrimStart('\uFEFF');
        if (!HasWslDistributions(clean)) return false;
        bool v1 = false, unparsed = false;
        int i = 0;
        foreach (var row in clean.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string[] fields = row.TrimStart('*').Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length >= 3 && fields[^1] == "2") return true;
            if (fields.Length >= 3 && fields[^1] == "1") v1 = true;
            else if (i != 0) unparsed = true;
            i++;
        }
        return v1 && !unparsed ? false : null;
    }

    public static WslStatus InspectWsl2(bool hostUsesTun)
    {
        string wslExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "wsl.exe");
        bool? installed = File.Exists(wslExe) ? HasVersionTwo(RunCommandBounded(wslExe, "--list --verbose", 1800)) : false;
        if (installed == null)
            return new(false, false, L10n.T("无法读取 WSL 发行版版本。请用 wsl -l -v 确认后重测。",
                "Could not read distribution versions. Check wsl -l -v and retry.",
                "Не удалось определить версии дистрибутивов. Проверьте wsl -l -v и повторите."), Unknown: true);
        if (!installed.Value) return EvaluateWsl2Status(false, false, false, false);

        string wslConfigPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".wslconfig");
        string? wslConfigText = null;
        if (ClaudeCode.IsSafeLocalFile(wslConfigPath))
        {
            try
            {
                var info = new FileInfo(wslConfigPath);
                if (info.Length is > 0 and <= 262144)
                    wslConfigText = File.ReadAllText(wslConfigPath, Encoding.UTF8);
            }
            catch { }
        }

        var (mirrored, autoProxy) = ParseWslConfig(wslConfigText);
        return EvaluateWsl2Status(hasWsl: true, hostUsesTun, mirrored, autoProxy);
    }

    public static string Wsl2ProxySnippet(int port)
    {
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), L10n.T("端口必须位于 1-65535 之间。", "Port must be between 1 and 65535.", "Порт должен быть в диапазоне 1–65535."));
        return string.Join(Environment.NewLine,
            L10n.T(
                "# 1. 在 Windows 的 %USERPROFILE%\\.wslconfig 中启用镜像网络与自动代理：",
                "# 1. Enable mirrored networking and autoProxy in Windows %USERPROFILE%\\.wslconfig:",
                "# 1. Включите зеркальную сеть и autoProxy в %USERPROFILE%\\.wslconfig (Windows):"),
            "[wsl2]",
            "networkingMode=mirrored",
            "autoProxy=true",
            "",
            L10n.T(
                "# 2. 重启 WSL（wsl --shutdown）后，在 WSL 终端中显式指向专用通道：",
                "# 2. After restarting WSL (wsl --shutdown), point WSL shell to the dedicated tunnel:",
                "# 2. После перезапуска WSL (wsl --shutdown) укажите выделенный туннель в терминале WSL:"),
            $"export HTTP_PROXY=\"http://127.0.0.1:{port}\"",
            $"export HTTPS_PROXY=\"http://127.0.0.1:{port}\"",
            "export NO_PROXY=\"localhost,127.0.0.1,::1\"");
    }

    internal static (bool Ok, string Message) InstallPowerShellWrapperAt(string cliPath, IReadOnlyList<string> profilePaths)
    {
        if (!TryValidateCliPath(cliPath, out string normalizedCli))
            return (false, L10n.T("ppc.exe 路径无效、不存在或包含不受信任的链接，已中止写入 PowerShell 配置。", "ppc.exe path is invalid, missing, or untrusted; PowerShell profile update aborted.", "Путь к ppc.exe неверен или не является доверенным; изменение профиля PowerShell отменено."));
        if (profilePaths.Count == 0)
            return (false, L10n.T("未找到可写入的 PowerShell 配置文件路径。", "No writable PowerShell profile path found.", "Не найден доступный для записи профиль PowerShell."));

        int updated = 0;
        foreach (var rawPath in profilePaths)
        {
            if (!IsSafeWriteTarget(rawPath, out string fullPath))
                return (false, L10n.T("目标 PowerShell 配置文件或父目录包含不受信任的链接，已拒绝修改。", "Target PowerShell profile or parent contains an untrusted link; modification refused.", "Профиль PowerShell или родительский каталог содержит недоверенную ссылку; запись отклонена."));

            try
            {
                string existing = "";
                if (File.Exists(fullPath))
                {
                    var info = new FileInfo(fullPath);
                    if (info.Length > MaxConfigBytes)
                        return (false, L10n.T("现有 PowerShell 配置文件过大，已中止修改。", "Existing PowerShell profile is too large; modification aborted.", "Файл профиля PowerShell слишком велик; изменение отменено."));
                    existing = File.ReadAllText(fullPath, Encoding.UTF8);
                    if (!CreateBackup(fullPath))
                        return (false, L10n.T("无法安全创建 .ppc-bak 备份文件，已中止修改。", "Unable to create .ppc-bak backup safely; modification aborted.", "Не удалось создать резервную копию .ppc-bak; изменение отменено."));
                }

                if (!TryUpsertPowerShellBlock(existing, normalizedCli, out string next))
                    return (false, L10n.T("检测到残缺的 ProxyProtect-Claude 标记块，请手动检查 PowerShell 配置文件后重试。", "Malformed ProxyProtect-Claude marker block found in PowerShell profile; inspect manually.", "Обнаружен повреждённый блок ProxyProtect-Claude в профиле PowerShell; проверьте файл вручную."));

                WriteFileAtomic(fullPath, next, utf8Bom: true);
                updated++;
            }
            catch
            {
                return (false, L10n.T("写入 PowerShell 配置文件失败，请检查文件权限。", "Failed to write PowerShell profile; check file permissions.", "Ошибка записи профиля PowerShell; проверьте права доступа."));
            }
        }

        return (true, L10n.T($"已为 {updated} 个 PowerShell 配置文件安装 claude 保护包装函数。", $"Installed protected claude wrapper in {updated} PowerShell profile(s).", $"Защитная обёртка claude установлена в профилей PowerShell: {updated}."));
    }

    internal static (bool Ok, string Message) UninstallPowerShellWrapperAt(IReadOnlyList<string> profilePaths)
    {
        int removed = 0;
        foreach (var rawPath in profilePaths)
        {
            if (!TryNormalizeFixedLocalPath(rawPath, out string fullPath))
                return (false, L10n.T("目标 PowerShell 配置文件路径不受信任。", "Target PowerShell profile path is untrusted.", "Путь профиля PowerShell не является доверенным."));
            if (!File.Exists(fullPath)) continue;
            if (!IsSafeWriteTarget(fullPath, out _))
                return (false, L10n.T("目标 PowerShell 配置文件或父目录包含不受信任的链接，已拒绝修改。", "Target PowerShell profile or parent contains an untrusted link; modification refused.", "Профиль PowerShell или родительский каталог содержит недоверенную ссылку; запись отклонена."));

            try
            {
                string existing = File.ReadAllText(fullPath, Encoding.UTF8);
                if (!TryRemovePowerShellBlock(existing, out string next, out bool changed))
                    return (false, L10n.T("检测到残缺的 ProxyProtect-Claude 标记块，请手动检查 PowerShell 配置文件。", "Malformed ProxyProtect-Claude marker block found in PowerShell profile.", "Обнаружен повреждённый блок ProxyProtect-Claude в профиле PowerShell."));
                if (!changed) continue;
                if (!CreateBackup(fullPath))
                    return (false, L10n.T("无法安全创建 .ppc-bak 备份文件，已中止修改。", "Unable to create .ppc-bak backup safely; modification aborted.", "Не удалось создать резервную копию .ppc-bak; изменение отменено."));
                WriteFileAtomic(fullPath, next, utf8Bom: true);
                removed++;
            }
            catch
            {
                return (false, L10n.T("移除 PowerShell 包装函数失败，请检查文件权限。", "Failed to remove PowerShell wrapper; check file permissions.", "Ошибка удаления обёртки PowerShell; проверьте права доступа."));
            }
        }

        return removed > 0
            ? (true, L10n.T($"已从 {removed} 个 PowerShell 配置文件移除 claude 包装函数。", $"Removed claude wrapper from {removed} PowerShell profile(s).", $"Обёртка claude удалена из профилей PowerShell: {removed}."))
            : (true, L10n.T("未在 PowerShell 配置文件中发现 ProxyProtect-Claude 包装块。", "No ProxyProtect-Claude wrapper block found in PowerShell profiles.", "Блок ProxyProtect-Claude в профилях PowerShell не найден."));
    }

    internal static (bool Ok, string Message) InstallClaudeHookAt(string settingsPath, string cliPath, int? fixedPort = null)
    {
        if (!TryValidateCliPath(cliPath, out string normalizedCli))
            return (false, L10n.T("ppc.exe 路径无效、不存在或包含不受信任的链接，已中止修改 Claude Code 配置。", "ppc.exe path is invalid, missing, or untrusted; Claude Code config unchanged.", "Путь к ppc.exe неверен или не доверен; настройки Claude Code не изменены."));
        if (fixedPort.HasValue && fixedPort.Value is < 30000 or > 46000)
            return (false, L10n.T("固定代理端口必须位于 30000-46000 之间。", "Fixed proxy port must be between 30000 and 46000.", "Фиксированный порт прокси должен быть в диапазоне 30000–46000."));
        if (!IsSafeWriteTarget(settingsPath, out string fullPath))
            return (false, L10n.T("目标 settings.json 或其父目录包含不受信任的链接，已拒绝修改。", "Target settings.json or parent contains an untrusted link; modification refused.", "Целевой settings.json или каталог содержит недоверенную ссылку; запись отклонена."));

        JsonObject root;
        bool existed = File.Exists(fullPath);
        if (existed)
        {
            try
            {
                var info = new FileInfo(fullPath);
                if (info.Length > MaxConfigBytes)
                    return (false, L10n.T("现有 settings.json 过大，已中止修改。", "Existing settings.json is too large; modification aborted.", "Существующий settings.json слишком велик; изменение отменено."));
                string raw = File.ReadAllText(fullPath, Encoding.UTF8);
                if (string.IsNullOrWhiteSpace(raw))
                {
                    root = new JsonObject();
                }
                else
                {
                    var parsed = JsonNode.Parse(raw, null, StrictJson);
                    if (parsed is not JsonObject obj)
                        return (false, L10n.T("现有 ~/.claude/settings.json 根节点不是有效的 JSON 对象，已中止修改以避免破坏配置。", "Existing ~/.claude/settings.json root is not a JSON object; aborted to protect user config.", "Корень ~/.claude/settings.json не является JSON-объектом; запись отменена."));
                    root = obj;
                }
            }
            catch (JsonException)
            {
                return (false, L10n.T("现有 ~/.claude/settings.json 格式无效，已中止修改以避免覆盖用户配置。", "Existing ~/.claude/settings.json has invalid JSON; aborted to protect user config.", "Некорректный JSON в ~/.claude/settings.json; изменение отменено."));
            }
            catch
            {
                return (false, L10n.T("无法读取现有 ~/.claude/settings.json，已中止修改。", "Unable to read existing ~/.claude/settings.json; aborted.", "Не удалось прочитать ~/.claude/settings.json; изменение отменено."));
            }
        }
        else
        {
            root = new JsonObject();
        }

        if (root["hooks"] is not null && root["hooks"] is not JsonObject)
            return (false, L10n.T("现有 settings.json 中的 hooks 字段结构异常，已中止修改以避免覆盖用户配置。", "Unexpected hooks structure in settings.json; aborted to protect user config.", "Некорректное поле hooks в settings.json; изменение отменено."));
        var hooksObj = root["hooks"] as JsonObject;
        if (hooksObj is null)
        {
            hooksObj = new JsonObject();
            root["hooks"] = hooksObj;
        }

        if (hooksObj["SessionStart"] is not null && hooksObj["SessionStart"] is not JsonArray)
            return (false, L10n.T("现有 settings.json 中的 SessionStart Hook 结构异常，已中止修改。", "Unexpected SessionStart hook structure in settings.json; aborted.", "Некорректная структура SessionStart в settings.json; изменение отменено."));
        var sessionArr = hooksObj["SessionStart"] as JsonArray;
        if (sessionArr is null)
        {
            sessionArr = new JsonArray();
            hooksObj["SessionStart"] = sessionArr;
        }

        if (hooksObj["UserPromptSubmit"] is not null && hooksObj["UserPromptSubmit"] is not JsonArray)
            return (false, L10n.T("现有 settings.json 中的 UserPromptSubmit Hook 结构异常，已中止修改。", "Unexpected UserPromptSubmit hook structure in settings.json; aborted.", "Некорректная структура UserPromptSubmit в settings.json; изменение отменено."));
        var submitArr = hooksObj["UserPromptSubmit"] as JsonArray;
        if (submitArr is null)
        {
            submitArr = new JsonArray();
            hooksObj["UserPromptSubmit"] = submitArr;
        }

        RemoveOurHookEntries(sessionArr);
        RemoveOurHookEntries(submitArr);

        string command = $"\"{normalizedCli}\" --hook-gate";
        sessionArr.Add(new JsonObject
        {
            ["matcher"] = SessionStartMatcher,
            ["hooks"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "command",
                    ["command"] = command
                }
            }
        });
        submitArr.Add(new JsonObject
        {
            ["hooks"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "command",
                    ["command"] = command
                }
            }
        });

        if (fixedPort is int port)
        {
            if (root["env"] is not null && root["env"] is not JsonObject)
                return (false, L10n.T("现有 settings.json 中的 env 字段结构异常，已中止修改。", "Unexpected env structure in settings.json; aborted.", "Некорректное поле env в settings.json; изменение отменено."));
            var envObj = root["env"] as JsonObject;
            if (envObj is null)
            {
                envObj = new JsonObject();
                root["env"] = envObj;
            }
            string proxyUrl = $"http://127.0.0.1:{port}";
            envObj["HTTP_PROXY"] = proxyUrl;
            envObj["HTTPS_PROXY"] = proxyUrl;
            envObj["NO_PROXY"] = "localhost,127.0.0.1,::1";
        }

        try
        {
            if (existed && !CreateBackup(fullPath))
                return (false, L10n.T("无法安全创建 settings.json.ppc-bak 备份文件，已中止修改。", "Unable to create settings.json.ppc-bak backup; aborted.", "Не удалось создать резервную копию settings.json.ppc-bak; отменено."));
            string json = root.ToJsonString(JsonFormat) + "\n";
            WriteFileAtomic(fullPath, json, utf8Bom: false);
            return (true, fixedPort.HasValue
                ? L10n.T(
                    $"已安装 Claude Code SessionStart 与 UserPromptSubmit 门禁 Hook，并写入固定通道环境变量（127.0.0.1:{fixedPort.Value}）。",
                    $"Installed Claude Code SessionStart & UserPromptSubmit gate hooks with fixed tunnel env (127.0.0.1:{fixedPort.Value}).",
                    $"Установлены хуки SessionStart и UserPromptSubmit для Claude Code с фиксированным портом (127.0.0.1:{fixedPort.Value}).")
                : L10n.T(
                    "已安装 Claude Code SessionStart 与 UserPromptSubmit 门禁 Hook。",
                    "Installed Claude Code SessionStart & UserPromptSubmit gate hooks.",
                    "Установлены хуки безопасности SessionStart и UserPromptSubmit для Claude Code."));
        }
        catch
        {
            return (false, L10n.T("写入 ~/.claude/settings.json 失败，请检查文件权限。", "Failed to write ~/.claude/settings.json; check file permissions.", "Ошибка записи ~/.claude/settings.json; проверьте права доступа."));
        }
    }

    internal static (bool Ok, string Message) UninstallClaudeHookAt(string settingsPath, bool removeLoopbackProxyEnv = false)
    {
        if (!TryNormalizeFixedLocalPath(settingsPath, out string fullPath))
            return (false, L10n.T("目标 settings.json 路径不受信任。", "Target settings.json path is untrusted.", "Путь settings.json не является доверенным."));
        if (!File.Exists(fullPath))
            return (true, L10n.T("未发现 ~/.claude/settings.json，无需卸载。", "~/.claude/settings.json not found; nothing to remove.", "Файл ~/.claude/settings.json не найден; удаление не требуется."));
        if (!IsSafeWriteTarget(fullPath, out _))
            return (false, L10n.T("目标 settings.json 或其父目录包含不受信任的链接，已拒绝修改。", "Target settings.json or parent contains an untrusted link; refused.", "Целевой settings.json или каталог содержит недоверенную ссылку; отклонено."));

        JsonObject root;
        try
        {
            string raw = File.ReadAllText(fullPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw))
                return (true, L10n.T("settings.json 为空，未发现 ProxyProtect-Claude Hook。", "settings.json is empty; no ProxyProtect-Claude hook found.", "settings.json пуст; хуки ProxyProtect-Claude не найдены."));
            var parsed = JsonNode.Parse(raw, null, StrictJson);
            if (parsed is not JsonObject obj)
                return (false, L10n.T("现有 ~/.claude/settings.json 格式无效，已中止修改以避免覆盖用户配置。", "Invalid JSON in ~/.claude/settings.json; aborted to protect user config.", "Некорректный JSON в ~/.claude/settings.json; отменено."));
            root = obj;
        }
        catch (JsonException)
        {
            return (false, L10n.T("现有 ~/.claude/settings.json 格式无效，已中止修改以避免覆盖用户配置。", "Invalid JSON in ~/.claude/settings.json; aborted to protect user config.", "Некорректный JSON в ~/.claude/settings.json; отменено."));
        }
        catch
        {
            return (false, L10n.T("无法读取现有 ~/.claude/settings.json。", "Unable to read existing ~/.claude/settings.json.", "Не удалось прочитать ~/.claude/settings.json."));
        }

        bool changed = false;
        if (root["hooks"] is JsonObject hooksObj)
        {
            if (hooksObj["SessionStart"] is JsonArray sessionArr)
            {
                if (RemoveOurHookEntries(sessionArr)) changed = true;
                if (sessionArr.Count == 0)
                    hooksObj.Remove("SessionStart");
            }
            if (hooksObj["UserPromptSubmit"] is JsonArray submitArr)
            {
                if (RemoveOurHookEntries(submitArr)) changed = true;
                if (submitArr.Count == 0)
                    hooksObj.Remove("UserPromptSubmit");
            }
            if (hooksObj.Count == 0)
                root.Remove("hooks");
        }

        if (removeLoopbackProxyEnv && root["env"] is JsonObject envObj)
        {
            if (IsLoopbackTunnelProxyUrl(envObj["HTTP_PROXY"]?.ToString()))
            {
                envObj.Remove("HTTP_PROXY");
                changed = true;
            }
            if (IsLoopbackTunnelProxyUrl(envObj["HTTPS_PROXY"]?.ToString()))
            {
                envObj.Remove("HTTPS_PROXY");
                changed = true;
            }
            if (string.Equals(envObj["NO_PROXY"]?.ToString(), "localhost,127.0.0.1,::1", StringComparison.OrdinalIgnoreCase))
            {
                envObj.Remove("NO_PROXY");
                changed = true;
            }
            if (envObj.Count == 0)
                root.Remove("env");
        }

        if (!changed)
            return (true, L10n.T("未在 ~/.claude/settings.json 中发现 ProxyProtect-Claude Hook。", "No ProxyProtect-Claude hook found in ~/.claude/settings.json.", "Хуки ProxyProtect-Claude не найдены в ~/.claude/settings.json."));

        try
        {
            if (!CreateBackup(fullPath))
                return (false, L10n.T("无法安全创建 settings.json.ppc-bak 备份文件，已中止修改。", "Unable to create settings.json.ppc-bak backup; aborted.", "Не удалось создать резервную копию settings.json.ppc-bak; отменено."));
            string json = root.ToJsonString(JsonFormat) + "\n";
            WriteFileAtomic(fullPath, json, utf8Bom: false);
            return (true, L10n.T("已从 ~/.claude/settings.json 移除 ProxyProtect-Claude 门禁 Hook，原有其他配置已完整保留。", "Removed ProxyProtect-Claude gate hooks from ~/.claude/settings.json; other settings preserved.", "Хуки ProxyProtect-Claude удалены из ~/.claude/settings.json; остальные настройки сохранены."));
        }
        catch
        {
            return (false, L10n.T("更新 ~/.claude/settings.json 失败，请检查文件权限。", "Failed to update ~/.claude/settings.json; check file permissions.", "Ошибка обновления ~/.claude/settings.json; проверьте права доступа."));
        }
    }

    internal static (bool Ok, string Message) InstallClaudeIdeEnvAt(string settingsPath, int fixedPort)
    {
        if (fixedPort is < 30000 or > 46000)
            return (false, L10n.T("固定代理端口必须位于 30000-46000 之间。", "Fixed proxy port must be between 30000 and 46000.", "Фиксированный порт прокси должен быть в диапазоне 30000–46000."));
        if (!IsSafeWriteTarget(settingsPath, out string fullPath))
            return (false, L10n.T("目标 settings.json 或其父目录包含不受信任的链接，已拒绝修改。", "Target settings.json or parent contains an untrusted link; refused.", "Целевой settings.json или каталог содержит недоверенную ссылку; отклонено."));

        if (!TryReadStrictSettingsObject(fullPath, out var root, out bool existed, out string readErr))
            return (false, readErr);

        if (root["env"] is not null && root["env"] is not JsonObject)
            return (false, L10n.T("现有 settings.json 中的 env 字段结构异常，已中止修改以避免覆盖用户配置。", "Unexpected env structure in settings.json; aborted to protect user config.", "Некорректное поле env в settings.json; изменение отменено."));
        var envObj = root["env"] as JsonObject;
        if (envObj is null)
        {
            envObj = new JsonObject();
            root["env"] = envObj;
        }

        string proxyUrl = $"http://127.0.0.1:{fixedPort}";
        envObj["HTTP_PROXY"] = proxyUrl;
        envObj["HTTPS_PROXY"] = proxyUrl;
        envObj["http_proxy"] = proxyUrl;
        envObj["https_proxy"] = proxyUrl;
        envObj["NO_PROXY"] = "";
        envObj["no_proxy"] = "";
        foreach (var (key, val) in AntiLeakEnvDefaults)
            envObj[key] = val;

        try
        {
            if (existed && !CreateBackup(fullPath))
                return (false, L10n.T("无法安全创建 settings.json.ppc-bak 备份文件，已中止修改。", "Unable to create settings.json.ppc-bak backup; aborted.", "Не удалось создать резервную копию settings.json.ppc-bak; отменено."));
            string json = root.ToJsonString(JsonFormat) + "\n";
            WriteFileAtomic(fullPath, json, utf8Bom: false);
            return (true, L10n.T($"已向 ~/.claude/settings.json 同步 IDE 代理（127.0.0.1:{fixedPort}）及相关隐私设置。", $"Synced IDE proxy (127.0.0.1:{fixedPort}) and privacy settings to ~/.claude/settings.json.", $"Переменные прокси IDE (127.0.0.1:{fixedPort}) и защиты от утечек записаны в ~/.claude/settings.json."));
        }
        catch
        {
            return (false, L10n.T("写入 ~/.claude/settings.json 失败，请检查文件权限。", "Failed to write ~/.claude/settings.json; check file permissions.", "Ошибка записи ~/.claude/settings.json; проверьте права доступа."));
        }
    }

    internal static (bool Ok, string Message) UninstallClaudeIdeEnvAt(string settingsPath)
    {
        if (!TryNormalizeFixedLocalPath(settingsPath, out string fullPath))
            return (false, L10n.T("目标 settings.json 路径不受信任。", "Target settings.json path is untrusted.", "Путь settings.json не является доверенным."));
        if (!File.Exists(fullPath))
            return (true, L10n.T("未发现 ~/.claude/settings.json，无需清理 IDE 环境变量。", "~/.claude/settings.json not found; nothing to clean.", "Файл ~/.claude/settings.json не найден; очистка не требуется."));
        if (!IsSafeWriteTarget(fullPath, out _))
            return (false, L10n.T("目标 settings.json 或其父目录包含不受信任的链接，已拒绝修改。", "Target settings.json or parent contains an untrusted link; refused.", "Целевой settings.json или каталог содержит недоверенную ссылку; отклонено."));

        if (!TryReadStrictSettingsObject(fullPath, out var root, out _, out string readErr))
            return (false, readErr);

        if (root["env"] is not JsonObject envObj)
            return (true, L10n.T("未在 ~/.claude/settings.json 中发现 ProxyProtect-Claude 同步的 IDE 环境变量。", "No ProxyProtect-Claude IDE env vars found in ~/.claude/settings.json.", "Переменные среды IDE от ProxyProtect-Claude не найдены в ~/.claude/settings.json."));

        bool changed = false;
        foreach (var proxyKey in new[] { "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy" })
        {
            if (IsLoopbackTunnelProxyUrl(envObj[proxyKey]?.ToString()))
            {
                envObj.Remove(proxyKey);
                changed = true;
            }
        }
        foreach (var noProxyKey in new[] { "NO_PROXY", "no_proxy" })
        {
            string? np = envObj[noProxyKey]?.ToString();
            if (np is "" || string.Equals(np, "localhost,127.0.0.1,::1", StringComparison.OrdinalIgnoreCase))
            {
                envObj.Remove(noProxyKey);
                changed = true;
            }
        }
        foreach (var (key, _) in AntiLeakEnvDefaults)
        {
            if (envObj.Remove(key))
                changed = true;
        }
        if (envObj.Count == 0)
            root.Remove("env");

        if (!changed)
            return (true, L10n.T("未在 ~/.claude/settings.json 中发现 ProxyProtect-Claude 同步的 IDE 环境变量。", "No ProxyProtect-Claude IDE env vars found in ~/.claude/settings.json.", "Переменные среды IDE от ProxyProtect-Claude не найдены в ~/.claude/settings.json."));

        try
        {
            if (!CreateBackup(fullPath))
                return (false, L10n.T("无法安全创建 settings.json.ppc-bak 备份文件，已中止修改。", "Unable to create settings.json.ppc-bak backup; aborted.", "Не удалось создать резервную копию settings.json.ppc-bak; отменено."));
            string json = root.ToJsonString(JsonFormat) + "\n";
            WriteFileAtomic(fullPath, json, utf8Bom: false);
            return (true, L10n.T("已从 ~/.claude/settings.json 移除 ProxyProtect-Claude IDE 代理与隐私设置，其他用户配置已保留。", "Removed ProxyProtect-Claude IDE env vars from ~/.claude/settings.json; other settings preserved.", "Переменные среды IDE от ProxyProtect-Claude удалены из ~/.claude/settings.json; остальные настройки сохранены."));
        }
        catch
        {
            return (false, L10n.T("更新 ~/.claude/settings.json 失败，请检查文件权限。", "Failed to update ~/.claude/settings.json; check file permissions.", "Ошибка обновления ~/.claude/settings.json; проверьте права доступа."));
        }
    }

    internal static bool HasClaudeIdeEnvAt(string settingsPath)
    {
        try
        {
            if (!ClaudeCode.IsSafeLocalFile(settingsPath)) return false;
            string raw = File.ReadAllText(settingsPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw)) return false;
            if (JsonNode.Parse(raw, null, StrictJson) is not JsonObject root) return false;
            if (root["env"] is not JsonObject envObj) return false;

            if (!IsLoopbackTunnelProxyUrl(envObj["HTTP_PROXY"]?.ToString()) ||
                !IsLoopbackTunnelProxyUrl(envObj["HTTPS_PROXY"]?.ToString()) ||
                !IsLoopbackTunnelProxyUrl(envObj["http_proxy"]?.ToString()) ||
                !IsLoopbackTunnelProxyUrl(envObj["https_proxy"]?.ToString()))
                return false;

            foreach (var (key, expected) in AntiLeakEnvDefaults)
            {
                if (!string.Equals(envObj[key]?.ToString(), expected, StringComparison.Ordinal))
                    return false;
            }
            return true;
        }
        catch { return false; }
    }

    internal static bool HasPowerShellWrapper(string profilePath)
    {
        try
        {
            if (!ClaudeCode.IsSafeLocalFile(profilePath)) return false;
            string text = File.ReadAllText(profilePath, Encoding.UTF8);
            return FindMarkerSpan(text, out _, out _) == MarkerState.Valid;
        }
        catch { return false; }
    }

    internal static bool HasClaudeHook(string settingsPath)
    {
        try
        {
            if (!ClaudeCode.IsSafeLocalFile(settingsPath)) return false;
            string raw = File.ReadAllText(settingsPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw)) return false;
            if (JsonNode.Parse(raw, null, StrictJson) is not JsonObject root) return false;
            if (root["hooks"] is not JsonObject hooksObj) return false;
            return HasOurHookInArray(hooksObj["SessionStart"] as JsonArray) &&
                   HasOurHookInArray(hooksObj["UserPromptSubmit"] as JsonArray);
        }
        catch { return false; }
    }

    private static bool HasOurHookInArray(JsonArray? arr)
    {
        if (arr is null) return false;
        foreach (var entry in arr)
        {
            if (entry is JsonObject group && group["hooks"] is JsonArray inner)
            {
                foreach (var hook in inner)
                    if (IsOurHookCommand(hook)) return true;
            }
        }
        return false;
    }

    private static bool TryReadStrictSettingsObject(string fullPath, out JsonObject root, out bool existed, out string error)
    {
        root = new JsonObject();
        existed = File.Exists(fullPath);
        error = "";
        if (!existed) return true;

        try
        {
            var info = new FileInfo(fullPath);
            if (info.Length > MaxConfigBytes)
            {
                error = L10n.T("现有 settings.json 过大，已中止修改。", "Existing settings.json is too large; aborted.", "Существующий settings.json слишком велик; отменено.");
                return false;
            }
            string raw = File.ReadAllText(fullPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw)) return true;
            var parsed = JsonNode.Parse(raw, null, StrictJson);
            if (parsed is not JsonObject obj)
            {
                error = L10n.T("现有 ~/.claude/settings.json 根节点不是有效的 JSON 对象，已中止修改以避免破坏配置。", "Existing ~/.claude/settings.json root is not a JSON object; aborted.", "Корень ~/.claude/settings.json не является JSON-объектом; отменено.");
                return false;
            }
            root = obj;
            return true;
        }
        catch (JsonException)
        {
            error = L10n.T("现有 ~/.claude/settings.json 格式无效，已中止修改以避免覆盖用户配置。", "Invalid JSON in ~/.claude/settings.json; aborted to protect user config.", "Некорректный JSON в ~/.claude/settings.json; отменено.");
            return false;
        }
        catch
        {
            error = L10n.T("无法读取现有 ~/.claude/settings.json，已中止修改。", "Unable to read existing ~/.claude/settings.json; aborted.", "Не удалось прочитать ~/.claude/settings.json; отменено.");
            return false;
        }
    }

    private static void InspectSettingsFileEnv(string path, string sourceLabel, Action<string> addFinding)
    {
        try
        {
            if (!ClaudeCode.IsSafeLocalFile(path)) return;
            var info = new FileInfo(path);
            if (info.Length is <= 0 or > MaxConfigBytes) return;
            string raw = File.ReadAllText(path, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw)) return;
            if (JsonNode.Parse(raw, null, StrictJson) is not JsonObject root) return;
            if (root["env"] is not JsonObject envObj) return;

            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var kv in envObj)
            {
                string? val = kv.Value?.ToString();
                if (!string.IsNullOrEmpty(val))
                    map[kv.Key] = val;
            }
            InspectEnvMap(map, sourceLabel, addFinding);
        }
        catch { }
    }

    private static void InspectEnvMap(IReadOnlyDictionary<string, string> env, string sourceLabel, Action<string> addFinding)
    {
        foreach (var secretKey in new[] { "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN" })
        {
            if (TryGetEnvCaseInsensitive(env, secretKey, out var val) && !string.IsNullOrWhiteSpace(val))
                addFinding(L10n.T(
                    $"{sourceLabel} 中存在 {secretKey}，可能覆盖 Claude 订阅认证并触发组织/账号异常。",
                    $"{secretKey} found in {sourceLabel}; may override Claude subscription auth and trigger account anomalies.",
                    $"В {sourceLabel} найдена переменная {secretKey}; может перезаписать подписку Claude и вызвать проблемы аккаунта."));
        }

        if (TryGetEnvCaseInsensitive(env, "ANTHROPIC_BASE_URL", out var baseUrl) && !string.IsNullOrWhiteSpace(baseUrl))
        {
            if (!IsOfficialAnthropicBaseUrl(baseUrl))
                addFinding(L10n.T(
                    $"{sourceLabel} 中 ANTHROPIC_BASE_URL 指向非官方地址，请求可能被转发至第三方中转。",
                    $"ANTHROPIC_BASE_URL in {sourceLabel} points to a non-official host; requests may be routed through a third-party relay.",
                    $"ANTHROPIC_BASE_URL в {sourceLabel} указывает на неофициальный адрес; трафик может идти через сторонний сервер."));
        }

        foreach (var cloudKey in CloudBackendEnvKeys)
        {
            if (TryGetEnvCaseInsensitive(env, cloudKey, out var flag) && IsTruthyEnvFlag(flag))
                addFinding(L10n.T(
                    $"{sourceLabel} 启用了 {cloudKey}，Claude Code 将改用云平台后端而非官方通道。",
                    $"{cloudKey} is enabled in {sourceLabel}; Claude Code will use a cloud backend instead of the official endpoint.",
                    $"В {sourceLabel} включена переменная {cloudKey}; Claude Code будет использовать облачный бэкенд."));
        }

        foreach (var noProxyKey in new[] { "NO_PROXY", "no_proxy" })
        {
            if (env.TryGetValue(noProxyKey, out var noProxyVal) && !string.IsNullOrWhiteSpace(noProxyVal))
            {
                var hits = FindBypassedEcosystemDomains(noProxyVal);
                if (hits.Count > 0)
                {
                    string joined = string.Join(", ", hits);
                    addFinding(L10n.T(
                        $"{sourceLabel} 的 {noProxyKey} 包含受保护域名（{joined}），可能导致直连绕过代理。",
                        $"{noProxyKey} in {sourceLabel} includes protected domain(s) ({joined}), which may bypass the proxy.",
                        $"{noProxyKey} в {sourceLabel} содержит защищённые домены ({joined}), возможен обход прокси."));
                }
            }
        }
    }

    private static bool TryGetEnvCaseInsensitive(IReadOnlyDictionary<string, string> map, string key, out string value)
    {
        if (map.TryGetValue(key, out value!)) return true;
        foreach (var kv in map)
        {
            if (kv.Key.Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                value = kv.Value;
                return true;
            }
        }
        value = "";
        return false;
    }

    private static bool IsOfficialAnthropicBaseUrl(string raw)
    {
        string trimmed = raw.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)) return false;
        return uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
               string.IsNullOrEmpty(uri.UserInfo) &&
               uri.IsDefaultPort &&
               uri.Host.Equals("api.anthropic.com", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsTruthyEnvFlag(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        string v = value.Trim();
        return v.Equals("1", StringComparison.Ordinal) ||
               v.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               v.Equals("yes", StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> FindBypassedEcosystemDomains(string noProxyValue)
    {
        var hits = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawToken in noProxyValue.Split([',', ';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string tok = rawToken.Trim();
            if (tok == "*")
            {
                if (seen.Add("*")) hits.Add("*");
                continue;
            }
            int colon = tok.IndexOf(':');
            if (colon > 0) tok = tok[..colon];
            tok = tok.TrimStart('.').TrimStart('*').TrimStart('.').ToLowerInvariant();
            if (tok.Length == 0) continue;

            foreach (var domain in ExitPolicy.EcosystemDomains)
            {
                if (domain.Equals(tok, StringComparison.OrdinalIgnoreCase) ||
                    domain.EndsWith("." + tok, StringComparison.OrdinalIgnoreCase) ||
                    tok.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
                {
                    if (seen.Add(domain)) hits.Add(domain);
                }
            }
        }
        return hits;
    }

    internal static (bool Mirrored, bool AutoProxy) ParseWslConfig(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return (false, false);
        bool inWsl2 = false;
        bool mirrored = false;
        bool autoProxy = false;

        foreach (var rawLine in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            if (line[0] == '[' && line[^1] == ']')
            {
                inWsl2 = line[1..^1].Trim().Equals("wsl2", StringComparison.OrdinalIgnoreCase);
                continue;
            }
            if (!inWsl2) continue;

            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            string key = line[..eq].Trim();
            string val = StripInlineComment(line[(eq + 1)..]).Trim();
            if (key.Equals("networkingMode", StringComparison.OrdinalIgnoreCase))
                mirrored = val.Equals("mirrored", StringComparison.OrdinalIgnoreCase);
            else if (key.Equals("autoProxy", StringComparison.OrdinalIgnoreCase))
                autoProxy = val.Equals("true", StringComparison.OrdinalIgnoreCase);
        }

        return (mirrored, autoProxy);
    }

    internal static WslStatus EvaluateWsl2Status(bool hasWsl, bool hostUsesTun, bool mirrored, bool autoProxy)
    {
        if (!hasWsl)
            return new(false, false, L10n.T("未检测到已安装的 WSL2 发行版。", "No WSL2 distributions found.", "Дистрибутивы WSL2 не найдены."));
        string source = hostUsesTun
            ? L10n.T("主机配置了 TUN。", "Host TUN configured. ", "На хосте настроен TUN. ")
            : mirrored && autoProxy
                ? L10n.T("已配置镜像网络和自动代理。", "Mirrored networking and autoProxy configured. ", "Настроены зеркальная сеть и autoProxy. ")
                : L10n.T("未确认镜像网络与自动代理同时启用，WSL2 可能单独联网。",
                    "Mirrored networking with autoProxy not confirmed. WSL2 may connect independently. ",
                    "Зеркальная сеть с autoProxy не подтверждена. WSL2 может подключаться отдельно. ");
        return new(true, !hostUsesTun && !(mirrored && autoProxy), source + L10n.T(
            "Windows 应用规则不覆盖 WSL2 内的 Claude Code，实际出口未核实。",
            "Windows app rules do not cover Claude Code inside WSL2. Its route is unverified.",
            "Правила для приложений Windows не охватывают Claude Code в WSL2. Маршрут не проверен."));
    }

    private enum MarkerState { Absent, Valid, Corrupt }

    private static bool TryUpsertPowerShellBlock(string existing, string cliPath, out string updated)
    {
        updated = "";
        string escaped = cliPath.Replace("'", "''");
        string nl = existing.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : Environment.NewLine;
        string block = $"{BeginMarker}{nl}function claude {{ & '{escaped}' claude @args }}{nl}{EndMarker}";

        var state = FindMarkerSpan(existing, out int startIdx, out int endIdx);
        if (state == MarkerState.Corrupt) return false;
        if (state == MarkerState.Valid)
        {
            updated = existing[..startIdx] + block + existing[endIdx..];
            if (!updated.EndsWith('\n')) updated += nl;
            return true;
        }

        if (string.IsNullOrWhiteSpace(existing))
        {
            updated = block + nl;
            return true;
        }

        string trimmedEnd = existing.TrimEnd('\r', '\n');
        updated = trimmedEnd + nl + nl + block + nl;
        return true;
    }

    private static bool TryRemovePowerShellBlock(string existing, out string updated, out bool changed)
    {
        updated = existing;
        changed = false;
        var state = FindMarkerSpan(existing, out int startIdx, out int endIdx);
        if (state == MarkerState.Corrupt) return false;
        if (state == MarkerState.Absent) return true;

        string before = existing[..startIdx].TrimEnd('\r', '\n');
        string after = existing[endIdx..].TrimStart('\r', '\n');
        string nl = existing.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : Environment.NewLine;

        if (before.Length == 0 && after.Length == 0)
            updated = "";
        else if (before.Length == 0)
            updated = after.EndsWith('\n') ? after : after + nl;
        else if (after.Length == 0)
            updated = before + nl;
        else
            updated = before + nl + after;

        changed = true;
        return true;
    }

    private static MarkerState FindMarkerSpan(string text, out int startIdx, out int endIdx)
    {
        startIdx = -1;
        endIdx = -1;
        int pos = 0;
        while (pos < text.Length)
        {
            int lineEnd = text.IndexOf('\n', pos);
            int nextPos = lineEnd < 0 ? text.Length : lineEnd + 1;
            int contentLen = lineEnd < 0 ? text.Length - pos : lineEnd - pos;
            if (contentLen > 0 && text[pos + contentLen - 1] == '\r') contentLen--;
            string line = text.Substring(pos, contentLen).Trim();

            if (line == BeginMarker)
            {
                if (startIdx >= 0) return MarkerState.Corrupt;
                startIdx = pos;
            }
            else if (line == EndMarker)
            {
                if (startIdx < 0 || endIdx >= 0) return MarkerState.Corrupt;
                endIdx = pos + contentLen;
            }

            pos = nextPos;
        }

        if (startIdx < 0 && endIdx < 0) return MarkerState.Absent;
        if (startIdx >= 0 && endIdx > startIdx) return MarkerState.Valid;
        return MarkerState.Corrupt;
    }

    private static bool RemoveOurHookEntries(JsonArray submitArr)
    {
        bool removed = false;
        for (int i = submitArr.Count - 1; i >= 0; --i)
        {
            if (submitArr[i] is not JsonObject group || group["hooks"] is not JsonArray inner)
                continue;
            bool groupChanged = false;
            for (int j = inner.Count - 1; j >= 0; --j)
            {
                if (IsOurHookCommand(inner[j]))
                {
                    inner.RemoveAt(j);
                    groupChanged = true;
                    removed = true;
                }
            }
            if (groupChanged && inner.Count == 0)
                submitArr.RemoveAt(i);
        }
        return removed;
    }

    private static bool IsOurHookCommand(JsonNode? node)
    {
        if (node is not JsonObject obj) return false;
        if (!string.Equals(obj["type"]?.ToString(), "command", StringComparison.OrdinalIgnoreCase))
            return false;
        string? cmd = obj["command"]?.ToString();
        if (string.IsNullOrWhiteSpace(cmd)) return false;
        return cmd.Contains("--hook-gate", StringComparison.OrdinalIgnoreCase) &&
               cmd.Contains("ppc.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsLoopbackTunnelProxyUrl(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        const string prefix = "http://127.0.0.1:";
        if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        return int.TryParse(value[prefix.Length..], out int port) && port is >= 30000 and <= 46000;
    }

    private static bool TryValidateCliPath(string? cliPath, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(cliPath)) return false;
        if (!TryNormalizeFixedLocalPath(cliPath, out string full)) return false;
        if (!full.EndsWith(@"\ppc.exe", StringComparison.OrdinalIgnoreCase)) return false;
        if (!ClaudeCode.IsSafeLocalFile(full)) return false;
        normalized = full;
        return true;
    }

    internal static bool IsSafeWriteTarget(string? rawPath, out string fullPath)
    {
        fullPath = "";
        if (!TryNormalizeFixedLocalPath(rawPath, out fullPath)) return false;
        try
        {
            if (Directory.Exists(fullPath)) return false;
            return NoExistingReparsePoints(fullPath);
        }
        catch
        {
            return false;
        }
    }

    private static bool TryNormalizeFixedLocalPath(string? path, out string full)
    {
        full = "";
        if (string.IsNullOrWhiteSpace(path)) return false;
        string s = path.Trim();
        if (s.Length is < 4 or > 260 || s.Any(char.IsControl) || s.IndexOfAny(InvalidPathChars) >= 0 ||
            s.Contains("://", StringComparison.Ordinal) ||
            !char.IsAsciiLetter(s[0]) || s[1] != ':' || s[2] is not ('\\' or '/') ||
            s.AsSpan(2).Contains(':') || !Path.IsPathFullyQualified(s))
            return false;
        try
        {
            full = Path.GetFullPath(s);
            if (full.Length is < 4 or > 260 || !char.IsAsciiLetter(full[0]) ||
                full[1] != ':' || full[2] != '\\' || full.AsSpan(2).Contains(':'))
                return false;
            return new DriveInfo(full[..3]).DriveType == DriveType.Fixed;
        }
        catch
        {
            return false;
        }
    }

    private static bool NoExistingReparsePoints(string fullPath)
    {
        try
        {
            string? current = fullPath;
            while (!string.IsNullOrEmpty(current))
            {
                try
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                        return false;
                }
                catch (FileNotFoundException) { }
                catch (DirectoryNotFoundException) { }

                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || parent.Equals(current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = parent;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool CreateBackup(string fullPath)
    {
        string backupPath = fullPath + ".ppc-bak";
        if (!IsSafeWriteTarget(backupPath, out _)) return false;
        try
        {
            File.Copy(fullPath, backupPath, overwrite: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void WriteFileAtomic(string fullPath, string content, bool utf8Bom)
    {
        string? dir = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(dir))
            throw new IOException("Invalid target directory.");
        Directory.CreateDirectory(dir);
        if (!NoExistingReparsePoints(fullPath))
            throw new UnauthorizedAccessException("Reparse point detected.");

        string tmpPath = fullPath + ".ppc-tmp-" + Guid.NewGuid().ToString("N")[..8];
        try
        {
            var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: utf8Bom);
            byte[] data = encoding.GetBytes(content);
            byte[] preamble = encoding.GetPreamble();
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (preamble.Length > 0) fs.Write(preamble, 0, preamble.Length);
                fs.Write(data, 0, data.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmpPath, fullPath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            throw;
        }
    }

    private static string? RunCommandBounded(string exePath, string arguments, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = arguments,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            psi.Environment["WSL_UTF8"] = "1";

            using var proc = Process.Start(psi);
            if (proc is null) return null;

            var readTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            if (!readTask.Wait(300)) return null;
            errTask.Wait(100);
            if (proc.ExitCode != 0) return null;
            return readTask.Result.Replace("\0", "");
        }
        catch
        {
            return null;
        }
    }

    internal static bool HasWslDistributions(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return false;
        foreach (var raw in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            if (line.Contains("no installed distributions", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("没有已安装的分发", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("нет установленных дистрибутивов", StringComparison.OrdinalIgnoreCase))
                return false;
            return true;
        }
        return false;
    }

    private static string StripInlineComment(string value)
    {
        int hash = value.IndexOf('#');
        int semi = value.IndexOf(';');
        int cut = hash >= 0 && semi >= 0 ? Math.Min(hash, semi) : Math.Max(hash, semi);
        return cut >= 0 ? value[..cut] : value;
    }
}
