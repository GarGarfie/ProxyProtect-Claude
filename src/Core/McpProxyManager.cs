using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Unicode;

namespace RouteProtect.Core;

public sealed record McpServerEntry(
    string Source,
    string ConfigPath,
    string Name,
    string CommandSummary,
    bool ProxyEnabled,
    string CurrentProxyUrl,
    bool SuggestedRemote);

public sealed record McpProxyActionResult(
    bool Ok,
    string Message,
    int? AssignedFixedPort = null);

public static class McpProxyManager
{
    private const int MaxConfigBytes = 4 * 1024 * 1024;
    private const string NoProxyDefault = "localhost,127.0.0.1,::1";
    private const string BackupSuffix = ".ppc-mcp-bak";

    private static readonly object Sync = new();

    private static readonly string[] ProxyKeys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
    private static readonly string[] ManagedKeys =
    [
        .. ProxyKeys,
        "NO_PROXY",
        "NODE_USE_ENV_PROXY"
    ];

    private static string ManagedValue(string key, int port) => key switch
    {
        "NO_PROXY" => NoProxyDefault,
        "NODE_USE_ENV_PROXY" => "1",
        _ => $"http://127.0.0.1:{port}"
    };

    private static bool StillManaged(JsonObject? env, string key, int port) =>
        env?[key] is JsonValue value && value.TryGetValue<string>(out var actual) && actual == ManagedValue(key, port);

    private static bool HasManagedValue(JsonObject? env, ManagedEntry entry) =>
        ProxyKeys.Any(key => StillManaged(env, key, entry.Port));

    private static readonly string[] RemoteHintKeywords =
    [
        "playwright", "puppeteer", "browser", "chrome", "fetch", "web", "search",
        "github", "notion", "linear", "slack", "google", "tavily", "exa",
        "firecrawl", "brave", "perplexity"
    ];

    private static readonly HashSet<string> SecretArgFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--api-key", "--apikey", "--token", "--access-token", "--auth-token",
        "--secret", "--password", "--passwd", "--pwd", "--auth", "--bearer",
        "--key", "-k", "-p", "--cookie", "--header", "-H", "--authorization"
    };

    private static readonly string[] SecretKeyHints =
    [
        "key", "token", "secret", "pass", "pwd", "auth", "cookie", "credential", "bearer", "jwt", "pat"
    ];

    private static readonly string[] SecretValuePrefixes =
    [
        "sk-", "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "xoxb-", "xoxp-", "xoxa-",
        "AIza", "AKIA", "ASIA", "eyJ", "Bearer ", "Basic ", "ntn_", "secret_", "lin_api_", "tvly-", "fc-"
    ];

    private static readonly JsonDocumentOptions StrictJson = new()
    {
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false
    };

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

    private sealed class ManagedStateFile
    {
        public Dictionary<string, ManagedEntry> Managed { get; set; } = new(StringComparer.Ordinal);
    }

    private sealed class ManagedEntry
    {
        public string ConfigPath { get; set; } = "";
        public string ServerName { get; set; } = "";
        public int Port { get; set; }
        public bool EnvExisted { get; set; }
        public Dictionary<string, string?> OriginalEnv { get; set; } = new(StringComparer.Ordinal);
    }

    private static string DefaultStatePath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ProxyProtect-Claude",
        "mcp-proxy-state.json");

    private static IReadOnlyList<(string Source, string Path)> DefaultConfigSources() => ConfigSources(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));

    internal static IReadOnlyList<(string Source, string Path)> ConfigSources(string roaming, string local, string profile)
    {
        var candidates = new List<(string Source, string Path)>();
        if (!string.IsNullOrWhiteSpace(roaming))
            candidates.Add(("Claude Desktop", Path.Combine(roaming, "Claude", "claude_desktop_config.json")));
        if (!string.IsNullOrWhiteSpace(local))
        {
            candidates.Add(("Claude Desktop", Path.Combine(local, "Claude-Data", "claude_desktop_config.json")));
            foreach (var family in GuardProtocol.DesktopFamilies)
            {
                var source = family == GuardProtocol.StoreFamily ? "Claude Desktop (Microsoft Store)" : "Claude Desktop";
                candidates.Add((source, Path.Combine(local, "Claude-Data", family.ToLowerInvariant(), "claude_desktop_config.json")));
                candidates.Add((source, Path.Combine(local, "Packages", family, "LocalCache", "Roaming", "Claude", "claude_desktop_config.json")));
            }
        }
        if (!string.IsNullOrWhiteSpace(profile))
            candidates.Add(("Claude Code", Path.Combine(profile, ".claude.json")));

        var dedup = new List<(string Source, string Path)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (source, rawPath) in candidates)
        {
            try
            {
                string full = Path.GetFullPath(rawPath);
                if (seen.Add(full)) dedup.Add((source, full));
            }
            catch { }
        }
        return dedup;
    }

    public static IReadOnlyList<McpServerEntry> Discover() =>
        DiscoverAt(DefaultConfigSources(), DefaultStatePath());

    public static bool HasManagedProxies() => HasManagedProxiesAt(DefaultStatePath());

    internal static bool HasManagedProxiesAt(string stateFilePath)
    {
        lock (Sync)
        {
            var state = LoadState(stateFilePath);
            if (state is null) return false;
            foreach (var entry in state.Managed.Values)
            {
                if (!ClaudeCode.IsSafeLocalFile(entry.ConfigPath)) continue;
                if (TryReadJsonObject(entry.ConfigPath)?["mcpServers"] is JsonObject servers &&
                    servers[entry.ServerName] is JsonObject server &&
                    HasManagedValue(server["env"] as JsonObject, entry)) return true;
            }
            return false;
        }
    }

    internal static IReadOnlyList<McpServerEntry> DiscoverAt(
        IReadOnlyList<(string Source, string Path)> configSources,
        string stateFilePath)
    {
        var results = new List<McpServerEntry>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ManagedStateFile state;
        lock (Sync)
            state = LoadState(stateFilePath) ?? new ManagedStateFile();

        foreach (var (source, rawPath) in configSources)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) continue;
            string fullPath;
            try { fullPath = Path.GetFullPath(rawPath); }
            catch { continue; }
            if (!seenPaths.Add(fullPath)) continue;
            if (!ClaudeCode.IsSafeLocalFile(fullPath)) continue;

            JsonObject? root = TryReadJsonObject(fullPath);
            if (root?["mcpServers"] is not JsonObject servers) continue;

            foreach (var kv in servers)
            {
                string name = (kv.Key ?? "").Trim();
                if (name.Length == 0 || kv.Value is not JsonObject serverObj) continue;

                string summary = BuildCommandSummary(serverObj, out bool remoteHint);
                bool suggestedRemote = remoteHint || ContainsRemoteHint(name);

                string currentProxy = "";
                if (serverObj["env"] is JsonObject envObj)
                {
                    currentProxy = (envObj["HTTPS_PROXY"]?.ToString()
                        ?? envObj["https_proxy"]?.ToString()
                        ?? envObj["HTTP_PROXY"]?.ToString()
                        ?? envObj["ALL_PROXY"]?.ToString()
                        ?? "").Trim();
                }

                // A port in our range may belong to a completely unrelated user proxy.
                bool proxyEnabled = state.Managed.TryGetValue(StateKey(fullPath, name), out var entry) &&
                    HasManagedValue(serverObj["env"] as JsonObject, entry);

                results.Add(new McpServerEntry(
                    source,
                    fullPath,
                    name,
                    summary,
                    proxyEnabled,
                    proxyEnabled ? ManagedValue("HTTPS_PROXY", entry!.Port) : currentProxy,
                    suggestedRemote));
            }
        }

        return results
            .OrderByDescending(e => e.ProxyEnabled)
            .ThenByDescending(e => e.SuggestedRemote)
            .ThenBy(e => e.Source, StringComparer.Ordinal)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static McpProxyActionResult SetServerProxy(string configPath, string serverName, bool enable, int port)
    {
        var allowed = DefaultConfigSources().Select(s => s.Path).ToArray();
        return SetServerProxyAt(configPath, serverName, enable, port, DefaultStatePath(), allowed);
    }

    internal static McpProxyActionResult SetServerProxyAt(
        string configPath,
        string serverName,
        bool enable,
        int port,
        string stateFilePath,
        IReadOnlyList<string>? allowedConfigPaths = null)
    {
        if (string.IsNullOrWhiteSpace(serverName))
            return new(false, L10n.T("MCP 服务名称不能为空。", "MCP server name cannot be empty.", "Имя MCP-сервера не может быть пустым."));
        if (enable && port is < 30000 or > 46000)
            return new(false, L10n.T("专用通道端口必须位于 30000-46000 之间。", "Dedicated tunnel port must be between 30000 and 46000.", "Порт выделенного туннеля должен быть в диапазоне 30000–46000."));
        if (!CliIntegration.IsSafeWriteTarget(configPath, out string fullConfigPath) ||
            !ClaudeCode.IsSafeLocalFile(fullConfigPath))
            return new(false, L10n.T("MCP 配置文件不存在、不受信任或包含符号链接，已拒绝修改。", "MCP config file does not exist, is untrusted, or contains a symlink; modification refused.", "Файл конфигурации MCP отсутствует, не доверен или содержит символическую ссылку; отклонено."));
        if (allowedConfigPaths is not null &&
            !allowedConfigPaths.Any(p => p.Equals(fullConfigPath, StringComparison.OrdinalIgnoreCase)))
            return new(false, L10n.T("目标路径不在受信任的 Claude MCP 配置文件列表中，已拒绝修改。", "Target path is not in the trusted Claude MCP config list; modification refused.", "Целевой путь не входит в список доверенных конфигураций Claude MCP; отклонено."));

        lock (Sync)
        {
            return SetServerProxyLocked(fullConfigPath, serverName.Trim(), enable, port, stateFilePath);
        }
    }

    public static McpProxyActionResult SyncManagedPort(int newPort) =>
        SyncManagedPortAt(newPort, DefaultStatePath());

    internal static McpProxyActionResult SyncManagedPortAt(int newPort, string stateFilePath)
    {
        if (newPort is < 30000 or > 46000)
            return new(false, L10n.T("专用通道端口必须位于 30000-46000 之间。", "Dedicated tunnel port must be between 30000 and 46000.", "Порт выделенного туннеля должен быть в диапазоне 30000–46000."));

        lock (Sync)
        {
            if (!File.Exists(stateFilePath))
                return new(true, L10n.T("当前无已启用的定向 MCP 代理。", "No targeted MCP proxies are currently enabled.", "Целевые прокси для MCP не включены."));

            var state = LoadState(stateFilePath);
            if (state is null) return InvalidState();
            if (state.Managed.Count == 0)
                return new(true, L10n.T("当前无已启用的定向 MCP 代理。", "No targeted MCP proxies are currently enabled.", "Целевые прокси для MCP не включены."));

            int updated = 0, failed = 0;
            foreach (var entry in state.Managed.Values.ToArray())
            {
                if (!ClaudeCode.IsSafeLocalFile(entry.ConfigPath)) { failed++; continue; }
                var res = SetServerProxyLocked(entry.ConfigPath, entry.ServerName, enable: true, newPort, stateFilePath, syncPort: true);
                if (res.Ok && entry.Port == newPort) continue;
                if (res.Ok) updated++;
                else failed++;
            }

            if (failed > 0)
                return new(false, L10n.T($"已更新 {updated} 项，{failed} 项同步失败。请检查 MCP 配置是否已移动或修改。",
                    $"Updated {updated} MCP proxies. {failed} failed. Check for moved or edited configurations.",
                    $"Обновлено прокси MCP — {updated}, ошибок — {failed}. Проверьте, не перемещены ли или не изменены файлы конфигурации."));
            return new(true, updated > 0
                ? L10n.T($"已同步更新 {updated} 个 MCP 服务的定向代理端口至 127.0.0.1:{newPort}。", $"Synced targeted proxy port for {updated} MCP server(s) to 127.0.0.1:{newPort}.", $"Порт целевого прокси обновлён для {updated} MCP-серверов на 127.0.0.1:{newPort}.")
                : L10n.T("所有已启用的定向 MCP 代理端口均为最新。", "All targeted MCP proxy ports are already up to date.", "Порты всех включённых MCP-прокси уже актуальны."));
        }
    }

    public static McpProxyActionResult RestoreAll() =>
        RestoreAllAt(DefaultStatePath());

    internal static McpProxyActionResult RestoreAllAt(string stateFilePath)
    {
        lock (Sync)
        {
            if (!File.Exists(stateFilePath))
                return new(true, L10n.T("当前无需要还原的定向 MCP 代理。", "No targeted MCP proxies need restoration.", "Нет целевых MCP-прокси для восстановления."));

            var state = LoadState(stateFilePath);
            if (state is null) return InvalidState();
            if (state.Managed.Count == 0)
                return new(true, L10n.T("当前无需要还原的定向 MCP 代理。", "No targeted MCP proxies need restoration.", "Нет целевых MCP-прокси для восстановления."));

            int restored = 0, failed = 0;
            foreach (var (key, entry) in state.Managed.ToArray())
            {
                if (!File.Exists(entry.ConfigPath))
                {
                    var latest = LoadState(stateFilePath);
                    if (latest is null || !latest.Managed.Remove(key) || !TrySaveState(stateFilePath, latest)) failed++;
                    else restored++;
                    continue;
                }

                var res = SetServerProxyLocked(entry.ConfigPath, entry.ServerName, enable: false, 0, stateFilePath);
                if (res.Ok) restored++;
                else failed++;
            }

            if (failed > 0)
                return new(false, L10n.T($"已还原 {restored} 个 MCP 服务，{failed} 个未能还原，请检查配置文件权限与格式。", $"Restored {restored} MCP server(s); {failed} failed. Check config permissions and JSON format.", $"Восстановлено MCP: {restored}, с ошибкой: {failed}. Проверьте права и формат JSON."));
            return new(true, L10n.T($"已还原全部 {restored} 个 MCP 服务的定向代理配置，重启对应 Claude 客户端后生效。", $"Restored all {restored} MCP server proxy config(s). Restart Claude to take effect.", $"Восстановлены настройки прокси для всех MCP ({restored}). Перезапустите Claude."));
        }
    }

    private static McpProxyActionResult SetServerProxyLocked(
        string fullConfigPath,
        string serverName,
        bool enable,
        int port,
        string stateFilePath,
        bool syncPort = false)
    {
        if (!TryReadStrictJsonObject(fullConfigPath, out var root, out string readErr))
            return new(false, readErr);

        if (root["mcpServers"] is not JsonObject servers ||
            servers[serverName] is not JsonObject serverObj)
            return new(false, L10n.T($"未在配置中找到 MCP 服务「{serverName}」。", $"MCP server '{serverName}' not found in config.", $"MCP-сервер «{serverName}» не найден в конфигурации."));

        if (serverObj.ContainsKey("env") && serverObj["env"] is not JsonObject)
            return new(false, L10n.T($"MCP 服务「{serverName}」的 env 字段结构异常，已中止修改以避免覆盖配置。", $"Unexpected env structure for MCP '{serverName}'; aborted to protect config.", $"Некорректное поле env у MCP «{serverName}»; изменение отменено."));

        var state = LoadState(stateFilePath);
        if (state is null) return InvalidState();
        string key = StateKey(fullConfigPath, serverName);
        state.Managed.TryGetValue(key, out var entry);
        var env = serverObj["env"] as JsonObject;
        if (enable)
        {
            if (syncPort)
            {
                // Never re-enable a removed proxy or overwrite changes made outside this app.
                if (entry is null || !ProxyKeys.All(k => StillManaged(env, k, entry.Port)))
                    return new(false, L10n.T("MCP 代理配置已变化。", "MCP proxy configuration changed.", "Конфигурация прокси MCP изменилась."));
                if (port == entry.Port) return new(true, "");
            }

            var original = entry is null
                ? new Dictionary<string, string?>(StringComparer.Ordinal)
                : new Dictionary<string, string?>(entry.OriginalEnv, StringComparer.Ordinal);
            foreach (string k in syncPort ? ProxyKeys : ManagedKeys)
            {
                if (entry is not null && StillManaged(env, k, entry.Port)) continue;
                if (env?.ContainsKey(k) == true)
                {
                    if (env[k] is not JsonValue value || !value.TryGetValue<string>(out string? text))
                        return new(false, L10n.T("MCP 代理环境变量格式异常，已保留原配置。",
                            "Unexpected MCP proxy value. No changes were made.",
                            "Недопустимое значение прокси MCP. Конфигурация сохранена без изменений."));
                    original[k] = text;
                }
                else original[k] = null;
            }
            if (!EnsureOneTimeBackup(fullConfigPath))
                return new(false, L10n.T("无法安全创建 .ppc-mcp-bak 原始备份文件，已中止修改。", "Unable to create .ppc-mcp-bak backup; aborted.", "Не удалось создать резервную копию .ppc-mcp-bak; отменено."));

            state.Managed[key] = new ManagedEntry
            {
                ConfigPath = fullConfigPath,
                ServerName = serverName,
                Port = port,
                EnvExisted = entry?.EnvExisted ?? (env is not null),
                OriginalEnv = original
            };
            if (env is null) serverObj["env"] = env = new JsonObject();
            foreach (var k in syncPort ? ProxyKeys : ManagedKeys)
                env[k] = ManagedValue(k, port);

            // Save recovery data first. On config write failure, restore the previous record.
            if (!TrySaveState(stateFilePath, state)) return InvalidState();
            try
            {
                WriteFileAtomic(fullConfigPath, root.ToJsonString(JsonFormat) + "\n");
                return new(true, L10n.T(
                    $"已为 MCP「{serverName}」启用定向代理（127.0.0.1:{port}），重启对应 Claude 客户端后生效。",
                    $"Enabled targeted proxy (127.0.0.1:{port}) for MCP '{serverName}'. Restart Claude to apply.",
                    $"Включён целевой прокси (127.0.0.1:{port}) для MCP «{serverName}». Перезапустите Claude."));
            }
            catch
            {
                if (entry is null) state.Managed.Remove(key);
                else state.Managed[key] = entry;
                if (!TrySaveState(stateFilePath, state)) return InvalidState();
                return new(false, L10n.T("写入 MCP 配置文件失败，请检查文件权限或是否被占用。", "Failed to write MCP config file; check permissions or file locks.", "Ошибка записи конфигурации MCP; проверьте права или блокировку файла."));
            }
        }
        if (entry is null)
            return new(true, L10n.T($"MCP「{serverName}」当前未配置本工具定向代理。", $"MCP '{serverName}' does not have a targeted proxy configured.", $"Для MCP «{serverName}» целевой прокси не настроен."));

        bool changed = false;
        if (env is not null)
        {
            foreach (var k in ManagedKeys)
            {
                if (!StillManaged(env, k, entry.Port)) continue;
                string? previous = entry.OriginalEnv[k];
                if (previous == ManagedValue(k, entry.Port)) continue;
                if (previous is null) env.Remove(k);
                else env[k] = previous;
                changed = true;
            }
            if (changed && !entry.EnvExisted && env.Count == 0)
                serverObj.Remove("env");
        }

        try
        {
            if (changed)
                WriteFileAtomic(fullConfigPath, root.ToJsonString(JsonFormat) + "\n");
            state.Managed.Remove(key);
            if (!TrySaveState(stateFilePath, state)) return InvalidState();
            return new(true, L10n.T(
                $"已还原 MCP「{serverName}」的代理配置，重启对应 Claude 客户端后生效。",
                $"Restored proxy config for MCP '{serverName}'. Restart Claude to apply.",
                $"Настройки прокси для MCP «{serverName}» восстановлены. Перезапустите Claude."));
        }
        catch
        {
            return new(false, L10n.T("还原 MCP 配置文件失败，请检查文件权限。", "Failed to restore MCP config file; check permissions.", "Ошибка восстановления конфигурации MCP; проверьте права доступа."));
        }
    }

    private static McpProxyActionResult InvalidState() => new(false, L10n.T(
        "无法读写 MCP 代理管理记录，请检查配置和文件权限。", "Cannot access MCP proxy records. Check the configuration and file permissions.",
        "Ошибка доступа к данным прокси MCP. Проверьте конфигурацию и права доступа."));

    private static string StateKey(string fullConfigPath, string serverName) =>
        fullConfigPath.ToLowerInvariant() + "\0" + serverName;

    private static ManagedStateFile? LoadState(string stateFilePath)
    {
        try
        {
            if (!File.Exists(stateFilePath)) return new ManagedStateFile();
            if (!ClaudeCode.IsSafeLocalFile(stateFilePath) ||
                new FileInfo(stateFilePath).Length is <= 0 or > MaxConfigBytes)
                return null;
            var state = JsonSerializer.Deserialize<ManagedStateFile>(File.ReadAllBytes(stateFilePath));
            if (state?.Managed is null) return null;
            foreach (var (key, entry) in state.Managed)
            {
                if (entry is null || entry.Port is < 30000 or > 46000 ||
                    string.IsNullOrWhiteSpace(entry.ConfigPath) || string.IsNullOrWhiteSpace(entry.ServerName) ||
                    key != StateKey(entry.ConfigPath, entry.ServerName) ||
                    entry.OriginalEnv is null || !ManagedKeys.All(entry.OriginalEnv.ContainsKey))
                    return null;
            }
            return state;
        }
        catch { return null; }
    }

    private static bool TrySaveState(string stateFilePath, ManagedStateFile state)
    {
        try
        {
            if (!CliIntegration.IsSafeWriteTarget(stateFilePath, out string fullStatePath))
                return false;
            string json = JsonSerializer.Serialize(state, JsonFormat) + "\n";
            if (Encoding.UTF8.GetByteCount(json) > MaxConfigBytes) return false;
            WriteFileAtomic(fullStatePath, json);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool EnsureOneTimeBackup(string fullConfigPath)
    {
        string backupPath = fullConfigPath + BackupSuffix;
        if (File.Exists(backupPath)) return true;
        if (!CliIntegration.IsSafeWriteTarget(backupPath, out string fullBackup)) return false;
        try
        {
            File.Copy(fullConfigPath, fullBackup, overwrite: false);
            return true;
        }
        catch (IOException) when (File.Exists(fullBackup))
        {
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static JsonObject? TryReadJsonObject(string fullPath)
    {
        try
        {
            var info = new FileInfo(fullPath);
            if (info.Length is <= 0 or > MaxConfigBytes) return null;
            string raw = File.ReadAllText(fullPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw)) return null;
            return JsonNode.Parse(raw, null, StrictJson) as JsonObject;
        }
        catch { return null; }
    }

    private static bool TryReadStrictJsonObject(string fullPath, out JsonObject root, out string error)
    {
        root = new JsonObject();
        error = "";
        try
        {
            var info = new FileInfo(fullPath);
            if (info.Length > MaxConfigBytes)
            {
                error = L10n.T("现有 MCP 配置文件过大，已中止修改。", "Existing MCP config file is too large; aborted.", "Файл конфигурации MCP слишком велик; отменено.");
                return false;
            }
            string raw = File.ReadAllText(fullPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw))
            {
                error = L10n.T("现有 MCP 配置文件为空。", "Existing MCP config file is empty.", "Файл конфигурации MCP пуст.");
                return false;
            }
            if (JsonNode.Parse(raw, null, StrictJson) is not JsonObject obj)
            {
                error = L10n.T("现有 MCP 配置文件根节点不是有效的 JSON 对象，已中止修改。", "Existing MCP config root is not a JSON object; aborted.", "Корень конфигурации MCP не является JSON-объектом; отменено.");
                return false;
            }
            root = obj;
            return true;
        }
        catch (JsonException)
        {
            error = L10n.T("现有 MCP 配置文件 JSON 格式无效，已中止修改以避免损坏配置。", "Invalid JSON in MCP config file; aborted to prevent corruption.", "Некорректный JSON в файле MCP; изменение отменено.");
            return false;
        }
        catch
        {
            error = L10n.T("无法读取现有 MCP 配置文件，已中止修改。", "Unable to read existing MCP config file; aborted.", "Не удалось прочитать файл конфигурации MCP; отменено.");
            return false;
        }
    }

    private static void WriteFileAtomic(string fullPath, string content)
    {
        string? dir = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(dir))
            throw new IOException("Invalid target directory.");
        Directory.CreateDirectory(dir);
        if (!CliIntegration.IsSafeWriteTarget(fullPath, out _))
            throw new UnauthorizedAccessException("Reparse point detected.");

        string tmpPath = fullPath + ".ppc-tmp-" + Guid.NewGuid().ToString("N")[..8];
        try
        {
            byte[] data = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content);
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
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

    internal static string BuildCommandSummary(JsonObject serverObj, out bool remoteHint)
    {
        remoteHint = false;
        string rawCmd = (serverObj["command"]?.ToString() ?? "").Trim();
        if (rawCmd.Length == 0)
        {
            string rawUrl = (serverObj["url"]?.ToString() ?? "").Trim();
            if (rawUrl.Length > 0 && Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
            {
                if (!uri.IsLoopback && !uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                    remoteHint = true;
                string safeUrl = $"{uri.Scheme}://{uri.Host}{(uri.IsDefaultPort ? "" : ":" + uri.Port)}{uri.AbsolutePath}";
                return Truncate(safeUrl, 120);
            }
            return L10n.T("未指定启动命令", "No command specified", "Команда не указана");
        }

        string displayCmd = rawCmd.Contains('\\') || rawCmd.Contains('/')
            ? Path.GetFileName(rawCmd)
            : rawCmd;
        if (ContainsRemoteHint(rawCmd)) remoteHint = true;

        var parts = new List<string>(3) { Truncate(displayCmd, 48) };
        if (serverObj["args"] is JsonArray argsArr)
        {
            bool skipNext = false;
            int added = 0;
            foreach (var node in argsArr)
            {
                string rawArg = (node?.ToString() ?? "").Trim();
                if (rawArg.Length == 0) continue;

                if (skipNext)
                {
                    skipNext = false;
                    continue;
                }
                if (SecretArgFlags.Contains(rawArg))
                {
                    skipNext = true;
                    continue;
                }

                string? safeArg = SanitizeArg(rawArg);
                if (safeArg is null) continue;
                if (ContainsRemoteHint(safeArg)) remoteHint = true;

                if (added < 2)
                {
                    parts.Add(Truncate(safeArg, 48));
                    added++;
                }
            }
        }

        return Truncate(string.Join(' ', parts), 120);
    }

    private static string? SanitizeArg(string arg)
    {
        foreach (var prefix in SecretValuePrefixes)
        {
            if (arg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return null;
        }

        if (arg.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(arg, UriKind.Absolute, out var directUri))
        {
            if (!string.IsNullOrEmpty(directUri.UserInfo) || !string.IsNullOrEmpty(directUri.Query))
                return $"{directUri.Scheme}://{directUri.Host}{(directUri.IsDefaultPort ? "" : ":" + directUri.Port)}{directUri.AbsolutePath}";
            return arg;
        }

        int eq = arg.IndexOf('=');
        if (eq > 0)
        {
            string lhs = arg[..eq];
            foreach (var hint in SecretKeyHints)
            {
                if (lhs.Contains(hint, StringComparison.OrdinalIgnoreCase))
                    return lhs + "=***";
            }
            string rhs = arg[(eq + 1)..];
            foreach (var prefix in SecretValuePrefixes)
            {
                if (rhs.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return lhs + "=***";
            }
            if (rhs.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(rhs, UriKind.Absolute, out var rhsUri) &&
                (!string.IsNullOrEmpty(rhsUri.UserInfo) || !string.IsNullOrEmpty(rhsUri.Query)))
            {
                return $"{lhs}={rhsUri.Scheme}://{rhsUri.Host}{(rhsUri.IsDefaultPort ? "" : ":" + rhsUri.Port)}{rhsUri.AbsolutePath}";
            }
        }

        return arg;
    }

    private static bool ContainsRemoteHint(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        foreach (var kw in RemoteHintKeywords)
            if (text.Contains(kw, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    private static string Truncate(string text, int maxLen) =>
        text.Length <= maxLen ? text : text[..(maxLen - 1)] + "…";
}
