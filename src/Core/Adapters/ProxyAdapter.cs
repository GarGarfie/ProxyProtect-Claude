using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace RouteProtect.Core;

/// <summary>Read only live, local controller state. No proxy traffic is sent by this adapter.</summary>
public static class ProxyAdapter
{
    static readonly byte[] RevisionKey = RandomNumberGenerator.GetBytes(32);
    static readonly UTF8Encoding StrictUtf8 = new(false, true);
    static readonly object CacheSync = new();
    static CachedConfig? cachedConfig;
    static volatile string? portableConfig;

    static string ConfigError() => L10n.T(
        "配置或控制接口数据无效。请检查客户端及运行配置。",
        "Configuration or controller API data is invalid. Check your proxy client and runtime config.",
        "Некорректные данные конфигурации или API управления. Проверьте прокси-клиент и рабочую конфигурацию.");

    static string ConfigChangedError() => L10n.T(
        "代理配置或监听进程发生变化，等待重新验证。",
        "Proxy configuration or listener process changed; waiting to re-verify.",
        "Конфигурация прокси или процесс-слушатель изменились; ожидание повторной проверки.");

    internal sealed class CachedConfig(string path, bool mihomo, DateTime timestamp, long length, string digest, JsonObject root)
    {
        public readonly object Sync = new();
        public string Path { get; } = path;
        public bool Mihomo { get; } = mihomo;
        public DateTime Timestamp { get; } = timestamp;
        public long Length { get; } = length;
        public string Digest { get; } = digest;
        public JsonObject Root { get; } = root;
    }

    internal static DateTime? ProcessStartTimeUtc(int pid) => LocalPorts.ProcessIdentity(pid).StartedUtc;

    static string ConfigDigest(ReadOnlySpan<byte> utf8) =>
        Convert.ToHexString(HMACSHA256.HashData(RevisionKey, utf8));

    static void InvalidateCache(CachedConfig expected)
    {
        lock (CacheSync)
            if (ReferenceEquals(cachedConfig, expected)) cachedConfig = null;
    }

    static void InvalidateCache(string path)
    {
        lock (CacheSync)
            if (cachedConfig is { } hit && hit.Path.Equals(path, StringComparison.OrdinalIgnoreCase))
                cachedConfig = null;
    }

    internal static async Task<CachedConfig> LoadConfigAsync(string path, bool mihomo, CancellationToken token)
    {
        var file = new FileInfo(path);
        if (!file.Exists)
        {
            InvalidateCache(path);
            throw new FileNotFoundException();
        }
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            InvalidateCache(path);
            throw new AdapterError(L10n.T(
                "不支持链接文件。请直接选择本机运行配置。",
                "Symbolic links are not supported. Select the local runtime config file directly.",
                "Символические ссылки не поддерживаются. Выберите локальный файл конфигурации напрямую."));
        }
        var timestamp = file.LastWriteTimeUtc;
        var length = file.Length;
        if (length is <= 0 or > ConfigReader.MaxBytes)
        {
            InvalidateCache(path);
            throw new AdapterError(L10n.T(
                "配置为空或大于 4 MB。",
                "Configuration file is empty or exceeds 4 MB.",
                "Файл конфигурации пуст или превышает 4 МБ."));
        }
        CachedConfig? cached = null;
        lock (CacheSync)
        {
            // A generated Xray file can be replaced in-place with the same size and timestamp.
            // Recheck JSON content before reusing its parsed routing table.
            if (cachedConfig is { } hit &&
                hit.Mihomo == mihomo &&
                hit.Timestamp == timestamp &&
                hit.Length == length &&
                hit.Path.Equals(path, StringComparison.OrdinalIgnoreCase))
            {
                if (mihomo) return hit;
                cached = hit;
            }
            else if (cachedConfig is { } stale && stale.Path.Equals(path, StringComparison.OrdinalIgnoreCase))
                cachedConfig = null;
        }
        byte[] bytes;
        await using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 4096, FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            if (input.Length is <= 0 or > ConfigReader.MaxBytes)
                throw new AdapterError(L10n.T(
                    "配置为空或大于 4 MB。",
                    "Configuration file is empty or exceeds 4 MB.",
                    "Файл конфигурации пуст или превышает 4 МБ."));
            if (input.Length != length)
                throw new AdapterError(ConfigChangedError());
            bytes = new byte[(int)input.Length];
            await input.ReadExactlyAsync(bytes, token);
        }
        CachedConfig entry;
        try
        {
            var span = bytes.AsSpan();
            while (span.StartsWith("\uFEFF"u8)) span = span[3..];
            string digest = ConfigDigest(span);
            entry = cached != null && cached.Digest == digest ? cached
                : new CachedConfig(path, mihomo, timestamp, length, digest, ParseConfig(StrictUtf8.GetString(span), mihomo));
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        file.Refresh();
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0 ||
            file.LastWriteTimeUtc != timestamp || file.Length != length)
        {
            InvalidateCache(path);
            throw new AdapterError(ConfigChangedError());
        }
        lock (CacheSync) cachedConfig = entry;
        return entry;
    }

    public static string FindConfig(string client)
    {
        try
        {
            if (client == "LocalProxy")
                return NetworkChecks.DetectLocalProxy()?.Endpoint ?? "";
            if (client == "VpnInterface")
            {
                var adapters = NetworkChecks.ListVirtualAdapters();
                return (adapters.FirstOrDefault(a => a.IsDefaultRoute) ?? adapters.FirstOrDefault())?.Name ?? "";
            }
            var dir = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (client == "Mihomo")
            {
                return new[]
                {
                    Path.Combine(dir, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
                    Path.Combine(dir, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yml"),
                    Path.Combine(dir, "clash-verge", "clash-verge.yaml"),
                    Path.Combine(dir, "clash-verge", "clash-verge.yml"),
                    Path.Combine(dir, "mihomo-party", "work", "config.yaml"),
                    Path.Combine(dir, "clash-party", "work", "config.yaml"),
                    Path.Combine(dir, "io.github.libnyanpasu.clash-nyanpasu", "clash-config.yaml"),
                    Path.Combine(dir, "clash-nyanpasu", "clash-config.yaml"),
                    Path.Combine(dir, "com.follow.clash", "config.yaml"),
                    Path.Combine(dir, "sparkle", "work", "config.yaml"),
                    Path.Combine(home, ".config", "mihomo", "config.yaml"),
                    Path.Combine(home, ".config", "mihomo", "config.yml")
                }.FirstOrDefault(File.Exists) ?? "";
            }
            if (client == "SingBox")
            {
                var fixedCandidate = new[]
                {
                    Path.Combine(dir, "Hiddify", "config.json"),
                    Path.Combine(home, ".config", "sing-box", "config.json")
                }.FirstOrDefault(File.Exists);
                if (fixedCandidate != null) return fixedCandidate;

                string ownWorker = GuardProtocol.Worker;
                foreach (string procName in new[] { "sing-box", "singbox", "nekobox_core", "nekoray_core", "HiddifyCli", "karing" })
                {
                    foreach (var process in Process.GetProcessesByName(procName))
                    {
                        using (process)
                        {
                            var exe = LocalPorts.ProcessImagePath(process.Id);
                            if (string.IsNullOrEmpty(exe) || !LocalPath(exe) ||
                                exe.Equals(ownWorker, StringComparison.OrdinalIgnoreCase)) continue;
                            var exeDir = Path.GetDirectoryName(exe);
                            if (string.IsNullOrEmpty(exeDir)) continue;
                            foreach (var rel in new[] { "config.json", Path.Combine("config", "sing-box.json") })
                            {
                                var cfg = Path.Combine(exeDir, rel);
                                if (File.Exists(cfg) && LocalPath(cfg)) return cfg;
                            }
                        }
                    }
                }
                return "";
            }
            if (client != "v2rayN") return "";
            var cached = portableConfig;
            if (!string.IsNullOrEmpty(cached) && File.Exists(cached)) return cached;

            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            void AddConfig(string? exe)
            {
                if (exe is null || !exe.EndsWith(@"\v2rayN.exe", StringComparison.OrdinalIgnoreCase) ||
                    !LocalPath(exe)) return;
                var config = Path.Combine(Path.GetDirectoryName(exe)!, "binConfigs", "config.json");
                if (File.Exists(config)) paths.Add(config);
            }
            foreach (var process in Process.GetProcessesByName("v2rayN"))
            {
                using (process)
                {
                    try { AddConfig(LocalPorts.ProcessImagePath(process.Id) ?? process.MainModule?.FileName); }
                    catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                }
            }
            if (paths.Count == 1) return portableConfig = paths.Single();
            if (paths.Count > 1) return "";

            // Elevated portable installs often hide the process module from the desktop UI.
            // Query the shell's registered applications instead of scanning personal folders.
            var shellType = Type.GetTypeFromProgID("Shell.Application");
            if (shellType != null)
            {
                dynamic shell = Activator.CreateInstance(shellType)!;
                foreach (dynamic item in shell.NameSpace("shell:AppsFolder").Items())
                    AddConfig((string?)item.Path);
            }
            return paths.Count == 1 ? portableConfig = paths.Single() : "";
        }
        catch { return ""; }
    }

    public static async Task<ProxySnapshot> ReadAsync(Settings settings, CancellationToken token)
    {
        try
        {
            if (settings.Client == "LocalProxy")
            {
                var (proto, port, localOwner, proc) = NetworkChecks.ResolveLocalProxy(settings);
                bool isSys = string.IsNullOrWhiteSpace(settings.ProxyEndpoint);
                string modeKey = isSys ? "system" : "custom";
                string mode = isSys
                    ? L10n.T("系统代理", "System Proxy", "Системный прокси")
                    : L10n.T("指定端口", "Custom Port", "Свой порт");
                var outbound = proto == "socks"
                    ? new JsonObject
                    {
                        ["type"] = "socks", ["tag"] = "proxy",
                        ["server"] = "127.0.0.1", ["server_port"] = port,
                        ["version"] = "5", ["network"] = "tcp"
                    }
                    : new JsonObject
                    {
                        ["type"] = "http", ["tag"] = "proxy",
                        ["server"] = "127.0.0.1", ["server_port"] = port
                    };
                string revision = Convert.ToHexString(HMACSHA256.HashData(RevisionKey,
                    Encoding.UTF8.GetBytes($"loopback|{localOwner}|{proto}|{port}|{modeKey}")));
                return new ProxySnapshot
                {
                    Mode = mode,
                    Node = $"{(proto == "socks" ? "SOCKS5" : "HTTP")} · 127.0.0.1:{port}" +
                           (string.IsNullOrEmpty(proc) ? "" : $" ({proc})"),
                    Port = port,
                    ApiPort = 0,
                    Outbound = outbound,
                    Revision = revision,
                    UpstreamMode = "loopback",
                    UpstreamProtocol = "tcp",
                    UpstreamOwnerPid = localOwner
                };
            }

            if (settings.Client == "VpnInterface")
            {
                var nic = NetworkChecks.ResolveVirtualAdapter(settings.VpnAdapter);
                var outbound = new JsonObject
                {
                    ["type"] = "direct",
                    ["tag"] = "proxy",
                    ["bind_interface"] = nic.Name
                };
                string revision = Convert.ToHexString(HMACSHA256.HashData(RevisionKey,
                    Encoding.UTF8.GetBytes($"interface|{nic.Luid}|{nic.Name}|{string.Join(',', nic.Addresses)}")));
                string vpnLabel = L10n.T("VPN 网卡", "VPN Adapter", "VPN-адаптер");
                return new ProxySnapshot
                {
                    Mode = vpnLabel,
                    Node = $"{vpnLabel} · {nic.Name}",
                    Port = 0,
                    ApiPort = 0,
                    Outbound = outbound,
                    Revision = revision,
                    UpstreamMode = "interface",
                    UpstreamProtocol = "tcp",
                    InterfaceLuid = nic.Luid,
                    AdapterName = nic.Name,
                    WorkerLocalIps = nic.Addresses
                };
            }

            bool mihomo = IsMihomo(settings);
            var path = settings.ConfigPath;
            if (string.IsNullOrWhiteSpace(path)) path = FindConfig(settings.Client);
            if (!LocalPath(path))
                throw new AdapterError(L10n.T(
                    "请选择本机的代理运行配置文件。",
                    "Please select the local runtime configuration file for your proxy client.",
                    "Выберите локальный файл рабочей конфигурации прокси-клиента."));
            var config = await LoadConfigAsync(path, mihomo, token);

            bool isXray;
            lock (config.Sync) isXray = settings.Client == "v2rayN" && IsXrayConfig(config.Root);
            if (isXray)
            {
                JsonObject[] entries;
                int xrayPort;
                lock (config.Sync)
                {
                    entries = XrayEntries(config.Root);
                    xrayPort = entries[0].Port("port");
                }
                var xrayOwner = NetworkChecks.ReadCoreOwner(settings.Client, xrayPort, xray: true);
                if (xrayOwner.StartedUtc < config.Timestamp)
                    throw new AdapterError(L10n.T(
                        "配置已更改但内核未重新启动，请在 v2rayN 中重新加载当前节点。",
                        "Configuration changed after the core started. Reload the active node in v2rayN.",
                        "Конфигурация изменилась после запуска ядра. Перезагрузите текущий узел в v2rayN."));
                ProxySnapshot xrayResult;
                lock (config.Sync) xrayResult = ResolveXray(config.Digest, config.Root, entries, xrayOwner);
                var currentXray = new FileInfo(path);
                if (!currentXray.Exists || (currentXray.Attributes & FileAttributes.ReparsePoint) != 0 ||
                    currentXray.LastWriteTimeUtc != config.Timestamp || currentXray.Length != config.Length)
                {
                    InvalidateCache(config);
                    throw new AdapterError(ConfigChangedError());
                }
                NetworkChecks.ReadCoreOwner(settings.Client, xrayResult.Port, expected: xrayOwner, xray: true);
                return xrayResult;
            }

            int apiPort;
            string secret;
            lock (config.Sync) (apiPort, secret) = Controller(config.Root, settings);
            var owner = NetworkChecks.ReadCoreOwner(settings.Client, apiPort);
            if (settings.Client == "v2rayN")
            {
                // v2rayN writes its generated JSON before launching sing-box. An unconsumed
                // edit could otherwise select a new, unverified server under the same tag.
                if (owner.StartedUtc < config.Timestamp)
                    throw new AdapterError(L10n.T(
                        "配置已更改但内核未重新启动，请在 v2rayN 中重新加载当前节点。",
                        "Configuration changed after the core started. Reload the active node in v2rayN.",
                        "Конфигурация изменилась после запуска ядра. Перезагрузите текущий узел в v2rayN."));
            }

            using var http = LocalClient(apiPort, settings.Client, owner, secret);
            var live = await ReadControllerAsync(http, false, token);
            var proxies = await ReadControllerAsync(http, true, token);
            ProxySnapshot result;
            lock (config.Sync) result = Resolve(settings, config.Digest, config.Root, live, proxies, apiPort, owner);
            var current = new FileInfo(path);
            if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != 0 ||
                current.LastWriteTimeUtc != config.Timestamp || current.Length != config.Length)
            {
                InvalidateCache(config);
                throw new AdapterError(ConfigChangedError());
            }
            NetworkChecks.ReadCoreOwner(settings.Client, apiPort, result.Port, owner);
            return result;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (AdapterError) { throw; }
        catch (IOException)
        {
            throw new AdapterError(L10n.T(
                "无法读取本机运行配置。请检查文件是否存在或正在切换节点。",
                "Unable to read the local runtime config. Check if the file exists or the client is switching nodes.",
                "Не удалось прочитать локальную конфигурацию. Проверьте наличие файла или переключение узла."));
        }
        catch (UnauthorizedAccessException)
        {
            throw new AdapterError(L10n.T(
                "当前用户无权读取本机运行配置。",
                "The current user does not have permission to read the local runtime config.",
                "У текущего пользователя нет прав на чтение локальной конфигурации."));
        }
        catch (Exception) { throw new AdapterError(ConfigError()); }
    }

    static bool LocalPath(string path) =>
        path.Length > 3 && Path.IsPathFullyQualified(path) && char.IsAsciiLetter(path[0])
        && path[1] == ':' && !path.AsSpan(2).Contains(':') &&
        new DriveInfo(path[..3]).DriveType == DriveType.Fixed;

    // Only fixed endpoint names and numeric status codes are safe for history.
    // Never forward a request URL, authorization value, error body or header.
    internal static async Task<string> ReadControllerAsync(HttpClient http, bool selectors, CancellationToken token)
    {
        string endpoint = selectors ? "/proxies" : "/configs";
        try { return await http.GetStringAsync(endpoint, token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            throw new AdapterError(L10n.T(
                $"代理控制接口 {endpoint} 请求超时，等待重新验证。",
                $"Proxy controller {endpoint} timed out. Waiting for revalidation.",
                $"Истекло время запроса {endpoint} к API прокси. Ожидание повторной проверки."));
        }
        catch (HttpRequestException ex) when (ex.GetBaseException() is AdapterError ownerError)
        {
            throw ownerError;
        }
        catch (HttpRequestException ex) when (ex.StatusCode is HttpStatusCode code)
        {
            throw new AdapterError(code is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
                ? L10n.T(
                    $"代理控制接口 {endpoint} 拒绝访问（HTTP {(int)code}）。请检查本机控制接口的认证设置。",
                    $"Proxy controller {endpoint} denied access (HTTP {(int)code}). Check local API authentication.",
                    $"API прокси {endpoint} отклонил доступ (HTTP {(int)code}). Проверьте аутентификацию.")
                : L10n.T(
                    $"代理控制接口 {endpoint} 返回 HTTP {(int)code}，无法确认节点。",
                    $"Proxy controller {endpoint} returned HTTP {(int)code}. The node is unverified.",
                    $"API прокси {endpoint} вернул HTTP {(int)code}. Узел не подтверждён."));
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            throw new AdapterError(L10n.T(
                $"代理控制接口 {endpoint} 连接或读取失败。请检查代理内核是否正在重启。",
                $"Cannot connect to or read proxy controller {endpoint}. Check if the core is restarting.",
                $"Ошибка подключения или чтения API прокси {endpoint}. Проверьте, не перезапускается ли ядро."));
        }
    }

    static HttpClient LocalClient(int port, string client, NetworkChecks.NodeOwner owner, string secret)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            ConnectCallback = async (_, token) =>
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await socket.ConnectAsync(IPAddress.Loopback, port, token);
                    NetworkChecks.ReadCoreOwner(client, port, expected: owner);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch { socket.Dispose(); throw; }
            }
        };
        var http = new HttpClient(handler)
        {
            BaseAddress = new Uri($"http://127.0.0.1:{port}"),
            Timeout = TimeSpan.FromMilliseconds(400),
            MaxResponseContentBufferSize = ConfigReader.MaxBytes,
        };
        if (secret != "")
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        return http;
    }

    static bool IsMihomo(Settings settings) => settings.Client switch
    {
        "Mihomo" => true,
        "v2rayN" or "SingBox" => false,
        _ => throw new AdapterError(L10n.T(
            "未识别代理客户端。",
            "Unrecognized proxy client.",
            "Неизвестный прокси-клиент."))
    };

    static bool IsXrayConfig(JsonObject root) =>
        root["experimental"]?["clash_api"] is not JsonObject &&
        root["outbounds"] is JsonArray outs &&
        outs.OfType<JsonObject>().Any(o => o.Text("protocol") != "");

    static JsonObject[] XrayEntries(JsonObject root)
    {
        var inbounds = root["inbounds"] is JsonArray list ? list.OfType<JsonObject>().ToArray() : [];
        static bool IsLocalListen(JsonObject i) =>
            i.Text("listen") is "" or "127.0.0.1" or "0.0.0.0" or "::1" or "::" ||
            i.Text("listen").Equals("localhost", StringComparison.OrdinalIgnoreCase);
        var proxies = inbounds.Where(i => IsLocalListen(i) &&
                i.Text("protocol").ToLowerInvariant() is "http" or "mixed" or "socks")
            .OrderBy(i => i.Text("protocol").Equals("socks", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (proxies.Length == 0 || proxies.Any(i => i.Port("port") == 0))
            throw new AdapterError(L10n.T(
                "未找到 Xray 本机 HTTP 或 SOCKS 代理端口。",
                "No local HTTP or SOCKS inbound port was found in the Xray config.",
                "В конфигурации Xray не найден локальный порт HTTP или SOCKS."));
        return proxies;
    }

    internal static ProxySnapshot FromXrayDocument(Settings settings, string text)
    {
        try
        {
            var root = ConfigReader.Json(text);
            if (!IsXrayConfig(root))
                throw new AdapterError(L10n.T(
                    "配置文件不是有效的 Xray 运行配置。",
                    "The configuration file is not a valid Xray runtime config.",
                    "Файл не является корректной рабочей конфигурацией Xray."));
            var utf8 = Encoding.UTF8.GetBytes(text);
            string digest;
            try { digest = ConfigDigest(utf8); }
            finally { CryptographicOperations.ZeroMemory(utf8); }
            return ResolveXray(digest, root, XrayEntries(root), default);
        }
        catch (AdapterError) { throw; }
        catch (Exception) { throw new AdapterError(ConfigError()); }
    }

    static ProxySnapshot ResolveXray(string configDigest, JsonObject root, JsonObject[] entries, NetworkChecks.NodeOwner owner)
    {
        int port = entries[0].Port("port");
        var match = XrayRouting.Select(root, entries);
        var outbound = OutboundFactory.CreateFromXray(match);
        string protocol = outbound.Required("type");
        string name = match.Text("tag");
        if (name == "") name = "proxy";
        string revision = Convert.ToHexString(HMACSHA256.HashData(RevisionKey,
            Encoding.UTF8.GetBytes($"xray|{owner.Pid}|{owner.StartedUtc.Ticks}|{port}|{name.Length}:{name}|{configDigest}")));
        return new ProxySnapshot
        {
            Mode = "Xray",
            Node = name.Equals("proxy", StringComparison.OrdinalIgnoreCase)
                ? $"{protocol} · {outbound.Required("server")}" : name,
            Port = port,
            ApiPort = 0,
            Outbound = outbound,
            Revision = revision,
            SelectionName = name,
            UpstreamMode = "direct",
            UpstreamProtocol = OutboundFactory.TransportProtocol(outbound),
            UpstreamOwnerPid = owner.Pid, UpstreamStartedUtc = owner.StartedUtc
        };
    }

    static JsonObject ParseConfig(string text, bool mihomo) =>
        mihomo ? ConfigReader.Yaml(text) : ConfigReader.Json(text);

    static (int Port, string Secret) Controller(JsonObject root, Settings settings)
    {
        bool mihomo = IsMihomo(settings);
        var cfg = mihomo ? root : root["experimental"]?["clash_api"] as JsonObject
            ?? throw new AdapterError(L10n.T(
                "请启用 sing-box 本机 Clash API。",
                "Please enable sing-box local Clash API.",
                "Включите локальный Clash API в sing-box."));
        string configured = cfg.Text(mihomo ? "external-controller" : "external_controller");
        string secret = cfg.Text("secret");
        if (secret.Length > 2048 || secret.Any(char.IsControl))
            throw new AdapterError(L10n.T(
                "控制接口的认证格式无效。",
                "Invalid controller API authentication secret format.",
                "Некорректный формат секрета авторизации API управления."));
        int port = ParsePort(settings.Controller == "" ? configured : settings.Controller);
        if (configured != "" && ParsePort(configured) != port)
            throw new AdapterError(L10n.T(
                "控制接口端口与运行配置不一致。",
                "Controller port does not match the runtime configuration.",
                "Порт API управления не совпадает с рабочей конфигурацией."));
        return (port, secret);

        static int ParsePort(string value)
        {
            if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) value = value[7..];
            var pair = value.Split(':', 2);
            if (pair.Length != 2 || !(pair[0] == "127.0.0.1" || pair[0].Equals("localhost", StringComparison.OrdinalIgnoreCase)) ||
                !int.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
                port is < 1 or > 65535)
                throw new AdapterError(L10n.T(
                    "请启用本机 HTTP 控制接口，格式为 127.0.0.1:端口。",
                    "Please enable the local HTTP controller API in the format 127.0.0.1:port.",
                    "Включите локальный HTTP API управления в формате 127.0.0.1:порт."));
            return port;
        }
    }

    // Deterministic adapter tests use the exact same parsing and selection path as the live client.
    internal static ProxySnapshot FromDocuments(Settings settings, string text, string live, string proxies)
    {
        try
        {
            var root = ParseConfig(text, IsMihomo(settings));
            var utf8 = Encoding.UTF8.GetBytes(text);
            string digest;
            try { digest = ConfigDigest(utf8); }
            finally { CryptographicOperations.ZeroMemory(utf8); }
            return Resolve(settings, digest, root, live, proxies, Controller(root, settings).Port, default);
        }
        catch (AdapterError) { throw; }
        catch (Exception) { throw new AdapterError(ConfigError()); }
    }

    static ProxySnapshot Resolve(Settings settings, string configDigest, JsonObject root, string live, string proxies,
        int apiPort, NetworkChecks.NodeOwner owner)
    {
        var cfg = ConfigReader.Json(live);
        var mode = cfg.Text("mode").ToLowerInvariant() switch
        {
            "rule" => "Rule",
            "global" => "Global",
            "direct" => throw new AdapterError(L10n.T(
                "代理客户端已切换为直连。请切回规则或全局代理模式。",
                "The proxy client is set to Direct mode. Switch back to Rule or Global proxy mode.",
                "Прокси-клиент переключён в режим Direct. Верните режим Rule или Global.")),
            _ => throw new AdapterError(L10n.T(
                "无法验证当前代理模式。",
                "Unable to verify the current proxy mode.",
                "Не удалось проверить текущий режим прокси."))
        };
        bool mihomo = IsMihomo(settings);
        var map = ConfigReader.Json(proxies)["proxies"] as JsonObject
            ?? throw new AdapterError(L10n.T(
                "控制接口未返回代理列表。",
                "Controller API did not return a proxy list.",
                "API управления не вернул список прокси."));
        var (port, tunName, start) = mihomo
            ? ClashEntry(settings, mode, cfg, root)
            : SingEntry(settings, mode, root);
        if (mihomo && (map[start] is not JsonObject group ||
            group.Text("type").ToLowerInvariant() is not ("selector" or "urltest" or "fallback" or "loadbalance")))
            throw new AdapterError(L10n.T(
                "请选择当前客户端的策略组，不能直接填入单个节点。",
                "Select a proxy group from your client rather than entering a single leaf node directly.",
                "Выберите группу прокси в клиенте, а не отдельный узел напрямую."));
        if (mihomo && root["mixed-port"] != null && cfg["mixed-port"] != null &&
            root.Port("mixed-port") != cfg.Port("mixed-port"))
            throw new AdapterError(L10n.T(
                "运行中的混合端口与所选配置不一致。请检查当前配置文件。",
                "Active mixed-port does not match the selected config file. Check your runtime config.",
                "Активный mixed-port не совпадает с выбранным файлом конфигурации. Проверьте рабочую конфигурацию."));
        string name = Follow(map, start);
        var active = (JsonObject)map[name]!;
        string field = mihomo ? "name" : "tag";
        var leaves = root[mihomo ? "proxies" : "outbounds"] as JsonArray
            ?? throw new AdapterError(L10n.T(
                "找不到内联节点参数。请使用包含节点的运行配置。",
                "Inline node definitions were not found. Use an expanded runtime config that includes the nodes.",
                "Не найдены встроенные параметры узлов. Используйте развёрнутую конфигурацию с узлами."));
        var matches = leaves.OfType<JsonObject>().Where(x => x.Text(field) == name).Take(2).ToArray();
        if (matches.Length != 1)
            throw new AdapterError(L10n.T(
                "无法唯一匹配当前节点。暂不支持仅由外部订阅提供的节点。",
                "Cannot uniquely match the active node. External proxy-provider-only nodes are not supported yet.",
                "Не удалось однозначно сопоставить текущий узел. Узлы только из внешних подписок (proxy-provider) пока не поддерживаются."));
        var outbound = OutboundFactory.Create(matches[0], mihomo);
        var protocol = outbound.Required("type");
        var actual = active.Required("type").ToLowerInvariant() switch
        {
            "ss" => "shadowsocks",
            "hy2" => "hysteria2",
            var other => other
        };
        if (actual != protocol)
            throw new AdapterError(L10n.T(
                "运行中的节点类型与本机配置不匹配。",
                "The live node protocol does not match the local configuration.",
                "Тип активного узла не совпадает с локальной конфигурацией."));
        var revision = Convert.ToHexString(HMACSHA256.HashData(RevisionKey,
            Encoding.UTF8.GetBytes($"{owner.Pid}|{owner.StartedUtc.Ticks}|{mode}|{apiPort}|{port}|{name.Length}:{name}|{configDigest}")));
        return new ProxySnapshot
        {
            Mode = mode, Node = !mihomo && name == "proxy" ? $"{protocol} · {outbound.Required("server")}" : name,
            Port = port, ApiPort = apiPort, Outbound = outbound, Revision = revision, TunName = tunName, SelectionName = name,
            UpstreamMode = "direct", UpstreamProtocol = OutboundFactory.TransportProtocol(outbound),
            UpstreamOwnerPid = owner.Pid, UpstreamStartedUtc = owner.StartedUtc
        };
    }

    static AdapterError DirectRoute() => new(L10n.T(
        "当前默认路由可能直连或拒绝连接。请检查代理模式和默认出站规则。",
        "The default route may connect directly or reject traffic. Check the proxy mode and default outbound rule.",
        "Основной маршрут может отправлять трафик напрямую или блокировать его. Проверьте режим и правило маршрутизации."));

    static (int, string, string) ClashEntry(Settings settings, string mode, JsonObject cfg, JsonObject root)
    {
        // In Rule mode an active proxy group alone is not evidence of a usable
        // route when the first catchall explicitly selects a built-in direct action.
        if (mode == "Rule" && root["rules"] is JsonArray rules)
        {
            foreach (var node in rules)
            {
                if (node is not JsonValue value || !value.TryGetValue<string>(out var rule)) continue;
                var parts = rule.Split(',', 3, StringSplitOptions.TrimEntries);
                if (parts[0].ToUpperInvariant() is not ("MATCH" or "FINAL")) continue;
                if (parts.Length < 2 || parts[1].ToUpperInvariant() is "DIRECT" or "REJECT" or "REJECT-DROP" or "PASS" or "BLOCK")
                    throw DirectRoute();
                break;
            }
        }
        string start = mode == "Global" ? "GLOBAL" : settings.Group;
        if (string.IsNullOrWhiteSpace(start))
            throw new AdapterError(L10n.T(
                "请指定要跟随的 Mihomo 策略组。",
                "Please specify the Mihomo proxy group to follow.",
                "Укажите группу прокси Mihomo для отслеживания."));
        int port = cfg["mixed-port"] == null ? 0 : cfg.Port("mixed-port");
        if (port == 0) port = cfg["port"] == null ? 0 : cfg.Port("port");
        if (port == 0)
            throw new AdapterError(L10n.T(
                "Mihomo 的 HTTP 和混合端口均未开启。",
                "Neither HTTP port nor mixed-port is enabled in Mihomo.",
                "В Mihomo не включены ни HTTP-порт, ни mixed-port."));
        var tun = cfg["tun"] as JsonObject;
        if (settings.Tun && tun?.Flag("enable") != true)
            throw new AdapterError(L10n.T(
                "未检测到运行中的 Mihomo TUN。",
                "Mihomo TUN mode is not active.",
                "Режим TUN в Mihomo не активен."));
        return (port, tun?.Text("device") ?? "", start);
    }

    static (int, string, string) SingEntry(Settings settings, string mode, JsonObject root)
    {
        var inbounds = root["inbounds"] is JsonArray list ? list.OfType<JsonObject>().ToArray() : [];
        var proxy = inbounds.FirstOrDefault(i => i.Text("type") is "mixed" or "http" &&
            (i.Text("listen") is "127.0.0.1" or "0.0.0.0" or "::1" or "::" ||
             i.Text("listen").Equals("localhost", StringComparison.OrdinalIgnoreCase)));
        if (proxy == null || proxy.Port("listen_port") == 0)
            throw new AdapterError(L10n.T(
                "未找到 sing-box 本机 HTTP 或混合代理端口。",
                "No local HTTP or mixed inbound port was found in sing-box.",
                "В sing-box не найден локальный порт HTTP или mixed."));
        var tun = inbounds.FirstOrDefault(i => i.Text("type") == "tun");
        if (settings.Tun && tun == null)
            throw new AdapterError(L10n.T(
                "配置中未开启 sing-box TUN。",
                "sing-box TUN inbound is not enabled in the configuration.",
                "В конфигурации sing-box не включён TUN."));
        string start = root["route"] is JsonObject route ? route.Text("final") : "";
        if (root["route"]?["rules"] is JsonArray rules)
        {
            // Only a rule covering all TCP traffic for this inbound can override
            // the default. A conditional proxy rule cannot override a direct final.
            foreach (var rule in rules.OfType<JsonObject>())
            {
                if (!CoversSingTcp(rule, mode, proxy.Text("tag"))) continue;
                if (rule.Text("action") is "reject" or "bypass") throw DirectRoute();
                if (rule.Text("action") is not ("" or "route")) continue;
                start = rule.Required("outbound");
                break;
            }
        }
        if (string.IsNullOrWhiteSpace(start))
            throw new AdapterError(L10n.T(
                "无法确认 sing-box 的默认出站节点。",
                "Unable to determine the default sing-box outbound.",
                "Не удалось определить исходящий узел sing-box по умолчанию."));
        return (proxy.Port("listen_port"), tun?.Text("interface_name") ?? "", start);
    }

    static bool CoversSingTcp(JsonObject rule, string mode, string inbound)
    {
        static bool Matches(JsonNode? node, string target) =>
            node is JsonArray list ? list.Any(n => n?.ToString() == target) : node?.ToString() == target;
        bool matches = true;
        foreach (var (key, value) in rule)
        {
            switch (key)
            {
                case "clash_mode": matches &= mode.Equals(rule.Text(key), StringComparison.OrdinalIgnoreCase); break;
                case "inbound": matches &= Matches(value, inbound); break;
                case "network": matches &= Matches(value, "tcp"); break;
                case "port_range" when Matches(value, "0:65535") || Matches(value, "1:65535") || Matches(value, ":65535"): break;
                case "type" when rule.Text(key) == "default": break;
                case "action" or "outbound" or "invert": break;
                default: return false;
            }
        }
        return matches != rule.Flag("invert");
    }

    static string Follow(JsonObject map, string name)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            if (name.Length > 512 || name.Any(char.IsControl) || !seen.Add(name) || seen.Count > 32)
                throw new AdapterError(L10n.T(
                    "策略组名称无效、存在循环或嵌套过深。",
                    "Proxy group name is invalid, cyclic, or nested too deeply.",
                    "Имя группы прокси некорректно, образует цикл или имеет чрезмерную вложенность."));
            if (name.ToUpperInvariant() is "DIRECT" or "REJECT" or "PASS" or "COMPATIBLE" or "BLOCK")
                throw new AdapterError(L10n.T(
                    "当前策略组已选择直连或无可用代理。",
                    "The active proxy group selected DIRECT or has no usable proxy.",
                    "Текущая группа прокси выбрала DIRECT или не имеет доступного узла."));
            if (map[name] is not JsonObject entry || entry.Required("name") != name)
                throw new AdapterError(L10n.T(
                    "控制接口未返回选中的节点或策略组。",
                    "Controller API did not return the selected node or group.",
                    "API управления не вернул выбранный узел или группу."));
            switch (entry.Required("type").ToLowerInvariant())
            {
                case "selector": case "urltest": case "fallback":
                    name = entry.Required("now");
                    if (entry["all"] is not JsonArray choices ||
                        !choices.Any(x => x is JsonValue v && v.TryGetValue<string>(out var s) && s == name))
                        throw new AdapterError(L10n.T(
                            "策略组当前选择与成员列表不一致。",
                            "The group's active selection is not in its member list.",
                            "Текущий выбор группы отсутствует в списке её участников."));
                    break;
                case "shadowsocks": case "ss": case "vless": case "trojan":
                case "vmess": case "hysteria2": case "hy2": case "tuic":
                    if (entry.Text("dialer-proxy") != "" || entry["alive"] != null && !entry.Flag("alive"))
                        throw new AdapterError(L10n.T(
                            "当前节点不可用或需要额外的上游代理。",
                            "The active node is unavailable or requires an upstream dialer proxy.",
                            "Текущий узел недоступен или требует дополнительный вышестоящий прокси."));
                    return name;
                case "loadbalance":
                    throw new AdapterError(L10n.T(
                        "负载均衡没有唯一出口。请改用可确定节点的策略组。",
                        "Load-balance groups do not have a single deterministic exit. Use a deterministic group instead.",
                        "Группы балансировки не имеют единого выхода. Выберите группу с определённым узлом."));
                default:
                    throw new AdapterError(L10n.T(
                        "选中的出站不是受支持的代理节点。",
                        "The selected outbound is not a supported proxy node.",
                        "Выбранный исходящий маршрут не является поддерживаемым прокси-узлом."));
            }
        }
    }
}
