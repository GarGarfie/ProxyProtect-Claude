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
    static volatile string? portableConfig;
    const string ConfigError = "配置或控制接口数据无效。请检查客户端及运行配置。";

    public static string FindConfig(string client)
    {
        try
        {
            if (client == "Mihomo")
            {
                var dir = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                return new[]
                {
                    Path.Combine(dir, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
                    Path.Combine(dir, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yml"),
                    Path.Combine(home, ".config", "mihomo", "config.yaml")
                }.FirstOrDefault(File.Exists) ?? "";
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
                    try { AddConfig(process.MainModule?.FileName); }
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
            bool mihomo = IsMihomo(settings);
            var path = settings.ConfigPath;
            if (string.IsNullOrWhiteSpace(path)) path = FindConfig(settings.Client);
            if (!LocalPath(path))
                throw new AdapterError("请选择本机的代理运行配置文件。");
            var file = new FileInfo(path);
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new AdapterError("不支持链接文件。请直接选择本机运行配置。");
            var timestamp = file.LastWriteTimeUtc;
            byte[] bytes;
            await using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 4096, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                if (input.Length is <= 0 or > ConfigReader.MaxBytes)
                    throw new AdapterError("配置为空或大于 4 MB。");
                bytes = new byte[(int)input.Length];
                await input.ReadExactlyAsync(bytes, token);
            }
            string text;
            try { text = StrictUtf8.GetString(bytes).TrimStart('\uFEFF'); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
            var root = ParseConfig(text, mihomo);
            var (apiPort, secret) = Controller(root, settings);
            int owner = LocalPorts.Owner(apiPort);
            if (owner == 0 || !LocalPorts.IsCore(apiPort, settings.Client))
                throw new AdapterError("控制接口未启动或不属于所选代理内核。");
            if (!mihomo)
            {
                // v2rayN writes its generated JSON before launching sing-box. An unconsumed
                // edit could otherwise select a new, unverified server under the same tag.
                using var core = Process.GetProcessById(owner);
                if (core.StartTime.ToUniversalTime() < timestamp)
                    throw new AdapterError("配置已更改但内核未重新启动，请在 v2rayN 中重新加载当前节点。");
            }

            using var http = LocalClient(apiPort, owner, secret);
            var live = await http.GetStringAsync("/configs", token);
            var proxies = await http.GetStringAsync("/proxies", token);
            var result = Resolve(settings, text, root, live, proxies, apiPort, owner);
            file.Refresh();
            if (!file.Exists || file.LastWriteTimeUtc != timestamp ||
                LocalPorts.Owner(result.Port) != owner || LocalPorts.Owner(apiPort) != owner)
                throw new AdapterError("代理配置或监听进程发生变化，等待重新验证。");
            return result;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (AdapterError) { throw; }
        catch (IOException) { throw new AdapterError("无法读取本机运行配置。请检查文件是否存在或正在切换节点。"); }
        catch (UnauthorizedAccessException) { throw new AdapterError("当前用户无权读取本机运行配置。"); }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException)
        {
            throw new AdapterError("代理控制接口未响应。请检查本机端口与认证设置。");
        }
        catch (Exception) { throw new AdapterError(ConfigError); }
    }

    static bool LocalPath(string path) =>
        path.Length > 3 && Path.IsPathFullyQualified(path) && char.IsAsciiLetter(path[0])
        && path[1] == ':' && !path.AsSpan(2).Contains(':') &&
        new DriveInfo(path[..3]).DriveType == DriveType.Fixed;

    static HttpClient LocalClient(int port, int owner, string secret)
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
                    if (LocalPorts.Owner(port) != owner)
                        throw new AdapterError("控制接口已被其他进程接管。");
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
        "v2rayN" => false,
        _ => throw new AdapterError("未识别代理客户端。")
    };

    static JsonObject ParseConfig(string text, bool mihomo) =>
        mihomo ? ConfigReader.Yaml(text) : ConfigReader.Json(text);

    static (int Port, string Secret) Controller(JsonObject root, Settings settings)
    {
        bool mihomo = IsMihomo(settings);
        var cfg = mihomo ? root : root["experimental"]?["clash_api"] as JsonObject
            ?? throw new AdapterError("请启用 sing-box 本机 Clash API。");
        string configured = cfg.Text(mihomo ? "external-controller" : "external_controller");
        string secret = cfg.Text("secret");
        if (secret.Length > 2048 || secret.Any(char.IsControl))
            throw new AdapterError("控制接口的认证格式无效。");
        int port = ParsePort(settings.Controller == "" ? configured : settings.Controller);
        if (configured != "" && ParsePort(configured) != port)
            throw new AdapterError("控制接口端口与运行配置不一致。");
        return (port, secret);

        static int ParsePort(string value)
        {
            if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) value = value[7..];
            var pair = value.Split(':', 2);
            if (pair.Length != 2 || !(pair[0] == "127.0.0.1" || pair[0].Equals("localhost", StringComparison.OrdinalIgnoreCase)) ||
                !int.TryParse(pair[1], NumberStyles.None, CultureInfo.InvariantCulture, out int port) ||
                port is < 1 or > 65535)
                throw new AdapterError("请启用本机 HTTP 控制接口，格式为 127.0.0.1:端口。");
            return port;
        }
    }

    // Deterministic adapter tests use the exact same parsing and selection path as the live client.
    internal static ProxySnapshot FromDocuments(Settings settings, string text, string live, string proxies)
    {
        try
        {
            var root = ParseConfig(text, IsMihomo(settings));
            return Resolve(settings, text, root, live, proxies, Controller(root, settings).Port, 0);
        }
        catch (AdapterError) { throw; }
        catch (Exception) { throw new AdapterError(ConfigError); }
    }

    static ProxySnapshot Resolve(Settings settings, string text, JsonObject root, string live, string proxies,
        int apiPort, int owner)
    {
        var cfg = ConfigReader.Json(live);
        var mode = cfg.Text("mode").ToLowerInvariant() switch
        {
            "rule" => "Rule",
            "global" => "Global",
            "direct" => throw new AdapterError("代理客户端已切换为直连。请切回规则或全局代理模式。"),
            _ => throw new AdapterError("无法验证当前代理模式。")
        };
        bool mihomo = IsMihomo(settings);
        var map = ConfigReader.Json(proxies)["proxies"] as JsonObject
            ?? throw new AdapterError("控制接口未返回代理列表。");
        var (port, tunName, start) = mihomo
            ? ClashEntry(settings, mode, cfg)
            : SingEntry(settings, mode, root);
        if (mihomo && (map[start] is not JsonObject group ||
            group.Text("type").ToLowerInvariant() is not ("selector" or "urltest" or "fallback" or "loadbalance")))
            throw new AdapterError("请选择当前客户端的策略组，不能直接填入单个节点。");
        if (mihomo && root["mixed-port"] != null && cfg["mixed-port"] != null &&
            root.Port("mixed-port") != cfg.Port("mixed-port"))
            throw new AdapterError("运行中的混合端口与所选配置不一致。请检查当前配置文件。");
        string name = Follow(map, start);
        var active = (JsonObject)map[name]!;
        string field = mihomo ? "name" : "tag";
        var leaves = root[mihomo ? "proxies" : "outbounds"] as JsonArray
            ?? throw new AdapterError("找不到内联节点参数。请使用包含节点的运行配置。");
        var matches = leaves.OfType<JsonObject>().Where(x => x.Text(field) == name).Take(2).ToArray();
        if (matches.Length != 1)
            throw new AdapterError("无法唯一匹配当前节点。暂不支持仅由外部订阅提供的节点。");
        var outbound = OutboundFactory.Create(matches[0], mihomo);
        var protocol = outbound.Required("type");
        var actual = active.Required("type").ToLowerInvariant();
        if (actual != protocol && !(actual == "ss" && protocol == "shadowsocks"))
            throw new AdapterError("运行中的节点类型与本机配置不匹配。");
        var revision = Convert.ToHexString(HMACSHA256.HashData(RevisionKey,
            Encoding.UTF8.GetBytes($"{owner}|{mode}|{apiPort}|{port}|{name.Length}:{name}|{text}")));
        return new ProxySnapshot
        {
            Mode = mode, Node = !mihomo && name == "proxy" ? $"{protocol} · {outbound.Required("server")}" : name,
            Port = port, ApiPort = apiPort, Outbound = outbound, Revision = revision, TunName = tunName, SelectionName = name
        };
    }

    static (int, string, string) ClashEntry(Settings settings, string mode, JsonObject cfg)
    {
        string start = mode == "Global" ? "GLOBAL" : settings.Group;
        if (string.IsNullOrWhiteSpace(start))
            throw new AdapterError("请指定要跟随的 Mihomo 策略组。");
        int port = cfg["mixed-port"] == null ? 0 : cfg.Port("mixed-port");
        if (port == 0) port = cfg.Port("port");
        if (port == 0) throw new AdapterError("Mihomo 的 HTTP 和混合端口均未开启。");
        var tun = cfg["tun"] as JsonObject;
        if (settings.Tun && tun?.Flag("enable") != true)
            throw new AdapterError("未检测到运行中的 Mihomo TUN。");
        return (port, tun?.Text("device") ?? "", start);
    }

    static (int, string, string) SingEntry(Settings settings, string mode, JsonObject root)
    {
        var inbounds = root["inbounds"]?.AsArray().OfType<JsonObject>().ToArray() ?? [];
        var proxy = inbounds.FirstOrDefault(i => i.Text("type") is "mixed" or "http" &&
            i.Text("listen") is "127.0.0.1" or "0.0.0.0" or "localhost");
        if (proxy == null || proxy.Port("listen_port") == 0)
            throw new AdapterError("未找到 sing-box 本机 HTTP 或混合代理端口。");
        var tun = inbounds.FirstOrDefault(i => i.Text("type") == "tun");
        if (settings.Tun && tun == null) throw new AdapterError("配置中未开启 sing-box TUN。");
        string start = root["route"]?["final"]?.GetValue<string>() ?? "";
        if (root["route"]?["rules"] is JsonArray rules)
        {
            var rule = rules.OfType<JsonObject>().FirstOrDefault(
                r => r.Text("clash_mode").Equals(mode, StringComparison.OrdinalIgnoreCase));
            if (rule != null) start = rule.Required("outbound");
        }
        if (string.IsNullOrWhiteSpace(start))
            throw new AdapterError("无法确认 sing-box 的默认出站节点。");
        return (proxy.Port("listen_port"), tun?.Text("interface_name") ?? "", start);
    }

    static string Follow(JsonObject map, string name)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            if (name.Length > 512 || name.Any(char.IsControl) || !seen.Add(name) || seen.Count > 32)
                throw new AdapterError("策略组名称无效、存在循环或嵌套过深。");
            if (name.ToUpperInvariant() is "DIRECT" or "REJECT" or "PASS" or "COMPATIBLE" or "BLOCK")
                throw new AdapterError("当前策略组已选择直连或无可用代理。");
            if (map[name] is not JsonObject entry || entry.Required("name") != name)
                throw new AdapterError("控制接口未返回选中的节点或策略组。");
            switch (entry.Required("type").ToLowerInvariant())
            {
                case "selector": case "urltest": case "fallback":
                    name = entry.Required("now");
                    if (entry["all"] is not JsonArray choices || !choices.Any(x => x?.GetValue<string>() == name))
                        throw new AdapterError("策略组当前选择与成员列表不一致。");
                    break;
                case "shadowsocks": case "ss": case "vless": case "trojan":
                    if (entry.Text("dialer-proxy") != "" || entry["alive"] != null && !entry.Flag("alive"))
                        throw new AdapterError("当前节点不可用或需要额外的上游代理。");
                    return name;
                case "loadbalance":
                    throw new AdapterError("负载均衡没有唯一出口。请改用可确定节点的策略组。");
                default: throw new AdapterError("选中的出站不是受支持的代理节点。");
            }
        }
    }
}
