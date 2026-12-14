using System.Text.Json.Nodes;

namespace RouteProtect.Core;

/// <summary>Extract one leaf only. Never copy client routes, file paths, scripts or other outbounds.</summary>
internal static class OutboundFactory
{
    public static JsonObject Create(JsonObject leaf, bool mihomo)
    {
        string type = leaf.Text("type").ToLowerInvariant() switch
        {
            "ss" or "shadowsocks" => "shadowsocks",
            "vless" => "vless",
            "trojan" => "trojan",
            _ => throw new AdapterError("该节点协议尚未支持。请选择 Shadowsocks、VLESS 或 Trojan。")
        };
        if (leaf.Text("dialer-proxy") != "" || leaf.Text("detour") != "" ||
            leaf["transport"] != null || leaf["shadow-tls-opts"] != null ||
            leaf["restls-opts"] != null || leaf["jls-opts"] != null ||
            leaf["multiplex"] is JsonObject mux && mux.Flag("enabled") ||
            leaf["smux"] is JsonObject smux && smux.Flag("enabled"))
            throw new AdapterError("暂不支持链式代理、复用或额外传输层。");
        string network = leaf.Text("network");
        if (network is not ("" or "tcp"))
            throw new AdapterError("当前仅支持 TCP 节点。");

        int port = leaf.Port(mihomo ? "port" : "server_port");
        if (port == 0) throw new AdapterError("节点端口为空。");
        var outbound = new JsonObject
        {
            ["type"] = type,
            ["tag"] = "proxy",
            ["server"] = Host(leaf.Required("server")),
            ["server_port"] = port,
            ["network"] = "tcp",
        };

        if (type == "shadowsocks") ConfigureShadowsocks(leaf, outbound, mihomo);
        else ConfigureTls(leaf, outbound, mihomo, type);
        return outbound;
    }

    static string Host(string host)
    {
        if (host.Length > 253 || host.Contains('%') ||
            Uri.CheckHostName(host) is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            throw new AdapterError("服务器地址或 TLS 主机名无效。");
        return host;
    }

    static void ConfigureShadowsocks(JsonObject leaf, JsonObject outbound, bool mihomo)
    {
        string method = leaf.Required(mihomo ? "cipher" : "method").ToLowerInvariant();
        if (method is not ("aes-128-gcm" or "aes-192-gcm" or "aes-256-gcm"
            or "chacha20-ietf-poly1305" or "xchacha20-ietf-poly1305"
            or "2022-blake3-aes-128-gcm" or "2022-blake3-aes-256-gcm"
            or "2022-blake3-chacha20-poly1305"))
            throw new AdapterError("仅支持已验证的 Shadowsocks AEAD 加密方式。");
        outbound["method"] = method;
        outbound["password"] = leaf.Required("password");
        var plugin = leaf.Text("plugin");
        if (plugin == "") return;

        string mode = "", host = "";
        if (mihomo && plugin == "obfs" && leaf["plugin-opts"] is JsonObject opts)
        {
            mode = opts.Text("mode");
            host = opts.Text("host");
        }
        else if (!mihomo && plugin == "obfs-local")
        {
            foreach (var pair in leaf.Required("plugin_opts").Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var item = pair.Split('=', 2);
                if (item.Length != 2 || item[1].Length == 0)
                    throw new AdapterError("obfs-local 配置不完整。");
                if (item[0] == "obfs" && mode == "") mode = item[1];
                else if (item[0] == "obfs-host" && host == "") host = item[1];
                else throw new AdapterError("obfs-local 配置含有未支持的选项。");
            }
        }
        if (mode is not ("http" or "tls"))
            throw new AdapterError("仅支持 obfs-local 的 HTTP 或 TLS 模式。");
        outbound["plugin"] = "obfs-local";
        outbound["plugin_opts"] = $"obfs={mode}" + (host.Length == 0 ? "" : $";obfs-host={Host(host)}");
    }

    static void ConfigureTls(JsonObject leaf, JsonObject outbound, bool mihomo, string type)
    {
        JsonObject source = mihomo ? leaf : leaf["tls"] as JsonObject ?? new JsonObject();
        if (mihomo && type == "vless" && !leaf.Flag("tls") ||
            !mihomo && !source.Flag("enabled") ||
            source.Flag(mihomo ? "skip-cert-verify" : "insecure") ||
            source.Flag("disable_sni") || source["reality"] != null || source["reality-opts"] != null ||
            source["ech"] != null || source["ech-opts"] != null ||
            source["certificate"] != null || source["certificate_path"] != null ||
            source["certificate_public_key_sha256"] != null || source["certificate_sha256"] != null ||
            source["client_certificate"] != null || source["client_certificate_path"] != null ||
            source["client-cert"] != null || source.Text("fingerprint") != "" ||
            source.Text("name-cert-verify") != "" || leaf.Text("encryption") is not ("" or "none"))
            throw new AdapterError("仅支持启用标准 TLS 证书校验的 TCP 节点，不支持 Reality 或自定义证书。");

        if (type == "vless")
        {
            if (!Guid.TryParseExact(leaf.Text("uuid"), "D", out Guid uuid) || uuid == Guid.Empty)
                throw new AdapterError("VLESS 身份参数无效。");
            outbound["uuid"] = uuid.ToString("D");
            string flow = leaf.Text("flow");
            if (flow == "xtls-rprx-vision") outbound["flow"] = flow;
            else if (flow != "") throw new AdapterError("VLESS 流控方式暂未支持。");
        }
        else outbound["password"] = leaf.Required("password");

        string serverName = source.Text(mihomo ? (type == "trojan" ? "sni" : "servername") : "server_name");
        var tls = new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = Host(serverName == "" ? leaf.Required("server") : serverName)
        };
        if (source["alpn"] is JsonArray list)
        {
            var alpn = new JsonArray();
            foreach (var item in list)
            {
                string? value = item?.GetValue<string>();
                if (value is not ("h2" or "http/1.1")) throw new AdapterError("ALPN 配置暂未支持。");
                alpn.Add(value);
            }
            tls["alpn"] = alpn;
        }
        else if (source["alpn"] != null) throw new AdapterError("ALPN 必须为列表。");
        string fingerprint = mihomo ? source.Text("client-fingerprint")
            : source["utls"] is JsonObject utls && utls.Flag("enabled") ? utls.Required("fingerprint") : "";
        if (fingerprint != "")
        {
            if (fingerprint is not ("chrome" or "firefox" or "safari" or "ios" or "android" or "edge"))
                throw new AdapterError("该 TLS 指纹选项暂未支持。");
            tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fingerprint };
        }
        outbound["tls"] = tls;
    }
}
