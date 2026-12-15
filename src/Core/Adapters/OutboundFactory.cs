using System.Globalization;
using System.Text.Json.Nodes;

namespace RouteProtect.Core;

/// <summary>Extract one leaf only. Never copy client routes, file paths, scripts or other outbounds.</summary>
internal static class OutboundFactory
{
    public static string TransportProtocol(JsonObject outbound) =>
        outbound.Text("type").ToLowerInvariant() is "hysteria2" or "tuic" ? "udp" : "tcp";

    public static JsonObject Create(JsonObject leaf, bool mihomo)
    {
        string type = leaf.Text("type").ToLowerInvariant() switch
        {
            "ss" or "shadowsocks" => "shadowsocks",
            "vless" => "vless",
            "trojan" => "trojan",
            "vmess" => "vmess",
            "hysteria2" or "hy2" => "hysteria2",
            "tuic" => "tuic",
            _ => throw new AdapterError("该节点协议尚未支持。支持 Shadowsocks、VLESS、Trojan、VMess、Hysteria2 和 TUIC。")
        };

        RejectUnsupportedWrappers(leaf);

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

        switch (type)
        {
            case "shadowsocks":
                if (HasValue(leaf["transport"]) || leaf.Text("network") is not ("" or "tcp"))
                    throw new AdapterError("Shadowsocks 当前仅支持标准 TCP 或 obfs-local 节点。");
                ConfigureShadowsocks(leaf, outbound, mihomo);
                break;
            case "vless":
                ConfigureVless(leaf, outbound, mihomo);
                break;
            case "trojan":
                ConfigureTrojan(leaf, outbound, mihomo);
                break;
            case "vmess":
                ConfigureVmess(leaf, outbound, mihomo);
                break;
            case "hysteria2":
                ConfigureHysteria2(leaf, outbound, mihomo);
                break;
            case "tuic":
                ConfigureTuic(leaf, outbound, mihomo);
                break;
        }
        return outbound;
    }

    public static JsonObject CreateFromXray(JsonObject leaf)
    {
        if (leaf["proxySettings"] is JsonObject ps && ps.Text("tag") != "" ||
            leaf["mux"] is JsonObject mux && mux.Flag("enabled"))
            throw new AdapterError("暂不支持链式代理或复用。");

        string type = leaf.Text("protocol").ToLowerInvariant() switch
        {
            "shadowsocks" => "shadowsocks",
            "vless" => "vless",
            "trojan" => "trojan",
            "vmess" => "vmess",
            _ => throw new AdapterError("该 Xray 节点协议尚未支持。支持 Shadowsocks、VLESS、Trojan 和 VMess。")
        };

        var settings = leaf["settings"] as JsonObject
            ?? throw new AdapterError("Xray 节点缺少 settings 参数。");
        var stream = leaf["streamSettings"] switch
        {
            null => null,
            JsonObject obj => obj,
            _ => throw new AdapterError("Xray 节点 streamSettings 格式无效。")
        };
        if (stream?["sockopt"] is JsonObject sockopt && sockopt.Text("dialerProxy") != "")
            throw new AdapterError("暂不支持链式代理。");

        string server;
        int port;
        JsonObject? user = null;
        JsonObject? serverEntry = null;

        if (type is "vless" or "vmess")
        {
            if (settings["vnext"] is not JsonArray vnext || vnext.Count != 1 || vnext[0] is not JsonObject entry)
                throw new AdapterError("Xray 节点 vnext 配置无效。");
            server = Host(entry.Required("address"));
            port = entry.Port("port");
            if (entry["users"] is not JsonArray users || users.Count != 1 || users[0] is not JsonObject u)
                throw new AdapterError("Xray 节点用户信息无效。");
            user = u;
        }
        else
        {
            if (settings["servers"] is not JsonArray servers || servers.Count != 1 || servers[0] is not JsonObject entry)
                throw new AdapterError("Xray 节点 servers 配置无效。");
            server = Host(entry.Required("address"));
            port = entry.Port("port");
            serverEntry = entry;
        }

        if (port == 0) throw new AdapterError("节点端口为空。");
        var outbound = new JsonObject
        {
            ["type"] = type,
            ["tag"] = "proxy",
            ["server"] = server,
            ["server_port"] = port,
            ["network"] = "tcp",
        };

        var transport = BuildXrayTransport(stream, type);
        string security = stream?.Text("security").ToLowerInvariant() ?? "";

        if (type == "shadowsocks")
        {
            if (transport != null || security is not ("" or "none"))
                throw new AdapterError("Xray Shadowsocks 仅支持标准 TCP 传输。");
            string method = ValidateShadowsocksMethod(serverEntry!.Required("method"));
            outbound["method"] = method;
            outbound["password"] = serverEntry!.Required("password");
            return outbound;
        }

        if (type == "vless")
        {
            RejectVlessEncryption(user!);
            outbound["uuid"] = ParseUuid(user!.Text("id"), "VLESS");
            string flow = user!.Text("flow");
            if (flow == "xtls-rprx-vision")
            {
                if (transport != null) throw new AdapterError("VLESS 流控仅支持纯 TCP 传输。");
                outbound["flow"] = flow;
            }
            else if (flow != "") throw new AdapterError("VLESS 流控方式暂未支持。");
            if (security is not ("tls" or "reality"))
                throw new AdapterError("VLESS 节点必须启用标准 TLS 或 Reality。");
        }
        else if (type == "trojan")
        {
            outbound["password"] = serverEntry!.Required("password");
            if (security != "tls")
                throw new AdapterError("Trojan 节点必须启用标准 TLS 证书校验。");
        }
        else // vmess
        {
            outbound["uuid"] = ParseUuid(user!.Text("id"), "VMess");
            outbound["security"] = ValidateVmessSecurity(user!.Text("security"));
            outbound["alter_id"] = ValidateAlterId(user!["alterId"] ?? user!["alter_id"]);
            if (security is not ("" or "none" or "tls"))
                throw new AdapterError("VMess 仅支持标准 TLS 或无 TLS 传输。");
        }

        if (security == "tls")
            outbound["tls"] = BuildXrayTls(stream?["tlsSettings"], server);
        else if (security == "reality")
            outbound["tls"] = BuildXrayReality(stream?["realitySettings"], server);

        if (transport != null) outbound["transport"] = transport;
        return outbound;
    }

    static void RejectUnsupportedWrappers(JsonObject leaf)
    {
        if (leaf.Text("dialer-proxy") != "" || leaf.Text("detour") != "" ||
            HasValue(leaf["shadow-tls-opts"]) || HasValue(leaf["restls-opts"]) || HasValue(leaf["jls-opts"]) ||
            leaf["multiplex"] is JsonObject mux && mux.Flag("enabled") ||
            leaf["smux"] is JsonObject smux && smux.Flag("enabled"))
            throw new AdapterError("暂不支持链式代理、复用或额外传输层。");
    }

    static string Host(string host)
    {
        if (host.Length > 253 || host.Contains('%') ||
            Uri.CheckHostName(host) is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            throw new AdapterError("服务器地址或 TLS 主机名无效。");
        return host;
    }

    static string ParseUuid(string raw, string protocol)
    {
        if (!Guid.TryParseExact(raw, "D", out Guid uuid) || uuid == Guid.Empty)
            throw new AdapterError($"{protocol} 身份参数无效。");
        return uuid.ToString("D");
    }

    static string ValidateShadowsocksMethod(string raw)
    {
        string method = raw.ToLowerInvariant();
        if (method is not ("aes-128-gcm" or "aes-192-gcm" or "aes-256-gcm"
            or "chacha20-ietf-poly1305" or "xchacha20-ietf-poly1305"
            or "2022-blake3-aes-128-gcm" or "2022-blake3-aes-256-gcm"
            or "2022-blake3-chacha20-poly1305"))
            throw new AdapterError("仅支持已验证的 Shadowsocks AEAD 加密方式。");
        return method;
    }

    static string ValidateVmessSecurity(string raw)
    {
        string security = raw == "" ? "auto" : raw.ToLowerInvariant();
        if (security is not ("auto" or "aes-128-gcm" or "chacha20-poly1305" or "zero" or "none"))
            throw new AdapterError("VMess 加密方式暂未支持。");
        return security;
    }

    static int ValidateAlterId(JsonNode? node)
    {
        if (node is null) return 0;
        int alterId = ParseNonNegativeInt(node, "VMess alter_id 无效。");
        if (alterId != 0) throw new AdapterError("仅支持 VMess AEAD（alter_id 必须为 0）。");
        return 0;
    }

    static int ParseNonNegativeInt(JsonNode node, string error)
    {
        if (node is not JsonValue v ||
            !int.TryParse(v.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out int n) || n < 0)
            throw new AdapterError(error);
        return n;
    }

    static void RejectVlessEncryption(JsonObject source)
    {
        if (source["encryption"] is { } enc &&
            !(enc is JsonValue ev && ev.TryGetValue<string>(out var es) && es is "" or "none"))
            throw new AdapterError("VLESS 加密参数暂未支持。");
    }

    static string ValidateRealityPublicKey(string key)
    {
        if (key.Length is not (43 or 44) || key.Any(char.IsControl))
            throw new AdapterError("Reality 公钥格式无效。");
        string standard = key.Replace('-', '+').Replace('_', '/');
        if (standard.Length == 43) standard += "=";
        try
        {
            if (Convert.FromBase64String(standard).Length != 32)
                throw new AdapterError("Reality 公钥长度无效。");
        }
        catch (FormatException) { throw new AdapterError("Reality 公钥格式无效。"); }
        return key;
    }

    static string ValidateRealityShortId(string shortId)
    {
        if (shortId.Length == 0) return "";
        if (shortId.Length > 16 || !shortId.All(Uri.IsHexDigit))
            throw new AdapterError("Reality short_id 格式无效。");
        return shortId;
    }

    static string ValidateUtlsFingerprint(string fingerprint)
    {
        if (fingerprint is not ("chrome" or "firefox" or "safari" or "ios" or "android" or "edge" or "randomized"))
            throw new AdapterError("该 TLS 指纹选项暂未支持。");
        return fingerprint;
    }

    static void ConfigureShadowsocks(JsonObject leaf, JsonObject outbound, bool mihomo)
    {
        outbound["method"] = ValidateShadowsocksMethod(leaf.Required(mihomo ? "cipher" : "method"));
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

    static void ConfigureVless(JsonObject leaf, JsonObject outbound, bool mihomo)
    {
        RejectVlessEncryption(leaf);
        outbound["uuid"] = ParseUuid(leaf.Text("uuid"), "VLESS");
        var transport = BuildTransport(leaf, mihomo, allowHttpUpgrade: true);
        string flow = leaf.Text("flow");
        if (flow == "xtls-rprx-vision")
        {
            if (transport != null) throw new AdapterError("VLESS 流控仅支持纯 TCP 传输。");
            outbound["flow"] = flow;
        }
        else if (flow != "") throw new AdapterError("VLESS 流控方式暂未支持。");

        outbound["tls"] = BuildTls(leaf, mihomo, type: "vless", allowReality: true, allowH3Alpn: false);
        if (transport != null) outbound["transport"] = transport;
    }

    static void ConfigureTrojan(JsonObject leaf, JsonObject outbound, bool mihomo)
    {
        outbound["password"] = leaf.Required("password");
        var transport = BuildTransport(leaf, mihomo, allowHttpUpgrade: false);
        outbound["tls"] = BuildTls(leaf, mihomo, type: "trojan", allowReality: false, allowH3Alpn: false);
        if (transport != null) outbound["transport"] = transport;
    }

    static void ConfigureVmess(JsonObject leaf, JsonObject outbound, bool mihomo)
    {
        outbound["uuid"] = ParseUuid(leaf.Text("uuid"), "VMess");
        string rawSecurity = mihomo
            ? (leaf.Text("cipher") is { Length: > 0 } c ? c : leaf.Text("security"))
            : leaf.Text("security");
        outbound["security"] = ValidateVmessSecurity(rawSecurity);
        outbound["alter_id"] = ValidateAlterId(mihomo ? (leaf["alterId"] ?? leaf["alter_id"]) : leaf["alter_id"]);

        var transport = BuildTransport(leaf, mihomo, allowHttpUpgrade: true);
        bool tlsEnabled;
        if (mihomo)
        {
            tlsEnabled = leaf.Flag("tls");
        }
        else
        {
            if (leaf["tls"] is null) tlsEnabled = false;
            else if (leaf["tls"] is JsonObject tlsObj) tlsEnabled = tlsObj.Flag("enabled");
            else throw new AdapterError("VMess TLS 配置格式无效。");
        }
        if (tlsEnabled)
            outbound["tls"] = BuildTls(leaf, mihomo, type: "vmess", allowReality: false, allowH3Alpn: false);
        if (transport != null) outbound["transport"] = transport;
    }

    static void ConfigureHysteria2(JsonObject leaf, JsonObject outbound, bool mihomo)
    {
        if (HasValue(leaf["transport"]) || leaf.Text("network") is not ("" or "tcp" or "udp"))
            throw new AdapterError("Hysteria2 不支持额外传输层配置。");
        outbound["password"] = leaf.Required("password");

        if (leaf["obfs"] is JsonObject obfsObj)
        {
            if (HasValue(obfsObj))
            {
                string obfsType = obfsObj.Required("type").ToLowerInvariant();
                if (obfsType != "salamander")
                    throw new AdapterError("Hysteria2 仅支持 salamander 混淆。");
                outbound["obfs"] = new JsonObject
                {
                    ["type"] = "salamander",
                    ["password"] = obfsObj.Required("password")
                };
            }
        }
        else if (mihomo && leaf.Text("obfs") is { Length: > 0 } obfsName)
        {
            if (!obfsName.Equals("salamander", StringComparison.OrdinalIgnoreCase))
                throw new AdapterError("Hysteria2 仅支持 salamander 混淆。");
            outbound["obfs"] = new JsonObject
            {
                ["type"] = "salamander",
                ["password"] = leaf.Required("obfs-password")
            };
        }
        else if (HasValue(leaf["obfs"]))
        {
            throw new AdapterError("Hysteria2 混淆配置格式无效。");
        }

        outbound["tls"] = BuildTls(leaf, mihomo, type: "hysteria2", allowReality: false, allowH3Alpn: true);
    }

    static void ConfigureTuic(JsonObject leaf, JsonObject outbound, bool mihomo)
    {
        if (HasValue(leaf["transport"]) || leaf.Text("network") is not ("" or "tcp" or "udp"))
            throw new AdapterError("TUIC 不支持额外传输层配置。");
        outbound["uuid"] = ParseUuid(leaf.Text("uuid"), "TUIC");
        outbound["password"] = leaf.Required("password");

        string cc = (mihomo
            ? (leaf.Text("congestion-controller") is { Length: > 0 } m ? m : leaf.Text("congestion_control"))
            : leaf.Text("congestion_control")).ToLowerInvariant();
        if (cc != "")
        {
            if (cc is not ("cubic" or "new_reno" or "bbr"))
                throw new AdapterError("TUIC 拥塞控制算法暂未支持。");
            outbound["congestion_control"] = cc;
        }

        string relay = (mihomo
            ? (leaf.Text("udp-relay-mode") is { Length: > 0 } r ? r : leaf.Text("udp_relay_mode"))
            : leaf.Text("udp_relay_mode")).ToLowerInvariant();
        if (relay != "")
        {
            if (relay is not ("native" or "quic"))
                throw new AdapterError("TUIC UDP 转发模式暂未支持。");
            outbound["udp_relay_mode"] = relay;
        }

        outbound["tls"] = BuildTls(leaf, mihomo, type: "tuic", allowReality: false, allowH3Alpn: true);
    }

    static bool HasValue(JsonNode? node) => node switch
    {
        null => false,
        JsonValue v => !(v.TryGetValue<string>(out var s) && s.Length == 0),
        JsonArray a => a.Count > 0,
        JsonObject o => o.Any(kv => HasValue(kv.Value)),
        _ => true
    };

    static bool FeatureEnabled(JsonNode? node) => node switch
    {
        null => false,
        JsonObject obj => obj["enabled"] != null ? obj.Flag("enabled") : obj.Any(kv => HasValue(kv.Value)),
        _ => true
    };

    static bool OptsEnabled(JsonNode? node) => node switch
    {
        null => false,
        JsonObject obj when obj["enable"] != null => obj.Flag("enable"),
        JsonObject obj when obj["enabled"] != null => obj.Flag("enabled"),
        _ => HasValue(node)
    };

    static JsonObject BuildTls(JsonObject leaf, bool mihomo, string type, bool allowReality, bool allowH3Alpn)
    {
        JsonObject source = mihomo ? leaf : leaf["tls"] as JsonObject ?? new JsonObject();

        bool hasReality = false;
        string realityPubKey = "", realityShortId = "";

        if (mihomo)
        {
            if (OptsEnabled(source["reality-opts"]))
            {
                if (!allowReality || source["reality-opts"] is not JsonObject ro)
                    throw new AdapterError("该节点协议不支持 Reality 配置。");
                realityPubKey = ValidateRealityPublicKey(ro.Required("public-key"));
                realityShortId = ValidateRealityShortId(ro.Text("short-id"));
                hasReality = true;
            }
            if (FeatureEnabled(source["reality"]))
                throw new AdapterError("Mihomo 节点 Reality 参数格式无效。");
        }
        else
        {
            if (OptsEnabled(source["reality-opts"]))
                throw new AdapterError("sing-box 节点 Reality 参数格式无效。");
            if (source["reality"] is JsonObject r)
            {
                if (r["enabled"] != null)
                {
                    if (r.Flag("enabled"))
                    {
                        if (!allowReality) throw new AdapterError("该节点协议不支持 Reality 配置。");
                        realityPubKey = ValidateRealityPublicKey(r.Required("public_key"));
                        realityShortId = ValidateRealityShortId(r.Text("short_id"));
                        hasReality = true;
                    }
                }
                else if (r.Any(kv => HasValue(kv.Value)))
                {
                    throw new AdapterError("Reality 配置缺少 enabled 开关。");
                }
            }
            else if (source["reality"] != null)
            {
                throw new AdapterError("Reality 配置格式无效。");
            }
        }

        if (mihomo && type == "vless" && !leaf.Flag("tls") && !hasReality ||
            !mihomo && !source.Flag("enabled") ||
            source.Flag(mihomo ? "skip-cert-verify" : "insecure") ||
            source.Flag("disable_sni") ||
            FeatureEnabled(source["ech"]) || OptsEnabled(source["ech-opts"]) ||
            HasValue(source["certificate"]) || HasValue(source["certificate_path"]) ||
            HasValue(source["certificate_public_key_sha256"]) || HasValue(source["certificate_sha256"]) ||
            HasValue(source["client_certificate"]) || HasValue(source["client_certificate_path"]) ||
            HasValue(source["client-cert"]) || HasValue(source["fingerprint"]) ||
            HasValue(source["name-cert-verify"]))
            throw new AdapterError("仅支持启用标准 TLS 证书校验或已验证 Reality 的节点，不支持跳过校验或自定义证书。");

        string serverName;
        if (mihomo)
        {
            serverName = type is "trojan" or "hysteria2" or "tuic"
                ? (source.Text("sni") is { Length: > 0 } s ? s : source.Text("servername"))
                : (source.Text("servername") is { Length: > 0 } sn ? sn : source.Text("sni"));
        }
        else
        {
            serverName = source.Text("server_name");
        }

        var tls = new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = Host(serverName == "" ? leaf.Required("server") : serverName)
        };

        if (source["alpn"] is JsonArray list)
        {
            var alpn = BuildAlpn(list, allowH3Alpn);
            if (alpn.Count > 0) tls["alpn"] = alpn;
        }
        else if (source["alpn"] != null) throw new AdapterError("ALPN 必须为列表。");

        string fingerprint = mihomo
            ? source.Text("client-fingerprint")
            : source["utls"] is JsonObject utls && utls.Flag("enabled") ? utls.Required("fingerprint") : "";
        if (hasReality)
        {
            if (fingerprint == "") fingerprint = "chrome";
            var reality = new JsonObject
            {
                ["enabled"] = true,
                ["public_key"] = realityPubKey
            };
            if (realityShortId != "") reality["short_id"] = realityShortId;
            tls["reality"] = reality;
        }
        if (fingerprint != "")
        {
            tls["utls"] = new JsonObject
            {
                ["enabled"] = true,
                ["fingerprint"] = ValidateUtlsFingerprint(fingerprint)
            };
        }
        return tls;
    }

    static JsonArray BuildAlpn(JsonArray list, bool allowH3)
    {
        var alpn = new JsonArray();
        foreach (var item in list)
        {
            string? value = item is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
            bool ok = value is "h2" or "http/1.1" || (allowH3 && value == "h3");
            if (!ok) throw new AdapterError("ALPN 配置暂未支持。");
            alpn.Add(value);
        }
        return alpn;
    }

    static JsonObject? BuildTransport(JsonObject leaf, bool mihomo, bool allowHttpUpgrade)
    {
        if (mihomo)
        {
            string network = leaf.Text("network").ToLowerInvariant();
            if (network is "" or "tcp") return null;
            if (network == "ws")
            {
                var opts = leaf["ws-opts"] as JsonObject;
                if (opts != null && opts.Flag("v2ray-http-upgrade"))
                {
                    if (!allowHttpUpgrade) throw new AdapterError("该协议暂不支持 HTTPUpgrade 传输层。");
                    return BuildHttpUpgrade(
                        host: ExtractHostHeader(opts["headers"] as JsonObject),
                        path: opts.Text("path"),
                        headers: opts["headers"] as JsonObject);
                }
                return BuildWs(
                    path: opts?.Text("path") ?? "",
                    headers: opts?["headers"] as JsonObject,
                    maxEarlyDataNode: opts?["max-early-data"],
                    earlyDataHeaderName: opts?.Text("early-data-header-name") ?? "");
            }
            if (network == "grpc")
            {
                var opts = leaf["grpc-opts"] as JsonObject;
                return BuildGrpc(opts?.Text("grpc-service-name") ?? "");
            }
            if (network == "httpupgrade")
            {
                if (!allowHttpUpgrade) throw new AdapterError("该协议暂不支持 HTTPUpgrade 传输层。");
                var opts = leaf["httpupgrade-opts"] as JsonObject ?? leaf["ws-opts"] as JsonObject;
                string host = opts?.Text("host") ?? "";
                if (host == "") host = ExtractHostHeader(opts?["headers"] as JsonObject);
                return BuildHttpUpgrade(host, opts?.Text("path") ?? "", opts?["headers"] as JsonObject);
            }
            throw new AdapterError("暂不支持该传输层协议。支持 TCP、WebSocket、gRPC 和 HTTPUpgrade。");
        }

        if (leaf.Text("network") is not ("" or "tcp"))
            throw new AdapterError("当前仅支持 TCP 承载节点。");
        if (leaf["transport"] is null) return null;
        if (leaf["transport"] is not JsonObject t)
            throw new AdapterError("传输层配置格式无效。");
        if (!HasValue(t)) return null;

        string transportType = t.Text("type").ToLowerInvariant();
        return transportType switch
        {
            "" => null,
            "ws" => BuildWs(
                path: t.Text("path"),
                headers: t["headers"] as JsonObject,
                maxEarlyDataNode: t["max_early_data"],
                earlyDataHeaderName: t.Text("early_data_header_name")),
            "grpc" => BuildGrpc(t.Text("service_name")),
            "httpupgrade" => allowHttpUpgrade
                ? BuildHttpUpgrade(t.Text("host"), t.Text("path"), t["headers"] as JsonObject)
                : throw new AdapterError("该协议暂不支持 HTTPUpgrade 传输层。"),
            _ => throw new AdapterError("暂不支持该传输层协议。支持 TCP、WebSocket、gRPC 和 HTTPUpgrade。")
        };
    }

    static JsonObject? BuildXrayTransport(JsonObject? stream, string protocol)
    {
        string net = stream?.Text("network").ToLowerInvariant() ?? "";
        if (net is "" or "tcp" or "raw")
        {
            var tcp = stream?["tcpSettings"] as JsonObject ?? stream?["rawSettings"] as JsonObject;
            string headerType = tcp?["header"] is JsonObject hdr ? hdr.Text("type").ToLowerInvariant() : "";
            if (headerType is not ("" or "none"))
                throw new AdapterError("暂不支持 Xray TCP 伪装头。");
            return null;
        }
        if (protocol == "shadowsocks")
            throw new AdapterError("Shadowsocks 暂不支持额外传输层。");
        if (net == "ws")
        {
            var ws = stream?["wsSettings"] as JsonObject;
            var headers = CloneHeadersWithOptionalHost(ws?["headers"] as JsonObject, ws?.Text("host") ?? "");
            return BuildWs(ws?.Text("path") ?? "", headers, null, "");
        }
        if (net == "grpc")
        {
            var grpc = stream?["grpcSettings"] as JsonObject;
            return BuildGrpc(grpc?.Text("serviceName") ?? "");
        }
        if (net == "httpupgrade")
        {
            if (protocol is not ("vless" or "vmess"))
                throw new AdapterError("该协议暂不支持 HTTPUpgrade 传输层。");
            var up = stream?["httpupgradeSettings"] as JsonObject;
            string host = up?.Text("host") ?? "";
            if (host == "") host = ExtractHostHeader(up?["headers"] as JsonObject);
            return BuildHttpUpgrade(host, up?.Text("path") ?? "", up?["headers"] as JsonObject);
        }
        throw new AdapterError("暂不支持该 Xray 传输层协议。支持 TCP、WebSocket、gRPC 和 HTTPUpgrade。");
    }

    static JsonObject BuildXrayTls(JsonNode? node, string defaultServer)
    {
        var tlsSettings = node switch
        {
            null => new JsonObject(),
            JsonObject o => o,
            _ => throw new AdapterError("Xray TLS 配置格式无效。")
        };
        if (tlsSettings.Flag("allowInsecure") || tlsSettings.Flag("disableSystemRoot") ||
            HasValue(tlsSettings["certificates"]) ||
            HasValue(tlsSettings["pinnedPeerCertificateChainSha256"]) ||
            HasValue(tlsSettings["pinnedPeerCertSha256"]) ||
            HasValue(tlsSettings["echConfigList"]))
            throw new AdapterError("仅支持启用标准 TLS 证书校验的节点，不支持跳过校验或自定义证书。");

        string serverName = tlsSettings.Text("serverName");
        var tls = new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = Host(serverName == "" ? defaultServer : serverName)
        };
        if (tlsSettings["alpn"] is JsonArray list)
        {
            var alpn = BuildAlpn(list, allowH3: false);
            if (alpn.Count > 0) tls["alpn"] = alpn;
        }
        else if (tlsSettings["alpn"] != null) throw new AdapterError("ALPN 必须为列表。");

        string fp = tlsSettings.Text("fingerprint");
        if (fp != "")
        {
            tls["utls"] = new JsonObject
            {
                ["enabled"] = true,
                ["fingerprint"] = ValidateUtlsFingerprint(fp)
            };
        }
        return tls;
    }

    static JsonObject BuildXrayReality(JsonNode? node, string defaultServer)
    {
        if (node is not JsonObject r)
            throw new AdapterError("Xray Reality 配置缺失或格式无效。");
        string serverName = r.Text("serverName");
        string pubKey = ValidateRealityPublicKey(r.Required("publicKey"));
        string shortId = ValidateRealityShortId(r.Text("shortId"));
        string fp = r.Text("fingerprint");
        if (fp == "") fp = "chrome";

        var reality = new JsonObject
        {
            ["enabled"] = true,
            ["public_key"] = pubKey
        };
        if (shortId != "") reality["short_id"] = shortId;
        return new JsonObject
        {
            ["enabled"] = true,
            ["server_name"] = Host(serverName == "" ? defaultServer : serverName),
            ["utls"] = new JsonObject
            {
                ["enabled"] = true,
                ["fingerprint"] = ValidateUtlsFingerprint(fp)
            },
            ["reality"] = reality
        };
    }

    static JsonObject BuildWs(string path, JsonObject? headers, JsonNode? maxEarlyDataNode, string earlyDataHeaderName)
    {
        var transport = new JsonObject { ["type"] = "ws" };
        if (path != "")
        {
            ValidateTransportPath(path);
            transport["path"] = path;
        }
        var cleanHeaders = SanitizeHeaders(headers, excludeHost: false);
        if (cleanHeaders != null) transport["headers"] = cleanHeaders;
        if (maxEarlyDataNode != null)
        {
            int maxEarlyData = ParseNonNegativeInt(maxEarlyDataNode, "WebSocket max_early_data 无效。");
            if (maxEarlyData > 65536) throw new AdapterError("WebSocket max_early_data 超出范围。");
            if (maxEarlyData > 0) transport["max_early_data"] = maxEarlyData;
        }
        if (earlyDataHeaderName != "")
        {
            ValidateHeaderName(earlyDataHeaderName);
            transport["early_data_header_name"] = earlyDataHeaderName;
        }
        return transport;
    }

    static JsonObject BuildGrpc(string serviceName)
    {
        var transport = new JsonObject { ["type"] = "grpc" };
        if (serviceName != "")
        {
            if (serviceName.Length > 256 || serviceName.Any(char.IsControl))
                throw new AdapterError("gRPC service_name 无效。");
            transport["service_name"] = serviceName;
        }
        return transport;
    }

    static JsonObject BuildHttpUpgrade(string host, string path, JsonObject? headers)
    {
        var transport = new JsonObject { ["type"] = "httpupgrade" };
        if (host != "") transport["host"] = Host(host);
        if (path != "")
        {
            ValidateTransportPath(path);
            transport["path"] = path;
        }
        var cleanHeaders = SanitizeHeaders(headers, excludeHost: host != "");
        if (cleanHeaders != null) transport["headers"] = cleanHeaders;
        return transport;
    }

    static void ValidateTransportPath(string path)
    {
        if (path.Length > 1024 || path.Any(char.IsControl))
            throw new AdapterError("传输层路径参数无效。");
    }

    static void ValidateHeaderName(string name)
    {
        if (name.Length is 0 or > 128 || name.Any(c => char.IsControl(c) || c == ':' || char.IsWhiteSpace(c)))
            throw new AdapterError("传输层请求头名称无效。");
    }

    static string ExtractHostHeader(JsonObject? headers)
    {
        if (headers == null) return "";
        foreach (var (k, v) in headers)
        {
            if (k.Equals("Host", StringComparison.OrdinalIgnoreCase) &&
                v is JsonValue jv && jv.TryGetValue<string>(out var s))
                return s.Trim();
        }
        return "";
    }

    static JsonObject? CloneHeadersWithOptionalHost(JsonObject? headers, string host)
    {
        if (headers == null && host == "") return null;
        var merged = new JsonObject();
        bool hasHost = false;
        if (headers != null)
        {
            foreach (var (k, v) in headers)
            {
                if (k.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
                merged[k] = v?.DeepClone();
            }
        }
        if (!hasHost && host != "") merged["Host"] = host;
        return merged;
    }

    static JsonObject? SanitizeHeaders(JsonObject? headers, bool excludeHost)
    {
        if (headers == null || headers.Count == 0) return null;
        var clean = new JsonObject();
        int count = 0;
        foreach (var (k, v) in headers)
        {
            if (excludeHost && k.Equals("Host", StringComparison.OrdinalIgnoreCase)) continue;
            if (v is null) continue;
            if (++count > 8) throw new AdapterError("传输层自定义请求头过多。");
            ValidateHeaderName(k);
            if (k.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
                k.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase))
                throw new AdapterError("传输层不支持认证请求头。");
            string? val = v switch
            {
                JsonValue jv when jv.TryGetValue<string>(out var s) => s,
                JsonArray arr when arr.Count == 1 && arr[0] is JsonValue jv0 && jv0.TryGetValue<string>(out var s0) => s0,
                _ => null
            };
            if (val is null)
                throw new AdapterError("传输层请求头值必须为字符串。");
            val = val.Trim();
            if (val.Length == 0) continue;
            if (val.Length > 512 || val.Any(char.IsControl))
                throw new AdapterError("传输层请求头值无效。");
            if (k.Equals("Host", StringComparison.OrdinalIgnoreCase))
                val = Host(val);
            clean[k] = val;
        }
        return clean.Count > 0 ? clean : null;
    }
}
