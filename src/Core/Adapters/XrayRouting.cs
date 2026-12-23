using System.Net;
using System.Text.Json.Nodes;

namespace RouteProtect.Core;

/// <summary>Resolve one proxy for public TCP traffic across local HTTP/SOCKS inbounds.</summary>
internal static class XrayRouting
{
    static AdapterError Ambiguous() => new(L10n.T(
        "无法从 Xray 路由确认唯一的代理出口。请在 v2rayN 选择单一代理并重新加载配置。",
        "Xray routing does not identify one proxy. Select a single proxy in v2rayN and reload the configuration.",
        "Маршрутизация Xray не определяет единственный прокси. Выберите один прокси в v2rayN и перезагрузите конфигурацию."));

    static AdapterError Direct() => new(L10n.T(
        "Xray 可能将外部 TCP 连接发送到直连或阻断出口。请检查默认出口和分流规则。",
        "Xray may route external TCP connections to a direct or blocked outbound. Check the default outbound and routing rules.",
        "Xray может направлять внешние TCP-соединения напрямую или блокировать их. Проверьте основной выход и правила маршрутизации."));

    // Xray uses the first matching rule and defaults to the FIRST outbound, irrespective
    // of its name. Never pick a supported node just because it exists in the config.
    public static JsonObject Select(JsonObject root, JsonObject[] inbounds)
    {
        if (root["outbounds"] is not JsonArray { Count: > 0 } outs || outs[0] is not JsonObject fallback ||
            root.KeysWithNoncanonicalSpelling("routing", "outbounds", "inbounds"))
            throw Ambiguous();
        var byTag = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var node in outs)
        {
            if (node is not JsonObject outbound || outbound.KeysWithNoncanonicalSpelling("tag", "protocol"))
                throw Ambiguous();
            if (outbound["tag"] != null && !byTag.TryAdd(outbound.Required("tag"), outbound))
                throw Ambiguous();
        }
        var routing = root["routing"] as JsonObject;
        if (root["routing"] != null && routing == null ||
            routing != null && (routing.KeysWithNoncanonicalSpelling("rules", "script") ||
                routing["script"] is { } script && script.ToString() != "" ||
                routing["rules"] is not (null or JsonArray)))
            throw Ambiguous();

        JsonObject? selected = null;
        void RequireSameNode(JsonObject target)
        {
            if (target.Text("protocol").ToLowerInvariant() is "freedom" or "direct" or "blackhole" or "block" ||
                target.Text("tag").ToUpperInvariant() is "DIRECT" or "REJECT" or "BLOCK" or "PASS")
                throw Direct();
            if (selected != null && !ReferenceEquals(selected, target)) throw Ambiguous();
            selected = target;
        }

        var rules = routing?["rules"] as JsonArray;
        if (rules == null || rules.Count == 0) RequireSameNode(fallback);
        else
        {
            // Bound the local work so complex/untrusted configs cannot stall lease renewal.
            if (inbounds.Length > 32 || rules.Count > 4096) throw Ambiguous();
            foreach (var inbound in inbounds)
            {
                if (inbound.KeysWithNoncanonicalSpelling("tag", "protocol", "listen")) throw Ambiguous();
                bool terminal = false;
                foreach (var item in rules)
                {
                    if (item is not JsonObject rule || rule.KeysWithNoncanonicalSpelling(
                        "outboundTag", "balancerTag", "inboundTag", "network", "ip", "domain", "domains", "port"))
                        throw Ambiguous();
                    if (rule["inboundTag"] != null && !Values(rule["inboundTag"]).Contains(inbound.Text("tag")))
                        continue;
                    if (rule["network"] != null)
                    {
                        var networks = Values(rule["network"]);
                        if (networks.Any(n => n is not ("tcp" or "udp"))) throw Ambiguous();
                        if (!networks.Contains("tcp")) continue;
                    }
                    if (LocalOrDnsOnly(rule)) continue;
                    if (rule["balancerTag"] != null || !byTag.TryGetValue(rule.Required("outboundTag"), out var target))
                        throw Ambiguous();
                    RequireSameNode(target);
                    // A conditional proxy rule cannot prove that later or unmatched traffic uses it.
                    if (CoversAllTcp(rule))
                    {
                        terminal = true;
                        break;
                    }
                }
                if (!terminal) RequireSameNode(fallback);
            }
        }
        return selected ?? throw Ambiguous();
    }

    static bool CoversAllTcp(JsonObject rule) =>
        (rule["network"] != null || rule["inboundTag"] != null || rule["port"] != null) &&
        rule.All(kv => kv.Key switch
        {
            "network" or "inboundTag" or "type" or "ruleTag" or "outboundTag" => true,
            "port" => kv.Value?.ToString() is "1-65535" or "0-65535",
            _ => false
        });

    // Go's JSON decoder also accepts case-insensitive property names. Refuse aliases
    // instead of silently ignoring an effective route or a second spelling of a key.
    static bool KeysWithNoncanonicalSpelling(this JsonObject entry, params ReadOnlySpan<string> keys)
    {
        foreach (var pair in entry)
            foreach (var key in keys)
                if (key != pair.Key && key.Equals(pair.Key, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    static string[] Values(JsonNode? value)
    {
        static string Read(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s)
            && !string.IsNullOrWhiteSpace(s) && s == s.Trim() ? s : throw Ambiguous();
        if (value is JsonArray { Count: > 0 } list) return list.Select(Read).ToArray();
        var items = Read(value).Split(',');
        if (items.Any(string.IsNullOrWhiteSpace)) throw Ambiguous();
        return items;
    }

    static bool LocalOrDnsOnly(JsonObject rule)
    {
        if (rule["port"]?.ToString() == "53") return true;
        if (rule["ip"] != null && Values(rule["ip"]).All(PrivateDestination)) return true;
        // Xray supports both spellings. Do not let one mask a conflicting condition.
        if (rule["domain"] != null && rule["domains"] != null) throw Ambiguous();
        return (rule["domain"] ?? rule["domains"]) is { } domains &&
            Values(domains).All(d => d.ToLowerInvariant() is "geosite:private" or "full:localhost"
                or "domain:localhost" or "domain:local" or "domain:lan");
    }

    static readonly IPNetwork[] PrivateNetworks =
    [
        IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("::1/128"),
        IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10")
    ];

    static bool PrivateDestination(string address)
    {
        if (address.Equals("geoip:private", StringComparison.OrdinalIgnoreCase)) return true;
        if (IPAddress.TryParse(address, out var ip)) return PrivateNetworks.Any(n => n.Contains(ip));
        return IPNetwork.TryParse(address, out var range) && PrivateNetworks.Any(n =>
            n.BaseAddress.AddressFamily == range.BaseAddress.AddressFamily &&
            n.PrefixLength <= range.PrefixLength && n.Contains(range.BaseAddress));
    }
}
