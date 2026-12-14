using RouteProtect.Core;

namespace RouteProtect.Tests;

public static class AdapterCases
{
    private const string V2 = """
        {
          "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":10808}],
          "outbounds":[
            {"type":"shadowsocks","tag":"proxy","server":"node.example","server_port":8443,
             "password":"example-only","method":"aes-128-gcm","plugin":"obfs-local",
             "plugin_opts":"obfs=tls;obfs-host=front.example;","extra":"discard"},
            {"type":"direct","tag":"direct"}],
          "experimental":{"clash_api":{"external_controller":"127.0.0.1:10813"}},
          "route":{"final":"proxy","rules":[
            {"clash_mode":"Direct","outbound":"direct"},
            {"clash_mode":"Global","outbound":"proxy"},
            {"domain":["example.com"],"outbound":"direct"}
          ]}
        }
        """;
    private const string Rule = """{"mode":"rule"}""";
    private const string Live = """{"proxies":{"proxy":{"type":"Shadowsocks","name":"proxy"}}}""";
    private const string Clash = """
        external-controller: 127.0.0.1:9090
        secret: example-only
        mixed-port: 7890
        proxies:
          - name: A
            type: ss
            server: first.example
            port: 8443
            cipher: aes-256-gcm
            password: 000123
            plugin: obfs
            plugin-opts: { mode: http, host: example.org }
          - name: B
            type: trojan
            server: second.example
            port: 443
            sni: second.example
            password: example-only
        """;
    private const string GroupMode = """{"mode":"rule","mixed-port":7890,"tun":{"enable":true,"device":"ExampleTun"}}""";
    private const string Nested = """
        {"proxies":{
          "GLOBAL":{"name":"GLOBAL","type":"Selector","all":["AI"],"now":"AI"},
          "AI":{"name":"AI","type":"Selector","all":["Auto"],"now":"Auto"},
          "Auto":{"name":"Auto","type":"URLTest","all":["A","B","DIRECT","AI"],"now":"A"},
          "A":{"name":"A","type":"Shadowsocks","alive":true},
          "B":{"name":"B","type":"Trojan"}
        }}
        """;

    public static void Run()
    {
        var v = new Settings();
        var m = new Settings { Client = "Mihomo", Group = "AI" };
        ProxySnapshot Sing(string config = V2, string mode = Rule, string state = Live) =>
            ProxyAdapter.FromDocuments(v, config, mode, state);
        ProxySnapshot Mi(string config = Clash, string mode = GroupMode, string state = Nested) =>
            ProxyAdapter.FromDocuments(m, config, mode, state);
        string Select(string name) => Nested.Replace(@"""now"":""A""", @"""now"":""" + name + @"""");
        var a = Sing();
        Check(a.Node == "shadowsocks · node.example", "unnamed node should show its server address");
        Check(a.Port == 10808 && a.ApiPort == 10813 && a.Mode == "Rule", "sing ports");
        Check(a.Outbound["plugin_opts"]!.GetValue<string>() == "obfs=tls;obfs-host=front.example", "obfs");
        Check(!a.Outbound.ContainsKey("extra") && !a.Outbound.ContainsKey("route"), "allowlist");
        Check(a.Revision == Sing().Revision && a.Revision != Sing(V2.Replace("example-only", "new-secret")).Revision,
            "stable revision rotates on credential changes");
        Check(Sing(mode: """{"mode":"GLOBAL"}""").Mode == "Global", "sing Global");
        Block(() => Sing(mode: """{"mode":"Direct"}"""));
        Block(() => Sing(mode: "{}"));
        Block(() => Sing(V2.Replace("127.0.0.1:10813", "host.example:10813")));
        Block(() => Sing(V2.Replace("127.0.0.1:10813", "127.0.0.1:10813@other.example")));
        Block(() => Sing(V2.Replace("aes-128-gcm", "none")));
        Block(() => Sing(V2.Replace("obfs=tls;", "obfs=tls;arg=bad;")));
        Block(() => Sing(V2.Replace(@"""extra"":""discard""", @"""detour"":""direct""")));
        Block(() => Sing(V2.Replace("8443", "70000")));
        Block(() => Sing(state: Live.Replace("Shadowsocks", "Direct")));
        Block(() => Sing(V2.Replace(@"""server_port"":8443", @"""server_port"":8443,""server_port"":443")));
        var first = Mi();
        Check(first.Node == "A" && first.Port == 7890 && first.ApiPort == 9090, "nested selection");
        Check(first.Outbound["password"]!.GetValue<string>() == "000123", "password is text");
        Check(first.Outbound["plugin"]!.GetValue<string>() == "obfs-local", "Mihomo obfs");
        Check(Mi(mode: GroupMode.Replace("rule", "global")).Node == "A", "GLOBAL selection");
        var next = Mi(state: Select("B").Replace("URLTest", "Fallback"));
        Check(next.Node == "B" && next.Revision != first.Revision && next.Outbound["tls"]!["enabled"]!.GetValue<bool>(), "fallback TLS");
        var tun = ProxyAdapter.FromDocuments(m with { Tun = true }, Clash, GroupMode, Nested);
        Check(tun.TunName == "ExampleTun", "TUN device");
        Block(() => ProxyAdapter.FromDocuments(m with { Tun = true }, Clash, GroupMode.Replace("true", "false"), Nested));
        Block(() => ProxyAdapter.FromDocuments(m with { Group = "A" }, Clash, GroupMode, Nested));
        Block(() => Mi(Clash.Replace("7890", "7891")));
        Block(() => Mi(state: Select("DIRECT")));
        Block(() => Mi(state: Select("AI")));
        Block(() => Mi(state: Select("missing")));
        Block(() => Mi(state: Nested.Replace("URLTest", "LoadBalance")));
        Block(() => Mi(state: Nested.Replace("true", "false")));
        Block(() => Mi(state: Nested.Replace("Shadowsocks", "VLESS")));
        Block(() => Mi(Clash.Replace("first.example", "example-only/invalid")));
        Block(() => Mi(Clash.Replace("sni:", "skip-cert-verify: true\n    sni:"), state: Select("B")));
        Block(() => Mi(Clash + "\nsecret: second"));
        Block(() => Mi(Clash + "\nc: &example [*example]"));
        Block(() => Mi(Clash + "\nother: !custom example-only"));
        Block(() => Mi(Clash + "\n---\nsecret: second"));
        Block(() => Mi(Clash + "\ndeep: " + new string('[', 50) + new string(']', 50)));
        Block(() => Mi(Clash + "\nsecret: [example-only"));
        string vless = Clash.Replace("type: trojan",
            "type: vless\n    uuid: 00000000-0000-4000-8000-000000000001\n    tls: true");
        var vlessLive = Select("B").Replace("Trojan", "VLESS");
        Check(Mi(vless, state: vlessLive).Outbound["uuid"] != null, "VLESS over TLS");
        Block(() => Mi(vless.Replace("tls: true", "tls: false"), state: vlessLive));
        Block(() => Mi(vless.Replace("tls: true", "network: ws\n    tls: true"), state: vlessLive));
        TestNetworking();
    }

    static void TestNetworking()
    {
        NetworkChecks.VerifyProxy(true, "127.0.0.1:10808", "", 10808);
        NetworkChecks.VerifyProxy(true, "http=127.0.0.1:10808;https=localhost:10808", null, 10808);
        foreach (var invalid in new (bool Enabled, string Server, string? Pac)[]
        {
            (false, "127.0.0.1:10808", null),
            (true, "127.0.0.1:10808", "http://localhost:8080/pac"),
            (true, "http=localhost:10808", null),
            (true, "http=localhost:10808;https=localhost:10809", null),
            (true, "http=localhost:10808;http=localhost:10808;https=localhost:10808", null),
            (true, "127.0.0.1:10808@other.example", null),
            (true, "proxy.example:10808", null),
        })
        {
            try { NetworkChecks.VerifyProxy(invalid.Enabled, invalid.Server, invalid.Pac, 10808); }
            catch (InvalidOperationException) { continue; }
            throw new Exception("Accepted an unverified proxy");
        }
        foreach (var blocked in new[] { "127.0.0.1", "169.254.1.1", "172.16.2.3", "192.168.0.8",
            "198.18.0.1", "198.19.255.254", "0.0.0.0", "224.0.0.1", "::1", "::ffff:127.0.0.1", "fd00::1" })
            Check(!GuardProtocol.PublicIp(System.Net.IPAddress.Parse(blocked)), "fake or local node");
        Check(GuardProtocol.PublicIp(System.Net.IPAddress.Parse("1.1.1.1")), "public IPv4");
        Check(GuardProtocol.PublicIp(System.Net.IPAddress.Parse("2606:4700:4700::1111")), "public IPv6");
    }

    private static void Check(bool ok, string scenario)
    {
        if (!ok) throw new Exception($"Adapter test failed: {scenario}");
    }

    private static void Block(Func<ProxySnapshot> read, [System.Runtime.CompilerServices.CallerLineNumber] int line = 0)
    {
        try { read(); }
        catch (InvalidOperationException e)
        {
            Check(!e.Message.Contains("example-only") && !e.Message.Contains("000123"), "credential redaction");
            return;
        }
        throw new Exception($"Unexpectedly accepted adapter fixture at line {line}.");
    }
}
