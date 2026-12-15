using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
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
        var vlessWs = Mi(vless.Replace("tls: true", "network: ws\n    tls: true\n    ws-opts:\n      path: /ws\n      headers:\n        Host: cdn.example\n      max-early-data: 2048\n      early-data-header-name: Sec-WebSocket-Protocol"), state: vlessLive);
        Check(vlessWs.Outbound["transport"]!["type"]!.GetValue<string>() == "ws" &&
            vlessWs.Outbound["transport"]!["path"]!.GetValue<string>() == "/ws" &&
            vlessWs.Outbound["transport"]!["headers"]!["Host"]!.GetValue<string>() == "cdn.example" &&
            vlessWs.Outbound["transport"]!["max_early_data"]!.GetValue<int>() == 2048,
            "Mihomo VLESS over WS");
        Block(() => Mi(vless.Replace("tls: true", "network: kcp\n    tls: true"), state: vlessLive));

        string vlessSni = Clash.Replace("type: trojan",
            "type: vless\n    uuid: 00000000-0000-4000-8000-000000000001\n    tls: true\n    client-fingerprint: randomized\n    reality-opts:\n    ech-opts: null\n    client-cert: \"\"");
        var vlessFromSni = Mi(vlessSni, state: vlessLive);
        Check(vlessFromSni.Outbound["tls"]!["server_name"]!.GetValue<string>() == "second.example", "Mihomo VLESS sni fallback");
        Check(vlessFromSni.Outbound["tls"]!["utls"]!["fingerprint"]!.GetValue<string>() == "randomized", "Mihomo randomized uTLS");
        string vlessServerName = vlessSni.Replace("sni: second.example", "sni: fallback.example\n    servername: primary.example");
        Check(Mi(vlessServerName, state: vlessLive).Outbound["tls"]!["server_name"]!.GetValue<string>() == "primary.example",
            "Mihomo VLESS prefers servername over sni");
        Block(() => Mi(vlessSni.Replace("client-fingerprint: randomized", "client-fingerprint: custom"), state: vlessLive));
        Block(() => Mi(vlessSni.Replace("reality-opts:", "reality-opts:\n      public-key: example-only"), state: vlessLive));
        Block(() => Mi(vlessSni.Replace("ech-opts: null", "ech-opts:\n      enable: true"), state: vlessLive));
        Check(Mi(vlessSni.Replace("ech-opts: null", "ech-opts:\n      enable: false"), state: vlessLive).Outbound["uuid"] != null,
            "Mihomo disabled ech-opts allowed");
        Block(() => Mi(vlessSni.Replace("client-cert: \"\"", "client-cert: /path/to/cert"), state: vlessLive));

        const string singTls = """
            {
              "inbounds":[{"type":"mixed","listen":"::1","listen_port":10808}],
              "outbounds":[
                {"type":"vless","tag":"proxy","server":"node.example","server_port":443,
                 "uuid":"00000000-0000-4000-8000-000000000001",
                 "tls":{
                   "enabled":true,"server_name":"node.example",
                   "reality":{"enabled":false},
                   "ech":{"enabled":false},
                   "certificate":"","certificate_path":"","client_certificate":"",
                   "client_certificate_path":"","certificate_sha256":"","certificate_public_key_sha256":[],
                   "utls":{"enabled":true,"fingerprint":"randomized"}
                 }}],
              "experimental":{"clash_api":{"external_controller":"127.0.0.1:10813"}},
              "route":{"final":"proxy","rules":[
                {"clash_mode":"Rule","action":"sniff"},
                {"clash_mode":"Global","protocol":"dns","action":"hijack-dns"},
                {"clash_mode":"Global","action":"route","outbound":"proxy"},
                {"clash_mode":"Direct","outbound":"direct"}
              ]}
            }
            """;
        const string vlessSingLive = """{"proxies":{"proxy":{"type":"VLESS","name":"proxy"}}}""";
        var st = Sing(singTls, Rule, vlessSingLive);
        Check(st.Port == 10808 && st.Outbound["tls"]!["utls"]!["fingerprint"]!.GetValue<string>() == "randomized",
            "sing-box disabled reality/ech, empty certs, randomized uTLS, ::1 listen and action-only Rule clash_mode");
        Check(Sing(singTls.Replace(@"""::1""", @"""::"""), """{"mode":"global"}""", vlessSingLive).Mode == "Global",
            "sing-box :: listen and Global clash_mode skipping hijack-dns");
        Block(() => Sing(singTls.Replace(@"""reality"":{""enabled"":false}", @"""reality"":{""enabled"":true}"), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""reality"":{""enabled"":false}", @"""reality"":{""public_key"":""abc""}"), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""reality"":{""enabled"":false}", @"""reality"":true"), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""ech"":{""enabled"":false}", @"""ech"":{""enabled"":true}"), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""ech"":{""enabled"":false}", @"""ech"":""yes"""), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""certificate"":""""", @"""certificate"":""pem"""), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""certificate_path"":""""", @"""certificate_path"":""C:\\ca.pem"""), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""client_certificate"":""""", @"""client_certificate"":""pem"""), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""client_certificate_path"":""""", @"""client_certificate_path"":""C:\\c.pem"""), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""certificate_sha256"":""""", @"""certificate_sha256"":""deadbeef"""), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""certificate_public_key_sha256"":[]", @"""certificate_public_key_sha256"":[""deadbeef""]"), Rule, vlessSingLive));
        Block(() => Sing(singTls.Replace(@"""certificate_public_key_sha256"":[]", @"""certificate_public_key_sha256"":[""""]"), Rule, vlessSingLive));

        static void ExpectMessage(Action action, string expected)
        {
            try { action(); }
            catch (AdapterError e) when (e.Message.Contains(expected, StringComparison.Ordinal)) { return; }
            throw new Exception($"Expected AdapterError containing '{expected}'.");
        }
        ExpectMessage(() => Mi(mode: """{"mode":"rule","mixed-port":0}"""), "均未开启");
        ExpectMessage(() => Mi(mode: """{"mode":"rule"}"""), "均未开启");

        TestConfigReader();
        TestConfigCacheAndProcessTimes();
        TestExpandedProtocolsAndModes();
        TestNetworking();
    }

    static void TestExpandedProtocolsAndModes()
    {
        const string validPubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        var v = new Settings();
        var m = new Settings { Client = "Mihomo", Group = "AI" };
        var sbSettings = new Settings { Client = "SingBox" };
        string Select(string name) => Nested.Replace(@"""now"":""A""", @"""now"":""" + name + @"""");

        // 1. VLESS Reality (sing-box + Mihomo) and flow restriction on transport
        string singReality = """
            {
              "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":10808}],
              "outbounds":[
                {"type":"vless","tag":"proxy","server":"node.example","server_port":443,
                 "uuid":"00000000-0000-4000-8000-000000000001","flow":"xtls-rprx-vision",
                 "tls":{"enabled":true,"server_name":"www.microsoft.com",
                   "reality":{"enabled":true,"public_key":"PUBKEY","short_id":"01234567"}}}],
              "experimental":{"clash_api":{"external_controller":"127.0.0.1:10813"}},
              "route":{"final":"proxy"}
            }
            """.Replace("PUBKEY", validPubKey);
        const string vlessLive = """{"proxies":{"proxy":{"type":"VLESS","name":"proxy"}}}""";
        var sr = ProxyAdapter.FromDocuments(sbSettings, singReality, Rule, vlessLive);
        Check(sr.UpstreamMode == "direct" && sr.UpstreamProtocol == "tcp" &&
            sr.Outbound["tls"]!["reality"]!["enabled"]!.GetValue<bool>() &&
            sr.Outbound["tls"]!["reality"]!["public_key"]!.GetValue<string>() == validPubKey &&
            sr.Outbound["tls"]!["utls"]!["fingerprint"]!.GetValue<string>() == "chrome" &&
            sr.Outbound["flow"]!.GetValue<string>() == "xtls-rprx-vision",
            "SingBox VLESS Reality auto-enables uTLS");
        string miReality = Clash.Replace("type: trojan",
            $"type: vless\n    uuid: 00000000-0000-4000-8000-000000000001\n    tls: true\n    reality-opts:\n      public-key: {validPubKey}\n      short-id: abcd");
        var mr = ProxyAdapter.FromDocuments(m, miReality, GroupMode, Select("B").Replace("Trojan", "VLESS"));
        Check(mr.Outbound["tls"]!["reality"]!["short_id"]!.GetValue<string>() == "abcd" &&
            mr.Outbound["tls"]!["utls"]!["fingerprint"]!.GetValue<string>() == "chrome",
            "Mihomo VLESS Reality");

        // 2. VLESS gRPC + HTTPUpgrade; reject xtls-rprx-vision + WS
        string singGrpc = singReality
            .Replace(@"""flow"":""xtls-rprx-vision"",", "")
            .Replace(@"""tls"":", @"""transport"":{""type"":""grpc"",""service_name"":""svc""},""tls"":");
        Check(ProxyAdapter.FromDocuments(v, singGrpc, Rule, vlessLive).Outbound["transport"]!["service_name"]!.GetValue<string>() == "svc",
            "VLESS gRPC");
        string singUp = singReality
            .Replace(@"""flow"":""xtls-rprx-vision"",", "")
            .Replace(@"""tls"":", @"""transport"":{""type"":""httpupgrade"",""host"":""cdn.example"",""path"":""/up""},""tls"":");
        Check(ProxyAdapter.FromDocuments(v, singUp, Rule, vlessLive).Outbound["transport"]!["type"]!.GetValue<string>() == "httpupgrade",
            "VLESS HTTPUpgrade");
        string badFlowWs = singReality.Replace(@"""tls"":", @"""transport"":{""type"":""ws"",""path"":""/w""},""tls"":");
        Block(() => ProxyAdapter.FromDocuments(v, badFlowWs, Rule, vlessLive));

        // 3. Trojan WS & gRPC (HTTPUpgrade rejected)
        string miTrojanWs = Clash.Replace("sni: second.example", "sni: second.example\n    network: ws\n    ws-opts:\n      path: /tj");
        Check(ProxyAdapter.FromDocuments(m, miTrojanWs, GroupMode, Select("B")).Outbound["transport"]!["type"]!.GetValue<string>() == "ws",
            "Trojan WS");
        string miTrojanGrpc = Clash.Replace("sni: second.example", "sni: second.example\n    network: grpc\n    grpc-opts:\n      grpc-service-name: tj-grpc");
        Check(ProxyAdapter.FromDocuments(m, miTrojanGrpc, GroupMode, Select("B")).Outbound["transport"]!["service_name"]!.GetValue<string>() == "tj-grpc",
            "Trojan gRPC");
        string miTrojanUp = Clash.Replace("sni: second.example", "sni: second.example\n    network: httpupgrade");
        Block(() => ProxyAdapter.FromDocuments(m, miTrojanUp, GroupMode, Select("B")));

        // 4. VMess (TLS + plain + WS; reject alter_id != 0)
        const string singVmess = """
            {
              "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":10808}],
              "outbounds":[
                {"type":"vmess","tag":"proxy","server":"node.example","server_port":443,
                 "uuid":"00000000-0000-4000-8000-000000000001","security":"auto","alter_id":0,
                 "tls":{"enabled":true,"server_name":"node.example"},
                 "transport":{"type":"ws","path":"/vm"}}],
              "experimental":{"clash_api":{"external_controller":"127.0.0.1:10813"}},
              "route":{"final":"proxy"}
            }
            """;
        const string vmessLive = """{"proxies":{"proxy":{"type":"VMess","name":"proxy"}}}""";
        var vm = ProxyAdapter.FromDocuments(v, singVmess, Rule, vmessLive);
        Check(vm.Outbound["type"]!.GetValue<string>() == "vmess" && vm.Outbound["alter_id"]!.GetValue<int>() == 0 &&
            vm.Outbound["transport"]!["type"]!.GetValue<string>() == "ws", "sing-box VMess WS TLS");
        Block(() => ProxyAdapter.FromDocuments(v, singVmess.Replace(@"""alter_id"":0", @"""alter_id"":1"), Rule, vmessLive));
        Block(() => ProxyAdapter.FromDocuments(v, singVmess.Replace(@"""security"":""auto""", @"""security"":""rc4"""), Rule, vmessLive));

        // 5. Hysteria2 & TUIC (UDP upstream protocol)
        const string singHy2 = """
            {
              "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":10808}],
              "outbounds":[
                {"type":"hysteria2","tag":"proxy","server":"node.example","server_port":443,
                 "password":"example-only","obfs":{"type":"salamander","password":"obfs-secret"},
                 "tls":{"enabled":true,"server_name":"node.example","alpn":["h3"]}}],
              "experimental":{"clash_api":{"external_controller":"127.0.0.1:10813"}},
              "route":{"final":"proxy"}
            }
            """;
        const string hy2Live = """{"proxies":{"proxy":{"type":"Hysteria2","name":"proxy"}}}""";
        var hy2 = ProxyAdapter.FromDocuments(sbSettings, singHy2, Rule, hy2Live);
        Check(hy2.UpstreamProtocol == "udp" && OutboundFactory.TransportProtocol(hy2.Outbound) == "udp" &&
            hy2.Outbound["obfs"]!["type"]!.GetValue<string>() == "salamander", "Hysteria2 UDP + salamander");
        var hy2Cfg = Tunnel.Configuration(hy2, IPAddress.Parse("1.1.1.1"), 35000, "");
        Check(hy2Cfg["outbounds"]![0]!["type"]!.GetValue<string>() == "hysteria2", "Tunnel.Configuration Hysteria2");

        const string singTuic = """
            {
              "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":10808}],
              "outbounds":[
                {"type":"tuic","tag":"proxy","server":"node.example","server_port":443,
                 "uuid":"00000000-0000-4000-8000-000000000001","password":"example-only",
                 "congestion_control":"bbr","udp_relay_mode":"native",
                 "tls":{"enabled":true,"server_name":"node.example","alpn":["h3"]}}],
              "experimental":{"clash_api":{"external_controller":"127.0.0.1:10813"}},
              "route":{"final":"proxy"}
            }
            """;
        const string tuicLive = """{"proxies":{"proxy":{"type":"TUIC","name":"proxy"}}}""";
        var tuic = ProxyAdapter.FromDocuments(sbSettings, singTuic, Rule, tuicLive);
        Check(tuic.UpstreamProtocol == "udp" && tuic.Outbound["congestion_control"]!.GetValue<string>() == "bbr" &&
            tuic.Outbound["udp_relay_mode"]!.GetValue<string>() == "native", "TUIC UDP");

        // 6. Xray JSON translation (FromXrayDocument)
        string xrayReality = """
            {
              "inbounds":[{"tag":"http","port":10809,"listen":"127.0.0.1","protocol":"http"}],
              "outbounds":[
                {"tag":"proxy","protocol":"vless",
                 "settings":{"vnext":[{"address":"node.example","port":443,"users":[
                   {"id":"00000000-0000-4000-8000-000000000001","encryption":"none","flow":"xtls-rprx-vision"}]}]},
                 "streamSettings":{"network":"tcp","security":"reality",
                   "realitySettings":{"serverName":"www.microsoft.com","fingerprint":"chrome",
                     "publicKey":"PUBKEY","shortId":"01234567"}}},
                {"tag":"direct","protocol":"freedom"}]
            }
            """.Replace("PUBKEY", validPubKey);
        var xr = ProxyAdapter.FromXrayDocument(v, xrayReality);
        Check(xr.Mode == "Xray" && xr.Port == 10809 && xr.ApiPort == 0 && xr.UpstreamMode == "direct" &&
            xr.Outbound["type"]!.GetValue<string>() == "vless" &&
            xr.Outbound["tls"]!["reality"]!["public_key"]!.GetValue<string>() == validPubKey,
            "Xray VLESS Reality translation");
        const string xrayWsTls = """
            {
              "inbounds":[{"tag":"socks","port":10808,"listen":"127.0.0.1","protocol":"socks"}],
              "outbounds":[
                {"tag":"proxy","protocol":"vmess",
                 "settings":{"vnext":[{"address":"node.example","port":443,"users":[
                   {"id":"00000000-0000-4000-8000-000000000001","security":"auto","alterId":0}]}]},
                 "streamSettings":{"network":"ws","security":"tls",
                   "tlsSettings":{"serverName":"cdn.example","allowInsecure":false,"fingerprint":"firefox"},
                   "wsSettings":{"path":"/ws","host":"cdn.example"}}}]
            }
            """;
        var xvm = ProxyAdapter.FromXrayDocument(v, xrayWsTls);
        Check(xvm.Port == 10808 && xvm.Outbound["type"]!.GetValue<string>() == "vmess" &&
            xvm.Outbound["transport"]!["headers"]!["Host"]!.GetValue<string>() == "cdn.example" &&
            xvm.Outbound["tls"]!["utls"]!["fingerprint"]!.GetValue<string>() == "firefox",
            "Xray VMess WS TLS translation");
        Block(() => ProxyAdapter.FromXrayDocument(v, xrayWsTls.Replace(@"""allowInsecure"":false", @"""allowInsecure"":true")));
        Block(() => ProxyAdapter.FromXrayDocument(v, xrayWsTls.Replace(@"""alterId"":0", @"""alterId"":1")));
        Block(() => ProxyAdapter.FromXrayDocument(v, xrayWsTls.Replace(@"""network"":""ws""", @"""network"":""kcp""")));

        // 7. LocalProxy endpoint parsing & Tunnel.Configuration loopback
        var (p1, port1) = NetworkChecks.ParseLoopbackProxyEndpoint("127.0.0.1:7890", "http");
        Check(p1 == "http" && port1 == 7890, "ParseLoopbackProxyEndpoint http");
        var (p2, port2) = NetworkChecks.ParseLoopbackProxyEndpoint("socks5://localhost:10808", "http");
        Check(p2 == "socks" && port2 == 10808, "ParseLoopbackProxyEndpoint socks5");
        foreach (string badEp in new[] { "proxy.example:7890", "https://127.0.0.1:7890", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:7890/path" })
        {
            try { NetworkChecks.ParseLoopbackProxyEndpoint(badEp, "http"); throw new Exception("Bad endpoint accepted: " + badEp); }
            catch (AdapterError) { }
        }
        var loopSnap = new ProxySnapshot
        {
            Mode = "指定端口", Node = "HTTP · 127.0.0.1:7890", Port = 7890, ApiPort = 0, Revision = "rev",
            UpstreamMode = "loopback", UpstreamProtocol = "tcp",
            Outbound = new JsonObject { ["type"] = "http", ["tag"] = "proxy", ["server"] = "127.0.0.1", ["server_port"] = 7890 }
        };
        var loopCfg = Tunnel.Configuration(loopSnap, IPAddress.Loopback, 35000, "");
        Check(loopCfg["outbounds"]![0]!["type"]!.GetValue<string>() == "http" &&
            loopCfg["outbounds"]![0]!["server"]!.GetValue<string>() == "127.0.0.1" &&
            Tunnel.ResolveUpstream(loopSnap, default).GetAwaiter().GetResult()!.Equals(IPAddress.Loopback),
            "Tunnel.Configuration loopback mode");
        try { Tunnel.Configuration(loopSnap, IPAddress.Loopback, 7890, ""); throw new Exception("Loopback self-port allowed"); }
        catch (AdapterError) { }

        // 8. VpnInterface Tunnel.Configuration DoH + bind_interface & ResolveUpstream
        var ifaceSnap = new ProxySnapshot
        {
            Mode = "VPN 网卡", Node = "VPN 网卡 · WireGuard", Port = 0, ApiPort = 0, Revision = "rev",
            UpstreamMode = "interface", UpstreamProtocol = "tcp", InterfaceLuid = 123456, AdapterName = "WireGuard",
            Outbound = new JsonObject { ["type"] = "direct", ["tag"] = "proxy", ["bind_interface"] = "WireGuard" }
        };
        var ifaceCfg = Tunnel.Configuration(ifaceSnap, null, 35000, "");
        Check(ifaceCfg["outbounds"]![0]!["type"]!.GetValue<string>() == "direct" &&
            ifaceCfg["outbounds"]![0]!["bind_interface"]!.GetValue<string>() == "WireGuard" &&
            ifaceCfg["dns"]!["servers"]!.AsArray().Count == 2 &&
            ifaceCfg["route"]!["default_domain_resolver"]!.GetValue<string>() == "doh-cf" &&
            Tunnel.ResolveUpstream(ifaceSnap, default).GetAwaiter().GetResult() is null,
            "Tunnel.Configuration interface mode with DoH");
    }

    static void TestConfigReader()
    {
        var obj = ConfigReader.Json("""{"s":"ok","n":123,"b":true,"a":[1,2],"o":{"k":"v"},"u":null}""");
        Check(obj.Text("s") == "ok", "string Text");
        Check(obj.Text("n") == "" && obj.Text("b") == "" && obj.Text("a") == "" &&
            obj.Text("o") == "" && obj.Text("u") == "" && obj.Text("missing") == "",
            "non-string Text returns empty without throwing");

        var yaml = ConfigReader.Yaml("""
            empty:
            n1: null
            n2: Null
            n3: NULL
            n4: ~
            qs: ""
            qs2: ''
            qnull: "null"
            qtilde: "~"
            num: 000123
            flag: true
            """);
        Check(yaml["empty"] is null && yaml["n1"] is null && yaml["n2"] is null && yaml["n3"] is null && yaml["n4"] is null,
            "plain YAML null scalars parse as JSON null");
        Check(!yaml.Flag("empty") && !yaml.Flag("n1") && !yaml.Flag("n4") && yaml.Flag("flag"),
            "Flag handles null and bool");
        Check(yaml["qs"] is JsonValue && yaml.Text("qs") == "" && yaml["qs2"] is JsonValue && yaml.Text("qs2") == "",
            "quoted empty strings preserved as string");
        Check(yaml["qnull"] is JsonValue && yaml.Text("qnull") == "null" && yaml["qtilde"] is JsonValue && yaml.Text("qtilde") == "~",
            "quoted null and tilde preserved as string");
        Check(yaml.Text("num") == "000123", "numeric YAML scalar preserved as string");
        try { yaml.Port("n1"); throw new Exception("null Port accepted"); }
        catch (AdapterError) { }
        foreach (string badAlias in new[] { "a: *missing\n", "*missing: a\n" })
        {
            try { ConfigReader.Yaml(badAlias); throw new Exception("YAML alias accepted"); }
            catch (AdapterError e) when (e.Message.Contains("标签或锚点", StringComparison.Ordinal)) { }
        }
    }

    static void TestConfigCacheAndProcessTimes()
    {
        var started = ProxyAdapter.ProcessStartTimeUtc(Environment.ProcessId);
        using var self = Process.GetCurrentProcess();
        Check(started is { Kind: DateTimeKind.Utc } && Math.Abs((started.Value - self.StartTime.ToUniversalTime()).TotalSeconds) < 1,
            "ProcessStartTimeUtc via PROCESS_QUERY_LIMITED_INFORMATION");
        Check(ProxyAdapter.ProcessStartTimeUtc(0) is null && ProxyAdapter.ProcessStartTimeUtc(-1) is null,
            "ProcessStartTimeUtc rejects invalid pid");

        var dir = Directory.CreateTempSubdirectory("routeprotect-cache-");
        try
        {
            var path = Path.Combine(dir.FullName, "config.json");
            File.WriteAllText(path, V2);
            var first = ProxyAdapter.LoadConfigAsync(path, false, default).GetAwaiter().GetResult();
            var second = ProxyAdapter.LoadConfigAsync(path, false, default).GetAwaiter().GetResult();
            Check(ReferenceEquals(first.Root, second.Root) && first.Digest == second.Digest,
                "unchanged config should hit cache");
            File.WriteAllText(path, V2.Replace("example-only", "updated-secret"));
            File.SetLastWriteTimeUtc(path, first.Timestamp.AddSeconds(2));
            var third = ProxyAdapter.LoadConfigAsync(path, false, default).GetAwaiter().GetResult();
            Check(!ReferenceEquals(second.Root, third.Root) && third.Digest != second.Digest,
                "modified config should invalidate cache");
        }
        finally
        {
            foreach (var f in dir.EnumerateFiles()) f.Delete();
            dir.Delete();
        }
    }

    static void TestNetworking()
    {
        NetworkChecks.VerifyProxy(true, "127.0.0.1:10808", "", 10808);
        NetworkChecks.VerifyProxy(true, "http=127.0.0.1:10808;https=localhost:10808", null, 10808);
        NetworkChecks.VerifyProxy(true, "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", null, 10809);
        NetworkChecks.VerifyProxy(true, "http=localhost:10809;https=localhost:10809;socks=localhost:10808;ftp=127.0.0.1:10810", null, 10809);
        NetworkChecks.VerifyProxy(true, "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", null, 10809,
            p => p == 10808);
        try
        {
            NetworkChecks.VerifyProxy(true, "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", null, 10809,
                _ => false);
            throw new Exception("Accepted socks port owned by another process");
        }
        catch (AdapterError) { }
        try
        {
            NetworkChecks.VerifyProxy(true, "http=127.0.0.1:10809;https=127.0.0.1:10809;ftp=127.0.0.1:10810", null, 10809,
                _ => false);
            throw new Exception("Accepted ftp port owned by another process");
        }
        catch (AdapterError) { }
        Check(LocalChecks.Conflicts(new(), 10809, "", "", _ => null, true,
            "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", "", p => p == 10808).Level == "通过",
            "LocalChecks accepts same-core socks port");
        Check(LocalChecks.Conflicts(new(), 10809, "", "", _ => null, true,
            "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", "", _ => false).Level == "提醒",
            "LocalChecks rejects foreign-core socks port");
        foreach (var invalid in new (bool Enabled, string Server, string? Pac)[]
        {
            (false, "127.0.0.1:10808", null),
            (true, "127.0.0.1:10808", "http://localhost:8080/pac"),
            (true, "http=localhost:10808", null),
            (true, "http=localhost:10808;https=localhost:10809", null),
            (true, "http=localhost:10808;http=localhost:10808;https=localhost:10808", null),
            (true, "127.0.0.1:10808@other.example", null),
            (true, "proxy.example:10808", null),
            (true, "http=127.0.0.1:10808;https=127.0.0.1:10808;socks=proxy.example:10809", null),
            (true, "http=127.0.0.1:10808;https=127.0.0.1:10808;socks=127.0.0.1:0", null),
            (true, "http=127.0.0.1:10808;https=127.0.0.1:10808;socks=127.0.0.1:70000", null),
            (true, "http=127.0.0.1:10808;https=127.0.0.1:10808;socks=127.0.0.1:10809@other.example", null),
            (true, "http=127.0.0.1:10808;https=127.0.0.1:10808;ftp=remote.example:21", null),
            (true, "socks=127.0.0.1:10808", null),
        })
        {
            try { NetworkChecks.VerifyProxy(invalid.Enabled, invalid.Server, invalid.Pac, 10808); }
            catch (InvalidOperationException) { continue; }
            throw new Exception("Accepted an unverified proxy");
        }
        foreach (var blocked in new[] { "127.0.0.1", "169.254.1.1", "172.16.2.3", "192.168.0.8",
            "192.0.0.1", "192.0.2.1", "192.88.99.1",
            "198.18.0.1", "198.19.255.254", "0.0.0.0", "224.0.0.1", "::1", "::ffff:127.0.0.1", "fd00::1" })
            Check(!GuardProtocol.PublicIp(IPAddress.Parse(blocked)), "fake or local node");
        foreach (var allowed in new[] { "1.1.1.1", "192.0.1.1", "192.0.3.1", "192.0.78.24", "192.88.98.1", "192.88.100.1" })
            Check(GuardProtocol.PublicIp(IPAddress.Parse(allowed)), "public IPv4: " + allowed);
        Check(GuardProtocol.PublicIp(IPAddress.Parse("2606:4700:4700::1111")), "public IPv6");

        Check(LocalPorts.Owner(0) == 0 && LocalPorts.Owner(65536) == 0, "invalid local ports");
        using (var v4 = new TcpListener(IPAddress.Loopback, 0))
        using (var v4Socks = new TcpListener(IPAddress.Loopback, 0))
        {
            v4.Start();
            v4Socks.Start();
            int httpPort = ((IPEndPoint)v4.LocalEndpoint).Port;
            int socksPort = ((IPEndPoint)v4Socks.LocalEndpoint).Port;
            Check(LocalPorts.Owner(httpPort) == Environment.ProcessId, "IPv4 listener owner");
            Check(!string.IsNullOrEmpty(LocalPorts.OwnerProcessName(httpPort)) &&
                !string.IsNullOrEmpty(LocalPorts.ProcessImagePath(Environment.ProcessId)),
                "OwnerProcessName and ProcessImagePath");
            string multi = $"http=127.0.0.1:{httpPort};https=127.0.0.1:{httpPort};socks=127.0.0.1:{socksPort}";
            NetworkChecks.VerifyProxy(true, multi, null, httpPort, p => LocalPorts.Owner(p) == Environment.ProcessId);
            try
            {
                NetworkChecks.VerifyProxy(true, multi, null, httpPort, p => LocalPorts.Owner(p) == Environment.ProcessId + 1);
                throw new Exception("Accepted socks listener owned by different PID");
            }
            catch (AdapterError) { }
        }
        if (Socket.OSSupportsIPv6)
        {
            using var v6 = new TcpListener(IPAddress.IPv6Loopback, 0);
            v6.Start();
            Check(LocalPorts.Owner(((IPEndPoint)v6.LocalEndpoint).Port) == Environment.ProcessId, "IPv6 listener owner");
        }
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
