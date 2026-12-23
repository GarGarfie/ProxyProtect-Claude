using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using RouteProtect.Core;

namespace RouteProtect.Tests;

public static class UpgradeCases
{
    private static void Check(bool pass, string name)
    {
        if (!pass) throw new InvalidOperationException("UpgradeCases: " + name);
    }

    public static void Run()
    {
        TestExitPolicy();
        TestStunProbe();
        TestProcessHygiene();
        TestProtectedBrowser();
        TestCliIntegration();
        TestNetworkEvents();
        TestDesktopProxyPolicy();
        TestDesktopPolicyRenewal().GetAwaiter().GetResult();
        TestDesktopCleanup();
        TestDesktopPackageDirectories();
        TestTunnelTraceParsing();
        TestLocationFormatterAndSigCache();
        TestMcpProxyManager();
        TestLocalizationAndAutoDetect();
    }

    private static void TestExitPolicy()
    {
        // 1. Built-in Anthropic unsupported region blocklist
        foreach (var bad in new[] { "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU" })
        {
            Check(ExitPolicy.IsUnsupportedCountry(bad), $"expected {bad} to be unsupported");
            var v = ExitPolicy.Evaluate("1.1.1.1", bad, "AS7922", "Comcast", "", "", []);
            Check(!v.Allowed && v.Violation && v.Reason.Contains(bad), $"unsupported country {bad} must violate");
            var evenIfListed = ExitPolicy.Evaluate("1.1.1.1", bad, "AS7922", "Comcast", bad, "", []);
            Check(!evenIfListed.Allowed && evenIfListed.Violation, $"unsupported country {bad} must stay blocked even if listed");
        }
        Check(!ExitPolicy.IsUnsupportedCountry("US") && !ExitPolicy.IsUnsupportedCountry("JP"), "US/JP should be supported");

        // 2. AllowedCountries allowlist (comma & space separated + fail-closed invalid)
        Check(ExitPolicy.ValidAllowedCountries(""), "empty allowlist should be valid");
        Check(ExitPolicy.ValidAllowedCountries("US, JP SG;DE"), "valid allowlist rejected");
        Check(!ExitPolicy.ValidAllowedCountries("USA, JP"), "3-letter country code accepted");
        Check(!ExitPolicy.ValidAllowedCountries("U1"), "numeric country code accepted");

        var okCountry = ExitPolicy.Evaluate("1.1.1.1", "jp", "AS2516", "KDDI", "US, JP SG", "", []);
        Check(okCountry.Allowed && !okCountry.Violation, "JP in allowlist rejected");
        var blockedCountry = ExitPolicy.Evaluate("1.1.1.1", "DE", "AS3320", "Deutsche Telekom", "US, JP", "", []);
        Check(!blockedCountry.Allowed && blockedCountry.Violation, "DE outside allowlist allowed");
        var missingCountry = ExitPolicy.Evaluate("1.1.1.1", "", "AS7922", "Comcast", "US", "", []);
        Check(!missingCountry.Allowed && missingCountry.Violation, "unknown country allowed with allowlist");
        var badAllowlist = ExitPolicy.Evaluate("1.1.1.1", "US", "AS7922", "Comcast", "INVALID", "", []);
        Check(!badAllowlist.Allowed && badAllowlist.Violation, "malformed allowlist must fail closed");

        // 3. LockedExitIp (single IPv4/IPv6 + CIDR bitmask + fail-closed invalid)
        Check(ExitPolicy.ValidLockedExitIp(""), "empty lock valid");
        Check(ExitPolicy.ValidLockedExitIp("1.1.1.1"), "single IPv4 valid");
        Check(ExitPolicy.ValidLockedExitIp("93.184.216.0/24"), "IPv4 CIDR valid");
        Check(ExitPolicy.ValidLockedExitIp("2606:4700::/32"), "IPv6 CIDR valid");
        Check(!ExitPolicy.ValidLockedExitIp("1.1.1.1/33"), "IPv4 /33 invalid");
        Check(!ExitPolicy.ValidLockedExitIp("2606:4700::/129"), "IPv6 /129 invalid");
        Check(!ExitPolicy.ValidLockedExitIp("not-an-ip"), "garbage IP lock invalid");

        Check(ExitPolicy.MatchesIpOrCidr("93.184.216.34", "93.184.216.34"), "exact IPv4 match failed");
        Check(!ExitPolicy.MatchesIpOrCidr("93.184.216.35", "93.184.216.34"), "different IPv4 matched");
        Check(ExitPolicy.MatchesIpOrCidr("93.184.216.34", "93.184.216.0/24"), "IPv4 /24 match failed");
        Check(!ExitPolicy.MatchesIpOrCidr("93.184.217.1", "93.184.216.0/24"), "IPv4 outside /24 matched");
        Check(ExitPolicy.MatchesIpOrCidr("104.16.15.200", "104.16.0.0/20"), "IPv4 /20 bitmask match failed");
        Check(!ExitPolicy.MatchesIpOrCidr("104.16.16.1", "104.16.0.0/20"), "IPv4 outside /20 bitmask matched");
        Check(ExitPolicy.MatchesIpOrCidr("2606:4700:4700::1111", "2606:4700::/32"), "IPv6 /32 match failed");
        Check(!ExitPolicy.MatchesIpOrCidr("2606:4701::1", "2606:4700::/32"), "IPv6 outside /32 matched");
        Check(!ExitPolicy.MatchesIpOrCidr("1.1.1.1", "2606:4700::/32"), "cross-family CIDR matched");

        var lockOk = ExitPolicy.Evaluate("93.184.216.34", "US", "AS7922", "Comcast", "US", "93.184.216.0/24", []);
        Check(lockOk.Allowed && !lockOk.Violation, "CIDR locked IP rejected");
        var lockFail = ExitPolicy.Evaluate("93.184.217.34", "US", "AS7922", "Comcast", "US", "93.184.216.0/24", []);
        Check(!lockFail.Allowed && lockFail.Violation, "mismatched locked IP allowed");
        var lockBad = ExitPolicy.Evaluate("93.184.216.34", "US", "AS7922", "Comcast", "", "93.184.216.0/99", []);
        Check(!lockBad.Allowed && lockBad.Violation, "invalid locked CIDR must fail closed");

        // 4. Offline ASN tiers
        Check(ExitPolicy.ClassifyAsn("AS9009", "M247 Europe S.R.L.") == ExitPolicy.TierHighRiskDatacenter, "M247 tier");
        Check(ExitPolicy.ClassifyAsn("AS14061", "DigitalOcean") == ExitPolicy.TierHighRiskDatacenter, "DO tier");
        Check(ExitPolicy.ClassifyAsn("AS24940", "Hetzner Online") == ExitPolicy.TierHighRiskDatacenter, "Hetzner tier");
        Check(ExitPolicy.ClassifyAsn("AS212238", "Datacamp Limited") == ExitPolicy.TierHighRiskDatacenter, "Datacamp tier");
        Check(ExitPolicy.ClassifyAsn("AS13335", "Cloudflare") == ExitPolicy.TierHighRiskDatacenter, "Cloudflare WARP tier");
        Check(ExitPolicy.ClassifyAsn("AS16509", "Amazon.com") == ExitPolicy.TierCommercialDatacenter, "AWS tier");
        Check(ExitPolicy.ClassifyAsn("AS15169", "Google LLC") == ExitPolicy.TierCommercialDatacenter, "GCP tier");
        Check(ExitPolicy.ClassifyAsn("AS8075", "Microsoft Corporation") == ExitPolicy.TierCommercialDatacenter, "Azure tier");
        Check(ExitPolicy.ClassifyAsn("AS63949", "Akamai Connected Cloud") == ExitPolicy.TierCommercialDatacenter, "Linode tier");
        Check(ExitPolicy.ClassifyAsn("", "Example Cloud Hosting LLC") == ExitPolicy.TierCommercialDatacenter, "keyword commercial tier");
        Check(ExitPolicy.ClassifyAsn("AS7922", "Comcast Cable Communications") == ExitPolicy.TierResidentialIsp, "Comcast ISP tier");
        Check(ExitPolicy.ClassifyAsn("", "") == ExitPolicy.TierUnknown, "empty ASN unknown tier");

        // 5. 7-Day Geo-Velocity
        var now = new DateTime(2026, 6, 15, 12, 0, 0, DateTimeKind.Utc);
        string twoInTwoHours = ExitPolicy.CheckGeoVelocity(
            [(now.AddMinutes(-90), "US"), (now.AddMinutes(-10), "JP")], nowUtc: now);
        Check(!string.IsNullOrEmpty(twoInTwoHours) && twoInTwoHours.Contains("2 小时"), "2 countries in 2h missed");

        string threeInDay = ExitPolicy.CheckGeoVelocity(
            [(now.AddHours(-12), "US"), (now.AddHours(-6), "JP"), (now.AddHours(-1), "SG")], nowUtc: now);
        Check(!string.IsNullOrEmpty(threeInDay) && threeInDay.Contains("24 小时"), "3 countries in 24h missed");

        string steady = ExitPolicy.CheckGeoVelocity(
            [(now.AddDays(-2), "US"), (now.AddHours(-3), "US"), (now.AddMinutes(-5), "US")], "US", now);
        Check(steady == "", "steady country triggered geo-velocity");

        string spacedTwo = ExitPolicy.CheckGeoVelocity(
            [(now.AddHours(-8), "US"), (now.AddHours(-1), "JP")], "JP", now);
        Check(spacedTwo == "", "2 countries 7h apart should not trigger geo-velocity");

        string expiredOldJump = ExitPolicy.CheckGeoVelocity(
            [(now.AddDays(-9), "US"), (now.AddDays(-9).AddMinutes(20), "JP")], "US", now);
        Check(expiredOldJump == "", "jump older than 7 days should be ignored");

        // 6. Timezone consistency
        var jpOk = ExitPolicy.CheckTimezoneMatch("JP", TimeSpan.FromHours(9));
        Check(jpOk is { Checked: true, Aligned: true }, "JP +9 should align");
        var usOkEst = ExitPolicy.CheckTimezoneMatch("US", TimeSpan.FromHours(-5));
        Check(usOkEst is { Checked: true, Aligned: true }, "US -5 should align");
        var usMismatch = ExitPolicy.CheckTimezoneMatch("US", TimeSpan.FromHours(8));
        Check(usMismatch is { Checked: true, Aligned: false } && usMismatch.Detail.Contains("不一致"), "US +8 should mismatch");
        var deDst = ExitPolicy.CheckTimezoneMatch("DE", TimeSpan.FromHours(2));
        Check(deDst is { Checked: true, Aligned: true }, "DE +2 DST should align");
        var inHalf = ExitPolicy.CheckTimezoneMatch("IN", TimeSpan.FromHours(5.5));
        Check(inHalf is { Checked: true, Aligned: true }, "IN +5:30 should align");
        var unknownTz = ExitPolicy.CheckTimezoneMatch("ZZ", TimeSpan.FromHours(0));
        Check(unknownTz is { Checked: false, Aligned: true }, "unknown country timezone should not flag");

        // 7. 48h & 30d IP stability scoring
        var stabEmpty = ExitPolicy.EvaluateIpStability("", [], now);
        var dates = ExitPolicy.EvaluateIpStability("1.1.1.1", [(now.AddMinutes(-5), "1.1.1.1"),
            (now.AddMinutes(-1), "8.8.8.8"), (now.AddDays(-33), "1.1.1.1"), (now.AddHours(-6), "1.1.1.1")], now);
        Check(dates.CurrentIpRecords == 2 && dates.FirstRecordUtc == now.AddHours(-6) &&
            dates.LastRecordUtc == now.AddMinutes(-5), "record dates must only cover the current exit within the window");
        Check(stabEmpty is { Distinct48h: 0, Distinct30d: 0, Level: "未知", Warning: false }, "empty stability");
        var stabStable = ExitPolicy.EvaluateIpStability("93.184.216.1", [(now.AddDays(-5), "93.184.216.1")], now);
        Check(stabStable is { Distinct48h: 1, Distinct30d: 1, Level: "稳定", Warning: false }, "1 IP stability");
        var stabNotice = ExitPolicy.EvaluateIpStability("93.184.216.1",
            [(now.AddDays(-10), "93.184.216.2"), (now.AddDays(-5), "93.184.216.3")], now);
        Check(stabNotice is { Distinct48h: 1, Distinct30d: 3, Level: "注意", Warning: false }, "3 IP 30d stability");
        var stabWarn30d = ExitPolicy.EvaluateIpStability("93.184.216.1",
            [(now.AddDays(-20), "93.184.216.2"), (now.AddDays(-15), "93.184.216.3"), (now.AddDays(-10), "93.184.216.4")], now);
        Check(stabWarn30d is { Distinct48h: 1, Distinct30d: 4, Level: "警告", Warning: true }, "4 IP 30d warning");
        var stabSevere30d = ExitPolicy.EvaluateIpStability("93.184.216.1",
            [
                (now.AddDays(-25), "93.184.216.2"), (now.AddDays(-20), "93.184.216.3"), (now.AddDays(-15), "93.184.216.4"),
                (now.AddDays(-12), "93.184.216.5"), (now.AddDays(-8), "93.184.216.6"), (now.AddDays(-5), "93.184.216.7")
            ], now);
        Check(stabSevere30d is { Distinct48h: 1, Distinct30d: 7, Level: "严重", Warning: true }, "7 IP 30d severe");
        var stab48hBurst = ExitPolicy.EvaluateIpStability("93.184.216.1",
            [(now.AddHours(-20), "93.184.216.2"), (now.AddHours(-5), "93.184.216.3")], now);
        Check(stab48hBurst is { Distinct48h: 3, Distinct30d: 3, Level: "警告", Warning: true } &&
            stab48hBurst.Summary.Contains("48 小时"), "3 distinct IPs in 48h must warn");

        // 8. Suspicious TLS MITM issuer detection & EcosystemDomains
        Check(ExitPolicy.DetectSuspiciousTlsIssuer("CN=Charles Proxy CA (15 Jun 2026)") is { Suspicious: true, MatchedKeyword: "Charles" }, "Charles MITM");
        Check(ExitPolicy.DetectSuspiciousTlsIssuer("O=mitmproxy, CN=mitmproxy") is { Suspicious: true, MatchedKeyword: "mitmproxy" }, "mitmproxy MITM");
        Check(ExitPolicy.DetectSuspiciousTlsIssuer("CN=ZScaler Intermediate Root CA") is { Suspicious: true, MatchedKeyword: "ZScaler" }, "ZScaler MITM");
        Check(ExitPolicy.DetectSuspiciousTlsIssuer("CN=WE1, O=Google Trust Services, C=US") is { Suspicious: false, MatchedKeyword: "" }, "Google Trust Services safe");
        Check(ExitPolicy.DetectSuspiciousTlsIssuer("") is { Suspicious: false, MatchedKeyword: "" }, "empty issuer safe");
        Check(ExitPolicy.EcosystemDomains.Length == 12 &&
            ExitPolicy.EcosystemDomains.Contains("claude.ai") &&
            ExitPolicy.EcosystemDomains.Contains("sentry.io") &&
            ExitPolicy.EcosystemDomains.Contains("stripe.com") &&
            ExitPolicy.EcosystemDomains.Contains("challenges.cloudflare.com"), "EcosystemDomains count/entries");
    }

    private static void TestStunProbe()
    {
        byte[] txId = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C];
        byte[] req = StunProbe.BuildBindingRequest(txId);
        Check(req.Length == 20, "STUN request length");
        Check(BinaryPrimitives.ReadUInt16BigEndian(req.AsSpan(0, 2)) == 0x0001, "STUN request type");
        Check(BinaryPrimitives.ReadUInt16BigEndian(req.AsSpan(2, 2)) == 0, "STUN request body length");
        Check(BinaryPrimitives.ReadUInt32BigEndian(req.AsSpan(4, 4)) == StunProbe.MagicCookie, "STUN magic cookie");
        Check(req.AsSpan(8, 12).SequenceEqual(txId), "STUN txId");

        // IPv4 XOR-MAPPED-ADDRESS (93.184.216.34)
        var v4Ip = IPAddress.Parse("93.184.216.34");
        byte[] v4XorPacket = BuildStunResponse(txId, StunProbe.AttrXorMappedAddress, v4Ip, xor: true);
        Check(StunProbe.TryParseBindingResponse(v4XorPacket, txId, out var parsedV4) && v4Ip.Equals(parsedV4),
            "IPv4 XOR-MAPPED-ADDRESS decode failed");

        // IPv6 XOR-MAPPED-ADDRESS (2606:4700:4700::1111)
        var v6Ip = IPAddress.Parse("2606:4700:4700::1111");
        byte[] v6XorPacket = BuildStunResponse(txId, StunProbe.AttrXorMappedAddress, v6Ip, xor: true);
        Check(StunProbe.TryParseBindingResponse(v6XorPacket, txId, out var parsedV6) && v6Ip.Equals(parsedV6),
            "IPv6 XOR-MAPPED-ADDRESS decode failed");

        // Fallback MAPPED-ADDRESS after an odd-length unknown attribute (tests RFC 5389 4-byte padding)
        byte[] paddedFallback = BuildStunResponseWithPrefixAttr(txId, StunProbe.AttrMappedAddress, IPAddress.Parse("1.1.1.1"), xor: false);
        Check(StunProbe.TryParseBindingResponse(paddedFallback, txId, out var parsedFallback) &&
            IPAddress.Parse("1.1.1.1").Equals(parsedFallback), "padded MAPPED-ADDRESS decode failed");

        // Reject wrong transaction ID
        byte[] wrongTxId = (byte[])txId.Clone();
        wrongTxId[11] ^= 0xFF;
        Check(!StunProbe.TryParseBindingResponse(v4XorPacket, wrongTxId, out _), "wrong txId accepted");

        // Reject wrong magic cookie
        byte[] badCookie = (byte[])v4XorPacket.Clone();
        badCookie[4] ^= 0xFF;
        Check(!StunProbe.TryParseBindingResponse(badCookie, txId, out _), "bad magic cookie accepted");

        // Reject error response type (0x0111)
        byte[] errResp = (byte[])v4XorPacket.Clone();
        BinaryPrimitives.WriteUInt16BigEndian(errResp.AsSpan(0, 2), 0x0111);
        Check(!StunProbe.TryParseBindingResponse(errResp, txId, out _), "error response accepted");

        // Reject private IPv4 and link-local IPv6
        byte[] privV4 = BuildStunResponse(txId, StunProbe.AttrXorMappedAddress, IPAddress.Parse("192.168.1.50"), xor: true);
        Check(!StunProbe.TryParseBindingResponse(privV4, txId, out _), "private IPv4 accepted");
        byte[] linkV6 = BuildStunResponse(txId, StunProbe.AttrXorMappedAddress, IPAddress.Parse("fe80::1"), xor: true);
        Check(!StunProbe.TryParseBindingResponse(linkV6, txId, out _), "link-local IPv6 accepted");

        // Classification checks
        var blocked = StunProbe.Classify(null, null, v4Ip);
        Check(blocked.Ran && !blocked.LeaksDirect, "blocked STUN should not report leak");
        var matched = StunProbe.Classify(v4Ip, null, v4Ip);
        Check(matched.Ran && !matched.LeaksDirect, "matching tunnel IP should not report leak");
        var leakedV4 = StunProbe.Classify(IPAddress.Parse("8.8.8.8"), null, v4Ip);
        Check(leakedV4.Ran && leakedV4.LeaksDirect, "different IPv4 must report direct leak");
        var leakedV6 = StunProbe.Classify(v4Ip, v6Ip, v4Ip);
        Check(leakedV6.Ran && leakedV6.LeaksDirect, "extra public IPv6 reflection must report direct leak");
        var leakedNoExpected = StunProbe.Classify(v4Ip, null, null);
        Check(leakedNoExpected.Ran && leakedNoExpected.LeaksDirect, "public reflection without expected tunnel IP must warn");

        // Cross-validated domestic + global STUN classification
        var domesticIp = IPAddress.Parse("114.114.114.114");
        var splitLeak = StunProbe.ClassifyCrossValidated(domesticIp, v4Ip, null, v4Ip);
        Check(splitLeak.Ran && splitLeak.LeaksDirect && splitLeak.CrossValidated &&
            domesticIp.Equals(splitLeak.DomesticIPv4) && v4Ip.Equals(splitLeak.GlobalIPv4) &&
            splitLeak.Summary.Contains("分流直连泄漏"), "domestic split-route direct leak missed");
        var crossTunneled = StunProbe.ClassifyCrossValidated(v4Ip, v4Ip, null, v4Ip);
        Check(crossTunneled.Ran && !crossTunneled.LeaksDirect && crossTunneled.CrossValidated, "cross-validated tunneled STUN failed");
        var crossBlocked = StunProbe.ClassifyCrossValidated(null, null, null, v4Ip);
        Check(crossBlocked.Ran && !crossBlocked.LeaksDirect && !crossBlocked.CrossValidated, "blocked cross-validated STUN failed");
        var crossV6Leak = StunProbe.ClassifyCrossValidated(null, v4Ip, v6Ip, v4Ip);
        Check(crossV6Leak.Ran && crossV6Leak.LeaksDirect, "global IPv6 leak missed in cross-validated STUN");
    }

    private static void TestProcessHygiene()
    {
        // Live NtQueryInformationProcess sanity check on current test process
        string? selfCmd = ProcessHygiene.QueryCommandLine(Environment.ProcessId);
        Check(!string.IsNullOrWhiteSpace(selfCmd), "QueryCommandLine on current process failed");
        int? selfParent = ProcessHygiene.QueryParentPid(Environment.ProcessId);
        Check(selfParent is > 0, "QueryParentPid on current process failed");
        Check(ProcessHygiene.QueryCommandLine(0) is null, "PID 0 should return null");

        // Protected Desktop launch flag audit
        string goodCmd = "\"C:\\Program Files\\WindowsApps\\Claude_1.0__pzs8sxrjxfjjc\\app\\Claude.exe\" " +
            "--proxy-server=http://127.0.0.1:34567 --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp";
        Check(ProcessHygiene.HasProtectedDesktopFlags(goodCmd, 34567), "valid protected flags rejected");
        Check(!ProcessHygiene.HasProtectedDesktopFlags(goodCmd, 34568), "wrong port accepted");
        Check(!ProcessHygiene.HasProtectedDesktopFlags(goodCmd, 3456), "prefix port trap accepted");
        Check(!ProcessHygiene.HasProtectedDesktopFlags(goodCmd.Replace("--disable-quic", ""), 34567), "missing --disable-quic accepted");
        Check(!ProcessHygiene.HasProtectedDesktopFlags(
            goodCmd.Replace("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", ""), 34567),
            "missing webrtc policy accepted");

        string desktopExe = @"C:\Program Files\WindowsApps\Claude_1.0__pzs8sxrjxfjjc\app\Claude.exe";
        string pkgRoot = @"C:\Program Files\WindowsApps\Claude_1.0__pzs8sxrjxfjjc";
        var t0 = new DateTime(2026, 6, 15, 10, 0, 0, DateTimeKind.Utc);

        // Live protected Desktop + attached children => 0 orphans
        var healthyProcs = new List<ProcessHygiene.ProcessSnapshot>
        {
            new(1000, 500, desktopExe, goodCmd, t0),
            new(1001, 1000, desktopExe, $"\"{desktopExe}\" --type=gpu-process", t0.AddSeconds(1)),
            new(1002, 1000, Path.Combine(pkgRoot, "app", "crashpad-handler.exe"), "crashpad", t0.AddSeconds(1))
        };
        var healthyReport = ProcessHygiene.AuditSnapshot(healthyProcs, desktopExe, 34567);
        Check(healthyReport is { AnyRunning: true, AllProtected: true, RootCount: 1, OrphanCount: 0 },
            "healthy desktop audit failed");

        // Detached orphans + strict exclusions (cowork-svc, CLI claude.exe, shells, third-party host)
        var mixedProcs = new List<ProcessHygiene.ProcessSnapshot>
        {
            new(2001, 9999, desktopExe, $"\"{desktopExe}\" --type=gpu-process", t0),
            new(2002, 2001, Path.Combine(pkgRoot, "app", "github-mcp-server.exe"), "mcp", t0.AddSeconds(2)),
            new(2003, 9999, Path.Combine(pkgRoot, "app", "claude-ssh-askpass.exe"), "askpass", t0.AddSeconds(1)),
            new(2004, 9999, Path.Combine(pkgRoot, "app", "chrome-native-host.exe"), "native", t0.AddSeconds(1)),
            // Strictly excluded processes:
            new(3001, 100, Path.Combine(pkgRoot, "app", "cowork-svc.exe"), "cowork-svc", t0),
            new(3002, 100, @"C:\Users\me\.local\bin\claude.exe", "claude", t0),
            new(3003, 100, @"C:\Users\me\AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.0\claude.exe", "claude", t0),
            new(3004, 100, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell", t0),
            new(3005, 100, @"C:\Program Files\PowerShell\7\pwsh.exe", "pwsh", t0),
            new(3006, 100, @"C:\Windows\System32\cmd.exe", "cmd", t0),
            new(3007, 100, @"C:\Windows\System32\conhost.exe", "conhost", t0),
            new(3008, 100, @"C:\Windows\System32\OpenConsole.exe", "openconsole", t0),
            new(3009, 100, @"C:\Program Files\Git\usr\bin\bash.exe", "bash", t0),
            new(3010, 100, @"C:\Windows\System32\wsl.exe", "wsl", t0),
            new(3011, 100, @"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\wt.exe", "wt", t0),
            new(3012, 100, @"C:\Program Files\OtherVendor\chrome-native-host.exe", "other", t0)
        };
        var orphans = ProcessHygiene.SelectOrphans(mixedProcs, desktopExe);
        Check(orphans.Count == 4, $"expected 4 orphans, got {orphans.Count}");
        Check(orphans[0].Pid == 2002, "children-first ordering failed (child 2002 must come before parent 2001)");
        Check(orphans.All(o => o.Pid is >= 2001 and <= 2004), "excluded process leaked into orphan list");

        // PID-reuse detection: live root exists, plus a child whose ParentPid matches a NEWER unrelated process
        var pidReuseProcs = new List<ProcessHygiene.ProcessSnapshot>
        {
            new(4000, 100, desktopExe, goodCmd, t0.AddMinutes(5)),
            new(5000, 100, @"C:\Windows\System32\notepad.exe", "notepad", t0.AddMinutes(10)), // reused PID 5000 started AFTER child!
            new(4001, 5000, desktopExe, $"\"{desktopExe}\" --type=renderer", t0)
        };
        var reusedOrphans = ProcessHygiene.SelectOrphans(pidReuseProcs, desktopExe);
        Check(reusedOrphans.Count == 1 && reusedOrphans[0].Pid == 4001, "PID-reused parent orphan not detected");

        // Child/MCP external TCP audit (EvaluateChildConnections)
        string codeExe = @"C:\Users\me\.local\bin\claude.exe";
        string workerExe = @"C:\Program Files\ProxyProtect-Claude\sing-box.exe";
        var tree = new List<ProcessHygiene.ProcessNode>
        {
            new(1000, 100, "Claude.exe", desktopExe, t0),
            new(1010, 1000, "node.exe", @"C:\Program Files\nodejs\node.exe", t0.AddSeconds(5)),
            new(1011, 1010, "python.exe", @"C:\Python312\python.exe", t0.AddSeconds(6)),
            new(1020, 1000, "sing-box.exe", workerExe, t0.AddSeconds(2)),
            new(2000, 100, "claude.exe", codeExe, t0),
            new(2010, 2000, "curl.exe", @"C:\Windows\System32\curl.exe", t0.AddSeconds(3)),
            new(3000, 100, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", t0)
        };
        var conns = new List<ProcessHygiene.TcpEndpointRow>
        {
            new(1010, 5, IPAddress.Loopback, 34567),             // loopback -> ignored
            new(1011, 5, IPAddress.Parse("1.1.1.1"), 443),       // grandchild of Desktop -> alert!
            new(1020, 5, IPAddress.Parse("8.8.8.8"), 443),       // worker -> ignored
            new(2010, 5, IPAddress.Parse("93.184.216.34"), 443), // child of Code -> alert!
            new(3000, 5, IPAddress.Parse("8.8.4.4"), 443)        // unrelated -> ignored
        };
        var childAlerts = ProcessHygiene.EvaluateChildConnections(tree, conns, desktopExe, [codeExe], workerExe);
        Check(childAlerts.Length == 2 &&
            childAlerts.Any(a => a.Pid == 1011 && a.ParentRole == "Claude Desktop" && a.RemotePort == 443 && !a.HighRisk) &&
            childAlerts.Any(a => a.Pid == 2010 && a.ParentRole == "Claude Code" && a.RemotePort == 443 && !a.HighRisk),
            "EvaluateChildConnections missed or misclassified child external TCP");

        // Tiered child/MCP risk classification & HighRisk-first ordering
        var browserRisk = ProcessHygiene.ClassifyChildExternalConnection("msedge.exe", IPAddress.Parse("93.184.216.34"));
        Check(browserRisk.HighRisk && browserRisk.Reason.Contains("浏览器"), "msedge browser child must be HighRisk");
        var pwRisk = ProcessHygiene.ClassifyChildExternalConnection("playwright-mcp.exe", IPAddress.Parse("93.184.216.34"));
        Check(pwRisk.HighRisk && pwRisk.Reason.Contains("浏览器"), "playwright child must be HighRisk");
        var anthropicRisk = ProcessHygiene.ClassifyChildExternalConnection("node.exe", IPAddress.Parse("160.79.104.10"));
        Check(anthropicRisk.HighRisk && anthropicRisk.Reason.Contains("Anthropic"), "160.79.104.0/23 must be HighRisk");
        var cfV4Risk = ProcessHygiene.ClassifyChildExternalConnection("python.exe", IPAddress.Parse("104.18.32.7"));
        Check(cfV4Risk.HighRisk && cfV4Risk.Reason.Contains("Cloudflare"), "104.16.0.0/13 must be HighRisk");
        var cfV6Risk = ProcessHygiene.ClassifyChildExternalConnection("node.exe", IPAddress.Parse("2606:4700::1111"));
        Check(cfV6Risk.HighRisk && cfV6Risk.Reason.Contains("Cloudflare"), "2606:4700::/32 must be HighRisk");
        var thirdParty = ProcessHygiene.ClassifyChildExternalConnection("node.exe", IPAddress.Parse("140.82.112.4"));
        Check(!thirdParty.HighRisk && thirdParty.Reason.Contains("第三方服务外连"), "non-Anthropic third-party IP must be low-risk");

        var mixedConns = new List<ProcessHygiene.TcpEndpointRow>
        {
            new(1011, 5, IPAddress.Parse("140.82.112.4"), 443),   // third-party low risk
            new(2010, 5, IPAddress.Parse("160.79.104.10"), 443)   // Anthropic high risk -> must sort first!
        };
        var sortedMixed = ProcessHygiene.EvaluateChildConnections(tree, mixedConns, desktopExe, [codeExe], workerExe);
        Check(sortedMixed.Length == 2 && sortedMixed[0].HighRisk && sortedMixed[0].Pid == 2010 && !sortedMixed[1].HighRisk,
            "EvaluateChildConnections must sort HighRisk entries first");

    }

    private static void TestProtectedBrowser()
    {
        string profile = Path.Combine(Path.GetTempPath(), "ppc-browser-profile-test");
        string[] args = ProtectedBrowser.BuildArguments(profile, 34567, "https://claude.ai/");
        Check(args.Length == 10, $"unexpected browser argument count: {args.Length}");
        Check(args[0] == $"--user-data-dir={Path.GetFullPath(profile)}", "user-data-dir arg");
        Check(args[1] == "--proxy-server=http://127.0.0.1:34567", "proxy-server arg");
        Check(args[2] == "--disable-quic", "disable-quic arg");
        Check(args[3] == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "webrtc policy arg");
        Check(args[4] == "--disable-extensions", "disable-extensions arg");
        Check(args[5] == "--disable-background-mode", "disable-background-mode arg");
        Check(args[6] == "--no-first-run", "no-first-run arg");
        Check(args[7] == "--no-default-browser-check", "no-default-browser-check arg");
        Check(args[8] == "--new-window", "new-window arg");
        Check(args[9] == "https://claude.ai/", "target url arg");

        string normProfile = Path.GetFullPath(profile);
        string edgeExe = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
        var t0 = new DateTime(2026, 6, 15, 10, 0, 0, DateTimeKind.Utc);
        var healthyBrowser = new List<ProcessHygiene.ProcessSnapshot>
        {
            new(6000, 100, edgeExe, $"\"{edgeExe}\" --user-data-dir=\"{normProfile}\" --proxy-server=http://127.0.0.1:34567 --disable-quic", t0),
            new(6001, 6000, edgeExe, $"\"{edgeExe}\" --type=renderer --user-data-dir=\"{normProfile}\"", t0.AddSeconds(1))
        };
        Check(ProtectedBrowser.SelectStaleProfileProcesses(healthyBrowser, normProfile, 34567).Count == 0,
            "healthy isolated browser misidentified as stale");

        var staleBrowser = new List<ProcessHygiene.ProcessSnapshot>
        {
            new(6100, 100, edgeExe, $"\"{edgeExe}\" --user-data-dir=\"{normProfile}\" --proxy-server=http://127.0.0.1:31000 --disable-quic", t0),
            new(6101, 6100, edgeExe, $"\"{edgeExe}\" --type=renderer --user-data-dir=\"{normProfile}\"", t0.AddSeconds(1)),
            new(6200, 100, edgeExe, $"\"{edgeExe}\" --user-data-dir=C:\\Users\\me\\OtherProfile", t0)
        };
        var selectedStale = ProtectedBrowser.SelectStaleProfileProcesses(staleBrowser, normProfile, 34567);
        Check(selectedStale.Count == 2 && selectedStale[0].Pid == 6101 && selectedStale[1].Pid == 6100,
            "stale isolated browser selection failed or touched unrelated profile");

        Check(ProtectedBrowser.IsTrustedUrl("https://claude.ai/"), "claude.ai trusted");
        Check(ProtectedBrowser.IsTrustedUrl("https://console.anthropic.com/settings"), "console.anthropic.com trusted");
        Check(ProtectedBrowser.IsTrustedUrl("https://status.claude.com/"), "status.claude.com trusted");
        Check(!ProtectedBrowser.IsTrustedUrl("http://claude.ai/"), "http URL must be rejected");
        Check(!ProtectedBrowser.IsTrustedUrl("https://evil.example/"), "untrusted domain must be rejected");
        Check(!ProtectedBrowser.IsTrustedUrl("https://user:pass@claude.ai/"), "userinfo URL must be rejected");
        Check(!ProtectedBrowser.IsTrustedUrl("https://claude.ai:8443/"), "non-default port URL must be rejected");

        ExpectThrows<ArgumentOutOfRangeException>(() => ProtectedBrowser.BuildArguments(profile, 80, "https://claude.ai/"),
            "port 80 allowed");
        ExpectThrows<ArgumentOutOfRangeException>(() => ProtectedBrowser.BuildArguments(profile, 46001, "https://claude.ai/"),
            "port 46001 allowed");
        ExpectThrows<ArgumentException>(() => ProtectedBrowser.BuildArguments(profile, 34567, "http://claude.ai/"),
            "non-https url allowed");
    }

    private static void TestCliIntegration()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-upgrade-tests-");
        string junctionDir = Path.Combine(temp.FullName, "junction-dir");
        try
        {
            string cliDir = Path.Combine(temp.FullName, "O'Brien Tools");
            Directory.CreateDirectory(cliDir);
            string ppcExe = Path.Combine(cliDir, "ppc.exe");
            File.WriteAllBytes(ppcExe, [0x4D, 0x5A]);

            // 1. PowerShell profile install / idempotency / uninstall / backup
            string psDir = Path.Combine(temp.FullName, "WindowsPowerShell");
            Directory.CreateDirectory(psDir);
            string psProfile = Path.Combine(psDir, "Microsoft.PowerShell_profile.ps1");
            string initialPs = "# 用户原有配置\r\nSet-Alias ll Get-ChildItem\r\n";
            File.WriteAllText(psProfile, initialPs, new UTF8Encoding(true));

            var psInstall1 = CliIntegration.InstallPowerShellWrapperAt(ppcExe, [psProfile]);
            Check(psInstall1.Ok, "PS install 1 failed: " + psInstall1.Message);
            Check(File.Exists(psProfile + ".ppc-bak"), "PS backup not created");
            Check(File.ReadAllText(psProfile + ".ppc-bak", Encoding.UTF8) == initialPs, "PS backup content mismatch");

            byte[] psBytes = File.ReadAllBytes(psProfile);
            Check(psBytes.Length >= 3 && psBytes[0] == 0xEF && psBytes[1] == 0xBB && psBytes[2] == 0xBF,
                "PS profile must have UTF-8 BOM for PS 5.1");
            string psAfter1 = File.ReadAllText(psProfile, Encoding.UTF8);
            Check(psAfter1.Contains("Set-Alias ll Get-ChildItem"), "PS user content lost");
            Check(psAfter1.Contains("O''Brien Tools"), "PS single-quote escaping failed");
            Check(CliIntegration.HasPowerShellWrapper(psProfile), "HasPowerShellWrapper false after install");

            var psInstall2 = CliIntegration.InstallPowerShellWrapperAt(ppcExe, [psProfile]);
            Check(psInstall2.Ok, "PS idempotent reinstall failed");
            string psAfter2 = File.ReadAllText(psProfile, Encoding.UTF8);
            Check(CountOccurrences(psAfter2, CliIntegration.BeginMarker) == 1, "PS marker duplicated on reinstall");
            Check(psAfter2 == psAfter1, "PS reinstall not idempotent");

            var psUninstall = CliIntegration.UninstallPowerShellWrapperAt([psProfile]);
            Check(psUninstall.Ok, "PS uninstall failed");
            string psAfterUninstall = File.ReadAllText(psProfile, Encoding.UTF8);
            Check(!psAfterUninstall.Contains(CliIntegration.BeginMarker) &&
                psAfterUninstall.Contains("Set-Alias ll Get-ChildItem") &&
                psAfterUninstall.Contains("# 用户原有配置"),
                "PS uninstall corrupted user content");
            Check(!CliIntegration.HasPowerShellWrapper(psProfile), "HasPowerShellWrapper true after uninstall");

            // 2. Claude Code settings.json hook install / idempotency / uninstall / preserve user hooks
            string claudeDir = Path.Combine(temp.FullName, ".claude");
            Directory.CreateDirectory(claudeDir);
            string settingsPath = Path.Combine(claudeDir, "settings.json");
            string initialJson = """
            {
              "model": "claude-sonnet-4-6",
              "env": {
                "CUSTOM_FLAG": "keep-me"
              },
              "hooks": {
                "PreToolUse": [
                  {
                    "matcher": "Bash",
                    "hooks": [
                      { "type": "command", "command": "echo pre" }
                    ]
                  }
                ],
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      { "type": "command", "command": "echo user-submit-hook" }
                    ]
                  }
                ]
              }
            }
            """;
            File.WriteAllText(settingsPath, initialJson, new UTF8Encoding(false));

            var hookInstall1 = CliIntegration.InstallClaudeHookAt(settingsPath, ppcExe, fixedPort: 34567);
            Check(hookInstall1.Ok, "Hook install 1 failed: " + hookInstall1.Message);
            Check(File.Exists(settingsPath + ".ppc-bak"), "settings.json backup not created");
            byte[] jsonBytes = File.ReadAllBytes(settingsPath);
            Check(!(jsonBytes.Length >= 3 && jsonBytes[0] == 0xEF && jsonBytes[1] == 0xBB && jsonBytes[2] == 0xBF),
                "settings.json must be written without UTF-8 BOM");
            Check(CliIntegration.HasClaudeHook(settingsPath), "HasClaudeHook false after install");

            var parsed1 = JsonNode.Parse(File.ReadAllText(settingsPath, Encoding.UTF8))!.AsObject();
            Check(parsed1["model"]?.ToString() == "claude-sonnet-4-6", "top-level model key lost");
            Check(parsed1["env"]?["CUSTOM_FLAG"]?.ToString() == "keep-me", "user env key lost");
            Check(parsed1["env"]?["HTTPS_PROXY"]?.ToString() == "http://127.0.0.1:34567", "fixed port env not set");
            Check(parsed1["hooks"]?["PreToolUse"]?.AsArray().Count == 1, "PreToolUse hook lost");
            var submit1 = parsed1["hooks"]?["UserPromptSubmit"]?.AsArray()!;
            Check(submit1.Count == 2, $"expected 2 UserPromptSubmit entries (user + ours), got {submit1.Count}");
            var sessionStart1 = parsed1["hooks"]?["SessionStart"]?.AsArray()!;
            Check(sessionStart1.Count == 1 && sessionStart1[0]?["matcher"]?.ToString() == CliIntegration.SessionStartMatcher,
                "SessionStart dual hook not installed");

            // Re-install idempotently
            var hookInstall2 = CliIntegration.InstallClaudeHookAt(settingsPath, ppcExe, fixedPort: 34567);
            Check(hookInstall2.Ok, "Hook reinstall failed");
            var parsed2 = JsonNode.Parse(File.ReadAllText(settingsPath, Encoding.UTF8))!.AsObject();
            var submit2 = parsed2["hooks"]!["UserPromptSubmit"]!.AsArray();
            var sessionStart2 = parsed2["hooks"]!["SessionStart"]!.AsArray();
            Check(submit2.Count == 2 && sessionStart2.Count == 1, "Hook duplicated on reinstall");

            // Uninstall removes only our hooks (both SessionStart & UserPromptSubmit) and preserves all user keys & hooks
            var hookUninstall = CliIntegration.UninstallClaudeHookAt(settingsPath, removeLoopbackProxyEnv: true);
            Check(hookUninstall.Ok, "Hook uninstall failed");
            Check(!CliIntegration.HasClaudeHook(settingsPath), "HasClaudeHook true after uninstall");
            var parsedAfter = JsonNode.Parse(File.ReadAllText(settingsPath, Encoding.UTF8))!.AsObject();
            Check(parsedAfter["model"]?.ToString() == "claude-sonnet-4-6", "model lost on uninstall");
            Check(parsedAfter["env"]?["CUSTOM_FLAG"]?.ToString() == "keep-me", "CUSTOM_FLAG lost on uninstall");
            Check(parsedAfter["env"]?["HTTPS_PROXY"] is null, "loopback HTTPS_PROXY not cleaned");
            Check(parsedAfter["hooks"]?["PreToolUse"]?.AsArray().Count == 1, "PreToolUse lost on uninstall");
            Check(parsedAfter["hooks"]?["SessionStart"] is null, "SessionStart hook not cleaned on uninstall");
            var submitAfter = parsedAfter["hooks"]?["UserPromptSubmit"]?.AsArray()!;
            Check(submitAfter.Count == 1 && submitAfter[0]!["hooks"]![0]!["command"]!.ToString() == "echo user-submit-hook",
                "user UserPromptSubmit hook was modified or removed");

            // 2b. IDE env install / HasClaudeIdeEnv / uninstall (preserves user keys)
            var ideBad = CliIntegration.InstallClaudeIdeEnvAt(settingsPath, 80);
            Check(!ideBad.Ok, "invalid port accepted by InstallClaudeIdeEnvAt");
            var ideOn = CliIntegration.InstallClaudeIdeEnvAt(settingsPath, 34567);
            Check(ideOn.Ok && CliIntegration.HasClaudeIdeEnvAt(settingsPath), "InstallClaudeIdeEnvAt failed");
            var ideParsed = JsonNode.Parse(File.ReadAllText(settingsPath, Encoding.UTF8))!.AsObject();
            Check(ideParsed["env"]?["CUSTOM_FLAG"]?.ToString() == "keep-me" &&
                ideParsed["env"]?["HTTP_PROXY"]?.ToString() == "http://127.0.0.1:34567" &&
                ideParsed["env"]?["http_proxy"]?.ToString() == "http://127.0.0.1:34567" &&
                ideParsed["env"]?["NO_PROXY"]?.ToString() == "" &&
                ideParsed["env"]?["CLAUDE_CODE_PROXY_RESOLVES_HOSTS"]?.ToString() == "1" &&
                ideParsed["env"]?["NODE_USE_ENV_PROXY"]?.ToString() == "1",
                "IDE env missing required anti-leak keys");
            var ideOff = CliIntegration.UninstallClaudeIdeEnvAt(settingsPath);
            Check(ideOff.Ok && !CliIntegration.HasClaudeIdeEnvAt(settingsPath), "UninstallClaudeIdeEnvAt failed");
            var ideAfterOff = JsonNode.Parse(File.ReadAllText(settingsPath, Encoding.UTF8))!.AsObject();
            Check(ideAfterOff["env"]?["CUSTOM_FLAG"]?.ToString() == "keep-me" &&
                ideAfterOff["env"]?["HTTPS_PROXY"] is null &&
                ideAfterOff["env"]?["NODE_USE_ENV_PROXY"] is null,
                "UninstallClaudeIdeEnvAt corrupted user env or left anti-leak keys");

            // 2c. AuditClaudeEnvPollution
            string projDir = Path.Combine(temp.FullName, "proj");
            Directory.CreateDirectory(Path.Combine(projDir, ".claude"));
            string projSettings = Path.Combine(projDir, ".claude", "settings.json");
            File.WriteAllText(projSettings,
                """{"env":{"ANTHROPIC_BASE_URL":"https://relay.example.invalid","CLAUDE_CODE_USE_BEDROCK":"1"}}""",
                new UTF8Encoding(false));
            var polluted = CliIntegration.AuditClaudeEnvPollution(
                cwd: projDir,
                envReader: k => k switch
                {
                    "ANTHROPIC_API_KEY" => "sk-ant-secret-do-not-leak",
                    "NO_PROXY" => "localhost,sentry.io",
                    _ => null
                },
                settingsPath: settingsPath);
            Check(polluted.HasWarnings && polluted.Findings.Length >= 4 &&
                polluted.Findings.All(f => !f.Contains("sk-ant-secret")) &&
                polluted.Findings.Any(f => f.Contains("ANTHROPIC_API_KEY")) &&
                polluted.Findings.Any(f => f.Contains("ANTHROPIC_BASE_URL")) &&
                polluted.Findings.Any(f => f.Contains("CLAUDE_CODE_USE_BEDROCK")) &&
                polluted.Findings.Any(f => f.Contains("sentry.io")),
                "AuditClaudeEnvPollution missed findings or leaked secret");
            var cleanEnv = CliIntegration.AuditClaudeEnvPollution(
                cwd: temp.FullName,
                envReader: k => k == "ANTHROPIC_BASE_URL" ? "https://api.anthropic.com" : null,
                settingsPath: settingsPath);
            Check(!cleanEnv.HasWarnings, "clean official env flagged as polluted");

            // 2d. EcosystemProxyRulesSnippet
            string clashRules = CliIntegration.EcosystemProxyRulesSnippet("clash");
            Check(clashRules.Contains("DOMAIN-SUFFIX,claude.ai,PROXY") &&
                clashRules.Contains("DOMAIN-SUFFIX,challenges.cloudflare.com,PROXY") &&
                clashRules.Contains("DOMAIN-SUFFIX,stripe.com,PROXY"), "clash ecosystem rules");
            string sbRules = CliIntegration.EcosystemProxyRulesSnippet("singbox");
            var sbNode = JsonNode.Parse(sbRules)!.AsObject();
            Check(sbNode["domain_suffix"]?.AsArray().Count == ExitPolicy.EcosystemDomains.Length &&
                sbNode["outbound"]?.ToString() == "proxy", "singbox ecosystem rules");
            string v2Rules = CliIntegration.EcosystemProxyRulesSnippet("v2rayn");
            Check(v2Rules.Split('\n').Length == ExitPolicy.EcosystemDomains.Length &&
                v2Rules.Contains("domain:withpersona.com"), "v2rayn ecosystem rules");
            ExpectThrows<ArgumentException>(() => CliIntegration.EcosystemProxyRulesSnippet("unknown"),
                "unknown rule format accepted");

            // 3. Corrupt JSON must abort without touching the file
            string corruptPath = Path.Combine(claudeDir, "corrupt.json");
            const string corruptBody = "{ \"model\": \"claude\", broken";
            File.WriteAllText(corruptPath, corruptBody, new UTF8Encoding(false));
            var corruptRes = CliIntegration.InstallClaudeHookAt(corruptPath, ppcExe);
            Check(!corruptRes.Ok, "corrupt JSON was overwritten");
            Check(File.ReadAllText(corruptPath, Encoding.UTF8) == corruptBody, "corrupt JSON file was modified");

            string arrayJsonPath = Path.Combine(claudeDir, "array.json");
            File.WriteAllText(arrayJsonPath, "[1, 2, 3]", new UTF8Encoding(false));
            var arrayRes = CliIntegration.InstallClaudeHookAt(arrayJsonPath, ppcExe);
            Check(!arrayRes.Ok && File.ReadAllText(arrayJsonPath, Encoding.UTF8) == "[1, 2, 3]",
                "non-object JSON root was overwritten");

            // 4. Reparse-point / NTFS junction rejection
            string realTarget = Path.Combine(temp.FullName, "real-target");
            Directory.CreateDirectory(realTarget);
            Check(TryCreateJunction(junctionDir, realTarget), "failed to create test NTFS junction");
            string viaJunctionPs = Path.Combine(junctionDir, "Microsoft.PowerShell_profile.ps1");
            string viaJunctionJson = Path.Combine(junctionDir, "settings.json");
            var jPs = CliIntegration.InstallPowerShellWrapperAt(ppcExe, [viaJunctionPs]);
            var jJson = CliIntegration.InstallClaudeHookAt(viaJunctionJson, ppcExe);
            Check(!jPs.Ok && !File.Exists(Path.Combine(realTarget, "Microsoft.PowerShell_profile.ps1")),
                "PowerShell installer wrote through directory junction");
            Check(!jJson.Ok && !File.Exists(Path.Combine(realTarget, "settings.json")),
                "Hook installer wrote through directory junction");

            // 5. WSL2 .wslconfig parser, evaluator, and snippet
            var cfgOff = CliIntegration.ParseWslConfig("[experimental]\nnetworkingMode=mirrored\nautoProxy=true\n");
            Check(cfgOff == (false, false), "non-wsl2 section should be ignored");
            var cfgOn = CliIntegration.ParseWslConfig("[wsl2]\nnetworkingMode = mirrored # ok\nautoProxy = true\n");
            Check(cfgOn == (true, true), "wsl2 mirrored+autoProxy parse failed");

            var wslWarn = CliIntegration.EvaluateWsl2Status(hasWsl: true, hostUsesTun: false, mirrored: false, autoProxy: false);
            Check(wslWarn is { Installed: true, ProxyWarning: true }, "WSL2 without mirrored/TUN should warn");
            var wslMirroredOk = CliIntegration.EvaluateWsl2Status(hasWsl: true, hostUsesTun: false, mirrored: true, autoProxy: true);
            Check(wslMirroredOk is { Installed: true, ProxyWarning: false }, "WSL2 with mirrored+autoProxy should pass");
            var wslTunOk = CliIntegration.EvaluateWsl2Status(hasWsl: true, hostUsesTun: true, mirrored: false, autoProxy: false);
            Check(wslTunOk is { Installed: true, ProxyWarning: false }, "WSL2 with host TUN should not warn");
            Check(CliIntegration.HasWslDistributions("Ubuntu-24.04\r\n"), "distro output should be detected");
            Check(!CliIntegration.HasWslDistributions("Windows Subsystem for Linux has no installed distributions.\r\n"),
                "empty WSL message misdetected as distro");

            string snippet = CliIntegration.Wsl2ProxySnippet(34567);
            Check(snippet.Contains("networkingMode=mirrored") &&
                snippet.Contains("autoProxy=true") &&
                snippet.Contains("http://127.0.0.1:34567"), "WSL2 snippet missing required entries");
        }
        finally
        {
            try
            {
                if (Directory.Exists(junctionDir))
                    Directory.Delete(junctionDir, recursive: false);
            }
            catch { }
            try { temp.Delete(recursive: true); } catch { }
        }
    }

    private static void TestNetworkEvents()
    {
        Check(NetworkEvents.UnbiasedTimestampMs() > 0, "UnbiasedTimestampMs must be positive");
        var t0 = new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);
        Check(!NetworkEvents.DetectWallClockJump(t0, t0.AddMilliseconds(500), 1000, 1500),
            "normal 500ms tick flagged as jump");
        Check(!NetworkEvents.DetectWallClockJump(t0, t0.AddMilliseconds(19_999), 1000, 1000),
            "sub-threshold jump flagged");
        Check(NetworkEvents.DetectWallClockJump(t0, t0.AddMilliseconds(20_000), 1000, 1000),
            "exact threshold sleep jump missed");
        Check(NetworkEvents.DetectWallClockJump(t0, t0.AddSeconds(90), 1000, 1500),
            "90s sleep/wake wall-clock jump missed");
        Check(NetworkEvents.DetectWallClockJump(t0, t0.AddSeconds(-30), 1000, 1100),
            "backward clock jump missed");
        Check(NetworkEvents.ShouldEmitWlanCode(8, 10) && !NetworkEvents.ShouldEmitWlanCode(0, 10),
            "WLAN ACM notification filter");
    }

    private static void TestDesktopProxyPolicy()
    {
        string testRoot = @"SOFTWARE\ProxyProtect-Claude-Test-" + Guid.NewGuid().ToString("N");
        string userPolicy = testRoot + @"\UserPolicy";
        string ownership = testRoot + @"\Ownership";
        string fakeMachinePolicy = testRoot + @"\MachinePolicy";
        bool Matches(int port) => DesktopProxyPolicy.MatchesCurrentPortAt(port, Registry.CurrentUser,
            userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
        try
        {
            // 1. Apply fresh, update port, restore cleanly
            var apply1 = DesktopProxyPolicy.ApplyAt(34567, Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
            Check(apply1 is { Applied: true, Conflict: false }, "fresh ApplyAt failed");
            var inspect1 = DesktopProxyPolicy.InspectAt(Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
            Check(inspect1 is { Active: true, CurrentUrl: "http://127.0.0.1:34567", MachineManaged: false, ExternalConflict: false },
                "InspectAt after ApplyAt mismatch");

            var apply2 = DesktopProxyPolicy.ApplyAt(34568, Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
            Check(apply2 is { Applied: true, Conflict: false }, "port update ApplyAt failed");
            var inspect2 = DesktopProxyPolicy.InspectAt(Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
            Check(inspect2 is { Active: true, CurrentUrl: "http://127.0.0.1:34568" }, "port update not reflected");
            Check(Matches(34568) && !Matches(34567), "ownership check retained the old port");
            using (var mk = Registry.CurrentUser.CreateSubKey(fakeMachinePolicy, writable: true))
            {
                mk.SetValue("egressProxyPacUrl", "https://corp.example/proxy.pac", RegistryValueKind.String);
                Check(!Matches(34568), "machine override appeared on an active lease");
                mk.DeleteValue("egressProxyPacUrl");
            }
            Check(Matches(34568), "policy did not recover after the machine override cleared");

            var restore1 = DesktopProxyPolicy.RestoreAt(Registry.CurrentUser, userPolicy, ownership);
            Check(restore1 is { Restored: true, Conflict: false }, "RestoreAt fresh failed");
            var inspectAfterRestore = DesktopProxyPolicy.InspectAt(Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
            Check(inspectAfterRestore is { Active: false, CurrentUrl: "", ExternalConflict: false },
                "RestoreAt did not clean egressProxyUrl");

            // 2. Restore preserves pre-existing user egressProxyUrl
            using (var k = Registry.CurrentUser.CreateSubKey(userPolicy, writable: true))
                k.SetValue("egressProxyUrl", "http://127.0.0.1:7890", RegistryValueKind.String);
            Check(DesktopProxyPolicy.ApplyAt(34569, Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy).Applied,
                "ApplyAt over existing user value failed");
            Check(DesktopProxyPolicy.RestoreAt(Registry.CurrentUser, userPolicy, ownership).Restored,
                "RestoreAt over existing user value failed");
            using (var k = Registry.CurrentUser.OpenSubKey(userPolicy, writable: false))
                Check(k?.GetValue("egressProxyUrl") as string == "http://127.0.0.1:7890",
                    "RestoreAt lost pre-existing user egressProxyUrl");

            // 3. External modification refusal (neither Apply nor Restore overwrites external change)
            Check(DesktopProxyPolicy.ApplyAt(34570, Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy).Applied,
                "ApplyAt before external mod failed");
            using (var k = Registry.CurrentUser.CreateSubKey(userPolicy, writable: true))
                k.SetValue("egressProxyUrl", "http://127.0.0.1:9999", RegistryValueKind.String);
            var extInspect = DesktopProxyPolicy.InspectAt(Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
            Check(extInspect is { Active: false, ExternalConflict: true }, "external mod not detected");
            Check(!Matches(34570) && !Matches(9999), "external replacement retained route evidence");
            Check(DesktopProxyPolicy.ApplyAt(34571, Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy) is { Applied: false, Conflict: true },
                "ApplyAt overwrote externally modified value");
            Check(DesktopProxyPolicy.RestoreAt(Registry.CurrentUser, userPolicy, ownership) is { Restored: false, Conflict: true },
                "RestoreAt overwrote externally modified value");
            using (var k = Registry.CurrentUser.OpenSubKey(userPolicy, writable: false))
                Check(k?.GetValue("egressProxyUrl") as string == "http://127.0.0.1:9999",
                    "external value modified during conflict refusal");
            Registry.CurrentUser.DeleteSubKeyTree(ownership, throwOnMissingSubKey: false);

            // 4. PAC conflict refusal
            using (var k = Registry.CurrentUser.CreateSubKey(userPolicy, writable: true))
                k.SetValue("egressProxyPacUrl", "http://127.0.0.1:8080/proxy.pac", RegistryValueKind.String);
            Check(DesktopProxyPolicy.ApplyAt(34572, Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy) is { Applied: false, Conflict: true },
                "PAC conflict was not refused");
            Check(DesktopProxyPolicy.InspectAt(Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy).ExternalConflict,
                "PAC conflict not reported in InspectAt");
            using (var k = Registry.CurrentUser.OpenSubKey(userPolicy, writable: true))
                k?.DeleteValue("egressProxyPacUrl", throwOnMissingValue: false);

            // 5. HKLM machine-policy conflict refusal
            using (var mk = Registry.CurrentUser.CreateSubKey(fakeMachinePolicy, writable: true))
                mk.SetValue("egressProxyUrl", "http://corp.example:8080", RegistryValueKind.String);
            Check(DesktopProxyPolicy.ApplyAt(34573, Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy) is { Applied: false, Conflict: true },
                "HKLM machine policy conflict was not refused");
            var hklmInspect = DesktopProxyPolicy.InspectAt(Registry.CurrentUser, userPolicy, ownership, Registry.CurrentUser, fakeMachinePolicy);
            Check(hklmInspect is { Active: false, MachineManaged: true, ExternalConflict: true },
                "HKLM policy not reported in InspectAt");

            // An unreadable or malformed value is not an absent value. Preserve
            // the original type instead of coercing and overwriting it.
            Registry.CurrentUser.DeleteSubKeyTree(fakeMachinePolicy);
            using (var key = Registry.CurrentUser.OpenSubKey(userPolicy, writable: true))
                key!.SetValue("egressProxyUrl", 77, RegistryValueKind.DWord);
            Check(!DesktopProxyPolicy.ApplyAt(34574, Registry.CurrentUser, userPolicy, ownership,
                Registry.CurrentUser, fakeMachinePolicy).Applied, "malformed policy was overwritten");
            using (var key = Registry.CurrentUser.OpenSubKey(userPolicy, writable: false))
                Check(key!.GetValue("egressProxyUrl") is 77, "external value type changed");
            using (var key = Registry.CurrentUser.OpenSubKey(userPolicy, writable: true))
                key!.SetValue("egressProxyUrl", "http://127.0.0.1:34574", RegistryValueKind.String);
            using (var key = Registry.CurrentUser.CreateSubKey(ownership, writable: true))
                key.SetValue("url", "http://127.0.0.1:34574", RegistryValueKind.String);
            Check(!Matches(34574) && !DesktopProxyPolicy.RestoreAt(Registry.CurrentUser, userPolicy, ownership).Restored,
                "incomplete ownership marker was trusted");
            using (var key = Registry.CurrentUser.OpenSubKey(userPolicy, writable: false))
                Check(key!.GetValue("egressProxyUrl") as string == "http://127.0.0.1:34574",
                    "incomplete ownership marker deleted a policy");
        }
        finally
        {
            try { Registry.CurrentUser.DeleteSubKeyTree(testRoot, throwOnMissingSubKey: false); } catch { }
        }
    }

    private static async Task TestDesktopPolicyRenewal()
    {
        int writes = 0, restores = 0, ownedPort = 0;
        bool matches = true, readable = true, failWrite = false;
        var options = new Settings { SyncDesktopProxyPolicy = true };
        var env = new SimulatedEnvironment { Running = true };
        bool Read(int port) => readable ? matches && ownedPort == port : throw new UnauthorizedAccessException();
        using var session = new Session(new SimulatedGuard(), env,
            port => { writes++; ownedPort = port; return (!failWrite, false, "test"); },
            () => restores++, matchesDesktopPolicy: Read);
        Task<Dashboard> Tick(bool sync = true) => session.Step(options with { SyncDesktopProxyPolicy = sync },
            false, true, false, _ => { }, default);

        Check((await Tick()).State == GuardState.Switching, "policy renewal startup");
        Check((await Tick()).DesktopPolicyActive && writes == 1, "initial policy not verified");
        env.Traffic = new TrafficSample(true, false, "", "") { Observed = true, DesktopTunnelTcp = 1 };
        var good = await Tick();
        Check(good.PolicyObservation is { Established: 1 }, "Desktop policy traffic missing");
        var policy = new DesktopPolicyStatus(true, $"http://127.0.0.1:{ownedPort}", false, false, "ok");
        var view = session.View();
        bool Active(Dashboard state, ChannelView current) =>
            DesktopController.PolicyForChannel(policy, options, state, session.ChannelId, current, Read).Active;
        Check(Active(good, view) && !Active(good with { ChannelId = "stale" }, view) &&
            !Active(good, view with { Pid = view.Pid + 1 }) && !Active(good, view with { Port = view.Port + 1 }),
            "live policy evidence accepted from another lease");

        matches = false;
        Check(!Active(good, view), "cached status hid external modification");
        var external = await Tick();
        Check(!external.DesktopPolicyActive && external.PolicyObservation == null && writes == 1,
            "external change retained evidence or triggered a write");
        readable = false;
        var denied = await Tick();
        Check(!denied.DesktopPolicyActive && denied.PolicyObservation == null && writes == 1,
            "unreadable policy retained evidence or triggered a write");
        readable = matches = true;
        var renewed = await Tick();
        Check(renewed.DesktopPolicyActive && renewed.PolicyObservation == null && writes == 1,
            "read-only recovery reused stale evidence or rewrote the policy");
        Check((await Tick()).PolicyObservation is { Established: 1 }, "new observation not accepted");
        matches = false;
        await Tick();
        await session.Halt("test interruption");
        env.Traffic = null;
        await Tick();
        var restart = await Tick();
        Check(restart.State == GuardState.Protected && !restart.DesktopPolicyActive && writes == 1 && restores == 1,
            "automatic reconnect took over externally changed policy");
        await Tick(false);
        failWrite = true;
        matches = true;
        Check(!(await Tick()).DesktopPolicyActive && !(await Tick()).DesktopPolicyActive && writes == 2,
            "failed write retried on renewal or appeared active");
        await Tick(false);
        failWrite = false;
        Check((await Tick()).DesktopPolicyActive && writes == 3, "explicit retry after failed write");
    }

    private static void TestDesktopPackageDirectories()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-msix-");
        try
        {
            string local = Path.Combine(temp.FullName, "Local");
            string roaming = Path.Combine(temp.FullName, "Roaming");
            string CreateRoot(string subdir)
            {
                string dir = Directory.CreateDirectory(Path.Combine(local, subdir)).FullName;
                File.WriteAllText(Path.Combine(dir, "Cookies"), "session");
                return dir;
            }

            string store = CreateRoot(@"Claude-Data\anthropicpbc.claude_fnn82j28hfe8t");
            string cache = CreateRoot(@"Packages\AnthropicPBC.Claude_fnn82j28hfe8t\LocalCache\Roaming\Claude");
            string localCache = CreateRoot(@"Packages\AnthropicPBC.Claude_fnn82j28hfe8t\LocalCache\Local\Claude");
            string decoy = CreateRoot(@"Claude-Data\claude_fnn82j28hfe8t");
            var inspected = DesktopCleanup.Inspect(localAppData: local, roamingAppData: roaming);
            Check(inspected.Root.Equals(store, StringComparison.OrdinalIgnoreCase) &&
                inspected.DiscoveredRoots.SequenceEqual(new[] { store, cache, localCache }, StringComparer.OrdinalIgnoreCase),
                "Store-only cleanup must find exact data and cache roots");
            string direct = CreateRoot(@"Claude-Data\claude_pzs8sxrjxfjjc");
            Check(!DesktopCleanup.Apply(decoy, () => false, local, roaming).Applied &&
                DesktopCleanup.Apply(store, () => false, local, roaming).Applied &&
                !File.Exists(Path.Combine(store, "Cookies")) &&
                new[] { direct, cache, localCache, decoy }.All(d => File.Exists(Path.Combine(d, "Cookies"))),
                "cleanup must affect only the selected Store data directory");

            const string config = """{"mcpServers":{"playwright":{"command":"npx"}}}""";
            static string ConfigPath(string dir) => Path.Combine(dir, "claude_desktop_config.json");
            foreach (string dir in new[] { store, direct, cache, localCache, decoy })
                File.WriteAllText(ConfigPath(dir), config);
            var sources = McpProxyManager.ConfigSources(roaming, local, temp.FullName);
            var allowed = sources.Select(x => x.Path).ToArray();
            var state = Path.Combine(temp.FullName, "mcp-proxy-state.json");
            var servers = McpProxyManager.DiscoverAt(sources, state);
            Check(servers.Count == 3 && servers.Count(x => x.Source.Contains("Microsoft Store")) == 2,
                "MCP should identify both Store config paths and direct Desktop separately");
            bool Enable(string dir) => McpProxyManager.SetServerProxyAt(
                ConfigPath(dir), "playwright", true, 34567, state, allowed).Ok;
            Check(!Enable(decoy) && !Enable(localCache) && Enable(store) &&
                File.ReadAllText(ConfigPath(store)).Contains("127.0.0.1:34567") &&
                new[] { direct, cache, localCache, decoy }.All(d => File.ReadAllText(ConfigPath(d)) == config),
                "MCP proxy changes must affect only the selected, allowlisted Store config");
        }
        finally { temp.Delete(recursive: true); }
    }

    private static void TestDesktopCleanup()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-cleanup-tests-");
        string logsJunction = "";
        try
        {
            string fakeLocal = Path.Combine(temp.FullName, "Local");
            string fakeRoaming = Path.Combine(temp.FullName, "Roaming");
            string root = Path.Combine(fakeLocal, "Claude-Data", "claude_pzs8sxrjxfjjc");
            Directory.CreateDirectory(root);
            Directory.CreateDirectory(fakeRoaming);

            // Create targets
            File.WriteAllText(Path.Combine(root, "ant-did"), "device-id-token", new UTF8Encoding(false));
            File.WriteAllBytes(Path.Combine(root, "Cookies"), new byte[128]);
            File.WriteAllBytes(Path.Combine(root, "Cookies-wal"), new byte[64]);
            Directory.CreateDirectory(Path.Combine(root, "sentry"));
            File.WriteAllText(Path.Combine(root, "sentry", "scope.json"), "{\"id\":1}", new UTF8Encoding(false));
            Directory.CreateDirectory(Path.Combine(root, "Network"));
            File.WriteAllBytes(Path.Combine(root, "Network", "Cookies"), new byte[32]);

            // config.json with all 5 login keys + preserved user preference
            string configJson = """
            {
              "theme": "dark",
              "windowSizeWasSignedIn": true,
              "planUsageLastTrayOpenAt": 1700000000,
              "lastKnownAccountUuid": "00000000-0000-0000-0000-000000000001",
              "oauth:tokenCache": "redacted-1",
              "oauth:tokenCacheV2": "redacted-2"
            }
            """;
            File.WriteAllText(Path.Combine(root, "config.json"), configJson, new UTF8Encoding(false));

            // Create preserved files & protected directories
            string[] preservedNames = ["claude_desktop_config.json", "git-worktrees.json", "Local State", "Preferences"];
            var hashesBefore = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in preservedNames)
            {
                string p = Path.Combine(root, name);
                File.WriteAllText(p, $"{{\"preserved\":\"{name}\"}}", new UTF8Encoding(false));
                hashesBefore[name] = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p)));
            }
            string sessionsFile = Path.Combine(root, "claude-code-sessions", "session1.json");
            Directory.CreateDirectory(Path.GetDirectoryName(sessionsFile)!);
            File.WriteAllText(sessionsFile, "{\"chat\":\"keep\"}", new UTF8Encoding(false));

            // 1. Read-only Inspect
            var inspected = DesktopCleanup.Inspect(localAppData: fakeLocal, roamingAppData: fakeRoaming);
            Check(!inspected.Applied && inspected.Root.Equals(root, StringComparison.OrdinalIgnoreCase) &&
                inspected.TargetCount >= 5 && inspected.StrippedConfigKeys.Length == 5 &&
                inspected.PreservedFiles.Length == 4 &&
                File.Exists(Path.Combine(root, "ant-did")),
                "DesktopCleanup.Inspect failed or modified files");

            // 2. Running-Claude refusal
            var runningRefused = DesktopCleanup.Apply(root, isClaudeRunning: () => true, localAppData: fakeLocal, roamingAppData: fakeRoaming);
            Check(!runningRefused.Applied && runningRefused.Summary.Contains("正在运行") &&
                File.Exists(Path.Combine(root, "ant-did")) && File.Exists(Path.Combine(root, "Cookies")),
                "DesktopCleanup.Apply did not refuse while Claude running");

            // 3. Symlink/junction refusal (zero deletions)
            string outsideDir = Path.Combine(temp.FullName, "outside-victim");
            Directory.CreateDirectory(outsideDir);
            string victimFile = Path.Combine(outsideDir, "precious.txt");
            File.WriteAllText(victimFile, "do-not-delete", new UTF8Encoding(false));
            logsJunction = Path.Combine(root, "logs");
            Check(TryCreateJunction(logsJunction, outsideDir), "failed to create cleanup test junction");
            var junctionRefused = DesktopCleanup.Apply(root, isClaudeRunning: () => false, localAppData: fakeLocal, roamingAppData: fakeRoaming);
            Check(!junctionRefused.Applied && File.Exists(victimFile) && File.Exists(Path.Combine(root, "ant-did")),
                "DesktopCleanup.Apply did not refuse NTFS junction or deleted files");
            Directory.Delete(logsJunction, recursive: false);
            logsJunction = "";

            // 4. Untrusted root refusal
            var untrusted = DesktopCleanup.Apply(outsideDir, isClaudeRunning: () => false, localAppData: fakeLocal, roamingAppData: fakeRoaming);
            Check(!untrusted.Applied && File.Exists(victimFile), "DesktopCleanup.Apply accepted untrusted root");

            // 5. Real Apply + SHA-256 preserved integrity
            var applied = DesktopCleanup.Apply(root, isClaudeRunning: () => false, localAppData: fakeLocal, roamingAppData: fakeRoaming);
            Check(applied.Applied && applied.TargetCount >= 5 && applied.BytesReclaimed > 0 &&
                applied.StrippedConfigKeys.Length == 5 && applied.PreservedFiles.Length == 4,
                "DesktopCleanup.Apply failed: " + applied.Summary);
            Check(!File.Exists(Path.Combine(root, "ant-did")) &&
                !File.Exists(Path.Combine(root, "Cookies")) &&
                !File.Exists(Path.Combine(root, "Cookies-wal")) &&
                !Directory.Exists(Path.Combine(root, "sentry")) &&
                !Directory.Exists(Path.Combine(root, "Network")),
                "target artifacts remained after DesktopCleanup.Apply");
            var cfgAfter = JsonNode.Parse(File.ReadAllText(Path.Combine(root, "config.json"), Encoding.UTF8))!.AsObject();
            Check(cfgAfter["theme"]?.ToString() == "dark" &&
                cfgAfter["windowSizeWasSignedIn"] is null &&
                cfgAfter["planUsageLastTrayOpenAt"] is null &&
                cfgAfter["lastKnownAccountUuid"] is null &&
                cfgAfter["oauth:tokenCache"] is null &&
                cfgAfter["oauth:tokenCacheV2"] is null,
                "config.json login keys not stripped or theme lost");
            foreach (var name in preservedNames)
            {
                string afterHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(root, name))));
                Check(afterHash == hashesBefore[name], $"preserved file SHA-256 changed: {name}");
            }
            Check(File.Exists(sessionsFile), "claude-code-sessions directory was removed");
        }
        finally
        {
            try { if (logsJunction.Length > 0 && Directory.Exists(logsJunction)) Directory.Delete(logsJunction, false); } catch { }
            try { temp.Delete(recursive: true); } catch { }
        }
    }

    private static void TestTunnelTraceParsing()
    {
        Check(Tunnel.TryParseCloudflareTrace("fl=123f\nh=claude.ai\nip=104.16.132.229\nloc=US\n", out var ip1, out var c1) &&
            IPAddress.Parse("104.16.132.229").Equals(ip1) && c1 == "US", "valid Cloudflare trace parse failed");
        Check(Tunnel.TryParseCloudflareTrace("ip=1.1.1.1\nloc=XX\n", out var ip2, out var c2) &&
            IPAddress.Parse("1.1.1.1").Equals(ip2) && c2 == "", "XX loc must yield empty country");
        Check(Tunnel.TryParseCloudflareTrace("ip=1.1.1.1\nloc=T1\n", out var ip3, out var c3) &&
            IPAddress.Parse("1.1.1.1").Equals(ip3) && c3 == "", "T1 loc must yield empty country");
        Check(!Tunnel.TryParseCloudflareTrace("ip=192.168.1.1\nloc=US\n", out _, out _), "private IP accepted in trace");
        Check(!Tunnel.TryParseCloudflareTrace("", out _, out _), "empty trace accepted");
        Check(Tunnel.AcceptExitCountry(null, ip1, "US") && Tunnel.AcceptExitCountry(ip2, ip3, "TW") &&
              !Tunnel.AcceptExitCountry(ip1, ip2, "TW") && !Tunnel.AcceptExitCountry(ip1, ip1, "XX"),
            "fallback country must belong to the same exit when the primary IP is known");

        using var challenge403 = new HttpResponseMessage(HttpStatusCode.Forbidden);
        challenge403.Headers.Add("cf-mitigated", "challenge");
        Check(Tunnel.IsCloudflareChallenge(challenge403), "403 + cf-mitigated: challenge must be recognized");

        using var challengeUpper = new HttpResponseMessage(HttpStatusCode.Forbidden);
        challengeUpper.Headers.Add("cf-mitigated", "CHALLENGE");
        Check(Tunnel.IsCloudflareChallenge(challengeUpper), "case-insensitive cf-mitigated: CHALLENGE must be recognized");

        using var bare403 = new HttpResponseMessage(HttpStatusCode.Forbidden);
        Check(!Tunnel.IsCloudflareChallenge(bare403), "bare 403 without cf-mitigated must not be classified as challenge");

        using var otherHeader403 = new HttpResponseMessage(HttpStatusCode.Forbidden);
        otherHeader403.Headers.Add("cf-mitigated", "other");
        Check(!Tunnel.IsCloudflareChallenge(otherHeader403), "unrelated cf-mitigated value must not be classified as challenge");
    }

    private static void TestLocationFormatterAndSigCache()
    {
        // 1. Public LocationFormatter.CountryName coverage & normalization
        Check(LocationFormatter.CountryName("TR") == "土耳其", "TR -> 土耳其");
        Check(LocationFormatter.CountryName("US") == "美国", "US -> 美国");
        Check(LocationFormatter.CountryName("JP") == "日本", "JP -> 日本");
        Check(LocationFormatter.CountryName("SG") == "新加坡", "SG -> 新加坡");
        Check(LocationFormatter.CountryName("GB") == "英国" && LocationFormatter.CountryName("UK") == "英国", "GB/UK -> 英国");
        Check(LocationFormatter.CountryName("TW") == "台湾", "TW -> 台湾");
        Check(LocationFormatter.CountryName("HK") == "香港", "HK -> 香港");
        Check(LocationFormatter.CountryName("MO") == "澳门", "MO -> 澳门");
        Check(LocationFormatter.CountryName("BG") == "保加利亚", "BG -> 保加利亚");
        Check(LocationFormatter.CountryName("KZ") == "哈萨克斯坦", "KZ -> 哈萨克斯坦");
        Check(LocationFormatter.CountryName("  tr  ") == "土耳其", "lowercase/whitespace country code");
        Check(LocationFormatter.CountryName(" us ") == "美国", "lowercase US");
        Check(LocationFormatter.CountryName("ZZ") == "ZZ", "unknown 2-letter code fallback");
        Check(LocationFormatter.CountryName("ZZ", "Turkey") == "土耳其", "countryName fallback");
        Check(LocationFormatter.CountryName("", "CustomPlace") == "CustomPlace", "raw countryName fallback");
        Check(LocationFormatter.CountryName("") == "" && LocationFormatter.CountryName(null) == "", "empty country code");

        // 2. ClaudeCode.VerifyAnthropicSignature (Path, LastWriteTimeUtc.Ticks, Length) cache hit & invalidation
        var temp = Directory.CreateTempSubdirectory("ppc-sigcache-");
        try
        {
            string exe = Path.Combine(temp.FullName, "claude.exe");
            File.WriteAllBytes(exe, [0x4D, 0x5A, 0x90, 0x00]);
            ClaudeCode.ClearSignatureCache();

            var r1 = ClaudeCode.VerifyAnthropicSignature(exe);
            Check(!r1.Valid && ClaudeCode.SignatureCacheHits == 0, "first verify should miss cache");

            var r2 = ClaudeCode.VerifyAnthropicSignature(exe);
            Check(r2 == r1 && ClaudeCode.SignatureCacheHits == 1, "repeat verify on unchanged file must hit cache");

            // Modify content + timestamp -> must invalidate cache entry
            File.WriteAllBytes(exe, [0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02]);
            File.SetLastWriteTimeUtc(exe, DateTime.UtcNow.AddSeconds(5));
            var r3 = ClaudeCode.VerifyAnthropicSignature(exe);
            Check(!r3.Valid && ClaudeCode.SignatureCacheHits == 1, "modified file must invalidate signature cache");

            var r4 = ClaudeCode.VerifyAnthropicSignature(exe);
            Check(r4 == r3 && ClaudeCode.SignatureCacheHits == 2, "second verify after modification must hit updated cache");

            // Simulate frequent polls during an update, with unchanged file metadata.
            foreach (bool allowMsix in new[] { false, true })
            {
                ClaudeCode.ClearSignatureCache();
                long now = 123_456;
                bool Verify(bool fallback) => ClaudeCode.VerifyAnthropicSignature(exe, fallback, () => now).Valid;
                Check(!Verify(allowMsix) && !Verify(!allowMsix) && ClaudeCode.SignatureCacheHits == 0,
                    "strict and MSIX signature caches must be independent");
                now += 29_999;
                Check(!Verify(allowMsix) && ClaudeCode.SignatureCacheHits == 1,
                    "unchanged invalid signature should stay cached during cooldown");
                now++;
                Check(!Verify(allowMsix) && ClaudeCode.SignatureCacheHits == 1,
                    "polls must not extend cooldown and expiry must reverify rather than grant trust");
                Check(!Verify(allowMsix) && ClaudeCode.SignatureCacheHits == 2,
                    "a repeated verification failure must start a fresh cooldown");
            }
        }
        finally
        {
            ClaudeCode.ClearSignatureCache();
            try { temp.Delete(recursive: true); } catch { }
        }

        // 3. Fine-grained WinVerifyTrust HRESULT mapping
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x80096010)).Contains("哈希不匹配"), "TRUST_E_BAD_DIGEST mapping");
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x800B0100)).Contains("未包含有效的数字签名"), "TRUST_E_NOSIGNATURE mapping");
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x800B0101)).Contains("过期或不受系统信任"), "CERT_E_EXPIRED mapping");
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x800B0109)).Contains("过期或不受系统信任"), "CERT_E_UNTRUSTEDROOT mapping");
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x800B010A)).Contains("过期或不受系统信任"), "CERT_E_CHAINING mapping");
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x800B010C)).Contains("吊销"), "CERT_E_REVOKED mapping");
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x800B0111)).Contains("明确拒绝"), "TRUST_E_EXPLICIT_DISTRUST mapping");
        Check(ClaudeCode.DescribeTrustFailure(unchecked((int)0x80004005)).Contains("签名无效或文件已损坏"), "default trust failure mapping");
    }

    private static void TestMcpProxyManager()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-mcp-tests-");
        try
        {
            string desktopCfg = Path.Combine(temp.FullName, "claude_desktop_config.json");
            string codeCfg = Path.Combine(temp.FullName, ".claude.json");
            string stateFile = Path.Combine(temp.FullName, "mcp-proxy-state.json");

            const string desktopJson = """
            {
              "mcpServers": {
                "playwright": {
                  "command": "npx",
                  "args": ["-y", "@playwright/mcp@latest", "--api-key", "sk-secret-must-not-leak", "--token=ghp_topsecret123"],
                  "env": {
                    "NO_PROXY": "corp.internal",
                    "EXISTING_VAR": "keep-me"
                  }
                },
                "filesystem": {
                  "command": "npx",
                  "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:\\Workspace"]
                }
              },
              "theme": "light"
            }
            """;
            const string codeJson = """
            {
              "mcpServers": {
                "fetch-web": {
                  "command": "uvx",
                  "args": ["mcp-server-fetch", "https://user:secretpass@api.example.com/v1?api_key=abc"]
                }
              }
            }
            """;
            File.WriteAllText(desktopCfg, desktopJson, new UTF8Encoding(false));
            File.WriteAllText(codeCfg, codeJson, new UTF8Encoding(false));

            var sources = new (string Source, string Path)[]
            {
                ("Claude Desktop", desktopCfg),
                ("Claude Desktop", desktopCfg), // duplicate canonical path must deduplicate
                ("Claude Code", codeCfg)
            };

            // 1. Discover + SuggestedRemote + secret redaction in CommandSummary
            var discovered = McpProxyManager.DiscoverAt(sources, stateFile);
            Check(discovered.Count == 3, $"expected 3 MCP servers, got {discovered.Count}");
            var pw = discovered.Single(s => s.Name == "playwright");
            var fs = discovered.Single(s => s.Name == "filesystem");
            var fw = discovered.Single(s => s.Name == "fetch-web");
            Check(pw.SuggestedRemote && !pw.ProxyEnabled &&
                !pw.CommandSummary.Contains("sk-secret", StringComparison.OrdinalIgnoreCase) &&
                !pw.CommandSummary.Contains("ghp_topsecret", StringComparison.OrdinalIgnoreCase),
                "playwright discovery or secret redaction failed: " + pw.CommandSummary);
            Check(!fs.SuggestedRemote && !fs.ProxyEnabled, "filesystem should not be SuggestedRemote");
            Check(fw.SuggestedRemote && !fw.CommandSummary.Contains("secretpass", StringComparison.OrdinalIgnoreCase) &&
                !fw.CommandSummary.Contains("api_key=abc", StringComparison.OrdinalIgnoreCase),
                "fetch-web URL secret redaction failed: " + fw.CommandSummary);

            // 2. Enable 1 server -> creates one-time backup, keeps sibling & other JSON keys untouched, writes NO custom metadata into config
            var enPw = McpProxyManager.SetServerProxyAt(desktopCfg, "playwright", enable: true, port: 34567, stateFile);
            Check(enPw.Ok, "enable playwright MCP proxy failed: " + enPw.Message);
            Check(File.Exists(desktopCfg + ".ppc-mcp-bak"), "one-time .ppc-mcp-bak backup not created");
            string backupContent = File.ReadAllText(desktopCfg + ".ppc-mcp-bak", Encoding.UTF8);
            Check(backupContent == desktopJson, "backup content mismatch");

            var parsed1 = JsonNode.Parse(File.ReadAllText(desktopCfg, Encoding.UTF8))!.AsObject();
            Check(parsed1["theme"]?.ToString() == "light", "top-level theme key lost");
            var pwEnv1 = parsed1["mcpServers"]!["playwright"]!["env"]!.AsObject();
            Check(pwEnv1["HTTP_PROXY"]?.ToString() == "http://127.0.0.1:34567" &&
                pwEnv1["HTTPS_PROXY"]?.ToString() == "http://127.0.0.1:34567" &&
                pwEnv1["ALL_PROXY"]?.ToString() == "http://127.0.0.1:34567" &&
                pwEnv1["NO_PROXY"]?.ToString() == "localhost,127.0.0.1,::1" &&
                pwEnv1["NODE_USE_ENV_PROXY"]?.ToString() == "1" &&
                pwEnv1["EXISTING_VAR"]?.ToString() == "keep-me",
                "playwright env injection mismatch");
            Check(parsed1["mcpServers"]!["filesystem"]!["env"] is null, "sibling filesystem MCP was modified");

            // Also enable fetch-web (had NO env object originally)
            var enFw = McpProxyManager.SetServerProxyAt(codeCfg, "fetch-web", enable: true, port: 34567, stateFile);
            Check(enFw.Ok, "enable fetch-web MCP proxy failed: " + enFw.Message);

            // 3. SyncManagedPort updates both managed servers without touching backup or original baseline
            var synced = McpProxyManager.SyncManagedPortAt(35678, stateFile);
            Check(synced.Ok, "SyncManagedPort failed: " + synced.Message);
            var afterSyncDesktop = JsonNode.Parse(File.ReadAllText(desktopCfg, Encoding.UTF8))!.AsObject();
            var afterSyncCode = JsonNode.Parse(File.ReadAllText(codeCfg, Encoding.UTF8))!.AsObject();
            Check(afterSyncDesktop["mcpServers"]!["playwright"]!["env"]!["HTTPS_PROXY"]?.ToString() == "http://127.0.0.1:35678" &&
                afterSyncCode["mcpServers"]!["fetch-web"]!["env"]!["HTTPS_PROXY"]?.ToString() == "http://127.0.0.1:35678" &&
                File.ReadAllText(desktopCfg + ".ppc-mcp-bak", Encoding.UTF8) == desktopJson,
                "SyncManagedPort did not update ports or altered original backup");

            // 4. Disable playwright -> losslessly restores pre-existing NO_PROXY="corp.internal" and EXISTING_VAR, removes injected keys
            var disPw = McpProxyManager.SetServerProxyAt(desktopCfg, "playwright", enable: false, port: 0, stateFile);
            Check(disPw.Ok, "disable playwright failed: " + disPw.Message);
            var restoredDesktop = JsonNode.Parse(File.ReadAllText(desktopCfg, Encoding.UTF8))!.AsObject();
            var pwEnvAfter = restoredDesktop["mcpServers"]!["playwright"]!["env"]!.AsObject();
            Check(pwEnvAfter["NO_PROXY"]?.ToString() == "corp.internal" &&
                pwEnvAfter["EXISTING_VAR"]?.ToString() == "keep-me" &&
                pwEnvAfter["HTTP_PROXY"] is null &&
                pwEnvAfter["HTTPS_PROXY"] is null &&
                pwEnvAfter["ALL_PROXY"] is null &&
                pwEnvAfter["NODE_USE_ENV_PROXY"] is null,
                "playwright lossless restore failed (pre-existing NO_PROXY lost or injected key remained)");

            // 5. RestoreAll restores fetch-web AND removes its env object since env did not exist before
            var restoreAll = McpProxyManager.RestoreAllAt(stateFile);
            Check(restoreAll.Ok, "RestoreAll failed: " + restoreAll.Message);
            var restoredCode = JsonNode.Parse(File.ReadAllText(codeCfg, Encoding.UTF8))!.AsObject();
            Check(restoredCode["mcpServers"]!["fetch-web"]!["env"] is null,
                "RestoreAll did not remove newly created empty env object");

            var afterAll = McpProxyManager.DiscoverAt(sources, stateFile);
            Check(afterAll.All(s => !s.ProxyEnabled), "some MCP still reported ProxyEnabled after RestoreAll");

            // A pre-existing local proxy may use the exact same port and defaults as this app.
            string ownConfig = Path.Combine(temp.FullName, "external.json");
            const string externalJson = """
            {"mcpServers":{"external":{"command":"npx","env":{
              "HTTPS_PROXY":"http://127.0.0.1:34567","http_proxy":"http://127.0.0.1:35432",
              "NO_PROXY":"localhost,127.0.0.1,::1","NODE_USE_ENV_PROXY":"1"
            }}}}
            """;
            File.WriteAllText(ownConfig, externalJson);
            bool Toggle(bool enabled) =>
                McpProxyManager.SetServerProxyAt(ownConfig, "external", enabled, 34567, stateFile).Ok;
            bool IsManaged() => McpProxyManager.HasManagedProxiesAt(stateFile);
            McpServerEntry External() => McpProxyManager.DiscoverAt([("Desktop", ownConfig)], stateFile).Single();
            Check(!External().ProxyEnabled && !IsManaged() && Toggle(false) && File.ReadAllText(ownConfig) == externalJson,
                "an unmanaged loopback proxy must never be claimed or removed");
            Check(Toggle(true) && External().ProxyEnabled && IsManaged() &&
                McpProxyManager.SyncManagedPortAt(35678, stateFile).Ok && Toggle(false) &&
                JsonNode.DeepEquals(JsonNode.Parse(externalJson), JsonNode.Parse(File.ReadAllText(ownConfig))) &&
                !External().ProxyEnabled && !IsManaged(), "could not restore a pre-existing local proxy");

            Check(Toggle(true), "enable before external edits");
            var edited = JsonNode.Parse(File.ReadAllText(ownConfig))!;
            var editedEnv = edited["mcpServers"]!["external"]!["env"]!.AsObject();
            editedEnv["NO_PROXY"] = "new.example";
            editedEnv.Remove("NODE_USE_ENV_PROXY");
            File.WriteAllText(ownConfig, edited.ToJsonString());
            Check(McpProxyManager.SyncManagedPortAt(35678, stateFile).Ok, "port sync on an unrelated external edit");
            edited = JsonNode.Parse(File.ReadAllText(ownConfig))!;
            editedEnv = edited["mcpServers"]!["external"]!["env"]!.AsObject();
            Check(editedEnv["NO_PROXY"]?.ToString() == "new.example" && !editedEnv.ContainsKey("NODE_USE_ENV_PROXY"),
                "sync overwrote external changes to non-port variables");
            editedEnv["HTTP_PROXY"] = "http://127.0.0.1:39999";
            editedEnv.Remove("ALL_PROXY");
            File.WriteAllText(ownConfig, edited.ToJsonString());
            Check(!McpProxyManager.SyncManagedPortAt(36789, stateFile).Ok && File.ReadAllText(ownConfig) == edited.ToJsonString(),
                "port sync did not respect an externally edited proxy");
            Check(Toggle(false), "restore after external edits");
            editedEnv = JsonNode.Parse(File.ReadAllText(ownConfig))!["mcpServers"]!["external"]!["env"]!.AsObject();
            Check(editedEnv["NO_PROXY"]?.ToString() == "new.example" && !editedEnv.ContainsKey("NODE_USE_ENV_PROXY") &&
                editedEnv["HTTP_PROXY"]?.ToString() == "http://127.0.0.1:39999" && !editedEnv.ContainsKey("ALL_PROXY") &&
                editedEnv["HTTPS_PROXY"]?.ToString() == "http://127.0.0.1:34567" && !IsManaged(),
                "restoration should change only variables still matching this app's last values");

            Check(Toggle(true) && McpProxyManager.SetServerProxyAt(codeCfg, "fetch-web", true, 34567, stateFile).Ok,
                "setup partial sync test");
            File.Delete(ownConfig);
            Check(!McpProxyManager.SyncManagedPortAt(36789, stateFile).Ok && IsManaged() &&
                JsonNode.Parse(File.ReadAllText(codeCfg))!["mcpServers"]!["fetch-web"]!["env"]!["HTTPS_PROXY"]?.ToString() ==
                    "http://127.0.0.1:36789", "one successful sync must not hide a missing config");
            File.Delete(codeCfg);
            Check(!IsManaged() && !McpProxyManager.SyncManagedPortAt(36789, stateFile).Ok &&
                McpProxyManager.RestoreAllAt(stateFile).Ok, "deleted MCP configs must not lock the port");

            File.WriteAllText(ownConfig, externalJson);
            File.WriteAllText(stateFile, "{");
            Check(!IsManaged() && !Toggle(true) && File.ReadAllText(ownConfig) == externalJson &&
                File.ReadAllText(stateFile) == "{", "invalid ownership state must not be overwritten");
            Check(!McpProxyManager.SetServerProxyAt(ownConfig, "external", true, 34567, temp.FullName).Ok &&
                File.ReadAllText(ownConfig) == externalJson, "failed recovery record write left untracked proxy settings");
        }
        finally
        {
            try { temp.Delete(recursive: true); } catch { }
        }
    }

    private static void TestLocalizationAndAutoDetect()
    {
        var original = L10n.Current;
        var temp = Directory.CreateTempSubdirectory("rp-l10n-test-");
        try
        {
            // 1. L10n.NormalizeSetting / FromCultureName / Resolve / SetLanguage / Code / T
            Check(L10n.NormalizeSetting(null) == "" && L10n.NormalizeSetting("") == "" &&
                L10n.NormalizeSetting("auto") == "" && L10n.NormalizeSetting("SYSTEM") == "" &&
                L10n.NormalizeSetting("invalid") == "", "L10n.NormalizeSetting auto/empty");
            Check(L10n.NormalizeSetting("zh") == "zh" && L10n.NormalizeSetting("zh-CN") == "zh" &&
                L10n.NormalizeSetting("ZH_Hans") == "zh", "L10n.NormalizeSetting zh");
            Check(L10n.NormalizeSetting("en") == "en" && L10n.NormalizeSetting("en-US") == "en", "L10n.NormalizeSetting en");
            Check(L10n.NormalizeSetting("ru") == "ru" && L10n.NormalizeSetting("ru-RU") == "ru", "L10n.NormalizeSetting ru");

            Check(L10n.FromCultureName("zh-CN") == AppLanguage.Zh && L10n.FromCultureName("zh-TW") == AppLanguage.Zh, "FromCultureName zh");
            Check(L10n.FromCultureName("ru-RU") == AppLanguage.Ru && L10n.FromCultureName("ru") == AppLanguage.Ru, "FromCultureName ru");
            Check(L10n.FromCultureName("en-US") == AppLanguage.En && L10n.FromCultureName("fr-FR") == AppLanguage.En &&
                L10n.FromCultureName("") == AppLanguage.En, "FromCultureName en/fallback");

            Check(L10n.Resolve("zh-CN") == AppLanguage.Zh && L10n.Resolve("en-GB") == AppLanguage.En &&
                L10n.Resolve("ru-RU") == AppLanguage.Ru &&
                L10n.Resolve("auto") == L10n.DetectSystemLanguage() &&
                L10n.Resolve("") == L10n.DetectSystemLanguage(), "L10n.Resolve");
            Check(L10n.Code(AppLanguage.Zh) == "zh" && L10n.Code(AppLanguage.En) == "en" &&
                L10n.Code(AppLanguage.Ru) == "ru", "L10n.Code");

            var events = new List<AppLanguage>();
            Action<AppLanguage> handler = lang => events.Add(lang);
            L10n.LanguageChanged += handler;
            try
            {
                L10n.SetLanguage(AppLanguage.Zh);
                L10n.SetLanguage("en");
                Check(L10n.Current == AppLanguage.En && L10n.T("中", "EN", "RU") == "EN", "SetLanguage en");
                L10n.SetLanguage("ru-RU");
                Check(L10n.Current == AppLanguage.Ru && L10n.T("中", "EN", "RU") == "RU", "SetLanguage ru");
                L10n.SetLanguage("zh");
                Check(L10n.Current == AppLanguage.Zh && L10n.T("中", "EN", "RU") == "中", "SetLanguage zh");
                Check(events.Count >= 3 && events[^3] == AppLanguage.En && events[^2] == AppLanguage.Ru && events[^1] == AppLanguage.Zh,
                    "LanguageChanged event order");
            }
            finally
            {
                L10n.LanguageChanged -= handler;
            }

            // 2. LocationFormatter across Zh / En / Ru
            L10n.SetLanguage(AppLanguage.Zh);
            Check(LocationFormatter.CountryName("TR") == "土耳其" && LocationFormatter.CountryName("US") == "美国" &&
                LocationFormatter.CountryName("JP") == "日本" && LocationFormatter.CountryName("RU") == "俄罗斯" &&
                LocationFormatter.Format("TR", "Turkey", null, "Istanbul") == "土耳其 · 伊斯坦布尔",
                "LocationFormatter Zh");

            L10n.SetLanguage(AppLanguage.En);
            Check(LocationFormatter.CountryName("TR") == "Turkey" && LocationFormatter.CountryName("US") == "United States" &&
                LocationFormatter.CountryName("JP") == "Japan" && LocationFormatter.CountryName("RU") == "Russia" &&
                LocationFormatter.CountryName("ZZ", "Turkey") == "Turkey" &&
                LocationFormatter.Format("TR", "Turkey", null, "Istanbul") == "Turkey · Istanbul",
                "LocationFormatter En");

            L10n.SetLanguage(AppLanguage.Ru);
            Check(LocationFormatter.CountryName("TR") == "Турция" && LocationFormatter.CountryName("US") == "США" &&
                LocationFormatter.CountryName("JP") == "Япония" && LocationFormatter.CountryName("RU") == "Россия" &&
                LocationFormatter.CountryName("ZZ", "Turkey") == "Турция" &&
                LocationFormatter.Format("TR", "Turkey", null, "Istanbul") == "Турция · Стамбул",
                "LocationFormatter Ru");

            // 3. ExitPolicy.DisplayTier + ClaudeCode.FormatSource + CheckCatalog.FormatLevel across Zh / En / Ru
            L10n.SetLanguage(AppLanguage.Zh);
            Check(ExitPolicy.DisplayTier(ExitPolicy.TierResidentialIsp) == "住宅/ISP" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierHighRiskDatacenter) == "高风险机房/数据中心" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierCommercialDatacenter) == "商业机房" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierUnknown) == "未知网络属性" &&
                ClaudeCode.FormatSource("原生安装") == "原生安装" &&
                CheckCatalog.FormatLevel("通过") == "通过",
                "DisplayTier/FormatSource Zh");

            L10n.SetLanguage(AppLanguage.En);
            Check(ExitPolicy.DisplayTier(ExitPolicy.TierResidentialIsp) == "Residential / ISP" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierHighRiskDatacenter) == "High-Risk Datacenter" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierCommercialDatacenter) == "Commercial Datacenter" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierUnknown) == "Unknown Network" &&
                ClaudeCode.FormatSource("原生安装") == "Native Install" &&
                ClaudeCode.DescribeTrustFailure(unchecked((int)0x80096010)).Contains("hash", StringComparison.OrdinalIgnoreCase) &&
                CheckCatalog.FormatLevel("通过") == "Pass",
                "DisplayTier/FormatSource En");

            L10n.SetLanguage(AppLanguage.Ru);
            Check(ExitPolicy.DisplayTier(ExitPolicy.TierResidentialIsp) == "Резидентный / ISP" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierHighRiskDatacenter) == "Дата-центр (высокий риск)" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierCommercialDatacenter) == "Коммерческий дата-центр" &&
                ExitPolicy.DisplayTier(ExitPolicy.TierUnknown) == "Неизвестная сеть" &&
                ClaudeCode.FormatSource("原生安装") == "Нативная установка" &&
                ClaudeCode.DescribeTrustFailure(unchecked((int)0x80096010)).Contains("Хэш", StringComparison.OrdinalIgnoreCase) &&
                CheckCatalog.FormatLevel("通过") == "ОК",
                "DisplayTier/FormatSource Ru");

            // 4. IsolationCheck passes under En and Ru as well as Zh
            L10n.SetLanguage(AppLanguage.En);
            Check(IsolationCheck.Run(default, ex => throw new InvalidOperationException("IsolationCheck En", ex))
                .GetAwaiter().GetResult().Level == "通过", "IsolationCheck En");
            L10n.SetLanguage(AppLanguage.Ru);
            Check(IsolationCheck.Run(default, ex => throw new InvalidOperationException("IsolationCheck Ru", ex))
                .GetAwaiter().GetResult().Level == "通过", "IsolationCheck Ru");

            // 5. Storage Language persistence & legacy settings.json compatibility + preference-only SaveAsync
            L10n.SetLanguage(AppLanguage.Zh);
            string legacyJson = """{"Settings":{"Client":"v2rayN","Tun":false,"ConfigPath":"","Controller":"","Group":""},"Manual":true}""";
            File.WriteAllText(Path.Combine(temp.FullName, "settings.json"), legacyJson, new UTF8Encoding(false));
            var store = new Storage(temp.FullName);
            Check(store.Load().Settings.Language == "", "legacy settings.json missing Language should default to empty");
            store.Save(store.Load().Settings with { Language = "ru-RU" }, true);
            Check(store.Load().Settings.Language == "ru", "Storage should normalize and persist Language=ru");

            using var ctrl = new DesktopController(store);
            Check(L10n.Current == AppLanguage.Ru, "DesktopController should apply persisted Language on init");
            ctrl.DiagnoseAsync("24").GetAwaiter().GetResult();
            Check(ctrl.Findings.Single(f => f.Id == "24") is { CheckedAt: not null, Stale: false }, "expected fresh diagnostic before language switch");
            string langSaveMsg = ctrl.SaveAsync(ctrl.Settings with { Language = "en" }).GetAwaiter().GetResult();
            Check(L10n.Current == AppLanguage.En && langSaveMsg == "Settings saved." &&
                store.Load().Settings.Language == "en" &&
                ctrl.Findings.Single(f => f.Id == "24") is { CheckedAt: not null, Stale: false },
                "changing Language must persist, switch L10n, and NOT invalidate diagnostics");

            // 6. ProxyAutoDetector.SelectBest deterministic priority order across all tiers
            L10n.SetLanguage(AppLanguage.En);
            var fullProbe = new ProxyAutoDetector.DetectionProbe(
                V2rayNRunning: true, V2rayNConfig: @"C:\tools\v2rayN\config.json",
                MihomoRunning: true, MihomoConfig: @"C:\tools\clash\config.yaml",
                SingBoxRunning: true, SingBoxConfig: @"C:\tools\sing\config.json",
                DefaultVpnAdapter: "WireGuard0", FallbackVpnAdapter: "Tailscale0",
                SystemProxyEnabled: true, SystemProxyProtocol: "http", SystemProxyEndpoint: "127.0.0.1:7897", SystemProxyProcess: "clash-verge",
                ListeningProxyEndpoint: "127.0.0.1:7890", ListeningProxyProtocol: "http", ListeningProxyProcess: "mihomo");

            var p1 = ProxyAutoDetector.SelectBest(fullProbe);
            Check(p1 is { Client: "v2rayN", ConfigPath: @"C:\tools\v2rayN\config.json" }, "priority 1: running v2rayN");

            var p2 = ProxyAutoDetector.SelectBest(fullProbe with { V2rayNRunning = false });
            Check(p2 is { Client: "Mihomo", ConfigPath: @"C:\tools\clash\config.yaml" }, "priority 2: running Mihomo");

            var p3 = ProxyAutoDetector.SelectBest(fullProbe with { V2rayNRunning = false, MihomoRunning = false });
            Check(p3 is { Client: "SingBox", ConfigPath: @"C:\tools\sing\config.json" }, "priority 3: running SingBox");

            var p4 = ProxyAutoDetector.SelectBest(fullProbe with { V2rayNRunning = false, MihomoRunning = false, SingBoxRunning = false });
            Check(p4 is { Client: "VpnInterface", VpnAdapter: "WireGuard0" }, "priority 4: default-route VPN");

            var p5 = ProxyAutoDetector.SelectBest(fullProbe with { V2rayNRunning = false, MihomoRunning = false, SingBoxRunning = false, DefaultVpnAdapter = "" });
            Check(p5 is { Client: "LocalProxy", ProxyEndpoint: "", ProxyProtocol: "http" }, "priority 5: active System Proxy");

            var p6 = ProxyAutoDetector.SelectBest(fullProbe with
            {
                V2rayNRunning = false, MihomoRunning = false, SingBoxRunning = false,
                DefaultVpnAdapter = "", SystemProxyEnabled = false
            });
            Check(p6 is { Client: "v2rayN", ConfigPath: @"C:\tools\v2rayN\config.json" }, "priority 6: disk v2rayN fallback");

            var p7 = ProxyAutoDetector.SelectBest(fullProbe with
            {
                V2rayNRunning = false, V2rayNConfig = "", MihomoRunning = false, SingBoxRunning = false,
                DefaultVpnAdapter = "", SystemProxyEnabled = false
            });
            Check(p7 is { Client: "Mihomo", ConfigPath: @"C:\tools\clash\config.yaml" }, "priority 7: disk Mihomo fallback");

            var p8 = ProxyAutoDetector.SelectBest(fullProbe with
            {
                V2rayNRunning = false, V2rayNConfig = "", MihomoRunning = false, MihomoConfig = "", SingBoxRunning = false,
                DefaultVpnAdapter = "", SystemProxyEnabled = false
            });
            Check(p8 is { Client: "SingBox", ConfigPath: @"C:\tools\sing\config.json" }, "priority 8: disk SingBox fallback");

            var p9 = ProxyAutoDetector.SelectBest(fullProbe with
            {
                V2rayNRunning = false, V2rayNConfig = "", MihomoRunning = false, MihomoConfig = "", SingBoxRunning = false, SingBoxConfig = "",
                DefaultVpnAdapter = "", SystemProxyEnabled = false
            });
            Check(p9 is { Client: "LocalProxy", ProxyEndpoint: "127.0.0.1:7890", ProxyProtocol: "http" }, "priority 9: listening local proxy before non-default VPN fallback");

            var p10 = ProxyAutoDetector.SelectBest(fullProbe with
            {
                V2rayNRunning = false, V2rayNConfig = "", MihomoRunning = false, MihomoConfig = "", SingBoxRunning = false, SingBoxConfig = "",
                DefaultVpnAdapter = "", SystemProxyEnabled = false, ListeningProxyEndpoint = ""
            });
            Check(p10 is { Client: "VpnInterface", VpnAdapter: "Tailscale0" }, "priority 10: non-default VPN fallback");

            var pNone = ProxyAutoDetector.SelectBest(new ProxyAutoDetector.DetectionProbe(
                false, "", false, "", false, "", "", "", false, "http", "", "", "", "http", ""));
            Check(pNone is null, "priority none: returns null when nothing detected");
        }
        finally
        {
            L10n.SetLanguage(original);
            try { temp.Delete(recursive: true); } catch { }
        }
    }

    private static byte[] BuildStunResponse(byte[] txId, ushort attrType, IPAddress ip, bool xor)
    {
        byte[] attrVal = EncodeAddressAttr(txId, ip, xor);
        byte[] packet = new byte[20 + 4 + attrVal.Length];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), StunProbe.BindingSuccessResponseType);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)(4 + attrVal.Length));
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(4, 4), StunProbe.MagicCookie);
        txId.CopyTo(packet.AsSpan(8, 12));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20, 2), attrType);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), (ushort)attrVal.Length);
        attrVal.CopyTo(packet.AsSpan(24));
        return packet;
    }

    private static byte[] BuildStunResponseWithPrefixAttr(byte[] txId, ushort attrType, IPAddress ip, bool xor)
    {
        // Unknown attribute 0x8022 (SOFTWARE) with 5-byte value -> padded to 8 bytes (total 12 bytes)
        byte[] software = "abcde"u8.ToArray();
        byte[] attrVal = EncodeAddressAttr(txId, ip, xor);
        int bodyLen = 4 + 8 + 4 + attrVal.Length;
        byte[] packet = new byte[20 + bodyLen];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), StunProbe.BindingSuccessResponseType);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)bodyLen);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(4, 4), StunProbe.MagicCookie);
        txId.CopyTo(packet.AsSpan(8, 12));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20, 2), 0x8022);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), (ushort)software.Length);
        software.CopyTo(packet.AsSpan(24));
        int next = 32;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(next, 2), attrType);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(next + 2, 2), (ushort)attrVal.Length);
        attrVal.CopyTo(packet.AsSpan(next + 4));
        return packet;
    }

    private static byte[] EncodeAddressAttr(byte[] txId, IPAddress ip, bool xor)
    {
        byte[] bytes = ip.GetAddressBytes();
        bool v4 = bytes.Length == 4;
        byte[] val = new byte[4 + bytes.Length];
        val[0] = 0;
        val[1] = v4 ? (byte)0x01 : (byte)0x02;
        ushort port = 54321;
        BinaryPrimitives.WriteUInt16BigEndian(val.AsSpan(2, 2), xor ? (ushort)(port ^ (StunProbe.MagicCookie >> 16)) : port);
        bytes.CopyTo(val.AsSpan(4));
        if (xor)
        {
            Span<byte> mask = stackalloc byte[16];
            BinaryPrimitives.WriteUInt32BigEndian(mask[..4], StunProbe.MagicCookie);
            txId.CopyTo(mask[4..]);
            for (int i = 0; i < bytes.Length; ++i)
                val[4 + i] ^= mask[i];
        }
        return val;
    }

    internal static bool TryCreateJunction(string junctionPath, string targetPath)
    {
        try
        {
            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionPath}\" \"{targetPath}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi);
            if (proc is null) return false;
            proc.WaitForExit(3000);
            return proc.ExitCode == 0 && Directory.Exists(junctionPath) &&
                (File.GetAttributes(junctionPath) & FileAttributes.ReparsePoint) != 0;
        }
        catch { return false; }
    }

    private static int CountOccurrences(string text, string value)
    {
        int count = 0, idx = 0;
        while ((idx = text.IndexOf(value, idx, StringComparison.Ordinal)) >= 0)
        {
            count++;
            idx += value.Length;
        }
        return count;
    }

    private static void ExpectThrows<TException>(Action action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        throw new InvalidOperationException("UpgradeCases: " + message);
    }
}
