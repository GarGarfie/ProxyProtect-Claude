using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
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
    }

    private static void TestProtectedBrowser()
    {
        string profile = Path.Combine(Path.GetTempPath(), "ccrp-browser-profile-test");
        string[] args = ProtectedBrowser.BuildArguments(profile, 34567, "https://claude.ai/");
        Check(args.Length == 8, "unexpected browser argument count");
        Check(args[0] == $"--user-data-dir={Path.GetFullPath(profile)}", "user-data-dir arg");
        Check(args[1] == "--proxy-server=http://127.0.0.1:34567", "proxy-server arg");
        Check(args[2] == "--disable-quic", "disable-quic arg");
        Check(args[3] == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "webrtc policy arg");
        Check(args[4] == "--no-first-run", "no-first-run arg");
        Check(args[5] == "--no-default-browser-check", "no-default-browser-check arg");
        Check(args[6] == "--new-window", "new-window arg");
        Check(args[7] == "https://claude.ai/", "target url arg");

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
        var temp = Directory.CreateTempSubdirectory("ccrp-upgrade-tests-");
        string junctionDir = Path.Combine(temp.FullName, "junction-dir");
        try
        {
            string ccrpDir = Path.Combine(temp.FullName, "O'Brien Tools");
            Directory.CreateDirectory(ccrpDir);
            string ccrpExe = Path.Combine(ccrpDir, "ccrp.exe");
            File.WriteAllBytes(ccrpExe, [0x4D, 0x5A]);

            // 1. PowerShell profile install / idempotency / uninstall / backup
            string psDir = Path.Combine(temp.FullName, "WindowsPowerShell");
            Directory.CreateDirectory(psDir);
            string psProfile = Path.Combine(psDir, "Microsoft.PowerShell_profile.ps1");
            string initialPs = "# 用户原有配置\r\nSet-Alias ll Get-ChildItem\r\n";
            File.WriteAllText(psProfile, initialPs, new UTF8Encoding(true));

            var psInstall1 = CliIntegration.InstallPowerShellWrapperAt(ccrpExe, [psProfile]);
            Check(psInstall1.Ok, "PS install 1 failed: " + psInstall1.Message);
            Check(File.Exists(psProfile + ".ccrp-bak"), "PS backup not created");
            Check(File.ReadAllText(psProfile + ".ccrp-bak", Encoding.UTF8) == initialPs, "PS backup content mismatch");

            byte[] psBytes = File.ReadAllBytes(psProfile);
            Check(psBytes.Length >= 3 && psBytes[0] == 0xEF && psBytes[1] == 0xBB && psBytes[2] == 0xBF,
                "PS profile must have UTF-8 BOM for PS 5.1");
            string psAfter1 = File.ReadAllText(psProfile, Encoding.UTF8);
            Check(psAfter1.Contains("Set-Alias ll Get-ChildItem"), "PS user content lost");
            Check(psAfter1.Contains("O''Brien Tools"), "PS single-quote escaping failed");
            Check(CliIntegration.HasPowerShellWrapper(psProfile), "HasPowerShellWrapper false after install");

            var psInstall2 = CliIntegration.InstallPowerShellWrapperAt(ccrpExe, [psProfile]);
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

            var hookInstall1 = CliIntegration.InstallClaudeHookAt(settingsPath, ccrpExe, fixedPort: 34567);
            Check(hookInstall1.Ok, "Hook install 1 failed: " + hookInstall1.Message);
            Check(File.Exists(settingsPath + ".ccrp-bak"), "settings.json backup not created");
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

            // Re-install idempotently
            var hookInstall2 = CliIntegration.InstallClaudeHookAt(settingsPath, ccrpExe, fixedPort: 34567);
            Check(hookInstall2.Ok, "Hook reinstall failed");
            var submit2 = JsonNode.Parse(File.ReadAllText(settingsPath, Encoding.UTF8))!["hooks"]!["UserPromptSubmit"]!.AsArray();
            Check(submit2.Count == 2, "Hook duplicated on reinstall");

            // Uninstall removes only our hook and preserves all user keys & hooks
            var hookUninstall = CliIntegration.UninstallClaudeHookAt(settingsPath, removeLoopbackProxyEnv: true);
            Check(hookUninstall.Ok, "Hook uninstall failed");
            Check(!CliIntegration.HasClaudeHook(settingsPath), "HasClaudeHook true after uninstall");
            var parsedAfter = JsonNode.Parse(File.ReadAllText(settingsPath, Encoding.UTF8))!.AsObject();
            Check(parsedAfter["model"]?.ToString() == "claude-sonnet-4-6", "model lost on uninstall");
            Check(parsedAfter["env"]?["CUSTOM_FLAG"]?.ToString() == "keep-me", "CUSTOM_FLAG lost on uninstall");
            Check(parsedAfter["env"]?["HTTPS_PROXY"] is null, "loopback HTTPS_PROXY not cleaned");
            Check(parsedAfter["hooks"]?["PreToolUse"]?.AsArray().Count == 1, "PreToolUse lost on uninstall");
            var submitAfter = parsedAfter["hooks"]?["UserPromptSubmit"]?.AsArray()!;
            Check(submitAfter.Count == 1 && submitAfter[0]!["hooks"]![0]!["command"]!.ToString() == "echo user-submit-hook",
                "user UserPromptSubmit hook was modified or removed");

            // 3. Corrupt JSON must abort without touching the file
            string corruptPath = Path.Combine(claudeDir, "corrupt.json");
            const string corruptBody = "{ \"model\": \"claude\", broken";
            File.WriteAllText(corruptPath, corruptBody, new UTF8Encoding(false));
            var corruptRes = CliIntegration.InstallClaudeHookAt(corruptPath, ccrpExe);
            Check(!corruptRes.Ok, "corrupt JSON was overwritten");
            Check(File.ReadAllText(corruptPath, Encoding.UTF8) == corruptBody, "corrupt JSON file was modified");

            string arrayJsonPath = Path.Combine(claudeDir, "array.json");
            File.WriteAllText(arrayJsonPath, "[1, 2, 3]", new UTF8Encoding(false));
            var arrayRes = CliIntegration.InstallClaudeHookAt(arrayJsonPath, ccrpExe);
            Check(!arrayRes.Ok && File.ReadAllText(arrayJsonPath, Encoding.UTF8) == "[1, 2, 3]",
                "non-object JSON root was overwritten");

            // 4. Reparse-point / NTFS junction rejection
            string realTarget = Path.Combine(temp.FullName, "real-target");
            Directory.CreateDirectory(realTarget);
            Check(TryCreateJunction(junctionDir, realTarget), "failed to create test NTFS junction");
            string viaJunctionPs = Path.Combine(junctionDir, "Microsoft.PowerShell_profile.ps1");
            string viaJunctionJson = Path.Combine(junctionDir, "settings.json");
            var jPs = CliIntegration.InstallPowerShellWrapperAt(ccrpExe, [viaJunctionPs]);
            var jJson = CliIntegration.InstallClaudeHookAt(viaJunctionJson, ccrpExe);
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

    private static bool TryCreateJunction(string junctionPath, string targetPath)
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
