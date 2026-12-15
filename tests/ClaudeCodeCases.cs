using System.Diagnostics;
using System.Security.Principal;
using RouteProtect.Core;

namespace RouteProtect.Tests;

public static class ClaudeCodeCases
{
    public static void Run()
    {
        TestExtraPaths();
        TestProfileAndSafety();
        TestSignatureVerification();
        TestDiscoveryAndSelection();
        TestProtocolRoundTrip();
    }

    private static void TestExtraPaths()
    {
        string drive = Path.GetPathRoot(Path.GetTempPath())!;
        Check(ClaudeCode.ValidExtraPathsText(null), "null extra paths valid");
        Check(ClaudeCode.ValidExtraPathsText(""), "empty extra paths valid");
        Check(ClaudeCode.ValidExtraPathsText("   \r\n ; "), "whitespace extra paths valid");
        Check(ClaudeCode.ParseExtraPaths(null).Length == 0, "null parses empty");

        string p1 = Path.Combine(drive, "Tools", "A", "claude.exe");
        string p2 = Path.Combine(drive, "Tools", "B", "claude.exe");
        string mixed = $"  \"{p1}\" ; {p1.ToUpperInvariant()}\r\n{p2}\n";
        Check(ClaudeCode.ValidExtraPathsText(mixed), "valid quoted/mixed extra paths");
        var parsed = ClaudeCode.ParseExtraPaths(mixed);
        Check(parsed.Length == 2 &&
            parsed[0].Equals(p1, StringComparison.OrdinalIgnoreCase) &&
            parsed[1].Equals(p2, StringComparison.OrdinalIgnoreCase),
            "deduped normalized extra paths");

        var ten = string.Join('\n', Enumerable.Range(1, 10)
            .Select(i => Path.Combine(drive, "Tools", $"Dir{i}", "claude.exe")));
        Check(ClaudeCode.ValidExtraPathsText(ten), "ten valid paths text");
        Check(ClaudeCode.ParseExtraPaths(ten).Length == ClaudeCode.MaxExtraPaths, "cap at 8 extra paths");

        string tooLong = Path.Combine(drive, new string('a', 260), "claude.exe");
        foreach (string bad in new[]
        {
            Path.Combine(drive, "Tools", "other.exe"),
            Path.Combine(drive, "Tools", "claude.cmd"),
            "https://example.com/claude.exe",
            @"\\server\share\claude.exe",
            "claude.exe",
            @".\claude.exe",
            drive[..2] + @"Tools\claude.exe",
            Path.Combine(drive, "Tools", "claude.exe") + ":stream",
            Path.Combine(drive, "Tools", "bad\0dir", "claude.exe"),
            tooLong
        })
        {
            Check(!ClaudeCode.ValidExtraPathsText(bad), "invalid extra path accepted: " + bad);
            Check(ClaudeCode.ParseExtraPaths(bad).Length == 0, "invalid extra path parsed: " + bad);
        }
    }

    private static void TestProfileAndSafety()
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value;
        Check(!string.IsNullOrEmpty(sid), "current user SID");
        var resolved = ClaudeCode.ResolveUserProfile(sid!);
        var expected = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        Check(resolved != null && resolved.Equals(expected, StringComparison.OrdinalIgnoreCase),
            "ResolveUserProfile matches current user profile");
        foreach (string badSid in new[] { "", "bad", @"S-1-5-21-1\..\2", "S-1-5-21-abc" })
            Check(ClaudeCode.ResolveUserProfile(badSid) is null, "invalid SID rejected");

        Check(!ClaudeCode.IsSafeLocalFile(@"\\server\share\claude.exe"), "UNC not safe");
        Check(!ClaudeCode.IsSafeLocalFile("https://example.com/claude.exe"), "URL not safe");
    }

    private static void TestSignatureVerification()
    {
        var temp = Directory.CreateTempSubdirectory("routeprotect-sig-");
        try
        {
            string unsignedExe = Path.Combine(temp.FullName, "claude.exe");
            File.WriteAllBytes(unsignedExe, "MZunsigned-fixture"u8.ToArray());
            Check(ClaudeCode.IsSafeLocalFile(unsignedExe), "temp local file is safe");
            var unsignedResult = ClaudeCode.VerifyAnthropicSignature(unsignedExe);
            Check(!unsignedResult.Valid && unsignedResult.Detail.Length > 0, "unsigned exe rejected");
            Check(!ClaudeCode.VerifyAnthropicSignature(Path.Combine(temp.FullName, "missing.exe")).Valid,
                "missing exe rejected");
        }
        finally
        {
            foreach (var f in temp.EnumerateFiles()) f.Delete();
            temp.Delete();
        }

        string notepad = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        if (File.Exists(notepad))
        {
            var winResult = ClaudeCode.VerifyAnthropicSignature(notepad);
            Check(!winResult.Valid, "Microsoft notepad.exe rejected");
        }

        string coreLib = typeof(object).Assembly.Location;
        if (!string.IsNullOrEmpty(coreLib) && File.Exists(coreLib))
        {
            var msResult = ClaudeCode.VerifyAnthropicSignature(coreLib);
            Check(!msResult.Valid, "Microsoft-signed CoreLib rejected");
        }
    }

    private static void TestDiscoveryAndSelection()
    {
        var temp = Directory.CreateTempSubdirectory("routeprotect-claudecode-");
        try
        {
            string npmExe = Path.Combine(temp.FullName, "AppData", "Roaming", "npm", "node_modules",
                "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string nativeExe = Path.Combine(temp.FullName, ".local", "bin", "claude.exe");
            string vscodeExe = Path.Combine(temp.FullName, ".vscode", "extensions",
                "anthropic.claude-code-1.0.0-win32-x64", "resources", "native-binary", "claude.exe");
            string desktopDataExe = Path.Combine(temp.FullName, "AppData", "Local", "Claude-Data",
                "claude_pzs8sxrjxfjjc", "claude-code", "2.1.325", "806e0a45e6f5", "claude.exe");
            string desktopSpareExe = Path.Combine(temp.FullName, "AppData", "Local", "Claude-Data",
                "claude_pzs8sxrjxfjjc", "claude-code-spare", "2.1.326", "deadbeef", "claude.exe");
            string customExe = Path.Combine(temp.FullName, "custom", "claude.exe");
            string customOther = Path.Combine(temp.FullName, "custom", "other.exe");
            string targetOutside = Path.Combine(temp.FullName, "outside-target", "claude.exe");

            foreach (var file in new[] { npmExe, nativeExe, vscodeExe, desktopDataExe, desktopSpareExe, customExe, customOther, targetOutside })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                File.WriteAllBytes(file, "MZdummy"u8.ToArray());
            }

            string junctionDir = Path.Combine(temp.FullName, "AppData", "Local", "Claude-Data",
                "claude_pzs8sxrjxfjjc", "claude-code", "link-ver");
            using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junctionDir}\" \"{Path.GetDirectoryName(targetOutside)!}\"")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true }))
            {
                mklink?.WaitForExit(3000);
            }

            try
            {
                var candidates = ClaudeCode.EnumerateCandidates(temp.FullName, [customExe, customOther, npmExe]);
                Check(candidates.Count == 6 &&
                    candidates.Any(c => c.Path.Equals(desktopDataExe, StringComparison.OrdinalIgnoreCase) && c.Source == "Desktop 内置") &&
                    candidates.Any(c => c.Path.Equals(desktopSpareExe, StringComparison.OrdinalIgnoreCase) && c.Source == "Desktop 内置") &&
                    candidates.All(c => !c.Path.Contains("link-ver", StringComparison.OrdinalIgnoreCase)),
                    $"EnumerateCandidates expected 6 including 2-level Claude-Data and skipping junction, got {candidates.Count}");

                var discovered = ClaudeCode.Discover(temp.FullName, [customExe, customOther, npmExe]);
                Check(discovered.Count == 6, $"expected 6 discovered binaries, got {discovered.Count}");
                Check(discovered.All(b => !b.SignatureValid), "temp unsigned binaries must all fail signature check");
                Check(discovered[0].Source == "npm" &&
                    discovered[1].Source == "原生安装" &&
                    discovered[2].Source == "自定义" &&
                    discovered[3].Source == "Desktop 内置" &&
                    discovered[4].Source == "Desktop 内置" &&
                    discovered[5].Source == "编辑器扩展",
                    "discovery source priority ordering");
                Check(ClaudeCode.SelectPrimary(discovered) is null, "SelectPrimary must return null when none valid");
            }
            finally
            {
                if (Directory.Exists(junctionDir)) Directory.Delete(junctionDir, false);
            }

            var synthetic = new[]
            {
                new ClaudeCodeBinary(npmExe, false, "npm", "1.0.0", "invalid"),
                new ClaudeCodeBinary(vscodeExe, true, "编辑器扩展", "1.0.0", "ok"),
                new ClaudeCodeBinary(nativeExe, true, "原生安装", "1.0.0", "ok"),
            };
            var primary = ClaudeCode.SelectPrimary(synthetic);
            Check(primary != null && primary.Path.Equals(nativeExe, StringComparison.OrdinalIgnoreCase),
                "SelectPrimary picks highest-priority valid binary");
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    private static void TestProtocolRoundTrip()
    {
        using var reqStream = new MemoryStream();
        var req = new Request("Prepare", 33000, "1.1.1.1", 443, 0, true, [@"C:\Tools\claude.exe"]);
        GuardProtocol.Write(reqStream, req, default).GetAwaiter().GetResult();
        reqStream.Position = 0;
        var decodedReq = GuardProtocol.Read<Request>(reqStream, default).GetAwaiter().GetResult();
        Check(decodedReq.Op == req.Op && decodedReq.LocalPort == req.LocalPort &&
            decodedReq.Host == req.Host && decodedReq.UpstreamPort == req.UpstreamPort &&
            decodedReq.ProtectClaudeCode &&
            decodedReq.ExtraClaudeCodePaths is { Length: 1 } &&
            decodedReq.ExtraClaudeCodePaths[0] == @"C:\Tools\claude.exe",
            "Request round-trip with ClaudeCode fields");

        using var blockStream = new MemoryStream();
        var blockReq = new Request("Block", ProtectClaudeCode: false);
        GuardProtocol.Write(blockStream, blockReq, default).GetAwaiter().GetResult();
        blockStream.Position = 0;
        var decodedBlock = GuardProtocol.Read<Request>(blockStream, default).GetAwaiter().GetResult();
        Check(decodedBlock == blockReq && !decodedBlock.ProtectClaudeCode && decodedBlock.ExtraClaudeCodePaths is null,
            "Request round-trip with ProtectClaudeCode=false");

        using var replyStream = new MemoryStream();
        var reply = new Reply(true, "Ready", @"C:\Apps\Claude.exe", true, 3, 1);
        GuardProtocol.Write(replyStream, reply, default).GetAwaiter().GetResult();
        replyStream.Position = 0;
        var decodedReply = GuardProtocol.Read<Reply>(replyStream, default).GetAwaiter().GetResult();
        Check(decodedReply == reply && decodedReply.ClaudeCodeAllowed == 3 && decodedReply.ClaudeCodeInvalid == 1,
            "Reply round-trip with ClaudeCode counts");
    }

    private static void Check(bool ok, string scenario)
    {
        if (!ok) throw new InvalidOperationException($"ClaudeCode test failed: {scenario}");
    }
}
