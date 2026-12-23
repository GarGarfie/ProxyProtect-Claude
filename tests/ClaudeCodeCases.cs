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
        TestLaunchChannelRecheck();
        TestStoreDiscovery();
        TestFullChannelDiscovery();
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
            Check(!ClaudeCode.IsValidAnthropicDesktopExe(notepad), "notepad.exe rejected as desktop exe");
        }
        Check(!ClaudeCode.IsValidAnthropicDesktopExe(@"\\server\share\Claude.exe"), "UNC desktop exe rejected");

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

    private static void TestLaunchChannelRecheck()
    {
        const string path = @"C:\Tools\claude.exe";
        var ready = new ChannelInfo(true, nameof(GuardState.Protected), 44803, "ready", true, path, "first", [path]);
        Check(CliIntegration.CanLaunchCode(ready, ready, path.ToUpperInvariant()) &&
            !CliIntegration.CanLaunchCode(ready, ready with { CoveredCodePaths = null }, path) &&
            !CliIntegration.CanLaunchCode(ready with { CoveredCodePaths = [] }, ready, path) &&
            !CliIntegration.CanLaunchCode(ready, ready, @"C:\Other\claude.exe"),
            "both observations must cover the exact executable");
        Check(CliIntegration.SameClaudeCodeChannel(ready, ready with { Reason = "就绪" }),
            "a translated status message does not change the launch channel");
        var audit = ready with { State = nameof(GuardState.Audit) };
        Check(CliIntegration.SameClaudeCodeChannel(audit, audit), "unchanged audit mode still works");
        foreach (var changed in new[]
        {
            ready with { Ready = false },
            ready with { ProtectClaudeCode = false },
            ready with { Port = 44804 },
            ready with { ChannelId = "rebuilt" },
            ready with { ChannelId = null },
            ready with { ExtraPaths = @"C:\Other\claude.exe" },
            audit
        })
            Check(!CliIntegration.SameClaudeCodeChannel(ready, changed) &&
                !CliIntegration.SameClaudeCodeChannel(changed, ready), "reject a changed launch channel");
        foreach (var port in new[] { 29999, 46001 })
        {
            var invalid = ready with { Port = port };
            Check(!CliIntegration.SameClaudeCodeChannel(invalid, invalid), "reject out-of-range ports");
        }
    }

    private static void TestStoreDiscovery()
    {
        var temp = Directory.CreateTempSubdirectory("ppc-store-code-");
        try
        {
            string local = Path.Combine(temp.FullName, "AppData", "Local");
            string CreateExe(string subdir)
            {
                var path = Path.Combine(local, subdir, "2.1.325", "806e0a45e6f5", "claude.exe");
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllBytes(path, "MZdummy"u8.ToArray());
                return path;
            }

            var expected = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                CreateExe(@"Claude-Data\anthropicpbc.claude_fnn82j28hfe8t\claude-code"),
                CreateExe(@"Claude-Data\anthropicpbc.claude_fnn82j28hfe8t\claude-code-spare"),
                CreateExe(@"Packages\AnthropicPBC.Claude_fnn82j28hfe8t\LocalCache\Roaming\Claude\claude-code")
            };
            CreateExe(@"Claude-Data\anthropicpbc.claude_pzs8sxrjxfjjc\claude-code");
            CreateExe(@"Packages\Claude_fnn82j28hfe8t\LocalCache\Roaming\Claude\claude-code");
            var store = ClaudeCode.Discover(temp.FullName);
            Check(store.Count == expected.Count && expected.SetEquals(store.Select(x => x.Path)) &&
                store.All(x => x.Source == "Desktop 内置" && !x.SignatureValid),
                "only the Store family is recognized; unsigned bundled CLI remains untrusted");

            expected.Add(CreateExe(@"Claude-Data\claude_pzs8sxrjxfjjc\claude-code"));
            expected.Add(CreateExe(@"Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude-code"));
            Check(expected.SetEquals(ClaudeCode.EnumerateCandidates(temp.FullName).Select(x => x.Path)),
                "both Desktop families contribute their own bundled CLI");
        }
        finally { temp.Delete(recursive: true); }
    }

    private static void TestFullChannelDiscovery()
    {
        var temp = Directory.CreateTempSubdirectory("routeprotect-channels-");
        try
        {
            string p = temp.FullName;
            string claudeBin = Path.Combine(p, ".claude", "bin", "claude.exe");
            string claudeLocal = Path.Combine(p, ".claude", "local", "claude.exe");
            string claudeLocalPkg = Path.Combine(p, ".claude", "local", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string nativeNumeric = Path.Combine(p, ".local", "share", "claude", "versions", "2.1.159.exe");
            string nativeIgnored = Path.Combine(p, ".local", "share", "claude", "versions", "readme.exe");
            string nvmExe = Path.Combine(p, "AppData", "Roaming", "nvm", "v22.11.0", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string fnmExe = Path.Combine(p, "AppData", "Local", "fnm", "node-versions", "v22.11.0", "installation", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string voltaBin = Path.Combine(p, "AppData", "Local", "Volta", "bin", "claude.exe");
            string voltaPkg = Path.Combine(p, "AppData", "Local", "Volta", "tools", "image", "packages", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string pnpmExe = Path.Combine(p, "AppData", "Local", "pnpm", "global", "5", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string bunBin = Path.Combine(p, ".bun", "bin", "claude.exe");
            string bunPkg = Path.Combine(p, ".bun", "install", "global", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string scoopExe = Path.Combine(p, "scoop", "apps", "claude-code", "2.1.159", "claude.exe");
            string jetbrainsExe = Path.Combine(p, "AppData", "Roaming", "JetBrains", "IntelliJIdea2025.1", "plugins", "claude-code", "bin", "claude.exe");
            string npmrcRoot = Path.Combine(p, "custom-npmrc");
            string npmrcExe = Path.Combine(npmrcRoot, "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string envNpmRoot = Path.Combine(p, "env-npm");
            string envNpmExe = Path.Combine(envNpmRoot, "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe");
            string envPnpmRoot = Path.Combine(p, "env-pnpm");
            string envPnpmExe = Path.Combine(envPnpmRoot, "claude.exe");
            string wingetReal = Path.Combine(p, "winget-real-pkg", "claude.exe");
            string wingetBadTarget = Path.Combine(p, "winget-real-pkg", "other.exe");
            string traversalRoot = Path.Combine(p, "traversal-target");
            string traversalExe = Path.Combine(traversalRoot, "claude.exe");

            foreach (var file in new[]
            {
                claudeBin, claudeLocal, claudeLocalPkg, nativeNumeric, nativeIgnored,
                nvmExe, fnmExe, voltaBin, voltaPkg, pnpmExe, bunBin, bunPkg, scoopExe,
                jetbrainsExe, npmrcExe, envNpmExe, envPnpmExe, wingetReal, wingetBadTarget, traversalExe
            })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                File.WriteAllBytes(file, "MZdummy"u8.ToArray());
            }

            File.WriteAllText(Path.Combine(p, ".npmrc"), $"# comment\nprefix = \"{npmrcRoot}\"\n");

            // Create WinGet Links symlink if privilege allows (Developer Mode / Admin); otherwise fallback test as regular file
            string wingetLinksDir = Path.Combine(p, "AppData", "Local", "Microsoft", "WinGet", "Links");
            Directory.CreateDirectory(wingetLinksDir);
            string wingetLink = Path.Combine(wingetLinksDir, "claude.exe");
            bool symlinkCreated = false;
            try
            {
                File.CreateSymbolicLink(wingetLink, wingetReal);
                symlinkCreated = true;
            }
            catch { File.Copy(wingetReal, wingetLink); }

            var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["NPM_CONFIG_PREFIX"] = envNpmRoot,
                ["PNPM_HOME"] = envPnpmRoot,
                ["BUN_INSTALL"] = Path.Combine(p, "sub", "..", "traversal-target") // must be rejected due to '..'
            };

            var found = ClaudeCode.EnumerateCandidates(p, null, null, env);
            var paths = found.Select(x => x.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var expected in new[]
            {
                claudeBin, claudeLocal, claudeLocalPkg, nativeNumeric,
                nvmExe, fnmExe, voltaBin, voltaPkg, pnpmExe, bunBin, bunPkg, scoopExe,
                jetbrainsExe, npmrcExe, envNpmExe, envPnpmExe
            })
            {
                Check(paths.Contains(expected), "full-channel discovery missed: " + expected);
            }
            Check(!paths.Contains(nativeIgnored), "non-version exe in native versions dir was included");
            Check(!paths.Contains(traversalExe), "env path with '..' traversal was accepted");
            if (symlinkCreated)
                Check(paths.Contains(wingetReal) && !paths.Contains(wingetLink), "WinGet Link did not resolve to final non-reparse target");
            else
                Check(paths.Contains(wingetLink), "WinGet Links regular file fallback missed");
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
