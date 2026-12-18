using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

// A confirmation covers only the process instances listed when the dialog opened.
public sealed class ClaudeExitPlan
{
    internal sealed record Target(int Pid, DateTime StartedUtc, string Path, bool Desktop);
    private readonly List<Target> targets = [];
    private readonly HashSet<string> nativePaths;
    private readonly SecurityIdentifier owner;
    private readonly int session;
    public int DesktopCount => targets.Count(t => t.Desktop);
    public int CodeCount => targets.Count - DesktopCount;
    public int Count => targets.Count;
    public int Skipped { get; private set; }
    public bool IsClear => Count == 0 && Skipped == 0;

    // A download can outlive an entire Desktop session. A smaller set is safe only
    // when every remaining instance was part of the original confirmation.
    public bool Covers(ClaudeExitPlan current) =>
        Skipped == 0 && current.Skipped == 0 && Covers(targets, current.targets);

    internal static bool Covers(IReadOnlyCollection<Target> confirmed, IReadOnlyCollection<Target> current) =>
        !current.Except(confirmed).Any();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    private ClaudeExitPlan()
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var self = Process.GetCurrentProcess();
        owner = identity.User ?? throw new InvalidOperationException();
        session = self.SessionId;
        // Native Claude Code can use a version number as its executable name.
        nativePaths = ClaudeCode.EnumerateCandidates().Select(c => c.Path)
            .Where(p => !IsClaudeExe(p)).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private static bool IsClaudeExe(string path) =>
        Path.GetFileName(path).Equals("claude.exe", StringComparison.OrdinalIgnoreCase);

    // Only used after a candidate name match. An unreadable image blocks a service
    // restart, but a different application with the same version number must not.
    internal static bool MayBeClaude(string? image, IReadOnlySet<string> nativePaths) =>
        string.IsNullOrEmpty(image) || IsClaudeExe(image) || nativePaths.Contains(image);

    internal static bool Eligible(string path, IReadOnlySet<string> nativePaths, bool sameUser, bool sameSession,
        Func<string, bool, bool> verify)
    {
        if (!sameUser || !sameSession || string.IsNullOrEmpty(path) || !MayBeClaude(path, nativePaths)) return false;
        bool msix = ClaudePackage.IsMsixPath(path) &&
            path.EndsWith(@"__pzs8sxrjxfjjc\app\Claude.exe", StringComparison.OrdinalIgnoreCase);
        return verify(path, msix);
    }

    private Target? Inspect(Process process)
    {
        if (process.Id <= 4 || process.Id == Environment.ProcessId || process.SessionId != session) return null;
        // Pin this process handle before checking its token, image and start time.
        // Kill(false) uses the same Process instance. Never terminate a process tree.
        const uint tokenQuery = 0x0008;
        if (!OpenProcessToken(process.SafeHandle, tokenQuery, out var token)) return null;
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            string? path = LocalPorts.ProcessImagePath(process.Id);
            if (path is null || !Eligible(path, nativePaths, identity.User == owner, process.SessionId == session,
                static (exe, msix) => ClaudeCode.VerifyAnthropicSignature(exe, msix).Valid)) return null;
            return new(process.Id, process.StartTime.ToUniversalTime(), path, ClaudePackage.IsDesktopImage(path));
        }
    }

    public static ClaudeExitPlan Capture()
    {
        var plan = new ClaudeExitPlan();
        var names = plan.nativePaths.Select(p => Path.GetFileNameWithoutExtension(p))
            .Append("claude").Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (string name in names)
        {
            foreach (var process in Process.GetProcessesByName(name))
            {
                using (process)
                {
                    try
                    {
                        if (name != "claude" && !MayBeClaude(LocalPorts.ProcessImagePath(process.Id), plan.nativePaths))
                            continue;
                        var target = plan.Inspect(process);
                        if (target is not null) plan.targets.Add(target);
                        else if (!process.HasExited) plan.Skipped++;
                    }
                    catch (Exception)
                    {
                        try { if (process.HasExited) continue; }
                        catch { /* An inaccessible process may still be running. */ }
                        plan.Skipped++;
                    }
                }
            }
        }
        // Give older Electron roots a chance to exit before their renderers.
        plan.targets.Sort((a, b) => a.StartedUtc.CompareTo(b.StartedUtc));
        return plan;
    }

    private bool Signal(Target expected, bool force)
    {
        try
        {
            using var process = Process.GetProcessById(expected.Pid);
            if (Inspect(process) != expected || process.HasExited) return false;
            if (!force) return process.CloseMainWindow();
            process.Kill(entireProcessTree: false);
            process.WaitForExit(500);
            return true;
        }
        catch (Exception) { return false; } // The final scan reports processes still running.
    }

    internal static async Task StopConfirmed(IReadOnlyList<Target> confirmed, Func<Target, bool, bool> signal,
        Func<int, Task> delay)
    {
        bool closing = false;
        foreach (var target in confirmed)
            if (target.Desktop) closing |= signal(target, false);
        if (closing) await delay(2000);

        foreach (var target in confirmed)
            signal(target, true);
    }

    public async Task<ClaudeExitPlan> EndConfirmedAsync()
    {
        await StopConfirmed(targets, Signal, Task.Delay);
        return Capture();
    }
}
