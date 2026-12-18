using System.Text;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class CoworkHistoryCases
{
    private static CoworkHistory Read(string text)
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(text));
        return CoworkHistory.ReadTail(input);
    }

    internal static void Run()
    {
        const string start = "2026/08/10 09:00:00.853153 [VM] VM started successfully\n";
        const string stop = "2026/08/10 10:15:00.574688 [VM] VM stopped\r\n";
        const string service = "2026/08/11 08:30:00.338933 Starting CoworkVMService as Windows service\n";
        var expected = new CoworkHistory(
            new DateTime(2026, 8, 10, 9, 0, 0, DateTimeKind.Local).AddMicroseconds(853153),
            new DateTime(2026, 8, 10, 10, 15, 0, DateTimeKind.Local).AddMicroseconds(574688),
            new DateTime(2026, 8, 11, 8, 30, 0, DateTimeKind.Local).AddMicroseconds(338933));
        var history = Read("2026/05/01 12:00:00.000000 [VM] VM started successfully\n" + start + stop + service);
        if (history != expected || history.LastStarted?.Kind != DateTimeKind.Local ||
            Read(start + stop + service.Replace("CoworkVMService", "CoworkVMServiceStore")) != expected)
            throw new InvalidOperationException("Cowork history must preserve local VM times across service restarts.");

        string[] idle =
        [
            "Service ready. Listening on local pipe", "[HCS] Procs initialized, HCS ready",
            "[Server] Created new VM session", "[Server] Persistent RPC: entering loop",
            "[VM] VM owner set", "[IdleCheck] Session starting idle timer now",
            "[VM] VM start failed", "[VM] VM already stopped, nothing to release",
            "[VM] VM started successfully (test)", "[VM] VM stopped unexpectedly",
            "[Server] [VM] VM started successfully"
        ];
        var ignored = string.Concat(idle.Select(message => "2026/08/11 08:31:00.000001 " + message + "\n"));
        if (Read(ignored + "2026/13/33 08:10:00.000000 [VM] VM stopped\n" + start.TrimEnd()) != new CoworkHistory(null, null, null))
            throw new InvalidOperationException("Cowork history accepted standby, failure or incomplete records.");

        const int bound = 1024 * 1024;
        var suffix = start + stop + service;
        var bounded = Read(start + "x" + suffix + new string('x', bound - suffix.Length));
        if (bounded != (expected with { LastStarted = null }) || Read("") != new CoworkHistory(null, null, null))
            throw new InvalidOperationException("Cowork history read beyond the bounded tail or accepted a truncated line.");
    }
}
