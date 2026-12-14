using System.Text.Json.Nodes;

namespace RouteProtect.Core;

public enum GuardState { Unknown, Blocked, Switching, Protected, Manual, Audit }
public sealed record Dashboard(GuardState State, string Reason, string Mode, string Node, string Ip,
    string Country, DateTime? CheckedAt, bool RulesOk, bool TunnelOk, bool ProcessOk, bool ClaudeRunning)
{
    public string Connection { get; init; } = "未观测";
    public string Alert { get; init; } = "";
    internal string NodeKey { get; init; } = "";
    internal string RouteKey { get; init; } = "";
}
public sealed record LogEntry(DateTime Time, string Status, string Reason);
public sealed record Settings
{
    public string Client { get; init; } = "v2rayN";
    public bool Tun { get; init; }
    public string ConfigPath { get; init; } = "";
    public string Controller { get; init; } = "";
    public string Group { get; init; } = "";
    public bool QueryIp { get; init; }
    public int RetentionDays { get; init; } = 7;
    public bool AutoStart { get; init; }
    public bool Notifications { get; init; } = true;
}

public sealed class ProxySnapshot
{
    public required string Mode { get; init; }
    public required string Node { get; init; }
    public required int Port { get; init; }
    public required int ApiPort { get; init; }
    public required string Revision { get; init; }
    public required JsonObject Outbound { get; init; }
    internal string SelectionName { get; init; } = "";
    public string TunName { get; init; } = "";
}
