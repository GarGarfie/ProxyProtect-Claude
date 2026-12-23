using System.Text.Json.Nodes;

namespace RouteProtect.Core;

public enum GuardState { Unknown, Blocked, Switching, Protected, Manual, Audit }
public enum GuardIssue { None, PendingConnections, OffTunnel, HttpsProbe, ExitPolicy, AppVerification, AppUpdate, ServiceDisabled }
public enum NodeSuitabilityLevel { Unknown = 0, Optimal = 1, Good = 2, Caution = 3, Unsuitable = 4 }

public sealed record ExitIntelSnapshot(
    string RawGeoCountryCode = "",
    string NetworkType = "",
    bool? Hosting = null,
    bool? Proxy = null,
    bool? Vpn = null,
    bool? Tor = null,
    bool? Compromised = null,
    bool? Scraper = null,
    int? RiskScore = null,
    long? AbuseCount = null,
    bool HasProfile = false)
{
    // Optional display fields from the same lookup. These do not establish reputation.
    public string Country { get; init; } = "";
    public string Region { get; init; } = "";
    public string RegionCode { get; init; } = "";
    public string City { get; init; } = "";
    public string Continent { get; init; } = "";
    public string TimeZone { get; init; } = "";
    public string CurrencyCode { get; init; } = "";
    public string PostalCode { get; init; } = "";
    public double? Latitude { get; init; }
    public double? Longitude { get; init; }
    public string NetworkRange { get; init; } = "";
    public string Hostname { get; init; } = "";
    public string Provider { get; init; } = "";
    public string Organisation { get; init; } = "";
    public string OperatorName { get; init; } = "";
    public long? AddressDevices { get; init; }
    public long? SubnetDevices { get; init; }
    public bool? Anonymous { get; init; }
    public int? Confidence { get; init; }
    public long? TimesSeen { get; init; }
    public bool? Delisted { get; init; }
    public DateTimeOffset? DelistTime { get; init; }
    public DateTimeOffset? FirstSeen { get; init; }
    public DateTimeOffset? LastSeen { get; init; }
    public DateTimeOffset? LastUpdated { get; init; }
}

public enum AssessmentTone { Neutral, Normal, Caution, Risk }
public sealed record AssessmentTag(string Text, AssessmentTone Tone, string? Row = null);
public sealed record NodeRiskFactor(string Label, string Detail)
{
    // Detail remains the accessible plain-text summary. Render individual findings without parsing translations.
    public IReadOnlyList<AssessmentTag> Tags { get; init; } = [];
}

internal sealed record ExitMetadata(string Asn, string Org, string Location, ExitIntelSnapshot Intel, DateTimeOffset? CheckedAt);

public sealed record NodeSuitabilityReport(
    NodeSuitabilityLevel Level,
    string BadgeText,
    string DetailTooltip,
    string EffectiveAsnTier)
{
    public IReadOnlyList<NodeRiskFactor> Factors { get; init; } = [];
}

// Advisory only. Never use this observation for launch, admission or renewal.
internal sealed record DesktopPolicyObservation(string Channel, int Port, string[] Paths, int Established, long Tick);

public sealed record Dashboard(GuardState State, string Reason, string Mode, string Node, string Ip,
    string Country, DateTime? CheckedAt, bool RulesOk, bool TunnelOk, bool ProcessOk, bool ClaudeRunning)
{
    public GuardIssue Issue { get; init; }
    public string InstalledDesktopVersion { get; init; } = "";
    public string ServiceDesktopVersion { get; init; } = "";
    public PendingDesktopUpdate? PendingUpdate { get; init; }
    // On a failed refresh the previous exit is display-only, never a current IP for policy or diagnostics.
    public (string Ip, string Country)? LastKnownExit { get; init; }
    public string Connection { get; init; } = "未观测";
    public bool? ProtectedConnectionObserved { get; init; }
    // A CLI connection cannot establish that Desktop used the current tunnel.
    public bool? DesktopConnectionObserved { get; init; }
    internal string? ChannelId { get; init; }
    internal DesktopPolicyObservation? PolicyObservation { get; init; }
    internal IngressActivity? DesktopIngressActivity { get; init; }
    internal int TunnelPid { get; init; }
    public string Alert { get; init; } = "";
    public string Location { get; init; } = "";
    public int TunnelPort { get; init; }
    public int DesktopIngressPort { get; init; }
    public bool ClaudeInstalled { get; init; } = true;
    public bool StoreDesktopVerified { get; init; }
    public bool DirectDesktopVerified { get; init; }
    public bool ClaudeCodeRunning { get; init; }
    public int ClaudeCodeAllowed { get; init; }
    public int ClaudeCodeInvalid { get; init; }
    public string[]? ThirdPartySelection { get; init; }
    public string[]? ThirdPartyApps { get; init; }
    public string[]? ThirdPartyPaths { get; init; }
    public string HygieneAlert { get; init; } = "";
    public int OrphanCount { get; init; }
    public long BlockedDropsTotal { get; init; }
    public bool BootGuardActive { get; init; }
    public bool EventsSubscribed { get; init; }
    public uint EventSubscriptionError { get; init; }
    public string AsnTier { get; init; } = "";
    public int Asn { get; init; }
    public string AsnOrg { get; init; } = "";
    public ExitIntelSnapshot ExitIntel { get; init; } = new();
    public DateTimeOffset? ReputationCheckedAt { get; init; }
    public NodeRatings Ratings { get; init; } = NodeRatings.Empty;
    public IpStabilityReport? IpStability { get; init; }
    public string IpStabilityAlert { get; init; } = "";
    public int ChildLeakCount { get; init; }
    public int HighRiskChildLeakCount { get; init; }
    public CoworkVmStatus? Cowork { get; init; }
    public bool DesktopPolicyActive { get; init; }
    public string MitmWarning { get; init; } = "";
    public NodeSuitabilityLevel SuitabilityLevel { get; init; }
    public string SuitabilityBadge { get; init; } = "";
    public string SuitabilityDetail { get; init; } = "";
    public IReadOnlyList<NodeRiskFactor> SuitabilityFactors { get; init; } = [];
    internal string NodeKey { get; init; } = "";
    internal string RouteKey { get; init; } = "";
    internal int NetworkGeneration { get; init; }

    public bool CanCheckLogin => State == GuardState.Protected && RulesOk && ProcessOk &&
        TunnelOk && TunnelPort is >= 30000 and <= 46000;

    public bool SameSystemRouteAs(Dashboard other) =>
        NetworkGeneration == other.NetworkGeneration && ChannelId == other.ChannelId &&
        TunnelPid == other.TunnelPid && TunnelPort == other.TunnelPort && DesktopIngressPort == other.DesktopIngressPort && RouteKey == other.RouteKey &&
        NodeKey == other.NodeKey && Node == other.Node && Mode == other.Mode && State == other.State &&
        InstalledDesktopVersion == other.InstalledDesktopVersion && ServiceDesktopVersion == other.ServiceDesktopVersion &&
        ClaudeRunning == other.ClaudeRunning && TunnelOk == other.TunnelOk && RulesOk == other.RulesOk &&
        DirectDesktopVerified == other.DirectDesktopVerified && StoreDesktopVerified == other.StoreDesktopVerified;

    public bool SameLoginRouteAs(Dashboard other) =>
        CanCheckLogin && other.CanCheckLogin &&
        NetworkGeneration == other.NetworkGeneration && TunnelPort == other.TunnelPort && DesktopIngressPort == other.DesktopIngressPort &&
        RouteKey == other.RouteKey && NodeKey == other.NodeKey &&
        Node == other.Node && Mode == other.Mode && Ip == other.Ip && Country == other.Country;
}
public sealed record LogEntry(DateTime Time, string Status, string Reason);
public sealed record ExitReleaseResult(bool Ok, bool ServiceUnavailable, string Message);
public sealed record ConnectionRow(string Subject, string Family, string Local, string Remote, string TcpState, string Verdict, bool Unsafe);
public sealed record LiveStatusSnapshot(bool Available, string Summary, string IPv6Summary, int WorkerPid, int LocalPort, string UpstreamEndpoint, IReadOnlyList<ConnectionRow> Rows,
    long TotalDrops = 0, IReadOnlyList<WfpDropEvent>? RecentDrops = null, bool EventsSubscribed = false, bool BootGuardActive = false, int OrphanCount = 0, string HygieneSummary = "",
    ChildConnectionAlert[]? ChildAlerts = null, CoworkVmStatus? Cowork = null,
    bool DesktopPolicyActive = false, string DesktopPolicyDetail = "", string EnvPollutionSummary = "", string IpStabilitySummary = "")
{
    public bool? ProtectedConnectionObserved { get; init; }
    public bool? DesktopConnectionObserved { get; init; }
}
public sealed record Settings
{
    public string Client { get; init; } = "v2rayN";
    public bool Tun { get; init; }
    public string ConfigPath { get; init; } = "";
    public string Controller { get; init; } = "";
    public string Group { get; init; } = "";
    public bool QueryIp { get; init; } = true;
    public int RetentionDays { get; init; } = 7;
    public bool AutoStart { get; init; }
    public bool Notifications { get; init; } = true;
    public bool AutoCheckUpdates { get; init; } = true;
    public bool BlockOnExit { get; init; } = true;
    public bool ProtectClaudeCode { get; init; } = true;
    // Null leaves the service's existing choices intact (legacy or missing settings).
    // An explicitly saved empty string removes all third-party rules.
    public string? ThirdPartyApps { get; init; }
    public int FixedPort { get; init; } = 0;
    public string ClaudeCodePaths { get; init; } = "";
    public string ProxyEndpoint { get; init; } = "";
    public string ProxyProtocol { get; init; } = "http";
    public string VpnAdapter { get; init; } = "";
    public bool BootGuard { get; init; } = false;
    public bool AutoBlockUnsafeExit { get; init; } = false;
    public string AllowedCountries { get; init; } = "";
    public string LockedExitIp { get; init; } = "";
    public bool SyncDesktopProxyPolicy { get; init; } = false;
    public bool DesktopIngress { get; init; }
    public string Language { get; init; } = "";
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
    public string UpstreamMode { get; init; } = "direct";
    public string UpstreamProtocol { get; init; } = "tcp";
    public ulong InterfaceLuid { get; init; }
    public int UpstreamOwnerPid { get; init; }
    internal DateTime UpstreamStartedUtc { get; init; }
    public string AdapterName { get; init; } = "";
    public string[] WorkerLocalIps { get; init; } = [];
}
