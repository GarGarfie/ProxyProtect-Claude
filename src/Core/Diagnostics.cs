using System.Diagnostics;
using System.Reflection;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;

namespace RouteProtect.Core;

public sealed partial class DesktopController
{
    private readonly object resultSync = new(), historySync = new();
    private readonly SemaphoreSlim diagnosticGate = new(1,1);
    private readonly Dictionary<string, Finding> results = [];
    private ExitTracker exits = new();
    private EnvironmentStamp? prior;
    private int generation;

    public IReadOnlyList<Finding> Findings
    {
        get
        {
            lock (resultSync)
                return CheckCatalog.Empty.Select(item => results.GetValueOrDefault(item.Id, item)).ToArray();
        }
    }

    internal void InvalidateResults()
    {
        lock (resultSync)
        {
            generation++;
            foreach (var item in results.Values.ToArray())
                if (!item.Stale) results[item.Id] = item with { ExpiresAt = DateTime.Now };
        }
    }

    private Dashboard Track(Dashboard value)
    {
        lock (historySync)
        {
            try
            {
                if (value.State == GuardState.Protected && (Current.State != value.State || Current.RouteKey != value.RouteKey))
                {
                    prior = store.Recall();
                    var stamp = EnvironmentStamp.Capture(value.NodeKey, value.Mode, Settings);
                    if (prior is { } before && before.Changes(stamp) is { Length: > 0 } changes)
                        store.Append("环境变化",changes + "已变化，建议重新检测。");
                    store.Remember(stamp);
                }
                string incomingAlert = value.Alert;
                value = exits.Observe(value, (status, reason) =>
                {
                    store.Append(status, reason);
                    InvalidateExitHistoryCache();
                });
                if (incomingAlert.Length > 0 && !value.Alert.Contains(incomingAlert, StringComparison.Ordinal))
                    value = value with { Alert = value.Alert.Length > 0 ? value.Alert + " " + incomingAlert : incomingAlert };
                string ipStabilityAlert = "";
                if (value.TunnelOk && value.Ip.Length > 0)
                {
                    var (asn, org) = session.LastExitNetwork();
                    var (recentCountries, recentIps) = CachedExitHistory();
                    var verdict = ExitPolicy.Evaluate(value.Ip, value.Country, asn, org,
                        Settings.AllowedCountries, Settings.LockedExitIp, recentCountries);
                    string asnTier = verdict.AsnTier != ExitPolicy.TierUnknown ? verdict.AsnTier : value.AsnTier;
                    var alerts = new List<string>();
                    if (value.Alert.Length > 0) alerts.Add(value.Alert);
                    if (verdict.Violation && !Settings.AutoBlockUnsafeExit && !alerts.Contains(verdict.Reason))
                        alerts.Add(verdict.Reason);
                    if (verdict.GeoVelocityAlert.Length > 0 && !alerts.Contains(verdict.GeoVelocityAlert))
                        alerts.Add(verdict.GeoVelocityAlert);
                    var stability = ExitPolicy.EvaluateIpStability(value.Ip, recentIps);
                    if (stability.Warning) ipStabilityAlert = stability.Summary;
                    value = value with { AsnTier = asnTier, Alert = string.Join(" ", alerts) };
                }
                if (Current.DesktopPolicyActive != value.DesktopPolicyActive)
                    lock (auditCacheSync) desktopPolicyExpires = 0;
                var hygiene = CachedHygiene(value.TunnelPort);
                string hygieneAlert = (hygiene.AnyRunning && !hygiene.AllProtected) || hygiene.OrphanCount > 0
                    ? hygiene.Summary
                    : "";
                IReadOnlyList<ClaudeCodeBinary> discovered = [];
                try { discovered = CachedClaudeCode(Settings.ClaudeCodePaths); }
                catch { }
                var childAlerts = CachedChildAlerts(discovered.Select(b => b.Path));
                int highRiskChildCount = childAlerts.Count(a => a.HighRisk);
                var cowork = CachedCoworkVm(Settings.Tun);
                var desktopPolicy = CachedDesktopPolicy();
                return value with
                {
                    HygieneAlert = hygieneAlert,
                    OrphanCount = hygiene.OrphanCount,
                    IpStabilityAlert = ipStabilityAlert,
                    ChildLeakCount = childAlerts.Length,
                    HighRiskChildLeakCount = highRiskChildCount,
                    CoworkVmWarning = cowork.RiskWarning,
                    DesktopPolicyActive = value.DesktopPolicyActive || desktopPolicy.Active
                };
            }
            catch { return value; } // Storage failure must not interrupt the guard.
        }
    }

    public void ClearHistory()
    {
        lock (historySync)
        {
            store.Clear();
            prior = null;
            exits = new();
        }
        lock (auditCacheSync)
        {
            recentExitCountriesCache = [];
            recentExitIpsCache = [];
            exitHistoryExpires = 0;
        }
        lock (resultSync) { results.Clear(); generation++; }
    }

    private async Task<string> RunDiagnostics(string selector)
    {
        string[] ids = CheckCatalog.Select(selector);
        if (ids.Length == 0) throw new ArgumentException("未知的检查项目。");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(32));
        var ct = deadline.Token;
        await diagnosticGate.WaitAsync(ct);
        try
        {
            // Never keep the lease semaphore while running diagnostics. The captured
            // tunnel cancels its outstanding requests on revocation.
            Settings options;
            Dashboard state;
            ChannelView view;
            int version;
            await gate.WaitAsync(ct);
            try
            {
                options = Settings;
                state = Current;
                view = session.View();
                lock (resultSync) version = generation;
            }
            finally { gate.Release(); }
            EnvironmentStamp? compare = null;
            if (ids.Contains("11"))
            {
                try { lock (historySync) compare = state.State == GuardState.Protected ? prior : store.Recall(); }
                catch { }
            }
            var found = await LocalChecks.Inspect(ids,options,state,view,compare,ct);
            async Task<Finding> Online(string id)
            {
                var empty = CheckCatalog.Empty.Single(row => row.Id == id);
                if (view.Tunnel == null || !state.TunnelOk || !state.RulesOk || manual || version != Volatile.Read(ref generation))
                {
                    if (id == "18" && version == Volatile.Read(ref generation))
                    {
                        var localProxy = await TryClientProxyAsync(options, ct);
                        if (localProxy is { } proxy)
                        {
                            try { return (await RemoteChecks.RunStatusViaLocalProxy(proxy.Port, proxy.Owner, ct)).Stamp(); }
                            catch (Exception) when (!ct.IsCancellationRequested)
                            {
                                return (empty with { Level = "未知", Detail = "通道已关闭或检测未完成。" }).Stamp();
                            }
                        }
                        return (empty with { Level = "未知", Detail = "没有可用的专用通道或本机代理，已跳过联网请求。" }).Stamp();
                    }
                    return (empty with { Level = "未知", Detail = "没有可用的专用通道，已跳过联网请求。" }).Stamp();
                }
                if (id == "25")
                {
                    try
                    {
                        var exitIp = System.Net.IPAddress.TryParse(state.Ip, out var parsed) && GuardProtocol.PublicIp(parsed)
                            ? parsed : null;
                        var res = await StunProbe.ProbeAsync(exitIp, ct);
                        string level = !res.Ran ? "未知" : res.LeaksDirect ? (state.RulesOk ? "提醒" : "异常") : "通过";
                        return new Finding("25", level, res.Summary, "stun.miwifi.com、stun.chat.bilibili.com、stun.cloudflare.com、stun.l.google.com").Stamp();
                    }
                    catch (Exception) when (!ct.IsCancellationRequested)
                    {
                        return (empty with { Level = "未知", Detail = "UDP STUN 探测未完成。" }).Stamp();
                    }
                }
                if (id == "27")
                {
                    try { return (await RemoteChecks.RunIpv6DirectProbeAsync(ct)).Stamp(); }
                    catch (Exception) when (!ct.IsCancellationRequested)
                    {
                        return (empty with { Level = "未知", Detail = "公网 IPv6 直连探测未完成。" }).Stamp();
                    }
                }
                try { return (await RemoteChecks.Run(id,view.Tunnel,ct)).Stamp(); }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    return (empty with { Level = "未知", Detail = "通道已关闭或检测未完成。" }).Stamp();
                }
            }
            found.AddRange(await Task.WhenAll(ids.Where(CheckCatalog.Remote).Select(Online)));
            ct.ThrowIfCancellationRequested();
            lock (resultSync)
            {
                if (version != generation) return "环境发生变化，已丢弃本次结果，请重新检测。";
                foreach (var item in found) results[item.Id] = item;
            }
            int warnings = found.Count(row => row.Level is "提醒" or "异常");
            return $"已检查 {found.Count} 项，提醒或异常 {warnings} 项，未知 {found.Count(row => row.Level == "未知")} 项。";
        }
        finally { diagnosticGate.Release(); }
    }

    public Task<string> DiagnoseAsync(string selector) => Task.Run(async () =>
    {
        try { return await RunDiagnostics(selector); }
        catch (OperationCanceledException) { return "检测超时或已取消，请重新检测。"; }
        catch { return "检测未完成，请检查本机权限后重试。"; }
    });

    // Include only allowlisted fields. Never serialize Dashboard, Settings,
    // configuration, recorded free-form text or exception messages.
    private static readonly JsonSerializerOptions Format = new()
    {
        WriteIndented = true, Encoder = JavaScriptEncoder.Create(UnicodeRanges.BasicLatin, UnicodeRanges.CjkUnifiedIdeographs,
            UnicodeRanges.CjkSymbolsandPunctuation, UnicodeRanges.HalfwidthandFullwidthForms, UnicodeRanges.GeneralPunctuation)
    };
    public string Report() => Report(null, null);
    internal string Report(string? selector, string? summary)
    {
        var state = Current;
        var ids = selector == null ? null : CheckCatalog.Select(selector);
        var rows = Findings.Where(row => ids == null || ids.Contains(row.Id)).ToArray();
        LogEntry[] recent;
        try { recent = Logs.Where(x => x.Status is "已阻断" or "手动阻断" or "状态未知" or "环境变化" or "出口记录" or "出口变化").Take(12).ToArray(); }
        catch { recent = []; }
        return JsonSerializer.Serialize(new
        {
            Version = typeof(DesktopController).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0],
            GeneratedAt = DateTimeOffset.Now, Selector = selector ?? "snapshot", Summary = summary,
            Protection = new
            {
                State = state.State.ToString(), state.RulesOk, state.TunnelOk, Approved = state.ProcessOk, state.ClaudeRunning,
                ExitIp = Settings.QueryIp && state.RulesOk && state.TunnelOk &&
                    System.Net.IPAddress.TryParse(state.Ip, out var ip) && GuardProtocol.PublicIp(ip) ? ip.ToString() : null
            },
            Checks = rows.Select(row => new { row.Id, row.Name, row.Level, row.Detail, row.Source, row.CheckedAt, row.ExpiresAt, row.Stale }),
            Recent = recent.Select(item => new { item.Time, item.Status, ExitIp = ExitTracker.RecordedIp(item) })
        }, Format);
    }

    public void OpenRegions() => Process.Start(new ProcessStartInfo("https://www.anthropic.com/legal/supported-regions") { UseShellExecute = true });
    public void OpenBrowserTest()
    {
        string file = Path.Combine(AppContext.BaseDirectory,"BrowserCheck.html");
        if (!File.Exists(file)) throw new FileNotFoundException();
        Process.Start(new ProcessStartInfo(new Uri(file).AbsoluteUri) { UseShellExecute = true });
    }
}
