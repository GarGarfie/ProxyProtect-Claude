using System.Net;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class CoworkCases
{
    public static void Run()
    {
        static void Check(bool pass, string name)
        {
            if (!pass) throw new InvalidOperationException("Cowork: " + name);
        }

        var idle = new CoworkVmStatus(CoworkServiceState.Running, false, 21_000_000, 4L * 1024 * 1024 * 1024, false, 0, null, null);
        var cached = idle with { Service = CoworkServiceState.Missing, PublicTcp = null, ServiceMemory = null };
        Check(cached.State == CoworkState.Cached && !cached.RiskWarning, "images alone are not activity");
        Check((cached with { ImageBytes = 0 }).State == CoworkState.NotInstalled, "missing service");
        Check((cached with { ImageBytes = 0, Service = CoworkServiceState.Stopped }).State == CoworkState.Stopped, "stopped service");
        Check((cached with { DiskAttached = null, VmRunning = null }).State == CoworkState.Unknown, "unreadable disks");
        Check((idle with { PublicTcp = null }).State == CoworkState.Unknown, "incomplete TCP evidence");
        Check((idle with { VmRunning = null }).State == CoworkState.Unknown, "unconfirmed guest");
        Check(CoworkVmStatus.Unknown.State == CoworkState.Unknown && !CoworkVmStatus.Unknown.RiskWarning, "access denied");
        foreach (bool tun in new[] { false, true })
        {
            var standby = idle with { HostUsesTun = tun };
            Check(standby.State == CoworkState.Standby && !standby.RiskWarning, "service-only standby");
            var active = standby with { VmRunning = true, DiskAttached = true };
            Check(active.State == CoworkState.Active && active.RiskWarning, "active VM independent of TUN setting");
            var external = standby with { PublicTcp = 1 };
            Check(external.State == CoworkState.External && external.RiskWarning && external.VmRunning == false &&
                external.Summary.Contains("TUN") == tun, "service socket independent of guest");
        }

        ProcessHygiene.TcpEndpointRow Row(string addr, int state = 5, int pid = 3030) =>
            new(pid, state, IPAddress.Parse(addr), 443);
        ProcessHygiene.TcpEndpointRow[] ignored =
            [Row("127.0.0.1"), Row("::1"), Row("::ffff:10.0.0.1"), Row("192.168.0.1"), Row("198.18.0.1"),
             Row("1.1.1.1", state: 3), Row("1.1.1.1", pid: 4040)];
        Check(ProcessHygiene.CountCoworkConnections(3030, ignored, true) == 0, "ignore LAN, SYN, loopback, fake IP or another owner");
        Check(ProcessHygiene.CountCoworkConnections(3030, ignored, false) == null, "one TCP family unavailable");
        Check(ProcessHygiene.CountCoworkConnections(3030, [.. ignored, Row("1.1.1.1"), Row("2606:4700:4700::1111"),
              Row("::ffff:8.8.8.8")], true) == 3, "established IPv4, IPv6 and mapped IPv4");

        var missing = new CoworkService(CoworkServiceState.Missing);
        var stopped = new CoworkService(CoworkServiceState.Stopped);
        var direct = new CoworkService(CoworkServiceState.Running, 3030);
        var store = new CoworkService(CoworkServiceState.Running, 4040);
        var storeOnly = CoworkServices.Read(name => name switch
        {
            "CoworkVMService" => missing,
            "CoworkVMServiceStore" => store,
            _ => throw new InvalidOperationException(name)
        });
        var both = new CoworkServices(direct, store);
        var names = new Dictionary<int, string> { [3030] = "cowork-svc.exe", [4040] = "COWORK-SVC.EXE" };
        ProcessHygiene.TcpEndpointRow[] publicRows = [Row("1.1.1.1"), Row("8.8.8.8", pid: 4040), Row("8.8.4.4", pid: 1111)];
        Check(storeOnly.Direct == missing && storeOnly.State == CoworkServiceState.Running &&
            storeOnly.Measure(names, publicRows, true, _ => 12) == (12L, 1), "Store service detection and ownership");
        Check(new CoworkServices(stopped, store).State == CoworkServiceState.Running &&
            new CoworkServices(missing, stopped).State == CoworkServiceState.Stopped &&
            new CoworkServices(missing, missing).State == CoworkServiceState.Missing &&
            new CoworkServices(default, stopped).State == CoworkServiceState.Unknown, "channel precedence");
        Check(both.Measure(names, publicRows, true, _ => 12) == (24L, 2) &&
            new CoworkServices(store, store).Measure(names, publicRows, true, _ => 12) == (12L, 1),
            "deduplicate service processes");
        var changed = both.Recheck(new(direct with { Pid = 5050 }, store));
        Check(changed.Direct.State == CoworkServiceState.Unknown && changed.Store == store &&
            changed.Measure(names, publicRows, true, _ => 12) == ((long?)null, 1) &&
            changed.Measure(names, [], true, _ => 12).PublicTcp == null, "service restart preserves only known evidence");
        Check(storeOnly.Measure(names, [], true, _ => null).PublicTcp == 0 &&
            storeOnly.Measure(names, [], false, _ => 12).PublicTcp == null, "partial TCP tables");
        names[4040] = "unrelated.exe";
        Check(storeOnly.Measure(names, publicRows, true, _ => 12).PublicTcp == null, "stale Store PID");

        const string live = """[{"Id":"cowork-vm-1234abcd","SystemType":"VirtualMachine","State":"Running"}]""";
        Check(CoworkCompute.Parse(live) == true && CoworkCompute.Parse("[]") == false, "positive and empty HCS list");
        Check(CoworkCompute.Parse(live.Replace("cowork-vm-", "docker-")) == false &&
              CoworkCompute.Parse(live.Replace("VirtualMachine", "Container")) == false, "unrelated compute system");
        Check(CoworkCompute.Parse(live.Replace("Running", "Starting")) == null &&
              CoworkCompute.Parse("[{}]") == null && CoworkCompute.Parse("bad") == null, "invalid or transitioning HCS response");

        var start = new DateTime(2026, 8, 10, 9, 0, 0);
        var history = new CoworkHistory(start, start.AddHours(2), start.AddDays(5));
        Check(ProcessHygiene.InspectCoworkActivity(false, false, history, () => throw new Exception("idle HCS query")) == false,
            "standing by with no worker and detached disks");
        Check(ProcessHygiene.InspectCoworkActivity(true, false, history, () => false) == false, "WSL or Docker worker");
        Check(ProcessHygiene.InspectCoworkActivity(true, true, history, () => null) == null, "attachment alone cannot prove guest activity");
        Check(ProcessHygiene.InspectCoworkActivity(true, true, history, () => true) == true, "running identified guest");
        Check(ProcessHygiene.InspectCoworkActivity(false, false, new(start, null, null), () => null) == null,
            "missing stop is not positive evidence");

        var previous = L10n.Current;
        try
        {
            foreach (var (lang, label) in new[] { (AppLanguage.Zh, "服务待命"), (AppLanguage.En, "Standby"), (AppLanguage.Ru, "Ожидание") })
            {
                L10n.SetLanguage(lang);
                var storeStatus = idle with { Channels = (missing.State, store.State) };
                var dualStatus = idle with { Channels = (stopped.State, store.State) };
                Check(storeStatus.Details().Count() == 8 && dualStatus.Details().Count() == 9 &&
                    storeStatus.Summary == idle.Summary && dualStatus.Summary == idle.Summary &&
                    (idle with { Channels = (direct.State, missing.State) }).Summary == idle.Summary &&
                    storeStatus.Report.Contains(lang == AppLanguage.Zh ? "商店版服务" : "Microsoft Store") &&
                    dualStatus.Details().First().Value != dualStatus.Details().Skip(1).First().Value,
                    "localized Store and dual channel services");
                var storeActive = storeStatus with { VmRunning = true };
                Check(storeActive.RiskWarning && storeActive.Summary == (idle with { VmRunning = true }).Summary &&
                    storeActive.Summary != storeStatus.Summary, "Store VM risk is independent of Desktop protection");
                Check(idle.Label == label && idle.Details().Count() == 8 && idle.Report.Contains("GiB") &&
                    (idle with { LastStarted = start }).Report.Contains("2026-08-10 09:00:00"), "localized details");
            }
        }
        finally { L10n.SetLanguage(previous); }
    }
}
