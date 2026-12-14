using System.Diagnostics;
using System.Net.NetworkInformation;
using Microsoft.Win32;

namespace RouteProtect.Core;

public sealed partial class DesktopController : IDisposable
{
    private readonly Storage store;
    private readonly Session session = new();
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly SemaphoreSlim wake = new(0, 1);
    private readonly CancellationTokenSource stop = new();
    private readonly object sync = new();
    private CancellationTokenSource? checking;
    private Task? loop;
    private volatile bool manual;
    private bool configured;
    private int reset;

    public Settings Settings { get; private set; }
    public Dashboard Current { get; private set; } = Session.Unknown("等待检查保护服务。");
    public IReadOnlyList<LogEntry> Logs => store.Read();
    public event Action<Dashboard>? Changed;
    public DesktopController() : this(new Storage()) { }
    internal DesktopController(Storage storage)
    {
        store = storage;
        var saved = store.Load();
        Settings = saved.Settings;
        manual = saved.Manual;
        configured = store.Configured;
    }

    public void Start()
    {
        if (loop != null) return;
        NetworkChange.NetworkAddressChanged += Invalidate;
        SystemEvents.PowerModeChanged += PowerChanged;
        loop = Task.Run(Watch);
        _ = Task.Run(() => DiagnosticPipe.Serve(this, stop.Token));
    }

    private void PowerChanged(object sender, PowerModeChangedEventArgs e) => Invalidate(sender, e);
    private void Invalidate(object? sender, EventArgs args)
    {
        InvalidateResults();
        Interlocked.Exchange(ref reset, 1);
        Interrupt();
        try { wake.Release(); } catch (SemaphoreFullException) { }
    }

    private void Interrupt()
    {
        lock (sync) checking?.Cancel();
    }

    private void Publish(Dashboard value)
    {
        bool log = Current.State != value.State || Current.Reason != value.Reason;
        if (Current.State != value.State || Current.RouteKey != value.RouteKey)
            InvalidateResults();
        value = Track(value);
        Current = value;
        if (log)
        {
            try { store.Append(value.State, value.Reason); }
            catch { /* Local logging must not prevent revocation or renewal. */ }
        }
        Changed?.Invoke(value);
    }

    private async Task Watch()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                long start = Environment.TickCount64;
                await gate.WaitAsync(stop.Token);
                try { await Check(false); }
                finally { gate.Release(); }
                int interval = session.Live || configured || Current.RulesOk ? 500 : 3000;
                await wake.WaitAsync((int)Math.Clamp(start + interval - Environment.TickCount64, 40, interval), stop.Token);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch
        {
            session.Dispose();
            Publish(Session.Unknown("后台检查已停止。请退出并重新启动保护工具。"));
        }
    }

    private async Task<string> Check(bool explicitCheck)
    {
        using var active = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        lock (sync) checking = active;
        try
        {
            if (Interlocked.Exchange(ref reset, 0) == 1)
                Publish(await session.Halt("网络或电源状态变化，正在重新验证。", manual));
            var state = await session.Step(Settings, manual, configured, explicitCheck, Publish, active.Token);
            active.Token.ThrowIfCancellationRequested();
            Publish(state);
            return state.Reason;
        }
        catch (OperationCanceledException) { return "检测已中止。"; }
        catch
        {
            session.Dispose();
            Publish(Session.Unknown("无法确认保护状态，请检查本机服务。"));
            return Current.Reason;
        }
        finally { lock (sync) checking = null; }
    }

    private Task<string> Serialized(Func<Task<string>> operation) => Task.Run(async () =>
    {
        await gate.WaitAsync(stop.Token);
        try { return await operation(); }
        finally { gate.Release(); }
    });

    public Task<string> CheckAsync() => Serialized(() => Check(true));
    public Task<string> BlockAsync()
    {
        manual = true;
        Interrupt();
        return Serialized(async () =>
        {
            manual = true;
            var state = await session.Halt("已手动阻断 Claude 联网。点击「恢复联网」后重新检测。", true);
            Publish(state);
            try { store.Save(Settings, true); }
            catch { return "无法保存手动阻断偏好，请保持保护工具运行。"; }
            return state.Reason;
        });
    }

    public Task<string> ResumeAsync() => Serialized(async () =>
    {
        store.Save(Settings, false);
        manual = false;
        configured = true;
        return await Check(true);
    });

    public Task<string> SaveAsync(Settings options)
    {
        if (options.RetentionDays is not (1 or 7 or 30) || options.Client is not ("v2rayN" or "Mihomo") || options.Controller.Length > 80 ||
            options.Group.Length > 256 || (options.Controller.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(
                options.Controller, @"\A(?:http://)?(?:127\.0\.0\.1|localhost):[0-9]{1,5}\z", System.Text.RegularExpressions.RegexOptions.IgnoreCase)) ||
            (options.ConfigPath.Length != 0 && (!Path.IsPathFullyQualified(options.ConfigPath) ||
                !char.IsAsciiLetter(options.ConfigPath[0]) || options.ConfigPath[1] != ':' || options.ConfigPath[2..].Contains(':') ||
                Path.GetExtension(options.ConfigPath).ToLowerInvariant() is not (".json" or ".yaml" or ".yml"))))
            return Task.FromResult("请检查代理类型、控制接口和策略组。不要输入凭据。");
        Interrupt();
        return Serialized(async () =>
        {
            if (options != Settings)
            {
                InvalidateResults();
                Publish(await session.Halt("正在应用设置。", manual));
                if (options.AutoStart != Settings.AutoStart) Storage.SetAutoStart(options.AutoStart);
            }
            store.Save(options, manual);
            Settings = options;
            if (!options.QueryIp) lock (historySync) exits = new ExitTracker();
            configured = true;
            await Check(true);
            return "设置已保存。" + Current.Reason;
        });
    }

    public async Task<string> LaunchAsync()
    {
        var expected = Current.State;
        if (expected is not (GuardState.Protected or GuardState.Audit)) return "网络保护尚未就绪。";
        await CheckAsync();
        if (Current.State != expected || manual || !session.Live) return "状态已变化，请重新检查。";
        try { return await Task.Run(session.Launch); }
        catch { return "Windows 无法启动 Claude，请检查应用安装和版本。"; }
    }

    public async Task<string> InstallAsync()
    {
        if (ClaudePackage.Running()) return "请先完全退出 Claude，再安装保护服务。";
        var file = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Install.ps1"));
        if (!File.Exists(file)) return "请从完整安装包运行安装程序。已安装的服务可在 Windows 服务中检查。";
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(file)!
        };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-File", file }) info.ArgumentList.Add(arg);
        try
        {
            using var task = Process.Start(info)!;
            await task.WaitForExitAsync();
            return task.ExitCode == 0
                ? "已安装。请从托盘退出本窗口，再从开始菜单启动已安装版本。"
                : "安装未完成，请查看安装说明并检查服务状态。";
        }
        catch { return "安装未执行或已取消。"; }
    }

    public string DetectConfig(string client) => ProxyAdapter.FindConfig(client);
    public void Export(string path) => store.Export(path);

    public void Dispose()
    {
        if (stop.IsCancellationRequested) return;
        if (loop != null)
        {
            NetworkChange.NetworkAddressChanged -= Invalidate;
            SystemEvents.PowerModeChanged -= PowerChanged;
        }
        stop.Cancel();
        Interrupt();
        if (gate.Wait(TimeSpan.FromSeconds(2)))
        {
            try { session.Dispose(); }
            finally { gate.Release(); }
        }
        else session.Dispose();
    }
}
