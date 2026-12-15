using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace RouteProtect.Core;

internal sealed class NetworkEvents : IDisposable
{
    private const uint WlanClientVersion2 = 2;
    private const uint WlanNotificationSourceNone = 0;
    private const uint WlanNotificationSourceAcm = 8;

    private readonly object sync = new();
    private readonly int debounceMs;
    private readonly Timer debounceTimer;
    private readonly WlanNotificationCallback? wlanCallback;
    private IntPtr wlanHandle;
    private string? pendingReason;
    private bool disposed;

    public event Action<string>? Changed;

    internal bool IsWlanSubscribed { get; }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void WlanNotificationCallback(IntPtr pData, IntPtr pContext);

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved,
        out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanRegisterNotification(IntPtr hClientHandle, uint dwNotifSource,
        [MarshalAs(UnmanagedType.Bool)] bool bIgnoreDuplicate, WlanNotificationCallback? funcCallback,
        IntPtr pCallbackContext, IntPtr pReserved, out uint pdwPrevNotifSource);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool QueryUnbiasedInterruptTime(out ulong unbiasedTime);

    internal NetworkEvents(int debounceMs = 800)
    {
        this.debounceMs = Math.Clamp(debounceMs, 50, 10000);
        debounceTimer = new Timer(OnDebounceElapsed, null, Timeout.Infinite, Timeout.Infinite);

        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        try { SystemEvents.PowerModeChanged += OnPowerModeChanged; }
        catch { }

        wlanCallback = OnWlanNotification;
        IsWlanSubscribed = TrySubscribeWlan();
    }

    internal static long UnbiasedTimestampMs()
    {
        try
        {
            if (QueryUnbiasedInterruptTime(out ulong ticks100ns))
                return (long)(ticks100ns / 10_000UL);
        }
        catch { }
        return Environment.TickCount64;
    }

    internal static bool DetectWallClockJump(DateTimeOffset prevUtc, DateTimeOffset nowUtc,
        long prevTickMs, long nowTickMs, int thresholdMs = 20000)
    {
        if (thresholdMs <= 0) return false;
        double wallDeltaMs = (nowUtc - prevUtc).TotalMilliseconds;
        double tickDeltaMs = Math.Max(0L, nowTickMs - prevTickMs);
        return Math.Abs(wallDeltaMs - tickDeltaMs) >= thresholdMs;
    }

    internal static bool ShouldEmitWlanCode(uint source, uint code) =>
        source == WlanNotificationSourceAcm &&
        code is 9 or 10 or 11 or 13 or 14 or 15 or 16 or 18 or 20 or 21 or 27;

    internal void NotifyForTest(string reason) => Trigger(reason);

    private bool TrySubscribeWlan()
    {
        try
        {
            uint openErr = WlanOpenHandle(WlanClientVersion2, IntPtr.Zero, out _, out IntPtr handle);
            if (openErr != 0 || handle == IntPtr.Zero) return false;

            uint regErr = WlanRegisterNotification(handle, WlanNotificationSourceAcm, true,
                wlanCallback, IntPtr.Zero, IntPtr.Zero, out _);
            if (regErr != 0)
            {
                WlanCloseHandle(handle, IntPtr.Zero);
                return false;
            }
            wlanHandle = handle;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e) =>
        Trigger(L10n.T("网络地址变化", "Network address changed", "Изменился сетевой адрес"));

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) =>
        Trigger(e.IsAvailable
            ? L10n.T("网络已恢复可用", "Network connection restored", "Сетевое подключение восстановлено")
            : L10n.T("网络已断开", "Network disconnected", "Сеть отключена"));

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Resume)
            Trigger(L10n.T("系统从睡眠恢复", "System resumed from sleep", "Система вышла из сна"));
        else if (e.Mode == PowerModes.Suspend)
            Trigger(L10n.T("系统进入挂起状态", "System entering sleep", "Система переходит в сон"));
    }

    private void OnWlanNotification(IntPtr pData, IntPtr pContext)
    {
        if (pData == IntPtr.Zero || Volatile.Read(ref disposed)) return;
        try
        {
            // WLAN_NOTIFICATION_DATA: DWORD NotificationSource @ 0, DWORD NotificationCode @ 4
            uint source = unchecked((uint)Marshal.ReadInt32(pData, 0));
            uint code = unchecked((uint)Marshal.ReadInt32(pData, 4));
            if (ShouldEmitWlanCode(source, code))
                Trigger(L10n.T("无线网络状态变化", "Wi-Fi state changed", "Изменилось состояние Wi-Fi"));
        }
        catch { }
    }

    private void Trigger(string reason)
    {
        lock (sync)
        {
            if (disposed) return;
            bool wasIdle = pendingReason is null;
            if (wasIdle || IsHigherPriority(reason, pendingReason!))
                pendingReason = reason;
            if (wasIdle)
                debounceTimer.Change(debounceMs, Timeout.Infinite);
        }
    }

    private static bool IsHigherPriority(string candidate, string existing)
    {
        static int Rank(string r) => r switch
        {
            "系统从睡眠恢复" or "System resumed from sleep" or "Система вышла из сна" => 3,
            "系统进入挂起状态" or "System entering sleep" or "Система переходит в сон" => 3,
            "网络已断开" or "Network disconnected" or "Сеть отключена" => 2,
            "无线网络状态变化" or "Wi-Fi state changed" or "Изменилось состояние Wi-Fi" => 1,
            _ => 0
        };
        return Rank(candidate) > Rank(existing);
    }

    private void OnDebounceElapsed(object? state)
    {
        string? reason;
        lock (sync)
        {
            if (disposed) return;
            reason = pendingReason;
            pendingReason = null;
        }
        if (reason is null) return;
        try { Changed?.Invoke(reason); }
        catch { }
    }

    public void Dispose()
    {
        IntPtr handleToClose;
        lock (sync)
        {
            if (disposed) return;
            disposed = true;
            pendingReason = null;
            handleToClose = wlanHandle;
            wlanHandle = IntPtr.Zero;
        }

        try { debounceTimer.Dispose(); } catch { }
        try { NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged; } catch { }
        try { NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged; } catch { }
        try { SystemEvents.PowerModeChanged -= OnPowerModeChanged; } catch { }

        if (handleToClose != IntPtr.Zero)
        {
            try { WlanRegisterNotification(handleToClose, WlanNotificationSourceNone, true, null, IntPtr.Zero, IntPtr.Zero, out _); }
            catch { }
            try { WlanCloseHandle(handleToClose, IntPtr.Zero); }
            catch { }
        }

        GC.KeepAlive(wlanCallback);
    }
}
