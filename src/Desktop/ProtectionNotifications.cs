using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Runtime.InteropServices;
using RouteProtect.Core;
using Forms = System.Windows.Forms;

namespace RouteProtect.Desktop;

internal enum ProtectionIcon { Blocked, Review, Protected }

internal sealed class ProtectionNotifications : IDisposable
{
    private const uint NimModify = 1, NimDelete = 2, NifInfo = 0x10, NiifUser = 4, NiifLargeIcon = 0x20;
    private const int TitleCapacity = 64, BodyCapacity = 256;
    private readonly Dictionary<(ProtectionIcon, Size), Icon> _icons = new();

    // WinForms exposes only stock balloon icons. Reuse its shell identity so clicks
    // still reach BalloonTipClicked. Fall back if a future WinForms version changes it.
    private const BindingFlags PrivateInstance = BindingFlags.Instance | BindingFlags.NonPublic;
    private static readonly FieldInfo? WindowField = typeof(Forms.NotifyIcon).GetField("_window", PrivateInstance);
    private static readonly FieldInfo? IdField = typeof(Forms.NotifyIcon).GetField("_id", PrivateInstance);

    internal static ProtectionIcon ForState(GuardState state) => state switch
    {
        GuardState.Protected => ProtectionIcon.Protected,
        GuardState.Blocked or GuardState.Manual => ProtectionIcon.Blocked,
        _ => ProtectionIcon.Review
    };

    public void Show(Forms.NotifyIcon tray, int timeout, string title, string body, ProtectionIcon artwork)
    {
        if (!tray.Visible) return;
        try
        {
            if (TryShow(tray, timeout, title, body, artwork)) return;
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Custom notification icon unavailable: {ex.Message}");
        }

        tray.ShowBalloonTip(timeout, title, body,
            artwork == ProtectionIcon.Protected ? Forms.ToolTipIcon.Info : Forms.ToolTipIcon.Warning);
    }

    private static bool TryIdentity(Forms.NotifyIcon tray, out NotifyIconData data)
    {
        data = default;
        if (WindowField?.GetValue(tray) is not Forms.NativeWindow window || window.Handle == 0 ||
            IdField?.GetValue(tray) is not uint id) return false;
        data.Size = (uint)Marshal.SizeOf<NotifyIconData>();
        data.Window = window.Handle;
        data.Id = id;
        return true;
    }

    internal static void HideTray(Forms.NotifyIcon tray)
    {
        tray.Visible = false;
        // WinForms can clear its "added" flag even if Explorer missed the delete.
        // Retry only for this instance while its native window is still alive.
        try
        {
            if (TryIdentity(tray, out var data))
                _ = Shell_NotifyIconW(NimDelete, ref data);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Tray removal fallback unavailable: {ex.Message}");
        }
    }

    private bool TryShow(Forms.NotifyIcon tray, int timeout, string title, string body, ProtectionIcon artwork)
    {
        if (!TryIdentity(tray, out var data)) return false;

        var size = Forms.SystemInformation.IconSize;
        if (!_icons.TryGetValue((artwork, size), out var icon))
        {
            using var stream = typeof(ProtectionNotifications).Assembly.GetManifestResourceStream($"Notifications.{artwork}.ico");
            if (stream is null) return false;
            icon = new Icon(stream, size);
            _icons.Add((artwork, size), icon);
        }

        // NIF_INFO alone updates the balloon, leaving the tray icon and callback intact.
        data.Flags = NifInfo;
        data.Info = Limit(body, BodyCapacity);
        data.Timeout = (uint)timeout;
        data.Title = Limit(title, TitleCapacity);
        data.InfoFlags = NiifUser | NiifLargeIcon;
        data.BalloonIcon = icon.Handle;
        return Shell_NotifyIconW(NimModify, ref data);
    }

    private static string Limit(string text, int capacity)
    {
        if (string.IsNullOrEmpty(text)) return "";
        if (text.Length < capacity) return text;
        int end = capacity - 1; // Leave space for the terminating NUL.
        if (char.IsHighSurrogate(text[end - 1])) end--;
        return text[..end];
    }

    public void Dispose()
    {
        foreach (var icon in _icons.Values) icon.Dispose();
        _icons.Clear();
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint Size;
        public nint Window;
        public uint Id, Flags, CallbackMessage;
        public nint Icon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string? Tip;
        public uint State, StateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = BodyCapacity)] public string? Info;
        public uint Timeout;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = TitleCapacity)] public string? Title;
        public uint InfoFlags;
        public Guid GuidItem;
        public nint BalloonIcon;
    }

    [DllImport("shell32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint message, [In] ref NotifyIconData data);
}
