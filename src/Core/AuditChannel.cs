using System.Runtime.InteropServices;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Core;

internal enum AuditRead { Unavailable, Complete, Disabled, Denied, Missing, Partial, Timeout }

internal static class AuditChannel
{
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct Variant
    {
        [FieldOffset(0)] internal int Boolean;
        [FieldOffset(12)] internal uint Type;
    }

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern nint EvtOpenChannelConfig(nint session, string path, uint flags);

    [DllImport("wevtapi.dll", SetLastError = true)]
    private static extern bool EvtGetChannelConfigProperty(nint channel, uint property, uint flags,
        uint size, out Variant value, out uint used);

    [DllImport("wevtapi.dll")]
    private static extern bool EvtClose(nint handle);

    // Query metadata only. A disabled channel can still have old records.
    internal static bool? Enabled(string log)
    {
        nint handle = EvtOpenChannelConfig(0, log, 0);
        if (handle == 0) return null;
        try
        {
            const uint enabledProperty = 0, booleanType = 13;
            if (EvtGetChannelConfigProperty(handle, enabledProperty, 0, 16, out var value, out _) &&
                value.Type == booleanType) return value.Boolean != 0;
            return null;
        }
        finally { EvtClose(handle); }
    }

    internal static AuditRead Failure(int error) => error switch
    {
        5 => AuditRead.Denied,
        2 or 15007 => AuditRead.Missing,
        1460 => AuditRead.Timeout,
        _ => AuditRead.Unavailable
    };

    internal static string Label(AuditRead status) => status switch
    {
        AuditRead.Complete => T("可读取", "Readable", "Доступен"),
        AuditRead.Disabled => T("日志未启用", "Log disabled", "Журнал отключён"),
        AuditRead.Denied => T("读取权限不足", "Access denied", "Нет прав на чтение"),
        AuditRead.Missing => T("日志不存在", "Log not found", "Журнал не найден"),
        AuditRead.Timeout => T("读取超时", "Read timed out", "Время чтения истекло"),
        AuditRead.Partial => T("仅读取部分记录", "Partial results", "Часть записей"),
        _ => T("不可用", "Unavailable", "Недоступен")
    };
}
