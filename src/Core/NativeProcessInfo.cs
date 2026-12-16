using System.Runtime.InteropServices;

namespace RouteProtect.Core;

// Handleless process information: NtQuerySystemInformation never opens a process handle,
// so it cannot trip anti-cheat drivers that watch OpenProcess on protected game processes.
internal static class NativeProcessInfo
{
    internal const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    internal const int StatusInvalidCid = unchecked((int)0xC000000B);
    internal const int StatusInvalidParameter = unchecked((int)0xC000000D);
    internal const int StatusNotFound = unchecked((int)0xC0000225);
    // Synthetic status: the NT device path has no drive-letter mapping.
    internal const int StatusUnmappedDevice = unchecked((int)0xE0000001);

    private const int SystemProcessInformationClass = 5;
    private const int SystemProcessIdInformationClass = 88;
    private const int InitialImageBufferBytes = 2048;
    private const int MaxImageBufferBytes = 32768;
    private const int InitialTableBytes = 256 * 1024;
    private const int MaxTableBytes = 32 * 1024 * 1024;
    private const long DriveMapRefreshGapMs = 30_000;

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }

    // SYSTEM_PROCESS_ID_INFORMATION, x64 (24 bytes).
    [StructLayout(LayoutKind.Sequential)]
    private struct SystemProcessIdInformation
    {
        public nint ProcessId;
        public UnicodeString ImageName;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int informationClass, nint information, uint length, out uint returnLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string deviceName, [Out] char[] targetPath, int maxChars);

    private static readonly object DriveMapSync = new();
    private static (string Device, string Drive)[]? driveMap;
    private static long nextDriveMapRefresh;

    internal static bool IsProcessAbsentStatus(int status) =>
        status is StatusInvalidCid or StatusInvalidParameter or StatusNotFound;

    internal static bool TryGetImagePathHandleless(int pid, out string? dosPath) =>
        TryGetImagePathHandleless(pid, out dosPath, out _);

    // Zero OpenProcess. Works for protected (PPL) processes as well.
    internal static bool TryGetImagePathHandleless(int pid, out string? dosPath, out int ntStatus)
    {
        dosPath = null;
        ntStatus = 0;
        if (pid <= 4)
        {
            ntStatus = StatusInvalidParameter;
            return false;
        }
        try
        {
            int capacity = InitialImageBufferBytes;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                nint buffer = Marshal.AllocHGlobal(capacity);
                nint infoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<SystemProcessIdInformation>());
                try
                {
                    var info = new SystemProcessIdInformation
                    {
                        ProcessId = pid,
                        ImageName = new UnicodeString { Length = 0, MaximumLength = (ushort)capacity, Buffer = buffer }
                    };
                    Marshal.StructureToPtr(info, infoPtr, false);
                    ntStatus = NtQuerySystemInformation(SystemProcessIdInformationClass, infoPtr,
                        (uint)Marshal.SizeOf<SystemProcessIdInformation>(), out _);
                    info = Marshal.PtrToStructure<SystemProcessIdInformation>(infoPtr);
                    if (ntStatus == StatusInfoLengthMismatch)
                    {
                        int needed = info.ImageName.MaximumLength;
                        if (attempt == 0 && needed > capacity && needed <= MaxImageBufferBytes)
                        {
                            capacity = needed;
                            continue;
                        }
                        return false;
                    }
                    if (ntStatus != 0) return false;
                    int length = info.ImageName.Length;
                    if (length == 0 || (length & 1) != 0 || length > capacity)
                    {
                        ntStatus = StatusInvalidParameter;
                        return false;
                    }
                    string ntPath = Marshal.PtrToStringUni(buffer, length / 2);
                    string? converted = ConvertNtDevicePath(ntPath);
                    if (converted is null)
                    {
                        ntStatus = StatusUnmappedDevice;
                        return false;
                    }
                    dosPath = converted;
                    return true;
                }
                finally { Marshal.FreeHGlobal(infoPtr); Marshal.FreeHGlobal(buffer); }
            }
            return false;
        }
        catch
        {
            ntStatus = unchecked((int)0xC0000001); // STATUS_UNSUCCESSFUL: allows the guarded OpenProcess fallback
            return false;
        }
    }

    internal static string? ConvertNtDevicePath(string ntPath)
    {
        var map = CurrentDriveMap(forceRefresh: false);
        string? result = ConvertNtDevicePath(ntPath, map);
        if (result is not null) return result;
        if (!ntPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) return null;
        // Unknown device prefix: refresh the drive map at most once per 30 s.
        map = CurrentDriveMap(forceRefresh: true);
        return ConvertNtDevicePath(ntPath, map);
    }

    // The device prefix must end with a backslash so \Device\HarddiskVolume3\ never matches \Device\HarddiskVolume30\.
    internal static string? ConvertNtDevicePath(string ntPath, IReadOnlyList<(string Device, string Drive)> map)
    {
        if (string.IsNullOrEmpty(ntPath)) return null;
        if (ntPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            string rest = ntPath[4..];
            return rest.Length >= 3 && char.IsAsciiLetter(rest[0]) && rest[1] == ':' && rest[2] == '\\' ? rest : null;
        }
        foreach (var (device, drive) in map)
        {
            if (device.Length == 0) continue;
            string prefix = device.EndsWith('\\') ? device : device + "\\";
            if (ntPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return drive + @"\" + ntPath[prefix.Length..];
        }
        return null;
    }

    private static (string Device, string Drive)[] CurrentDriveMap(bool forceRefresh)
    {
        lock (DriveMapSync)
        {
            long now = Environment.TickCount64;
            if (driveMap is null || (forceRefresh && now >= nextDriveMapRefresh))
            {
                driveMap = BuildDriveMap();
                nextDriveMapRefresh = now + DriveMapRefreshGapMs;
            }
            return driveMap;
        }
    }

    private static (string Device, string Drive)[] BuildDriveMap()
    {
        var list = new List<(string Device, string Drive)>(26);
        var target = new char[1024];
        for (char letter = 'A'; letter <= 'Z'; letter++)
        {
            string drive = letter + ":";
            try
            {
                uint written = QueryDosDeviceW(drive, target, target.Length);
                if (written == 0) continue;
                int end = Array.IndexOf(target, '\0');
                if (end <= 0) continue;
                list.Add((new string(target, 0, end), drive));
            }
            catch { }
        }
        return [.. list];
    }

    // Walks SYSTEM_PROCESS_INFORMATION (x64) without any CreateToolhelp32Snapshot or process handle.
    internal static bool TryReadProcessTable(out List<(int Pid, int ParentPid, string ExeName)> rows)
    {
        rows = [];
        try
        {
            int size = InitialTableBytes;
            while (size <= MaxTableBytes)
            {
                nint buffer = Marshal.AllocHGlobal(size);
                try
                {
                    int status = NtQuerySystemInformation(SystemProcessInformationClass, buffer, (uint)size, out uint needed);
                    if (status == StatusInfoLengthMismatch)
                    {
                        long next = Math.Max((long)needed + 65536, (long)size * 2);
                        if (next > MaxTableBytes) next = MaxTableBytes;
                        if (next <= size) return false;
                        size = (int)next;
                        continue;
                    }
                    if (status != 0) return false;
                    return ParseProcessTable(buffer, size, out rows);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            return false;
        }
        catch
        {
            rows = [];
            return false;
        }
    }

    private static bool ParseProcessTable(nint start, int size, out List<(int Pid, int ParentPid, string ExeName)> rows)
    {
        rows = new List<(int, int, string)>(256);
        long begin = start;
        long end = begin + size;
        long entry = begin;
        while (true)
        {
            if (entry + 96 > end) return rows.Count > 0;
            uint nextOffset = unchecked((uint)Marshal.ReadInt32((nint)entry, 0));
            int nameLength = (ushort)Marshal.ReadInt16((nint)entry, 56);
            long namePtr = Marshal.ReadIntPtr((nint)entry, 64);
            long pid = Marshal.ReadIntPtr((nint)entry, 80);
            long ppid = Marshal.ReadIntPtr((nint)entry, 88);
            if (pid > 4 && pid <= int.MaxValue)
            {
                string name = "";
                if (nameLength > 0 && (nameLength & 1) == 0 && namePtr >= begin && namePtr + nameLength <= end)
                    name = Marshal.PtrToStringUni((nint)namePtr, nameLength / 2) ?? "";
                rows.Add(((int)pid, ppid is >= 0 and <= int.MaxValue ? (int)ppid : 0, name));
            }
            if (nextOffset == 0) break;
            if (nextOffset < 96 || nextOffset > end - entry) return rows.Count > 0;
            entry += nextOffset;
        }
        return rows.Count > 0;
    }
}