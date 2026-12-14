using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace RouteProtect.Core;

// The only handle stays with the controller. Kernel cleanup also applies on crash/forced exit.
internal static class WorkerJob
{
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct ExtendedLimits { [FieldOffset(16)] public uint LimitFlags; }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, IntPtr name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref ExtendedLimits value, int length);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);

    internal static SafeFileHandle Attach(Process process)
    {
        var handle = CreateJobObjectW(0, 0);
        var limits = new ExtendedLimits { LimitFlags = 0x2000 }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if (IntPtr.Size == 8 && !handle.IsInvalid &&
            SetInformationJobObject(handle, 9, ref limits, Marshal.SizeOf<ExtendedLimits>()) &&
            AssignProcessToJobObject(handle, process.SafeHandle)) return handle;
        handle.Dispose();
        throw new AdapterError("无法建立专用代理的进程退出保护。");
    }
}
