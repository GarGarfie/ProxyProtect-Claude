using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RouteProtect.Core;

// Attachment is evidence about these specific disks only. A mounted disk alone does not identify a running VM.
internal sealed record CoworkStorage(bool Inspected, long? ImageBytes, bool? DiskAttached)
{
    private static readonly CoworkStorage Unknown = new(false, null, null);

    internal static CoworkStorage Read()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return local.Length == 0 ? Unknown : ReadPackages(local, IsAttached);
    }

    internal static CoworkStorage ReadPackages(string local, Func<string, bool?> attachment)
    {
        // Check both package families even after uninstall. Never follow other Claude-Data subfolders.
        CoworkStorage ReadFamily(string family) =>
            ReadAt(Path.Combine(local, "Claude-Data", family, "vm_bundles"), attachment);
        var direct = ReadFamily(GuardProtocol.Family);
        var store = ReadFamily("AnthropicPBC.Claude_fnn82j28hfe8t");
        return new(direct.Inspected && store.Inspected, checked(direct.ImageBytes + store.ImageBytes),
            direct.DiskAttached | store.DiskAttached);
    }

    internal static CoworkStorage ReadAt(string bundlesPath, Func<string, bool?> attachment)
    {
        try
        {
            if (!Path.IsPathFullyQualified(bundlesPath)) return Unknown;
            string full = Path.GetFullPath(bundlesPath);
            if (full.Length < 4 || !char.IsAsciiLetter(full[0]) || full[1] != ':' ||
                new DriveInfo(full[..3]).DriveType != DriveType.Fixed) return Unknown;

            // Inspect from the drive root down so a junction cannot take us outside the local profile.
            var current = full[..3];
            foreach (var part in full[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                if (part[^1] is ' ' or '.' || part.Contains(':')) return Unknown;
                current = Path.Combine(current, part);
                FileAttributes attrs;
                try { attrs = File.GetAttributes(current); }
                catch (Exception e) when (e is DirectoryNotFoundException or FileNotFoundException)
                {
                    return new(true, 0, false);
                }
                if ((attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                    return Unknown;
            }

            int budget = 256, probes = 16;
            long bytes = 0;
            bool? attached = false;
            var pending = new Stack<(DirectoryInfo Folder, int Depth)>();
            pending.Push((new DirectoryInfo(full), 0));
            while (pending.TryPop(out var entry))
            {
                foreach (var item in entry.Folder.EnumerateFileSystemInfos())
                {
                    if (--budget < 0 || (item.Attributes & FileAttributes.ReparsePoint) != 0) return Unknown;
                    if (item is DirectoryInfo sub)
                    {
                        if (entry.Depth >= 4) return Unknown;
                        pending.Push((sub, entry.Depth + 1));
                        continue;
                    }
                    bool disk = item.Extension.Equals(".vhdx", StringComparison.OrdinalIgnoreCase);
                    if (!disk && !item.Extension.Equals(".zst", StringComparison.OrdinalIgnoreCase)) continue;
                    bytes = checked(bytes + ((FileInfo)item).Length);
                    if (!disk || attached == true) continue;

                    // An unavailable probe must not discard a valid image size or mask another positive result.
                    bool? loaded;
                    try { loaded = --probes >= 0 ? attachment(item.FullName) : null; }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or DllNotFoundException
                        or EntryPointNotFoundException or System.ComponentModel.Win32Exception) { loaded = null; }
                    attached |= loaded;
                }
            }
            return new(true, bytes, attached);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException or OverflowException or System.Security.SecurityException)
        {
            return Unknown;
        }
    }

    private static bool? IsAttached(string path)
    {
        // OPEN_VIRTUAL_DISK_VERSION_2 uses no access mask. Open for metadata only, never follow parents.
        const uint noParents = 1;
        var storage = new StorageType { DeviceId = 3, VendorId = new("EC984AEC-A0F9-47E9-901F-71415A66345B") };
        var options = new OpenOptions { Version = 2, GetInfoOnly = 1, ReadOnly = 1 };
        uint error = OpenVirtualDisk(ref storage, path, 0, noParents, ref options, out var handle);
        using (handle)
        {
            if (error != 0 || handle.IsInvalid) return null;
            var info = new DiskInfo { Version = 13 }; // GET_VIRTUAL_DISK_INFO_IS_LOADED
            uint size = (uint)Marshal.SizeOf<DiskInfo>();
            return GetVirtualDiskInformation(handle, ref size, ref info, IntPtr.Zero) == 0 ? info.IsLoaded != 0 : null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StorageType { public uint DeviceId; public Guid VendorId; }

    [StructLayout(LayoutKind.Sequential)]
    private struct OpenOptions { public uint Version, GetInfoOnly, ReadOnly; public Guid ResiliencyGuid; }

    [StructLayout(LayoutKind.Explicit, Size = 32)]
    private struct DiskInfo
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(8)] public int IsLoaded;
    }

    [DllImport("virtdisk.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint OpenVirtualDisk(ref StorageType storage, string path, uint access, uint flags,
        ref OpenOptions options, out SafeFileHandle handle);

    [DllImport("virtdisk.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetVirtualDiskInformation(SafeFileHandle handle, ref uint size, ref DiskInfo info,
        IntPtr sizeUsed);
}
