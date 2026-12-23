using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class CoworkStorageCases
{
    public static void Run()
    {
        static void Check(bool ok, string message)
        {
            if (!ok) throw new InvalidOperationException(message);
        }

        var root = Directory.CreateTempSubdirectory("cowork-storage-");
        try
        {
            string bundles = Path.Combine(root.FullName, "vm_bundles");
            string StoreOrDirect(string family) => Directory.CreateDirectory(
                Path.Combine(root.FullName, "Claude-Data", family, "vm_bundles")).FullName;
            string store = StoreOrDirect("AnthropicPBC.Claude_fnn82j28hfe8t");
            File.WriteAllBytes(Path.Combine(store, "vm.vhdx"), new byte[39]);
            File.WriteAllBytes(Path.Combine(StoreOrDirect("unrelated"), "vm.vhdx"), new byte[123]);
            File.WriteAllBytes(Path.Combine(StoreOrDirect("Claude_fnn82j28hfe8t"), "vm.vhdx"), new byte[47]);
            Check(CoworkStorage.ReadPackages(root.FullName, _ => false) == new CoworkStorage(true, 39, false),
                "Store-only cache ignores unrelated directories");
            File.WriteAllBytes(Path.Combine(StoreOrDirect("Claude_pzs8sxrjxfjjc"), "vm.vhdx"), new byte[21]);
            Check(CoworkStorage.ReadPackages(root.FullName, path => path.StartsWith(store) ? true : null) ==
                new CoworkStorage(true, 60, true), "distinct package caches and positive Store disk evidence");
            CoworkStorage Inspect(Func<string, bool?> probe) => CoworkStorage.ReadAt(bundles, probe);
            Directory.CreateDirectory(Path.Combine(root.FullName, "claude-code-vm"));
            Check(Inspect(_ => true) == new CoworkStorage(true, 0, false), "CLI folder is not a VM image");

            var bundle = Directory.CreateDirectory(Path.Combine(bundles, "claudevm.bundle")).FullName;
            var warm = Directory.CreateDirectory(Path.Combine(bundles, "warm", "预加载")).FullName;
            File.WriteAllBytes(Path.Combine(warm, "rootfs.vhdx.zst"), new byte[15]);
            File.WriteAllBytes(Path.Combine(bundle, "initrd.ZST"), new byte[5]);
            File.WriteAllBytes(Path.Combine(bundle, ".rootfs.vhdx.zst.origin"), new byte[8]);
            Check(Inspect(_ => throw new InvalidOperationException("compressed image probed as disk")) ==
                new CoworkStorage(true, 20, false), "compressed images and warm cache");

            File.WriteAllBytes(Path.Combine(bundle, "sessiondata.vhdx"), new byte[67]);
            File.WriteAllBytes(Path.Combine(bundle, "smol-bin.VHDX"), new byte[23]);
            Check(Inspect(_ => false) == new CoworkStorage(true, 110, false), "unmounted Cowork images");
            Check(Inspect(_ => throw new UnauthorizedAccessException()) == new CoworkStorage(true, 110, null),
                "disk permissions must not imply unmounted");
            Check(Inspect(path => Path.GetFileName(path) == "sessiondata.vhdx" ? true : null) ==
                new CoworkStorage(true, 110, true), "positive evidence must survive unavailable probes");
            Check(CoworkStorage.ReadAt(Path.Combine(bundle, "sessiondata.vhdx"), _ => true) ==
                new CoworkStorage(false, null, null), "invalid directory cannot be treated as absent");

            Directory.CreateDirectory(Path.Combine(warm, "a", "b", "c"));
            Check(Inspect(_ => false) == new CoworkStorage(false, null, null), "depth-limited scans must not report partial totals");
        }
        finally { root.Delete(recursive: true); }
    }
}
