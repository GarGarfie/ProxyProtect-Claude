using System.Runtime.InteropServices;
using System.Text.Json;

namespace RouteProtect.Core;

// Only enumerate; never open, start, stop or attach a VM. HCS can deny access to non-admin users.
internal static class CoworkCompute
{
    [DllImport("computecore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr HcsCreateOperation(IntPtr context, IntPtr callback);
    [DllImport("computecore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int HcsEnumerateComputeSystems(IntPtr query, IntPtr operation);
    [DllImport("computecore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int HcsWaitForOperationResult(IntPtr operation, uint timeoutMs, out IntPtr result);
    [DllImport("computecore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void HcsCloseOperation(IntPtr operation);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    internal static bool? Read()
    {
        try
        {
            var op = HcsCreateOperation(IntPtr.Zero, IntPtr.Zero);
            if (op == IntPtr.Zero) return null;
            IntPtr result = IntPtr.Zero;
            try
            {
                if (HcsEnumerateComputeSystems(IntPtr.Zero, op) != 0 ||
                    HcsWaitForOperationResult(op, 750, out result) != 0 || result == IntPtr.Zero) return null;
                return Parse(Marshal.PtrToStringUni(result) ?? "");
            }
            finally
            {
                if (result != IntPtr.Zero) LocalFree(result);
                HcsCloseOperation(op);
            }
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return null;
        }
    }

    internal static bool? Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return null;
            bool? running = false;
            foreach (var system in doc.RootElement.EnumerateArray())
            {
                if (system.ValueKind != JsonValueKind.Object || !system.TryGetProperty("Id", out var id) ||
                    id.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(id.GetString()))
                {
                    running = null;
                    continue;
                }
                if (!id.GetString()!.StartsWith("cowork-vm-", StringComparison.OrdinalIgnoreCase)) continue;
                if (!system.TryGetProperty("SystemType", out var type) || type.ValueKind != JsonValueKind.String ||
                    !system.TryGetProperty("State", out var state) || state.ValueKind != JsonValueKind.String)
                {
                    running = null;
                    continue;
                }
                if (string.Equals(type.GetString(), "Container", StringComparison.OrdinalIgnoreCase)) continue;
                if (!string.Equals(type.GetString(), "VirtualMachine", StringComparison.OrdinalIgnoreCase))
                {
                    running = null;
                    continue;
                }
                if (string.Equals(state.GetString(), "Running", StringComparison.OrdinalIgnoreCase)) return true;
                if (!string.Equals(state.GetString(), "Stopped", StringComparison.OrdinalIgnoreCase)) running = null;
            }
            return running;
        }
        catch (JsonException) { return null; }
    }
}
