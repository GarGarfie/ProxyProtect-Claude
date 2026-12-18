namespace RouteProtect.Core;

// Keep the package name and publisher ID paired. Path recognition does not replace signature validation.
public static class ClaudeMsix
{
    public static string WindowsApps { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");

    public static string? FamilyOfFolder(string? folder, out Version version)
    {
        version = new Version(0, 0);
        if (folder?.Split('_') is not [var name, var number, var arch, "", var publisher] ||
            !arch.Equals("x64", StringComparison.OrdinalIgnoreCase) ||
            number.Split('.') is not { Length: 4 } parts ||
            parts.Any(s => s.Length is 0 or > 5 || !s.All(char.IsAsciiDigit) || !ushort.TryParse(s, out _)) ||
            !Version.TryParse(number, out var parsed)) return null;
        version = parsed;
        string family = name + "_" + publisher;
        if (family.Equals(GuardProtocol.Family, StringComparison.OrdinalIgnoreCase)) return GuardProtocol.Family;
        if (family.Equals(GuardProtocol.StoreFamily, StringComparison.OrdinalIgnoreCase)) return GuardProtocol.StoreFamily;
        return null;
    }

    public static string? FamilyOfImage(string path, bool mainOnly = false)
    {
        if (!Path.IsPathFullyQualified(path) ||
            !path.StartsWith(WindowsApps + @"\", StringComparison.OrdinalIgnoreCase) ||
            !path.Equals(Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase)) return null;
        int start = WindowsApps.Length + 1;
        int end = path.IndexOf('\\', start);
        if (end <= start || (mainOnly && !path[end..].Equals(@"\app\Claude.exe", StringComparison.OrdinalIgnoreCase)))
            return null;
        return FamilyOfFolder(path[start..end], out _);
    }

    public static bool IsPackageImage(string path, string? prefix = null)
    {
        const string marker = @"\WindowsApps\";
        int pos = path.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        int start = prefix != null && path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? prefix.Length : pos >= 0 ? pos + marker.Length : -1;
        if (start < 0) return false;
        int end = path.IndexOf('\\', start);
        return end > start && FamilyOfFolder(path[start..end], out _) != null;
    }
}
