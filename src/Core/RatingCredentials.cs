using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RouteProtect.Core;

public sealed record RatingCredentials(
    [property: JsonIgnore] string ScamalyticsUser = "",
    [property: JsonIgnore] string ScamalyticsKey = "",
    [property: JsonIgnore] string AbuseIpDbKey = "")
{
    public bool HasScamalytics => !string.IsNullOrWhiteSpace(ScamalyticsUser) && !string.IsNullOrWhiteSpace(ScamalyticsKey);
    public bool HasAbuseIpDb => !string.IsNullOrWhiteSpace(AbuseIpDbKey);
    public override string ToString() => nameof(RatingCredentials);

    public RatingCredentials Edited(string user, string key, string abuseKey, bool clearScam, bool clearAbuse)
    {
        user = user.Trim();
        key = key.Trim();
        abuseKey = abuseKey.Trim();
        if (!clearScam && user.Length > 0 && user != ScamalyticsUser && key.Length == 0)
            throw new ArgumentException("A new username requires a matching key.");
        return new(clearScam ? "" : user.Length > 0 ? user : ScamalyticsUser,
            clearScam ? "" : key.Length > 0 ? key : ScamalyticsKey,
            clearAbuse ? "" : abuseKey.Length > 0 ? abuseKey : AbuseIpDbKey);
    }

    private static bool ValidKey(string key) => key is { Length: <= 512 } && key.All(c => c is >= '!' and <= '~');

    internal bool Valid => ScamalyticsUser is { Length: <= 128 } and not ("." or "..") &&
        ScamalyticsUser.All(c => char.IsAsciiLetterOrDigit(c) || "@._-+".Contains(c)) &&
        ValidKey(ScamalyticsKey) && ValidKey(AbuseIpDbKey) &&
        (ScamalyticsUser.Length == 0) == (ScamalyticsKey.Length == 0);
}

// A single generic credential gives both providers one atomic update. The target
// is local to this machine and the Windows user, independent of exported settings.
public static class RatingCredentialStore
{
    private const string Target = "ProxyProtect-Claude/NodeRatings/v1";
    private const uint Generic = 1, LocalMachine = 2;
    private const int NotFound = 1168, MaxBlob = 2560;
    private static readonly object Sync = new();
    private static RatingCredentials? cached;
    private static bool readFailed;

    public static bool ReadFailed { get { lock (Sync) return readFailed; } }

    public static RatingCredentials Current
    {
        get
        {
            lock (Sync)
            {
                if (cached is not null) return cached;
                try { return cached = Read(); }
                catch (Exception ex) when (ex is Win32Exception or JsonException or InvalidDataException)
                {
                    readFailed = true;
                    return cached = new();
                }
            }
        }
    }

    public static void Save(RatingCredentials value)
    {
        if (!value.Valid) throw new ArgumentException("Invalid rating credentials.");
        lock (Sync)
        {
            // Never replace an unreadable entry with an incomplete edit.
            if (readFailed) throw new InvalidOperationException("Credential store unavailable.");
            if (value.HasScamalytics || value.HasAbuseIpDb)
                Write(value);
            else if (!CredDeleteW(Target, Generic, 0) && Marshal.GetLastWin32Error() != NotFound)
                throw new Win32Exception();
            cached = value;
        }
    }

    private static RatingCredentials Read()
    {
        if (!CredReadW(Target, Generic, 0, out var ptr))
        {
            if (Marshal.GetLastWin32Error() == NotFound) return new();
            throw new Win32Exception();
        }
        try
        {
            var entry = Marshal.PtrToStructure<Credential>(ptr);
            if (entry.Size is 0 or > MaxBlob || entry.Blob == 0) throw new InvalidDataException();
            var bytes = new byte[entry.Size];
            try
            {
                Marshal.Copy(entry.Blob, bytes, 0, bytes.Length);
                if (JsonSerializer.Deserialize<string[]>(bytes) is not [var user, var scam, var abuse])
                    throw new InvalidDataException();
                var value = new RatingCredentials(user, scam, abuse);
                return value.Valid ? value : throw new InvalidDataException();
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        finally { CredFree(ptr); }
    }

    private static void Write(RatingCredentials value)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new[] { value.ScamalyticsUser, value.ScamalyticsKey, value.AbuseIpDbKey });
        var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            if (bytes.Length > MaxBlob) throw new ArgumentException("Credential data too long.");
            var entry = new Credential
            {
                Type = Generic, TargetName = Target, UserName = "ProxyProtect-Claude",
                Size = (uint)bytes.Length, Blob = pinned.AddrOfPinnedObject(), Persist = LocalMachine
            };
            if (!CredWriteW(ref entry, 0)) throw new Win32Exception();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            pinned.Free();
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public uint Flags, Type;
        public string TargetName;
        public nint Comment;
        public long LastWritten;
        public uint Size;
        public nint Blob;
        public uint Persist, AttributeCount;
        public nint Attributes, TargetAlias;
        public string UserName;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredReadW(string target, uint type, uint flags, out nint credential);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CredWriteW(ref Credential credential, uint flags);
    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDeleteW(string target, uint type, uint flags);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern void CredFree(nint credential);
}
