using System.Buffers;
using System.Globalization;
using System.Text;

namespace RouteProtect.Core;

// Past events only. Neither an open RPC session nor a missing stop record proves a live VM.
internal sealed record CoworkHistory(DateTime? LastStarted, DateTime? LastStopped, DateTime? LastServiceStart)
{
    private const int MaxBytes = 1024 * 1024;
    private static readonly CoworkHistory Unknown = new(null, null, null);

    internal static CoworkHistory Read()
    {
        try
        {
            var root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrEmpty(root)) return Unknown;
            var path = Path.Combine(root, "Claude", "Logs", "cowork-service.log");
            if (!ClaudeCode.IsSafeLocalFile(path)) return Unknown;
            using var input = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return ReadTail(input);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return Unknown;
        }
    }

    internal static CoworkHistory ReadTail(Stream input)
    {
        long length = input.Length;
        int count = (int)Math.Min(length, MaxBytes);
        if (count == 0) return Unknown;
        byte[] bytes = ArrayPool<byte>.Shared.Rent(count);
        try
        {
            // Freeze the upper bound even if the service appends while we're reading.
            input.Position = length - count;
            input.ReadExactly(bytes.AsSpan(0, count));
            return Parse(bytes.AsSpan(0, count), skipFirst: length > count);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(bytes, clearArray: true);
        }
    }

    private static CoworkHistory Parse(ReadOnlySpan<byte> tail, bool skipFirst)
    {
        DateTime? started = null, stopped = null, service = null;
        // Only complete, exact lines. Skip a partial first line and an in-flight final write.
        while (true)
        {
            int end = tail.IndexOf((byte)'\n');
            if (end < 0) break;
            var line = tail[..end];
            tail = tail[(end + 1)..];
            if (skipFirst) { skipFirst = false; continue; }
            if (line.Length <= 27 || line[26] != ' ') continue;
            var message = line[27..];
            if (message[^1] == '\r') message = message[..^1];
            bool vmStart = message.SequenceEqual("[VM] VM started successfully"u8);
            bool vmStop = message.SequenceEqual("[VM] VM stopped"u8);
            if (!vmStart && !vmStop && !message.SequenceEqual("Starting CoworkVMService as Windows service"u8) &&
                !message.SequenceEqual("Starting CoworkVMServiceStore as Windows service"u8))
                continue;

            if (!DateTime.TryParseExact(Encoding.ASCII.GetString(line[..26]), "yyyy/MM/dd HH:mm:ss.ffffff",
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var time))
                continue;
            if (vmStart) started = time;
            else if (vmStop) stopped = time;
            else service = time;
        }
        return new(started, stopped, service);
    }
}
