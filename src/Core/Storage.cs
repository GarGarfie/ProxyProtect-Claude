using Microsoft.Data.Sqlite;
using Microsoft.Win32;
using System.Text;
using System.Text.Json;

namespace RouteProtect.Core;

internal sealed class Storage
{
    private readonly string folder;
    private readonly string connection;
    private volatile int retention = 7;
    public Storage(string? root = null, bool readOnly = false)
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        folder = root ?? Path.Combine(localAppData, "ProxyProtect-Claude");
        connection = new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(folder, "activity.db"), Pooling = false, DefaultTimeout = 1,
            Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate
        }.ToString();
        if (readOnly)
        {
            int days = Load().Settings.RetentionDays;
            retention = days is 0 or 1 or 7 or 30 ? days : 7;
            return;
        }
        Directory.CreateDirectory(folder);
        if (root is null && !string.IsNullOrWhiteSpace(localAppData))
            MigrateLegacySettings(folder, Path.Combine(localAppData, "CC-RouteProtect"));
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, ticks INTEGER, state TEXT, reason TEXT);
            CREATE TABLE IF NOT EXISTS baseline(id INTEGER PRIMARY KEY, ticks INTEGER, snapshot TEXT);
            """;
        cmd.ExecuteNonQuery();
        SetRetention(Load().Settings.RetentionDays);
    }
    private SqliteConnection Open()
    {
        var c = new SqliteConnection(connection);
        c.Open();
        return c;
    }

    private string FilePath => Path.Combine(folder, "settings.json");
    internal bool Configured => File.Exists(FilePath);
    internal sealed record Options(Settings Settings, bool Manual);
    public Options Load()
    {
        if (!File.Exists(FilePath)) return new(new(), false);
        return TryParseSettingsFile(FilePath) ?? new(new(), true);
    }

    private static Options? TryParseSettingsFile(string path)
    {
        try
        {
            var saved = JsonSerializer.Deserialize<Options>(File.ReadAllBytes(path));
            if (saved?.Settings is { ConfigPath: not null, Client: "v2rayN" or "Mihomo" or "SingBox" or "LocalProxy" or "VpnInterface",
                Controller: not null, Group: not null } s)
            {
                var normalized = s with
                {
                    QueryIp = true,
                    ProxyEndpoint = s.ProxyEndpoint ?? "",
                    ProxyProtocol = s.ProxyProtocol == "socks" ? "socks" : "http",
                    VpnAdapter = s.VpnAdapter ?? "",
                    ClaudeCodePaths = s.ClaudeCodePaths ?? "",
                    AllowedCountries = s.AllowedCountries ?? "",
                    LockedExitIp = s.LockedExitIp ?? "",
                    Language = L10n.NormalizeSetting(s.Language)
                };
                return saved with { Settings = normalized };
            }
        }
        catch { }
        return null;
    }

    internal static bool MigrateLegacySettings(string targetFolder, string legacyFolder)
    {
        try
        {
            string targetFile = Path.Combine(targetFolder, "settings.json");
            if (File.Exists(targetFile)) return false;
            string legacyFile = Path.Combine(legacyFolder, "settings.json");
            if (!ClaudeCode.IsSafeLocalFile(legacyFile)) return false;
            var info = new FileInfo(legacyFile);
            if (info.Length is <= 0 or > 256 * 1024) return false;
            var parsed = TryParseSettingsFile(legacyFile);
            if (parsed is null) return false;

            Directory.CreateDirectory(targetFolder);
            string tmp = Path.Combine(targetFolder, Path.GetRandomFileName());
            try
            {
                using (var file = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    JsonSerializer.Serialize(file, parsed);
                    file.Flush(true);
                }
                File.Move(tmp, targetFile, overwrite: false);
                return true;
            }
            catch
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                return false;
            }
        }
        catch
        {
            return false;
        }
    }

    public void Save(Settings settings, bool manual)
    {
        var normalized = settings with { Language = L10n.NormalizeSetting(settings.Language) };
        string tmp = Path.Combine(folder, Path.GetRandomFileName());
        using (var file = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(file, new Options(normalized, manual));
            file.Flush(true);
        }
        File.Move(tmp, FilePath, true);
        if (normalized.RetentionDays != retention) SetRetention(normalized.RetentionDays);
    }

    private long Cutoff => retention == 0 ? 0 : DateTime.UtcNow.AddDays(-retention).Ticks;
    private void SetRetention(int days)
    {
        retention = days is 0 or 1 or 7 or 30 ? days : 7;
        if (retention == 0) return;
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "DELETE FROM history WHERE ticks < $time; DELETE FROM baseline WHERE ticks < $time";
        cmd.Parameters.AddWithValue("$time", Cutoff);
        cmd.ExecuteNonQuery();
    }

    internal void Clear()
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "PRAGMA secure_delete=ON; BEGIN; DELETE FROM history; DELETE FROM baseline; COMMIT;";
        cmd.ExecuteNonQuery();
    }

    internal void Remember(EnvironmentStamp value)
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO baseline(id,ticks,snapshot) VALUES(1,$time,$value)";
        cmd.Parameters.AddWithValue("$time", DateTime.UtcNow.Ticks);
        cmd.Parameters.AddWithValue("$value", JsonSerializer.Serialize(value));
        cmd.ExecuteNonQuery();
    }

    internal EnvironmentStamp? Recall()
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT snapshot FROM baseline WHERE id=1 AND ticks >= $time";
        cmd.Parameters.AddWithValue("$time", Cutoff);
        return cmd.ExecuteScalar() is string json ? JsonSerializer.Deserialize<EnvironmentStamp>(json) : null;
    }

    public static void SetAutoStart(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
        if (enabled)
        {
            key.SetValue("ProxyProtect-Claude", $"\"{Environment.ProcessPath}\" --tray");
            key.DeleteValue("CC-RouteProtect", false);
        }
        else
        {
            key.DeleteValue("ProxyProtect-Claude", false);
            key.DeleteValue("CC-RouteProtect", false);
        }
    }

    public void Append(GuardState state, string reason) => Append(StateLabel(state), reason);

    internal static string StateLabel(GuardState state) => state switch
    {
        GuardState.Protected => L10n.T("已保护", "Protected", "Защищено"),
        GuardState.Switching => L10n.T("验证中", "Verifying", "Проверка"),
        GuardState.Blocked => L10n.T("已阻断", "Blocked", "Заблокировано"),
        GuardState.Manual => L10n.T("手动阻断", "Manual Block", "Ручная блокировка"),
        GuardState.Audit => L10n.T("隔离测试", "Isolation Test", "Тест изоляции"),
        _ => L10n.T("状态未知", "Unknown", "Неизвестно")
    };

    internal void Append(string status, string reason) => Append(status, reason, DateTime.UtcNow);

    internal void Append(string status, string reason, DateTime recordedUtc)
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = """
            INSERT INTO history(ticks,state,reason) VALUES ($time,$state,$reason);
            DELETE FROM history WHERE ticks < $cutoff OR id <= (SELECT MAX(id)-500 FROM history);
            """;
        cmd.Parameters.AddWithValue("$time", recordedUtc.Ticks);
        cmd.Parameters.AddWithValue("$cutoff", Cutoff);
        cmd.Parameters.AddWithValue("$state", status);
        cmd.Parameters.AddWithValue("$reason", reason);
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<LogEntry> Read()
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT ticks,state,reason FROM history WHERE ticks >= $time ORDER BY id DESC LIMIT 500";
        cmd.Parameters.AddWithValue("$time", Cutoff);
        using var rows = cmd.ExecuteReader();
        var list = new List<LogEntry>();
        while (rows.Read()) list.Add(new(new DateTime(rows.GetInt64(0), DateTimeKind.Utc).ToLocalTime(), rows.GetString(1), rows.GetString(2)));
        return list;
    }

    internal static string? TryExtractCountryCode(string reason)
    {
        if (string.IsNullOrWhiteSpace(reason)) return null;
        var parts = reason.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3 || parts[0] is not ("出口" or "Exit" or "Выход"))
            return null;
        string token = parts[2];
        if (token.Length < 2 || !char.IsAsciiLetter(token[0]) || !char.IsAsciiLetter(token[1]))
            return null;
        if (token.Length > 2 && token[2] is not ('(' or '（' or '·' or ',' or '-' or '/'))
            return null;
        return token[..2].ToUpperInvariant();
    }

    internal IReadOnlyList<(DateTime Time, string Country)> RecentExitCountries(int days = 7)
    {
        long since = DateTime.UtcNow.AddDays(-Math.Clamp(days, 1, 30)).Ticks;
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT ticks,reason FROM history WHERE ticks >= $time AND state IN ('出口记录','出口变化','Exit Record','Exit Changed','Запись выхода','Смена выхода') ORDER BY id ASC LIMIT 500";
        cmd.Parameters.AddWithValue("$time", since);
        using var rows = cmd.ExecuteReader();
        var list = new List<(DateTime Time, string Country)>();
        while (rows.Read())
        {
            if (TryExtractCountryCode(rows.GetString(1)) is { } code)
                list.Add((new DateTime(rows.GetInt64(0), DateTimeKind.Utc), code));
        }
        return list;
    }

    internal IReadOnlyList<(DateTime Time, string Ip)> RecentExitIps(int days = 30)
    {
        long since = DateTime.UtcNow.AddDays(-Math.Clamp(days, 1, 90)).Ticks;
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT ticks,reason FROM history WHERE ticks >= $time AND state IN ('出口记录','出口变化','Exit Record','Exit Changed','Запись выхода','Смена выхода') ORDER BY ticks DESC, id DESC LIMIT 2000";
        cmd.Parameters.AddWithValue("$time", Math.Max(Cutoff, since));
        using var rows = cmd.ExecuteReader();
        var list = new List<(DateTime Time, string Ip)>();
        while (rows.Read())
        {
            string reason = rows.GetString(1);
            var parts = reason.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && parts[0] is "出口" or "Exit" or "Выход" &&
                System.Net.IPAddress.TryParse(parts[1], out var ip) && GuardProtocol.PublicIp(ip))
            {
                list.Add((new DateTime(rows.GetInt64(0), DateTimeKind.Utc), ip.ToString()));
            }
        }
        return list;
    }

    public void Export(string path)
    {
        static string Csv(string s) => "\"" + (s.TrimStart().FirstOrDefault() is '=' or '+' or '-' or '@' ? "'" : "") +
            s.Replace("\"", "\"\"").Replace('\r', ' ').Replace('\n', ' ') + "\"";
        using var writer = new StreamWriter(path, false, new UTF8Encoding(true));
        writer.WriteLine(L10n.T("时间,状态,原因", "Time,Status,Reason", "Время,Статус,Причина"));
        foreach (var row in Read()) writer.WriteLine($"{row.Time:yyyy-MM-dd HH:mm:ss},{Csv(row.Status)},{Csv(row.Reason)}");
    }
}
