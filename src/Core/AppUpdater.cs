using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace RouteProtect.Core;

public sealed record UpdateCheckResult(bool HasUpdate, string CurrentVersion, string LatestVersion,
    string Tag, string ReleaseUrl, string ZipUrl, string Sha256Url, string Message);

public sealed record PreparedUpdate(string Version, string ExtractedDir, string RunnerScript, bool NeedsElevation)
{
    internal UpdateCache.Stage? Stage { get; init; }
    public void Discard() => Stage?.Discard();
}

public sealed record UpdateProgress(string Status, double? Percent = null);

internal readonly record struct UpdateRoute(string Label, int? ProxyPort);

public static class AppUpdater
{
    public const string RepoOwner = "GarGarfie";
    public const string RepoName = "ProxyProtect-Claude";

    public static Task CleanUpdateCacheAfterStartupAsync() => UpdateCache.AfterStartAsync();

    internal static bool ValidCacheVersion(string version) =>
        version.Length <= 96 && TryParseSemVer(version, out _, out var normalized) && version == normalized;

    private const string ReleasesApiUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases?per_page=10";
    private const string DownloadPrefix = $"/{RepoOwner}/{RepoName}/releases/download/";
    private const string TagPagePrefix = $"/{RepoOwner}/{RepoName}/releases/tag/";
    private const long MaxZipBytes = 300L * 1024 * 1024;
    private const long MaxUncompressedBytes = 1024L * 1024 * 1024;
    private const int MaxSha256Bytes = 2048;
    private const int MaxReleasesJsonBytes = 512 * 1024;
    private const int MaxRedirects = 5;

    private static readonly string[] RequiredPackageFiles =
    [
        Path.Combine("app", "ProxyProtect-Claude.exe"),
        Path.Combine("service", "ProxyProtect.Service.exe"),
        Path.Combine("engine", "sing-box.exe"),
        "Install.ps1",
        "Uninstall.ps1",
        "Set-Verification.ps1",
        "ProxyProtect-Claude.Common.ps1"
    ];

    private static readonly string[] TrustedCdnHosts =
    [
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com"
    ];

    public static string CurrentVersion()
    {
        var raw = typeof(AppUpdater).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? typeof(AppUpdater).Assembly.GetName().Version?.ToString(3)
            ?? "0.0.0";
        int plus = raw.IndexOf('+');
        if (plus >= 0) raw = raw[..plus];
        return raw.Trim().TrimStart('v', 'V');
    }

    internal static bool IsNewer(string candidate, string current) =>
        TryParseSemVer(candidate, out var candVer, out _) &&
        TryParseSemVer(current, out var currVer, out _) &&
        candVer.CompareTo(currVer) > 0;

    internal static bool IsTrustedDownloadUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || url.Length > 2048 || url.Any(char.IsControl)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(uri.UserInfo) || !uri.IsDefaultPort) return false;
        if (uri.AbsolutePath.Contains("..", StringComparison.Ordinal)) return false;
        if (uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase))
            return uri.AbsolutePath.StartsWith(DownloadPrefix, StringComparison.OrdinalIgnoreCase) &&
                   uri.AbsolutePath.Length > DownloadPrefix.Length;
        return TrustedCdnHosts.Any(h => uri.Host.Equals(h, StringComparison.OrdinalIgnoreCase)) &&
               uri.AbsolutePath.Length > 1;
    }

    internal static bool IsTrustedReleasePageUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || url.Length > 2048 || url.Any(char.IsControl)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        return uri.Scheme == Uri.UriSchemeHttps &&
               string.IsNullOrEmpty(uri.UserInfo) &&
               uri.IsDefaultPort &&
               !uri.AbsolutePath.Contains("..", StringComparison.Ordinal) &&
               uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) &&
               uri.AbsolutePath.StartsWith(TagPagePrefix, StringComparison.OrdinalIgnoreCase) &&
               uri.AbsolutePath.Length > TagPagePrefix.Length;
    }

    internal static UpdateCheckResult ParseReleasesJson(string json, string currentVersion)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException(L10n.T("发行版数据格式无效。", "Invalid releases payload format.", "Некорректный формат данных релизов."));

        SemVer? bestSemVer = null;
        string bestVer = "", bestTag = "", bestReleaseUrl = "";
        JsonElement bestRelease = default;

        foreach (var release in doc.RootElement.EnumerateArray())
        {
            if (release.ValueKind != JsonValueKind.Object) continue;
            if (release.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True)
                continue;
            if (!release.TryGetProperty("tag_name", out var tagProp) || tagProp.ValueKind != JsonValueKind.String)
                continue;
            string? tag = tagProp.GetString()?.Trim();
            if (string.IsNullOrEmpty(tag) || !TryParseSemVer(tag, out var parsed, out var normalized))
                continue;
            if (bestSemVer is null || parsed.CompareTo(bestSemVer.Value) > 0)
            {
                bestSemVer = parsed;
                bestVer = normalized;
                bestTag = tag;
                bestRelease = release;
                string? html = release.TryGetProperty("html_url", out var htmlProp) && htmlProp.ValueKind == JsonValueKind.String
                    ? htmlProp.GetString()?.Trim() : null;
                if (IsTrustedReleasePageUrl(html))
                    bestReleaseUrl = html!;
                else
                {
                    string fallbackUrl = $"https://github.com/{RepoOwner}/{RepoName}/releases/tag/{Uri.EscapeDataString(tag)}";
                    bestReleaseUrl = IsTrustedReleasePageUrl(fallbackUrl) ? fallbackUrl : "";
                }
            }
        }

        if (bestSemVer is null)
            return new UpdateCheckResult(false, currentVersion, "", "", "", "", "", L10n.T("未查询到可用的发行版本。", "No available release found.", "Доступных релизов не найдено."));

        if (!IsNewer(bestVer, currentVersion))
            return new UpdateCheckResult(false, currentVersion, bestVer, bestTag, bestReleaseUrl, "", "",
                L10n.T($"当前已是最新版本（v{currentVersion}）。", $"Already up to date (v{currentVersion}).", $"Установлена последняя версия (v{currentVersion})."));

        string expectedZip = $"{RepoName}-{bestVer}-win-x64.zip";
        string expectedSha = expectedZip + ".sha256";
        string zipUrl = "", shaUrl = "";

        if (bestRelease.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in assets.EnumerateArray())
            {
                if (asset.ValueKind != JsonValueKind.Object) continue;
                string? name = asset.TryGetProperty("name", out var nameProp) && nameProp.ValueKind == JsonValueKind.String
                    ? nameProp.GetString()?.Trim() : null;
                string? url = asset.TryGetProperty("browser_download_url", out var urlProp) && urlProp.ValueKind == JsonValueKind.String
                    ? urlProp.GetString()?.Trim() : null;
                if (string.IsNullOrEmpty(name) || !IsTrustedDownloadUrl(url)) continue;
                if (name.Equals(expectedZip, StringComparison.OrdinalIgnoreCase)) zipUrl = url!;
                else if (name.Equals(expectedSha, StringComparison.OrdinalIgnoreCase)) shaUrl = url!;
            }
        }

        if (zipUrl.Length == 0 || shaUrl.Length == 0)
            return new UpdateCheckResult(false, currentVersion, bestVer, bestTag, bestReleaseUrl, "", "",
                L10n.T($"发现新版本 v{bestVer}，但缺少完整的 Windows x64 校验发行包，请前往 GitHub 查看。", $"Found v{bestVer}, but verified Windows x64 package assets are missing. Check GitHub.", $"Найдена версия v{bestVer}, но проверенные архивы Windows x64 отсутствуют. Откройте GitHub."));

        return new UpdateCheckResult(true, currentVersion, bestVer, bestTag, bestReleaseUrl, zipUrl, shaUrl,
            L10n.T($"发现新版本 v{bestVer}，点击「立即更新」将下载校验并自动更新。", $"New version v{bestVer} available. Click 'Update Now' to download, verify, and update.", $"Доступна новая версия v{bestVer}. Нажмите «Обновить» для загрузки и установки."));
    }

    internal static (string Hash, string FileName) ParseSha256File(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
            throw new InvalidDataException(L10n.T("校验文件为空。", "Checksum file is empty.", "Файл контрольной суммы пуст."));
        string? line = content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .FirstOrDefault(l => l.Length > 0);
        if (string.IsNullOrEmpty(line))
            throw new InvalidDataException(L10n.T("校验文件为空。", "Checksum file is empty.", "Файл контрольной суммы пуст."));
        int sep = line.IndexOfAny([' ', '\t']);
        if (sep != 64)
            throw new InvalidDataException(L10n.T("校验摘要格式无效。", "Invalid checksum format.", "Неверный формат контрольной суммы."));
        string hash = line[..64];
        foreach (char c in hash)
            if (!Uri.IsHexDigit(c)) throw new InvalidDataException(L10n.T("校验摘要包含非法字符。", "Checksum contains invalid characters.", "Контрольная сумма содержит недопустимые символы."));
        string fileName = line[64..].TrimStart(' ', '\t', '*').Trim();
        if (fileName.Length == 0 || fileName.Any(char.IsControl))
            throw new InvalidDataException(L10n.T("校验文件名无效。", "Invalid checksum filename.", "Неверное имя файла в контрольной сумме."));
        return (hash.ToUpperInvariant(), fileName);
    }

    internal static void ExtractZipSafely(string zipPath, string destinationDir, UpdateCache.Stage? stage = null)
    {
        Directory.CreateDirectory(destinationDir);
        string fullRoot = Path.GetFullPath(destinationDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        long totalUncompressed = 0;

        using var archive = ZipFile.OpenRead(zipPath);
        (string Path, bool Directory) Resolve(ZipArchiveEntry entry)
        {
            if (string.IsNullOrEmpty(entry.FullName) || entry.FullName.Any(char.IsControl) ||
                entry.FullName.StartsWith('/') || entry.FullName.StartsWith('\\') ||
                Path.IsPathRooted(entry.FullName) || entry.FullName.Contains(':'))
                throw new InvalidDataException(L10n.T("更新包包含非法路径。", "Update archive contains an invalid path.", "Архив обновления содержит недопустимый путь."));

            string destPath = Path.GetFullPath(Path.Combine(fullRoot, entry.FullName));
            if (!destPath.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException(L10n.T("更新包包含越界路径。", "Update archive contains a path traversal entry.", "Архив обновления содержит выход за пределы каталога."));

            return (destPath, entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\'));
        }
        stage?.RecordPackage(archive.Entries.Select(Resolve));
        foreach (var entry in archive.Entries)
        {
            var (destPath, directory) = Resolve(entry);
            if (directory)
            {
                Directory.CreateDirectory(destPath);
                continue;
            }

            string? parent = Path.GetDirectoryName(destPath);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);

            using var input = entry.Open();
            using var output = new FileStream(destPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            var buffer = new byte[81920];
            int read;
            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                totalUncompressed += read;
                if (totalUncompressed > MaxUncompressedBytes)
                    throw new InvalidDataException(L10n.T("更新包解压体积超出限制。", "Uncompressed update size exceeds safety limit.", "Размер распакованного обновления превышает лимит."));
                output.Write(buffer, 0, read);
            }
        }
    }

    internal static UpdateRoute[] BuildRoutes(int? tunnelPort, int? clientProxyPort)
    {
        var routes = new List<UpdateRoute>(3);
        int? tunnel = tunnelPort is >= 30000 and <= 46000 ? tunnelPort.Value : null;
        if (tunnel.HasValue) routes.Add(new(L10n.T("专用通道", "Dedicated Tunnel", "выделенный туннель"), tunnel.Value));
        if (clientProxyPort is >= 1 and <= 65535 && clientProxyPort != tunnel)
            routes.Add(new(L10n.T("本机代理", "Local Proxy", "локальный прокси"), clientProxyPort.Value));
        routes.Add(new(L10n.T("系统网络", "System Network", "системную сеть"), null));
        return [.. routes];
    }

    public static Task<UpdateCheckResult> CheckAsync(int? tunnelPort, CancellationToken token) =>
        CheckAsync(tunnelPort, null, token);

    public static async Task<UpdateCheckResult> CheckAsync(int? tunnelPort, int? clientProxyPort, CancellationToken token)
    {
        string current = CurrentVersion();
        var routes = BuildRoutes(tunnelPort, clientProxyPort);
        string lastError = L10n.T("无法连接 GitHub 检查更新，请确认网络或代理可用。", "Unable to reach GitHub to check for updates. Verify your network or proxy.", "Не удалось подключиться к GitHub для проверки обновлений.");

        foreach (var route in routes)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                using var perRoute = CancellationTokenSource.CreateLinkedTokenSource(token);
                perRoute.CancelAfter(TimeSpan.FromSeconds(12));
                using var client = CreateClient(route.ProxyPort, TimeSpan.FromSeconds(12), MaxReleasesJsonBytes);
                using var request = new HttpRequestMessage(HttpMethod.Get, ReleasesApiUrl);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                request.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseContentRead, perRoute.Token);
                if (!response.IsSuccessStatusCode)
                {
                    int code = (int)response.StatusCode;
                    if (code is 403 or 429)
                        return new UpdateCheckResult(false, current, "", "", "", "", "", L10n.T("GitHub 接口请求受限，请稍后再试。", "GitHub API rate limit reached. Try again later.", "Превышен лимит запросов GitHub API. Попробуйте позже."));
                    if (code == 404)
                        return new UpdateCheckResult(false, current, "", "", "", "", "", L10n.T("未找到 GitHub 发行版本页面。", "GitHub releases page not found.", "Страница релизов GitHub не найдена."));
                    lastError = L10n.T($"检查更新失败（HTTP {code}）。", $"Update check failed (HTTP {code}).", $"Ошибка проверки обновлений (HTTP {code}).");
                    if (code is >= 500 or 407) continue;
                    return new UpdateCheckResult(false, current, "", "", "", "", "", lastError);
                }
                string json = await response.Content.ReadAsStringAsync(perRoute.Token);
                return ParseReleasesJson(json, current);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (OperationCanceledException)
            {
                lastError = L10n.T("检查更新超时，请确认网络或代理可用。", "Update check timed out. Check your network or proxy.", "Превышено время ожидания проверки обновлений.");
            }
            catch (HttpRequestException ex)
            {
                lastError = ex.HttpRequestError == HttpRequestError.SecureConnectionError
                    ? L10n.T("GitHub TLS 证书验证失败，请检查代理或系统时间。", "GitHub TLS certificate check failed; verify proxy or system clock.", "Ошибка проверки TLS-сертификата GitHub; проверьте прокси и системное время.")
                    : L10n.T("无法连接 GitHub 检查更新，请确认网络或代理可用。", "Unable to reach GitHub to check for updates. Verify your network or proxy.", "Не удалось подключиться к GitHub для проверки обновлений.");
            }
            catch (Exception)
            {
                return new UpdateCheckResult(false, current, "", "", "", "", "", L10n.T("无法解析 GitHub 发行版本信息，请稍后重试。", "Failed to parse GitHub release metadata. Try again later.", "Не удалось обработать данные релизов GitHub."));
            }
        }
        return new UpdateCheckResult(false, current, "", "", "", "", "", lastError);
    }

    internal sealed class DownloadSpeedEstimator
    {
        private long lastSpeedMs;
        private long lastSpeedBytes;
        public double SmoothedBytesPerSecond { get; private set; }

        public double Sample(long nowMs, long receivedBytes, bool completed)
        {
            if (nowMs < 0) nowMs = 0;
            if (receivedBytes < 0) receivedBytes = 0;

            long deltaMs = nowMs - lastSpeedMs;
            long deltaBytes = receivedBytes - lastSpeedBytes;
            if (deltaMs >= 150 && deltaBytes > 0)
            {
                double instantBps = deltaBytes * 1000.0 / deltaMs;
                if (double.IsFinite(instantBps) && instantBps > 0)
                    SmoothedBytesPerSecond = SmoothedBytesPerSecond <= 0
                        ? instantBps
                        : (SmoothedBytesPerSecond * 0.6 + instantBps * 0.4);
                lastSpeedMs = nowMs;
                lastSpeedBytes = receivedBytes;
            }
            else if (completed && SmoothedBytesPerSecond <= 0 && nowMs >= 50 && receivedBytes > 0)
            {
                double overallBps = receivedBytes * 1000.0 / nowMs;
                if (double.IsFinite(overallBps) && overallBps > 0)
                    SmoothedBytesPerSecond = overallBps;
                lastSpeedMs = nowMs;
                lastSpeedBytes = receivedBytes;
            }

            return SmoothedBytesPerSecond;
        }
    }

    internal static string FormatDownloadProgress(long received, long? totalBytes, double bytesPerSecond)
    {
        static string FormatSpeed(double bps)
        {
            if (!double.IsFinite(bps) || bps <= 0) return "";
            double mbps = bps / (1024.0 * 1024.0);
            if (mbps >= 1.0)
                return $"{mbps.ToString("0.0", CultureInfo.InvariantCulture)} MB/s";
            double kbps = bps / 1024.0;
            return $"{Math.Max(0.1, kbps).ToString("0.0", CultureInfo.InvariantCulture)} KB/s";
        }

        double recvMb = Math.Max(0, received) / (1024.0 * 1024.0);
        string recvText = recvMb.ToString("0.0", CultureInfo.InvariantCulture);
        string speed = FormatSpeed(bytesPerSecond);

        if (totalBytes is > 0)
        {
            int pct = (int)Math.Clamp(Math.Round(received * 100.0 / totalBytes.Value), 0, 100);
            double totalMb = totalBytes.Value / (1024.0 * 1024.0);
            string totalText = totalMb.ToString("0.0", CultureInfo.InvariantCulture);
            string speedZh = speed.Length > 0 ? $"，{speed}" : "";
            string speedEn = speed.Length > 0 ? $", {speed}" : "";
            return L10n.T(
                $"正在下载更新包（{pct}%，{recvText} / {totalText} MB{speedZh}）…",
                $"Downloading update ({pct}%, {recvText} / {totalText} MB{speedEn})…",
                $"Загрузка обновления ({pct}%, {recvText} / {totalText} MB{speedEn})…");
        }

        string unkSpeedZh = speed.Length > 0 ? $"，{speed}" : "";
        string unkSpeedEn = speed.Length > 0 ? $", {speed}" : "";
        return L10n.T(
            $"正在下载更新包（{recvText} MB{unkSpeedZh}）…",
            $"Downloading update ({recvText} MB{unkSpeedEn})…",
            $"Загрузка обновления ({recvText} MB{unkSpeedEn})…");
    }

    public static Task<PreparedUpdate> DownloadAndPrepareAsync(UpdateCheckResult update, int? tunnelPort,
        Action<string>? progress, CancellationToken token) =>
        DownloadAndPrepareAsync(update, tunnelPort, null, progress is null ? null : (Action<UpdateProgress>)(p => progress(p.Status)), token);

    public static Task<PreparedUpdate> DownloadAndPrepareAsync(UpdateCheckResult update, int? tunnelPort,
        int? clientProxyPort, Action<string>? progress, CancellationToken token) =>
        DownloadAndPrepareAsync(update, tunnelPort, clientProxyPort, progress is null ? null : (Action<UpdateProgress>)(p => progress(p.Status)), token);

    public static async Task<PreparedUpdate> DownloadAndPrepareAsync(UpdateCheckResult update, int? tunnelPort,
        int? clientProxyPort, Action<UpdateProgress>? progress, CancellationToken token)
    {
        if (!update.HasUpdate || !IsTrustedDownloadUrl(update.ZipUrl) || !IsTrustedDownloadUrl(update.Sha256Url))
            throw new InvalidOperationException(L10n.T("没有可下载的受信任更新包。", "No trusted update package available to download.", "Нет доверенного пакета обновления для загрузки."));

        token.ThrowIfCancellationRequested();
        var stage = UpdateCache.Create(UpdateCache.Root, update.LatestVersion);
        try
        {
            return await PrepareInStageAsync(update, stage, tunnelPort, clientProxyPort, progress, token);
        }
        catch
        {
            stage.Discard();
            throw;
        }
    }

    private static async Task<PreparedUpdate> PrepareInStageAsync(UpdateCheckResult update, UpdateCache.Stage stage,
        int? tunnelPort, int? clientProxyPort, Action<UpdateProgress>? progress, CancellationToken token)
    {
        string stageDir = stage.DirectoryPath;
        string safeVer = update.LatestVersion;
        string zipPath = Path.Combine(stageDir, $"{RepoName}-{safeVer}-win-x64.zip");
        var routes = BuildRoutes(tunnelPort, clientProxyPort);
        string expectedHash = "";

        for (int i = 0; i < routes.Length; ++i)
        {
            token.ThrowIfCancellationRequested();
            var route = routes[i];
            try
            {
                // Step 1: Download .sha256
                progress?.Invoke(new UpdateProgress(L10n.T("正在下载校验文件…", "Downloading checksum…", "Загрузка контрольной суммы…")));
                using (var shaClient = CreateClient(route.ProxyPort, TimeSpan.FromSeconds(20), MaxSha256Bytes))
                using (var shaResponse = await GetWithTrustedRedirectsAsync(shaClient, update.Sha256Url, token))
                {
                    using var stream = await shaResponse.Content.ReadAsStreamAsync(token);
                    using var ms = new MemoryStream();
                    var buf = new byte[1024];
                    int n;
                    while ((n = await stream.ReadAsync(buf, token)) > 0)
                    {
                        if (ms.Length + n > MaxSha256Bytes)
                            throw new InvalidDataException(L10n.T("校验文件超出大小限制。", "Checksum file exceeds size limit.", "Файл контрольной суммы превышает лимит размера."));
                        ms.Write(buf, 0, n);
                    }
                    (expectedHash, _) = ParseSha256File(Encoding.UTF8.GetString(ms.ToArray()));
                }

                // Step 2: Stream .zip to disk with real-time smoothed speed and >= 180 ms progress throttle
                progress?.Invoke(new UpdateProgress(L10n.T("正在下载更新包…", "Downloading update package…", "Загрузка обновления…")));
                using (var zipClient = CreateClient(route.ProxyPort, TimeSpan.FromMinutes(10), MaxZipBytes))
                using (var zipResponse = await GetWithTrustedRedirectsAsync(zipClient, update.ZipUrl, token))
                {
                    long? totalBytes = zipResponse.Content.Headers.ContentLength;
                    if (totalBytes is > MaxZipBytes)
                        throw new InvalidOperationException(L10n.T("更新包体积超出安全上限，已中止下载。", "Update package exceeds safety size limit; download aborted.", "Размер обновления превышает лимит безопасности; загрузка отменена."));

                    await using var input = await zipResponse.Content.ReadAsStreamAsync(token);
                    await using var output = new FileStream(zipPath, FileMode.Create, FileAccess.Write, FileShare.None,
                        bufferSize: 81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
                    var buffer = new byte[81920];
                    var sw = Stopwatch.StartNew();
                    var speedEstimator = new DownloadSpeedEstimator();
                    long received = 0;
                    long lastReportMs = -180;
                    long lastBytes = 0;
                    int read;
                    while ((read = await input.ReadAsync(buffer, token)) > 0)
                    {
                        received += read;
                        if (received > MaxZipBytes)
                            throw new InvalidOperationException(L10n.T("更新包体积超出安全上限，已中止下载。", "Update package exceeds safety size limit; download aborted.", "Размер обновления превышает лимит безопасности; загрузка отменена."));
                        await output.WriteAsync(buffer.AsMemory(0, read), token);
                        long nowMs = sw.ElapsedMilliseconds;
                        bool completed = totalBytes is > 0 && received >= totalBytes.Value;
                        if (completed || nowMs - lastReportMs >= 180)
                        {
                            double bps = speedEstimator.Sample(nowMs, received, completed);
                            lastReportMs = nowMs;
                            lastBytes = received;
                            double? pct = totalBytes is > 0
                                ? Math.Clamp(received * 100.0 / totalBytes.Value, 0.0, 100.0)
                                : null;
                            progress?.Invoke(new UpdateProgress(FormatDownloadProgress(received, totalBytes, bps), pct));
                        }
                    }
                    if (received > lastBytes || (totalBytes is > 0 && lastBytes < totalBytes.Value))
                    {
                        double bps = speedEstimator.Sample(sw.ElapsedMilliseconds, received, completed: true);
                        double? pct = totalBytes is > 0
                            ? Math.Clamp(received * 100.0 / totalBytes.Value, 0.0, 100.0)
                            : null;
                        progress?.Invoke(new UpdateProgress(FormatDownloadProgress(received, totalBytes, bps), pct));
                    }
                }
                break;
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                try { if (File.Exists(zipPath)) File.Delete(zipPath); } catch { }
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException)
            {
                try { if (File.Exists(zipPath)) File.Delete(zipPath); } catch { }
                if (i + 1 < routes.Length)
                {
                    progress?.Invoke(new UpdateProgress(L10n.T($"线路不可用，尝试通过{routes[i + 1].Label}重试…", $"Route unavailable, retrying via {routes[i + 1].Label}…", $"Маршрут недоступен, повтор через {routes[i + 1].Label}…")));
                    continue;
                }
                throw;
            }
        }

        // Step 3: Verify SHA-256
        progress?.Invoke(new UpdateProgress(L10n.T("正在校验 SHA-256 摘要…", "Verifying SHA-256 checksum…", "Проверка контрольной суммы SHA-256…")));
        string actualHash;
        await using (var verifyStream = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 81920, FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            actualHash = Convert.ToHexString(await SHA256.HashDataAsync(verifyStream, token));
        }
        if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
        {
            try { File.Delete(zipPath); } catch { }
            throw new InvalidOperationException(L10n.T("更新包 SHA-256 校验失败，已中止更新。", "Update package SHA-256 verification failed; update aborted.", "Ошибка проверки SHA-256 обновления; установка отменена."));
        }

        // Step 4: Extract and verify structure
        progress?.Invoke(new UpdateProgress(L10n.T("正在解压更新包…", "Extracting update package…", "Распаковка обновления…")));
        string extractDir = Path.Combine(stageDir, "extracted");
        ExtractZipSafely(zipPath, extractDir, stage);
        string pkgRoot = FindPackageRoot(extractDir);
        // Installation and rollback use the validated payload, never the ZIP.
        // Do not retain another full copy until the runner exits.
        try { File.Delete(zipPath); }
        catch (IOException) { /* A temporarily busy ZIP can be reclaimed with the stage. */ }
        catch (UnauthorizedAccessException) { /* Do not change its ACL to reclaim space. */ }
        token.ThrowIfCancellationRequested();

        // Step 5: Detect mode and write Apply-Update.ps1 (UTF-8 with BOM for PS 5.1)
        string appDir = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd(Path.DirectorySeparatorChar);
        string targetRoot = GuardProtocol.Home;
        string installedAppDir = Path.GetFullPath(Path.Combine(targetRoot, "app")).TrimEnd(Path.DirectorySeparatorChar);
        bool installed = appDir.Equals(installedAppDir, StringComparison.OrdinalIgnoreCase);

        if (!installed)
        {
            targetRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
            if (!File.Exists(Path.Combine(targetRoot, "app", "ProxyProtect-Claude.exe")))
                throw new InvalidOperationException(L10n.T("当前运行目录不是标准发行包结构，请前往 GitHub 手动下载更新。", "Current directory is not a standard release layout; download manually from GitHub.", "Текущая папка не соответствует структуре релиза; скачайте обновление вручную с GitHub."));
        }

        string logPath = Path.Combine(UpdateCache.Root, "last-update.log");
        string scriptPath = Path.Combine(stageDir, "Apply-Update.ps1");
        string script = BuildUpdateScript(installed, Environment.ProcessId, pkgRoot, targetRoot, zipPath, logPath);
        await File.WriteAllTextAsync(scriptPath, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), token);

        return new PreparedUpdate(update.LatestVersion, pkgRoot, scriptPath, installed) { Stage = stage };
    }

    public static void LaunchPrepared(PreparedUpdate prepared)
    {
        string ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var info = new ProcessStartInfo(ps)
        {
            UseShellExecute = true,
            Verb = prepared.NeedsElevation ? "runas" : "",
            WorkingDirectory = Environment.SystemDirectory,
            WindowStyle = prepared.NeedsElevation ? ProcessWindowStyle.Normal : ProcessWindowStyle.Hidden
        };
        info.ArgumentList.Add("-NoProfile");
        info.ArgumentList.Add("-ExecutionPolicy");
        info.ArgumentList.Add("Bypass");
        info.ArgumentList.Add("-File");
        info.ArgumentList.Add(prepared.RunnerScript);
        using var runner = Process.Start(info) ?? throw new InvalidOperationException(
            L10n.T("未能启动更新程序。", "Could not start the updater.", "Не удалось запустить обновление."));
        prepared.Stage?.HandOff();
    }

    internal static string BuildUpdateScript(bool installed, int oldPid, string sourceDir, string targetRoot,
        string zipPath, string logPath, IEnumerable<string>? verifiedNativePaths = null)
    {
        string qSource = PsQuote(sourceDir);
        string qTarget = PsQuote(targetRoot);
        string qZip = PsQuote(zipPath);
        string qLog = PsQuote(logPath);

        // Capture the initiating user's signed native versions before UAC can change users.
        string versions = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".local", "share", "claude", "versions");
        verifiedNativePaths ??= ClaudeCode.EnumerateCandidates().Select(c => c.Path)
            .Where(path => string.Equals(Path.GetDirectoryName(path), versions, StringComparison.OrdinalIgnoreCase)
                && !Path.GetFileName(path).Equals("claude.exe", StringComparison.OrdinalIgnoreCase)
                && ClaudeCode.VerifyAnthropicSignature(path).Valid);
        string qNativePaths = string.Join(", ", verifiedNativePaths.Select(PsQuote));
        string qGuiBusy = PsQuote(L10n.T("ProxyProtect-Claude 尚未退出。请从托盘退出程序，再重新打开并重试更新。",
            "ProxyProtect-Claude is still running. Exit from the tray, reopen the app and retry the update.",
            "ProxyProtect-Claude ещё работает. Закройте программу через трей, откройте её снова и повторите обновление."));
        string qClaudeBusy = PsQuote(L10n.T("Claude 仍在运行。请保存工作并退出 Claude Desktop 和 Claude Code，再重试更新。",
            "Claude is still running. Save your work, exit Claude Desktop and Claude Code, then retry the update.",
            "Claude ещё работает. Сохраните работу, закройте Claude Desktop и Claude Code и повторите обновление."));
        string processChecks = $$"""
            $stageLease = $null
            function Open-RouteProtectStage {
                $marker = [IO.Path]::Combine($PSScriptRoot, '.ppc-stage')
                return [IO.File]::Open($marker, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
            }
            function Wait-RouteProtectExit {
                for ($i = 0; $i -lt 40; $i++) {
                    if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) { break }
                    Start-Sleep -Milliseconds 500
                }
                Start-Sleep -Milliseconds 300
                if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) {
                    throw {{qGuiBusy}}
                }
            }

            function Assert-ClaudeStopped {
                $busy = {{qClaudeBusy}}
                foreach ($exePath in @({{qNativePaths}})) {
                    $exeName = [IO.Path]::GetFileNameWithoutExtension($exePath)
                    foreach ($candidate in [Diagnostics.Process]::GetProcessesByName($exeName)) {
                        if ([string]::Equals($candidate.MainModule.FileName, $exePath, [StringComparison]::OrdinalIgnoreCase)) {
                            throw $busy
                        }
                    }
                }
                if ([Diagnostics.Process]::GetProcessesByName('claude').Length) { throw $busy }
            }
            """;

        if (installed)
        {
            return $$"""
                #requires -Version 5.1
                #requires -RunAsAdministrator
                Set-StrictMode -Version Latest
                $ErrorActionPreference = 'Stop'

                $oldPid = {{oldPid}}
                $sourceDir = {{qSource}}
                $zipPath = {{qZip}}
                $logPath = {{qLog}}
                $homeDir = {{qTarget}}

                {{processChecks}}

                try {
                    Wait-RouteProtectExit
                    $stageLease = Open-RouteProtectStage
                    # Keep the registered service and the old files until transactional replacement succeeds.
                    Set-Location -LiteralPath $sourceDir
                    . (Join-Path $sourceDir 'ProxyProtect-Claude.Common.ps1')
                    if (-not [string]::Equals($rpHome, $homeDir, [StringComparison]::OrdinalIgnoreCase)) {
                        throw 'Installation directory changed during update. Restart the installed application and retry.'
                    }
                    Initialize-RouteProtectDestination $homeDir -AllowUpgrade -ValidateOnly
                    if (!(Test-Path -LiteralPath $rpMarker -PathType Leaf)) {
                        throw 'Cannot verify the existing installation. Update cancelled.'
                    }
                    $upgradeState = Get-RouteProtectUpgradeState
                    Assert-RouteProtectSelectedClosed
                    Assert-ClaudeStopped
                    & (Join-Path $sourceDir 'Install.ps1') -InstallDir $homeDir -UpgradeState $upgradeState

                    Set-Location -LiteralPath $homeDir
                    $appExe = Join-Path $homeDir 'app\ProxyProtect-Claude.exe'
                    if (Test-Path -LiteralPath $appExe) {
                        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$appExe`""
                    }
                }
                catch {
                    $msg = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] 更新失败: $($_.Exception.Message)"
                    try {
                        $logDir = Split-Path -Parent $logPath
                        if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
                            New-Item -ItemType Directory -Path $logDir -Force | Out-Null
                        }
                        Set-Content -LiteralPath $logPath -Value $msg -Encoding UTF8
                    } catch {}
                    try {
                        Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
                        [System.Windows.Forms.MessageBox]::Show("ProxyProtect-Claude 自动更新失败：`r`n$($_.Exception.Message)`r`n`r`n日志：$logPath", 'ProxyProtect-Claude 更新', 'OK', 'Error') | Out-Null
                    } catch {
                        Write-Error $msg
                        Read-Host '按回车键关闭' | Out-Null
                    }
                    exit 1
                }
                finally { if ($stageLease) { $stageLease.Dispose() } }
                """;
        }

        return $$"""
            #requires -Version 5.1
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'

            $oldPid = {{oldPid}}
            $sourceDir = {{qSource}}
            $targetRoot = {{qTarget}}
            $zipPath = {{qZip}}
            $logPath = {{qLog}}

            {{processChecks}}

            # Only touch files in the incoming release. Sibling staging files
            # keep each replacement on one volume. Leave user files intact.
            function Assert-PortableDirectory([string]$Path) {
                while ($Path) {
                    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Unexpected directory link: $Path"
                    }
                    $Path = [IO.Path]::GetDirectoryName($Path)
                }
            }
            function Copy-PortableTree([string]$Source,[string]$Destination,[Collections.Stack]$Undo) {
                Assert-PortableDirectory $Source
                Assert-PortableDirectory $Destination
                foreach ($item in @(Get-ChildItem -LiteralPath $Source -Force)) {
                    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected package link.' }
                    $path = [IO.Path]::Combine($Destination,$item.Name)
                    if ($item.PSIsContainer) {
                        if (![IO.Directory]::Exists($path)) {
                            [void][IO.Directory]::CreateDirectory($path)
                            $Undo.Push(@{ Path=$path; Folder=$true })
                        }
                        Copy-PortableTree $item.FullName $path $Undo
                        continue
                    }
                    $temporary = [IO.Path]::Combine($Destination,'.ppc-' + [guid]::NewGuid().ToString('N'))
                    $backup = $null
                    [IO.File]::Copy($item.FullName,$temporary,$false)
                    try {
                        if ([IO.File]::Exists($path)) {
                            if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) {
                                throw "Unexpected file link: $path"
                            }
                            $backup = $temporary + '.old'
                            [IO.File]::Replace($temporary,$path,$backup)
                        } else { [IO.File]::Move($temporary,$path) }
                        $Undo.Push(@{ Path=$path; Folder=$false; Backup=$backup })
                    } finally {
                        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
                    }
                }
            }
            function Undo-PortableUpdate([Collections.Stack]$Undo) {
                $failed = [Collections.Generic.List[string]]::new()
                while ($Undo.Count) {
                    $item = $Undo.Pop()
                    try {
                        Assert-PortableDirectory ([IO.Path]::GetDirectoryName($item.Path))
                        if ($item.Folder) { [IO.Directory]::Delete($item.Path,$false) }
                        elseif ($item.Backup) {
                            # PowerShell 5.1 converts null to an empty file name.
                            $discard = $item.Backup + '.new'
                            [IO.File]::Replace($item.Backup,$item.Path,$discard)
                            try { [IO.File]::Delete($discard) }
                            catch { Write-Warning "Cannot remove replaced file: $discard" }
                        }
                        else { [IO.File]::Delete($item.Path) }
                    } catch {
                        $failed.Add($item.Path)
                        if (!$item.Folder -and $item.Backup) { $failed.Add($item.Backup) }
                    }
                }
                if ($failed.Count) { throw "Incomplete recovery. Check: $($failed -join ', ')" }
            }

            try {
                Wait-RouteProtectExit
                $stageLease = Open-RouteProtectStage
                Assert-ClaudeStopped

                $undo = [Collections.Stack]::new()
                try {
                    Copy-PortableTree $sourceDir $targetRoot $undo
                    $appDir = Join-Path $targetRoot 'app'
                    $appExe = Join-Path $appDir 'ProxyProtect-Claude.exe'
                    $client = Start-Process -FilePath $appExe -WorkingDirectory $appDir -PassThru
                    try { if ($client.WaitForExit(1500)) { throw 'Updated application exited during startup.' } }
                    finally { $client.Dispose() }
                } catch {
                    $failure = $_
                    try { Undo-PortableUpdate $undo }
                    catch { throw "$($failure.Exception.Message) $($_.Exception.Message)" }
                    throw $failure
                }
                foreach ($item in $undo) {
                    if (!$item.Folder -and $item.Backup) {
                        Remove-Item -LiteralPath $item.Backup -Force -ErrorAction SilentlyContinue
                    }
                }

            }
            catch {
                $msg = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] 更新失败: $($_.Exception.Message)"
                try {
                    $logDir = Split-Path -Parent $logPath
                    if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
                        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
                    }
                    Set-Content -LiteralPath $logPath -Value $msg -Encoding UTF8
                } catch {}
                try {
                    Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
                    [System.Windows.Forms.MessageBox]::Show("ProxyProtect-Claude 自动更新失败：`r`n$($_.Exception.Message)`r`n`r`n日志：$logPath", 'ProxyProtect-Claude 更新', 'OK', 'Error') | Out-Null
                } catch {}
                exit 1
            }
            finally { if ($stageLease) { $stageLease.Dispose() } }
            """;
    }

    internal static string PsQuote(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl))
            throw new ArgumentException("Invalid update path.", nameof(value));
        // Windows PowerShell also treats smart single quotes as delimiters. Double each in place.
        return "'" + Regex.Replace(value, @"['\u2018-\u201B]", "$&$&") + "'";
    }

    private static string FindPackageRoot(string extractDir)
    {
        if (HasAllRequiredFiles(extractDir)) return extractDir;
        var subdirs = Directory.GetDirectories(extractDir);
        if (subdirs.Length == 1 && HasAllRequiredFiles(subdirs[0])) return subdirs[0];
        throw new InvalidOperationException(L10n.T("更新包缺少必要文件，已中止更新。", "Update package is missing required files; aborted.", "В пакете обновления отсутствуют обязательные файлы; отменено."));
    }

    internal static bool HasAllRequiredFiles(string dir) =>
        RequiredPackageFiles.All(rel => File.Exists(Path.Combine(dir, rel)));

    private static HttpClient CreateClient(int? proxyPort, TimeSpan timeout, long maxBytes)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ActivityHeadersPropagator = null,
            SslOptions = Tunnel.TlsOptions(),
            UseProxy = true
        };
        if (proxyPort is >= 1 and <= 65535)
            handler.Proxy = new WebProxy("127.0.0.1", proxyPort.Value);
        var client = new HttpClient(handler)
        {
            Timeout = timeout,
            MaxResponseContentBufferSize = maxBytes
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"{RepoName}/{CurrentVersion()}");
        return client;
    }

    private static async Task<HttpResponseMessage> GetWithTrustedRedirectsAsync(HttpClient client, string url,
        CancellationToken token)
    {
        string current = url;
        for (int hop = 0; hop <= MaxRedirects; ++hop)
        {
            if (!IsTrustedDownloadUrl(current))
                throw new InvalidOperationException(L10n.T("更新下载链接不受信任，已中止更新。", "Untrusted update download URL; aborted.", "Недоверенная ссылка загрузки обновления; отменено."));
            var response = await client.GetAsync(current, HttpCompletionOption.ResponseHeadersRead, token);
            int code = (int)response.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308)
            {
                var location = response.Headers.Location;
                response.Dispose();
                if (location == null)
                    throw new InvalidOperationException(L10n.T("更新服务器返回了无效的重定向。", "Update server returned an invalid redirect.", "Сервер обновлений вернул некорректное перенаправление."));
                var next = location.IsAbsoluteUri ? location : new Uri(new Uri(current), location);
                current = next.AbsoluteUri;
                continue;
            }
            if (!response.IsSuccessStatusCode)
            {
                var status = response.StatusCode;
                response.Dispose();
                throw new HttpRequestException($"HTTP {code}", null, status);
            }
            return response;
        }
        throw new InvalidOperationException(L10n.T("更新下载重定向次数过多。", "Too many update download redirects.", "Слишком много перенаправлений при загрузке обновления."));
    }

    private static bool TryParseSemVer(string? input, out SemVer version, out string normalized)
    {
        version = default;
        normalized = "";
        if (string.IsNullOrWhiteSpace(input) || input.Any(char.IsControl)) return false;
        string s = input.Trim();
        if (s.StartsWith('v') || s.StartsWith('V')) s = s[1..];
        int plus = s.IndexOf('+');
        if (plus >= 0)
        {
            string build = s[(plus + 1)..];
            if (build.Length == 0 || !build.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-'))
                return false;
            s = s[..plus];
        }
        if (s.Length == 0) return false;

        int dash = s.IndexOf('-');
        string core = dash >= 0 ? s[..dash] : s;
        string[] parts = core.Split('.');
        if (parts.Length != 3 ||
            !TryParseCoreInt(parts[0], out int major) ||
            !TryParseCoreInt(parts[1], out int minor) ||
            !TryParseCoreInt(parts[2], out int patch))
            return false;

        string[] pre = [];
        if (dash >= 0)
        {
            string preText = s[(dash + 1)..];
            if (preText.Length == 0) return false;
            pre = preText.Split('.');
            foreach (var id in pre)
            {
                if (id.Length == 0 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
                    return false;
                if (IsNumericId(id) && id.Length > 1 && id[0] == '0')
                    return false;
            }
        }

        version = new SemVer(major, minor, patch, pre);
        normalized = s;
        return true;
    }

    private static bool TryParseCoreInt(string s, out int value)
    {
        value = 0;
        if (s.Length == 0 || (s.Length > 1 && s[0] == '0')) return false;
        return int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    private static bool IsNumericId(string s) => s.Length > 0 && s.All(char.IsAsciiDigit);

    private readonly record struct SemVer(int Major, int Minor, int Patch, string[] PreRelease) : IComparable<SemVer>
    {
        public int CompareTo(SemVer other)
        {
            int c = Major.CompareTo(other.Major);
            if (c != 0) return c;
            c = Minor.CompareTo(other.Minor);
            if (c != 0) return c;
            c = Patch.CompareTo(other.Patch);
            if (c != 0) return c;
            if (PreRelease.Length == 0 && other.PreRelease.Length == 0) return 0;
            if (PreRelease.Length == 0) return 1;
            if (other.PreRelease.Length == 0) return -1;
            int len = Math.Min(PreRelease.Length, other.PreRelease.Length);
            for (int i = 0; i < len; ++i)
            {
                string a = PreRelease[i], b = other.PreRelease[i];
                if (a == b) continue;
                bool aNum = IsNumericId(a), bNum = IsNumericId(b);
                if (aNum && bNum)
                {
                    c = a.Length != b.Length ? a.Length.CompareTo(b.Length) : string.CompareOrdinal(a, b);
                    if (c != 0) return c;
                }
                else if (aNum != bNum)
                {
                    return aNum ? -1 : 1;
                }
                else
                {
                    c = string.CompareOrdinal(a, b);
                    if (c != 0) return c;
                }
            }
            return PreRelease.Length.CompareTo(other.PreRelease.Length);
        }
    }
}
