using System.Globalization;

namespace RouteProtect.Core;

public enum AppLanguage
{
    Zh = 0,
    En = 1,
    Ru = 2
}

public static class L10n
{
    private static int current = (int)DetectSystemLanguage();

    public static AppLanguage Current => (AppLanguage)Volatile.Read(ref current);

    public static event Action<AppLanguage>? LanguageChanged;

    public static AppLanguage DetectSystemLanguage()
    {
        var ui = CultureInfo.CurrentUICulture;
        if (ui is null || string.IsNullOrWhiteSpace(ui.Name))
            ui = CultureInfo.InstalledUICulture;
        return FromCultureName(ui?.Name);
    }

    internal static AppLanguage FromCultureName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return AppLanguage.En;
        string trimmed = name.Trim();
        if (trimmed.Equals("zh", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("zh-", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("zh_", StringComparison.OrdinalIgnoreCase))
            return AppLanguage.Zh;
        if (trimmed.Equals("ru", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("ru-", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("ru_", StringComparison.OrdinalIgnoreCase))
            return AppLanguage.Ru;
        return AppLanguage.En;
    }

    public static AppLanguage Resolve(string? setting)
    {
        string normalized = NormalizeSetting(setting);
        return normalized switch
        {
            "zh" => AppLanguage.Zh,
            "en" => AppLanguage.En,
            "ru" => AppLanguage.Ru,
            _ => DetectSystemLanguage()
        };
    }

    public static string NormalizeSetting(string? setting)
    {
        if (string.IsNullOrWhiteSpace(setting)) return "";
        string s = setting.Trim().ToLowerInvariant();
        if (s is "" or "auto" or "system") return "";
        if (s == "zh" || s.StartsWith("zh-", StringComparison.Ordinal) || s.StartsWith("zh_", StringComparison.Ordinal))
            return "zh";
        if (s == "ru" || s.StartsWith("ru-", StringComparison.Ordinal) || s.StartsWith("ru_", StringComparison.Ordinal))
            return "ru";
        if (s == "en" || s.StartsWith("en-", StringComparison.Ordinal) || s.StartsWith("en_", StringComparison.Ordinal))
            return "en";
        return "";
    }

    public static void SetLanguage(string? setting) => SetLanguage(Resolve(setting));

    public static void SetLanguage(AppLanguage lang)
    {
        int next = lang is AppLanguage.Zh or AppLanguage.En or AppLanguage.Ru ? (int)lang : (int)AppLanguage.En;
        int prev = Interlocked.Exchange(ref current, next);
        if (prev != next) LanguageChanged?.Invoke((AppLanguage)next);
    }

    public static string T(string zh, string en, string ru) => Current switch
    {
        AppLanguage.En => en,
        AppLanguage.Ru => ru,
        _ => zh
    };

    public static string Code(AppLanguage lang) => lang switch
    {
        AppLanguage.En => "en",
        AppLanguage.Ru => "ru",
        _ => "zh"
    };
}
