using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace RouteProtect.Core;

// Only explicitly constructed messages are safe to display. Parser exceptions may contain credentials.
internal sealed class AdapterError(string message, GuardIssue issue = GuardIssue.None) : InvalidOperationException(message)
{
    internal GuardIssue Issue { get; } = issue;
}

internal static class ConfigReader
{
    public const int MaxBytes = 4 * 1024 * 1024;

    public static JsonObject Json(string text)
    {
        var options = new JsonDocumentOptions { MaxDepth = 32, AllowDuplicateProperties = false };
        return JsonNode.Parse(text, documentOptions: options) as JsonObject
            ?? throw new AdapterError(L10n.T(
                "配置或控制接口没有返回有效对象。",
                "Configuration or controller API did not return a valid JSON object.",
                "Конфигурация или API управления не вернули корректный JSON-объект."));
    }

    // Scalar values remain strings, including numeric passwords. No CLR type deserialization,
    // aliases, merges or implicit conversions from YAML. Reject ambiguous keys and documents.
    public static JsonObject Yaml(string text)
    {
        var parser = new Parser(new StringReader(text));
        parser.Consume<StreamStart>();
        parser.Consume<DocumentStart>();
        var remaining = 100_000;
        var result = ReadNode(0) as JsonObject ?? throw new AdapterError(L10n.T(
            "没有找到 Mihomo 运行配置。",
            "No valid Mihomo runtime configuration was found.",
            "Не найдена корректная конфигурация Mihomo."));
        parser.Consume<DocumentEnd>();
        parser.Consume<StreamEnd>();
        return result;

        JsonNode? ReadNode(int depth)
        {
            if (depth > 32 || --remaining < 0)
                throw new AdapterError(L10n.T(
                    "配置过大或嵌套过深。",
                    "Configuration is too large or nested too deeply.",
                    "Конфигурация слишком велика или имеет чрезмерную вложенность."));
            if (parser.Current is AnchorAlias || parser.Current is NodeEvent e && (!e.Tag.IsEmpty || !e.Anchor.IsEmpty))
                throw new AdapterError(L10n.T(
                    "暂不支持带有标签或锚点的 YAML。请选择展开后的运行配置。",
                    "YAML with tags or anchors is not supported. Please select the expanded runtime config.",
                    "YAML с тегами или якорями не поддерживается. Выберите развёрнутую рабочую конфигурацию."));
            if (parser.TryConsume<Scalar>(out var value))
                return value.Style == ScalarStyle.Plain && value.Value is "" or "null" or "Null" or "NULL" or "~"
                    ? null : JsonValue.Create(value.Value);
            if (parser.TryConsume<SequenceStart>(out _))
            {
                var list = new JsonArray();
                while (!parser.TryConsume<SequenceEnd>(out _))
                    list.Add(ReadNode(depth + 1));
                return list;
            }
            parser.Consume<MappingStart>();
            var map = new JsonObject();
            while (!parser.TryConsume<MappingEnd>(out _))
            {
                if (parser.Current is AnchorAlias)
                    throw new AdapterError(L10n.T(
                        "暂不支持带有标签或锚点的 YAML。请选择展开后的运行配置。",
                        "YAML with tags or anchors is not supported. Please select the expanded runtime config.",
                        "YAML с тегами или якорями не поддерживается. Выберите развёрнутую рабочую конфигурацию."));
                var key = parser.Consume<Scalar>();
                if (!key.Tag.IsEmpty || !key.Anchor.IsEmpty || key.Value == "<<" || map.ContainsKey(key.Value))
                    throw new AdapterError(L10n.T(
                        "配置中存在重复键、标签或合并规则。",
                        "Configuration contains duplicate keys, tags, or YAML merge rules.",
                        "Конфигурация содержит дублирующиеся ключи, теги или правила слияния YAML."));
                map.Add(key.Value, ReadNode(depth + 1));
            }
            return map;
        }
    }

    public static string Text(this JsonObject map, string name) =>
        map[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : "";

    public static string Required(this JsonObject map, string name)
    {
        var s = map.Text(name);
        if (string.IsNullOrWhiteSpace(s) || s.Length > 4096 || s.Any(char.IsControl))
            throw new AdapterError(L10n.T(
                "节点或运行配置缺少必要参数。",
                "Node or runtime configuration is missing required fields.",
                "В конфигурации узла или клиента отсутствуют обязательные параметры."));
        return s;
    }

    public static int Port(this JsonObject map, string name)
    {
        if (map[name] is not JsonValue v
            || !int.TryParse(v.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out int p)
            || p is < 0 or > 65535)
            throw new AdapterError(L10n.T(
                "配置中的网络端口无效。",
                "Invalid network port in configuration.",
                "Некорректный сетевой порт в конфигурации."));
        return p;
    }

    public static bool Flag(this JsonObject map, string name)
    {
        if (map[name] is null) return false;
        if (map[name] is JsonValue v && bool.TryParse(v.ToString(), out bool b)) return b;
        throw new AdapterError(L10n.T(
            "配置中的开关值无效。",
            "Invalid boolean flag in configuration.",
            "Некорректное логическое значение в конфигурации."));
    }
}
