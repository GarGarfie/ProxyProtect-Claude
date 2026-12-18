using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Windows;
using System.Windows.Media;
using RouteProtect.Core;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private sealed record NodeMetric(string Label, string Value, string Note, Brush Ink, double Size = 20);
    private sealed record NodeSignal(string Text, Brush Fill, Brush Ink);
    private sealed record AssessmentLine(string Label, NodeSignal[] Signals, string Detail);
    private IReadOnlyList<NodeRiskFactor> _displayedFactors = [];
    private sealed record NodeSection(string Title, NodeRiskFactor[] Fields);
    private sealed record NodeView(string Ip, string Country, int Asn, string Tier, ExitIntelSnapshot Intel,
        DateTimeOffset? Stamp, NodeRatings Route, IpStabilityReport? Stability, int Days, AppLanguage Language);
    private NodeView? _nodeView;

    private void OpenIpFinal(object sender, RoutedEventArgs e) => OpenLookupSite("https://ipfinal.com/");
    private void OpenIpip(object sender, RoutedEventArgs e) => OpenLookupSite("https://ipip.la/");

    private void OpenLookupSite(string url)
    {
        // Only open a public home page. Never append the tunnel's IP, the proxy or an authentication URL.
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch { Notify(T("无法启动默认浏览器。", "Could not open the default browser.", "Не удалось открыть браузер по умолчанию.")); }
    }

    private void RenderNodeDetails()
    {
        bool live = Verified(_state) is GuardState.Protected or GuardState.Audit;
        bool ready = live && !_state.LastKnownExit.HasValue && IPAddress.TryParse(_state.Ip, out _);
        DetailNode.Text = live ? Display(_state.Node, T("当前节点", "Current node", "Текущий узел"))
            : T("暂无已验证的节点", "No verified node", "Нет проверенного узла");
        DetailMode.Text = live ? ModeLabel(Saved, _state.Mode) + "   ·   127.0.0.1:" + _state.TunnelPort
            : T("专用通道就绪后会自动展示出口和评分。", "Exit details and scores appear when the dedicated tunnel is ready.",
                "Сведения и оценки появятся после подключения выделенного туннеля.");
        DetailIp.Text = ready ? _state.Ip : "—";
        var country = Display(LocationFormatter.CountryName(_state.Country), "—");
        bool mismatch = _state.ExitIntel.RawGeoCountryCode is { Length: 2 } raw &&
            !raw.Equals(_state.Country, StringComparison.OrdinalIgnoreCase);
        DetailRegion.Text = ready ? mismatch || _state.Location == _state.Country ? country : Display(_state.Location, country) : "—";
        DetailRegion.ToolTip = ready && mismatch ? _state.Location : null;
        string provider = string.Join(" · ", new[] { _state.Asn > 0 ? $"AS{_state.Asn}" : "", _state.AsnOrg }
            .Where(s => !string.IsNullOrWhiteSpace(s)));
        DetailNetwork.Text = ready ? Display(provider, "—") : "—";
        AssessmentCard.Visibility = ready && _state.SuitabilityFactors.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        AssessmentVerdict.Text = ready ? NodeSuitabilityText.Text : "";
        RenderAssessment(ready ? _state.SuitabilityFactors : []);

        NodeFacts.Visibility = RatingCards.Visibility = ready ? Visibility.Visible : Visibility.Collapsed;
        if (!ready)
        {
            _nodeView = null;
            DetailSections.ItemsSource = SignalChips.ItemsSource = RatingCards.ItemsSource = null;
            SignalSummary.Text = "";
            if (live) DetailMode.Text += T("   ·   等待核实出口 IP", "   ·   Waiting for exit verification", "   ·   Проверяем IP выхода");
            return;
        }
        // Dashboard ticks also update process counters. Keep the rendered groups stable until their data changes.
        var view = new NodeView(_state.Ip, _state.Country, _state.Asn, _state.AsnTier, _state.ExitIntel,
            _state.ReputationCheckedAt, _state.Ratings, _state.IpStability,
            Saved.RetentionDays is 1 or 7 ? Saved.RetentionDays : 30, L10n.Current);
        if (_nodeView == view) return;
        _nodeView = view;
        RenderNodeFacts(view, mismatch);
    }

    private static (Brush Fill, Brush Ink) AssessmentColors(AssessmentTone tone) => tone switch
    {
        AssessmentTone.Normal => (InfoFill, InfoInk),
        AssessmentTone.Risk => (ErrorFill, ErrorInk),
        AssessmentTone.Caution => (WarnFill, WarnInk),
        _ => (MutedFill, MutedInk)
    };

    private static NodeSignal ToSignal(AssessmentTag tag)
    {
        var (fill, ink) = AssessmentColors(tag.Tone);
        return new(tag.Text, fill, ink);
    }

    private void RenderAssessment(IReadOnlyList<NodeRiskFactor> factors)
    {
        if (ReferenceEquals(_displayedFactors, factors) || (_displayedFactors.Count == factors.Count &&
            _displayedFactors.Zip(factors).All(p => p.First.Label == p.Second.Label && p.First.Detail == p.Second.Detail &&
                p.First.Tags.SequenceEqual(p.Second.Tags)))) return;

        _displayedFactors = factors;
        AssessmentRows.ItemsSource = factors.SelectMany(factor =>
        {
            IEnumerable<AssessmentTag> tags = factor.Tags.Count > 0 ? factor.Tags : [new(factor.Detail, AssessmentTone.Neutral)];
            return tags.GroupBy(tag => tag.Row ?? factor.Label)
                .Select(group => new AssessmentLine(group.Key, group.Select(ToSignal).ToArray(), factor.Detail));
        }).ToArray();
    }

    private void RenderNodeFacts(NodeView view, bool mismatch)
    {
        var i = view.Intel;
        var route = view.Route;
        var history = view.Stability;
        int hours = Math.Min(48, 24 * view.Days);
        var missing = T("暂无数据", "No data", "Нет данных");
        string routeLabel = route.State switch
        {
            RatingState.Pending => T("查询中…", "Checking…", "Проверка…"),
            RatingState.Limited => T("查询受限", "Rate limited", "Лимит запросов"),
            RatingState.Ready => route.Prefix,
            _ => missing
        };
        var riskInk = AssessmentColors(ExitPolicy.RiskScoreTone(i.RiskScore)).Ink;
        RatingCards.ItemsSource = new NodeMetric[]
        {
            new("proxycheck.io  ·  " + T("风险分", "Risk", "Риск"), i.RiskScore is int score ? $"{score} / 100" : missing,
                i.AbuseCount is long count ? T($"滥用记录 {count:N0} 次", $"Abuse reports · {count:N0}", $"Жалобы · {count:N0}")
                    : T("滥用记录未知", "Reports unknown", "Нет данных о жалобах"), riskInk),
            new("RIPEstat  ·  BGP", routeLabel, Display(route.Origins, T("路由前缀与起源 ASN", "Prefix and origin ASN", "Префикс и исходная AS")), InfoInk, 16),
            new(T("出口稳定性 · 本机", "Exit history · local", "История IP · локально"),
                history == null ? missing : T($"{hours} 小时 · {history.Distinct48h} 个 IP", $"{hours} h · {history.Distinct48h} IPs", $"{hours} ч · {history.Distinct48h} IP"),
                history == null ? "—" : view.Days == 1 ? T("仅保留 1 天", "1 day retained", "Хранение 1 день")
                    : T($"近 {view.Days} 天共 {history.Distinct30d} 个 IP", $"{view.Days} days · {history.Distinct30d} IPs", $"{view.Days} дней · {history.Distinct30d} IP"),
                history?.Warning == true ? WarnInk : InfoInk, 17)
        };
        static NodeSignal Flag(string name, bool? present) => present switch
        {
            true => new(name + T(" · 命中", " · Yes", " · Да"), ErrorFill, ErrorInk),
            false => new(name + T(" · 未命中", " · No", " · Нет"), InfoFill, InfoInk),
            null => new(name + T(" · 未知", " · Unknown", " · Нет данных"), MutedFill, MutedInk)
        };
        SignalChips.ItemsSource = new NodeSignal[]
        {
            Flag(T("代理", "Proxy", "Прокси"), i.Proxy), Flag("VPN", i.Vpn), Flag("Tor", i.Tor),
            Flag(T("托管", "Hosting", "Хостинг"), i.Hosting), Flag(T("匿名网络", "Anonymous", "Анонимная сеть"), i.Anonymous),
            Flag(T("爬虫", "Scraper", "Сбор данных"), i.Scraper), Flag(T("受入侵", "Compromised", "Взломан"), i.Compromised)
        };
        SignalSummary.Text = T("标记针对出口 IP，无法据此认定本机行为。未命中仅表示该来源未报告此特征。",
            "Flags describe the exit IP. They do not identify this device’s activity. “No” means this source did not report the flag.",
            "Признаки относятся к IP выхода, а не к действиям на этом компьютере. «Нет» означает, что источник не указал этот признак.");

        static string Stamp(DateTimeOffset? at) => at?.ToLocalTime().ToString("yyyy-MM-dd HH:mm zzz") ?? "";
        static string Join(params string[] values) => string.Join(" · ", values.Where(v => v.Length > 0).Distinct());
        static NodeRiskFactor Row(string name, string? value) => new(name, string.IsNullOrWhiteSpace(value) ? "—" : value);
        var asnMatch = route.State == RatingState.Ready && view.Asn > 0
            ? route.Origins.Split(", ").Contains($"AS{view.Asn}")
                ? T("起源包含此 ASN", "ASN in origins", "AS среди источников")
                : T("来源不一致", "Sources differ", "Данные различаются")
            : "";
        var geo = mismatch ? T("国家或地区不同", "Countries differ", "Страны различаются") :
            view.Country.Length == 2 && i.RawGeoCountryCode.Length == 2 ? T("一致", "Matched", "Совпадают") : "";
        string type = i.NetworkType switch
        {
            "Residential" => T("住宅", "Residential", "Домашняя сеть"),
            "Business" => T("企业", "Business", "Организация"),
            "Hosting" => T("托管", "Hosting", "Хостинг"),
            "Wireless" => T("无线", "Wireless", "Беспроводная сеть"),
            _ => i.NetworkType
        };

        DetailSections.ItemsSource = new NodeSection[]
        {
            new(T("网络归属", "Network ownership", "Сеть и оператор"), [
                Row(T("地址类型", "Address type", "Тип адреса"), Join(view.Ip.Contains(':') ? "IPv6" : "IPv4", type)),
                Row(T("网络分类", "Network class", "Класс сети"), ExitPolicy.DisplayTier(view.Tier)),
                Row(T("服务商", "Provider", "Провайдер"), i.Provider),
                Row(T("所属组织", "Organisation", "Организация"), i.Organisation),
                Row(T("代理运营方", "Proxy operator", "Оператор прокси"), i.OperatorName),
                Row(T("主机名", "Hostname", "Имя хоста"), i.Hostname),
                Row(T("IP 范围", "IP range", "Диапазон IP"), i.NetworkRange),
                Row(T("ASN 交叉核对", "ASN cross-check", "Сравнение AS"), asnMatch)
            ]),
            new(T("地理与时区 · 估算", "Location and time zone · estimated", "География и часовой пояс · оценка"), [
                Row(T("洲与国家", "Continent / country", "Континент и страна"), Join(i.Continent, LocationFormatter.CountryName(i.RawGeoCountryCode, i.Country))),
                Row(T("地区", "Region", "Регион"), Join(i.Region, i.RegionCode)),
                Row(T("城市", "City", "Город"), i.City),
                Row(T("邮政编码", "Postal code", "Почтовый индекс"), i.PostalCode),
                Row(T("纬度 / 经度", "Lat / lon", "Широта / долгота"), i.Latitude is double lat && i.Longitude is double lon
                    ? FormattableString.Invariant($"{lat:0.####} / {lon:0.####}") : ""),
                Row(T("出口时区", "Exit time zone", "Часовой пояс"), i.TimeZone),
                Row(T("货币", "Currency", "Валюта"), i.CurrencyCode),
                Row(T("地区交叉核对", "Country check", "Сравнение стран"), geo)
            ]),
            new(T("信誉与使用规模", "Reputation and usage", "Репутация и использование"), [
                Row(T("检测置信分", "Detection confidence", "Уверенность"), i.Confidence is int confidence ? $"{confidence} / 100" : ""),
                Row(T("特征命中次数", "Detection count", "Обнаружений"), i.TimesSeen?.ToString("N0")),
                Row(T("首次命中特征", "First flag", "Первая отметка"), Stamp(i.FirstSeen)),
                Row(T("最近命中特征", "Last flag", "Последняя отметка"), Stamp(i.LastSeen)),
                Row(T("历史标记", "Previous flag", "Предыдущая отметка"), i.Delisted switch
                {
                    true => T("已移除", "Delisted", "Снята"),
                    false => T("未移除", "Not delisted", "Не снята"),
                    _ => ""
                }),
                Row(i.Delisted == false ? T("预计移除时间", "Expected removal", "План снятия")
                    : T("移除时间", "Delisted on", "Дата снятия"), i.Delisted.HasValue ? Stamp(i.DelistTime) : ""),
                Row(T("IP 设备数估算", "Devices on IP (est.)", "Устройств на IP (оценка)"), i.AddressDevices?.ToString("N0")),
                Row(T("子网设备数估算", "Subnet devices (est.)", "Устройств в подсети (оценка)"), i.SubnetDevices?.ToString("N0"))
            ]),
            new(T("数据时间 · 本地时区", "Timestamps · local", "Время · местное"), [
                Row(T("来源更新时间", "Provider update", "Обновление данных"), Stamp(i.LastUpdated)),
                Row("proxycheck.io", Stamp(view.Stamp)),
                Row("RIPEstat", Stamp(route.CheckedAt)),
                Row(T("本机统计范围", "Local history", "Период истории"), T($"最近 {view.Days} 天内的记录",
                    $"Up to {view.Days} days", $"До {view.Days} дн.")),
                Row(T("当前 IP 首条记录", "First local record", "Первая запись IP"), Stamp(history?.FirstRecordUtc)),
                Row(T("当前 IP 最近记录", "Latest local record", "Последняя запись IP"), Stamp(history?.LastRecordUtc)),
                Row(T("当前 IP 记录数", "Records for this IP", "Записей IP"), history?.CurrentIpRecords.ToString()),
                Row(T("缺失字段", "Missing fields", "Нет сведений"), T("— 表示来源未提供", "— means unavailable", "— нет данных"))
            ])
        };
    }
}
