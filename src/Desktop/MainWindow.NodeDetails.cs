using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Windows;
using System.Windows.Media;
using RouteProtect.Core;
using static RouteProtect.Core.L10n;

namespace RouteProtect.Desktop;

public partial class MainWindow
{
    private sealed record RatingCard(string Source, string Metric, string Value, string Note,
        int? Score, DateTimeOffset? CheckedAt, Brush Ink, Brush Meter)
    {
        public string Scale => Score.HasValue ? " / 100" : "";
        public double Size => Score.HasValue ? 28 : 15;
        public double Fraction => (Score ?? 0) / 100d;
        public string Stamp => CheckedAt?.ToLocalTime().ToString("MM-dd HH:mm") ?? "";
        public string? TimeDetail => CheckedAt?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz");
        public Visibility ShowStamp => CheckedAt.HasValue ? Visibility.Visible : Visibility.Collapsed;
        public string Description => $"{Source} · {Metric} · {Value}{Scale} · {Note} · {Stamp}";
    }

    private void EditRatingKeys(object sender, RoutedEventArgs args)
    {
        if (_controller is null) return;
        var window = new RatingCredentialsWindow { Owner = this };
        if (window.ShowDialog() == true)
            Notify(T("评分来源已更新。连接就绪后将自动查询。", "Sources saved. Scores update automatically when connected.",
                "Источники сохранены. После подключения оценки обновятся автоматически."));
    }

    private void RenderNodeDetails()
    {
        bool live = Verified(_state) is GuardState.Protected or GuardState.Audit;
        bool ready = live && IPAddress.TryParse(_state.Ip, out _);
        DetailNode.Text = live ? Display(_state.Node, T("当前节点", "Current node", "Текущий узел"))
            : T("暂无已验证的节点", "No verified node", "Нет проверенного узла");
        DetailMode.Text = live ? ModeLabel(Saved, _state.Mode) + "   ·   127.0.0.1:" + _state.TunnelPort
            : T("专用通道就绪后会自动展示出口和评分。", "Exit details and scores appear when the dedicated tunnel is ready.",
                "Сведения и оценки появятся после подключения выделенного туннеля.");
        DetailIp.Text = ready ? _state.Ip : "—";
        var country = Display(LocationFormatter.CountryName(_state.Country), "—");
        bool mismatch = _state.ExitIntel.RawGeoCountryCode is { Length: 2 } raw &&
            !raw.Equals(_state.Country, StringComparison.OrdinalIgnoreCase);
        DetailRegion.Text = ready ? mismatch ? country : Display(_state.Location, country) : "—";
        DetailRegion.ToolTip = ready && mismatch ? _state.Location : null;
        string provider = string.Join(" · ", new[] { _state.Asn > 0 ? $"AS{_state.Asn}" : "", _state.AsnOrg }
            .Where(s => !string.IsNullOrWhiteSpace(s)));
        DetailNetwork.Text = ready ? Display(provider, "—") : "—";
        AssessmentCard.Visibility = ready && _state.SuitabilityFactors.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        AssessmentVerdict.Text = ready ? NodeSuitabilityText.Text : "";
        if (!ready) AssessmentRows.ItemsSource = null;
        else if (AssessmentRows.ItemsSource is not IReadOnlyList<NodeRiskFactor> rows || !rows.SequenceEqual(_state.SuitabilityFactors))
            AssessmentRows.ItemsSource = _state.SuitabilityFactors;

        var intel = _state.ExitIntel;
        var proxy = new ProviderRating(intel.RiskScore.HasValue ? RatingState.Ready : RatingState.Unavailable,
            intel.RiskScore, _state.ReputationCheckedAt);
        var abuse = _state.Ratings.AbuseIpDb;
        RatingCard[] cards =
        [
            Card("proxycheck.io", T("IP 风险分", "IP risk", "Риск IP"), proxy,
                intel.AbuseCount is long count ? T($"滥用记录 {count} 次", $"Abuse reports · {count}", $"Жалоб на IP · {count}")
                    : T("滥用记录未知", "Reports unknown", "Нет данных о жалобах")),
            Card("Scamalytics", T("欺诈风险分", "Fraud risk", "Риск мошенничества"), _state.Ratings.Scamalytics,
                T("基于 IP 欺诈活动", "IP fraud signals", "Признаки мошенничества")),
            Card("AbuseIPDB", T("滥用置信分", "Abuse confidence", "Достоверность жалоб"), abuse,
                abuse.Reports is int reports ? T($"近 30 天举报 {reports} 次", $"30-day reports · {reports}", $"Жалоб за 30 дней · {reports}")
                    : T("举报次数未知", "Reports unknown", "Нет данных о жалобах"))
        ];
        if (RatingCards.ItemsSource is not RatingCard[] old || !old.SequenceEqual(cards))
            RatingCards.ItemsSource = cards;

        RatingCard Card(string source, string metric, ProviderRating result, string note)
        {
            if (ready && result is { State: RatingState.Ready, Score: int score })
            {
                // Additional sources have their own scales. Don't apply proxycheck's policy thresholds.
                Brush ink = source != "proxycheck.io" ? InfoInk :
                    score >= 85 ? ErrorInk : score >= 50 ? WarnInk : OkInk;
                return new(source, metric, score.ToString(), note, score, result.CheckedAt, ink, ink);
            }
            if (live && _state.LastKnownExit.HasValue)
                return new(source, metric, T("出口暂未核实", "Exit unverified", "Выход не проверен"),
                    T("稍后自动重试", "Will retry automatically", "Повторим автоматически"), null, null, WarnInk, WarnInk);
            var (label, hint) = !ready
                ? (live ? T("正在核验", "Verifying", "Проверка") : T("未连接", "Offline", "Нет связи"),
                    T("等待出口 IP", "Waiting for exit IP", "Ожидание внешнего IP"))
                : result.State switch
                {
                    RatingState.NotConfigured => (T("未配置", "Not configured", "Не настроено"),
                        T("需个人 API 密钥", "Personal API key required", "Нужен личный ключ API")),
                    RatingState.Limited => (T("查询受限", "Rate limited", "Лимит запросов"),
                        T("稍后自动重试", "Will retry later", "Повторим позже")),
                    RatingState.Unauthorized => (T("认证失败", "Access denied", "Нет доступа"),
                        T("请检查密钥和权限", "Check key and access", "Проверьте ключ и права")),
                    RatingState.Pending => (T("查询中…", "Checking…", "Запрос…"),
                        T("等待服务响应", "Waiting for response", "Ожидание ответа")),
                    _ => (T("暂无评分", "No score", "Нет оценки"),
                        T("未取得有效分数", "No valid score received", "Нет достоверных данных"))
                };
            return new(source, metric, label, hint, null, null, MutedInk, Brushes.Transparent);
        }
    }
}
