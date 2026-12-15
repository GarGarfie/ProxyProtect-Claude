using System.Globalization;

namespace RouteProtect.Core;

public static class LocationFormatter
{
    private static readonly Dictionary<string, string> Countries = new(StringComparer.OrdinalIgnoreCase)
    {
        ["TW"] = "台湾", ["HK"] = "香港", ["MO"] = "澳门", ["JP"] = "日本", ["US"] = "美国",
        ["SG"] = "新加坡", ["KR"] = "韩国", ["GB"] = "英国", ["UK"] = "英国", ["DE"] = "德国", ["FR"] = "法国",
        ["NL"] = "荷兰", ["CA"] = "加拿大", ["AU"] = "澳大利亚", ["NZ"] = "新西兰", ["CH"] = "瑞士",
        ["SE"] = "瑞典", ["NO"] = "挪威", ["FI"] = "芬兰", ["DK"] = "丹麦", ["IE"] = "爱尔兰",
        ["IT"] = "意大利", ["ES"] = "西班牙", ["PL"] = "波兰", ["AT"] = "奥地利", ["BE"] = "比利时",
        ["CZ"] = "捷克", ["PT"] = "葡萄牙", ["RO"] = "罗马尼亚", ["TR"] = "土耳其", ["IL"] = "以色列",
        ["AE"] = "阿联酋", ["IN"] = "印度", ["TH"] = "泰国", ["MY"] = "马来西亚", ["VN"] = "越南",
        ["PH"] = "菲律宾", ["ID"] = "印度尼西亚", ["BR"] = "巴西", ["MX"] = "墨西哥", ["AR"] = "阿根廷",
        ["CL"] = "智利", ["ZA"] = "南非", ["RU"] = "俄罗斯", ["UA"] = "乌克兰", ["CN"] = "中国",
        ["BG"] = "保加利亚", ["GR"] = "希腊", ["HU"] = "匈牙利", ["SK"] = "斯洛伐克", ["SI"] = "斯洛文尼亚",
        ["HR"] = "克罗地亚", ["RS"] = "塞尔维亚", ["EE"] = "爱沙尼亚", ["LV"] = "拉脱维亚", ["LT"] = "立陶宛",
        ["IS"] = "冰岛", ["LU"] = "卢森堡", ["CY"] = "塞浦路斯", ["MT"] = "马耳他", ["MD"] = "摩尔多瓦",
        ["AL"] = "阿尔巴尼亚", ["BA"] = "波黑", ["MK"] = "北马其顿", ["ME"] = "黑山", ["BY"] = "白俄罗斯",
        ["GE"] = "格鲁吉亚", ["AM"] = "亚美尼亚", ["AZ"] = "阿塞拜疆", ["KZ"] = "哈萨克斯坦", ["UZ"] = "乌兹别克斯坦",
        ["KG"] = "吉尔吉斯斯坦", ["MN"] = "蒙古", ["SA"] = "沙特阿拉伯", ["QA"] = "卡塔尔", ["KW"] = "科威特",
        ["BH"] = "巴林", ["OM"] = "阿曼", ["JO"] = "约旦", ["LB"] = "黎巴嫩", ["IQ"] = "伊拉克",
        ["IR"] = "伊朗", ["SY"] = "叙利亚", ["EG"] = "埃及", ["MA"] = "摩洛哥", ["TN"] = "突尼斯",
        ["DZ"] = "阿尔及利亚", ["NG"] = "尼日利亚", ["KE"] = "肯尼亚", ["GH"] = "加纳", ["ET"] = "埃塞俄比亚",
        ["CO"] = "哥伦比亚", ["PE"] = "秘鲁", ["UY"] = "乌拉圭", ["EC"] = "厄瓜多尔", ["VE"] = "委内瑞拉",
        ["PA"] = "巴拿马", ["CR"] = "哥斯达黎加", ["DO"] = "多米尼加", ["PR"] = "波多黎各", ["CU"] = "古巴",
        ["PK"] = "巴基斯坦", ["BD"] = "孟加拉国", ["LK"] = "斯里兰卡", ["NP"] = "尼泊尔", ["KH"] = "柬埔寨",
        ["LA"] = "老挝", ["MM"] = "缅甸", ["BN"] = "文莱", ["KP"] = "朝鲜", ["AD"] = "安道尔",
        ["LI"] = "列支敦士登", ["MC"] = "摩纳哥", ["SM"] = "圣马力诺", ["GI"] = "直布罗陀", ["IM"] = "马恩岛",
        ["JE"] = "泽西岛", ["GG"] = "根西岛", ["FO"] = "法罗群岛", ["GL"] = "格陵兰", ["BO"] = "玻利维亚",
        ["PY"] = "巴拉圭", ["GT"] = "危地马拉", ["SV"] = "萨尔瓦多", ["HN"] = "洪都拉斯", ["NI"] = "尼加拉瓜",
        ["JM"] = "牙买加", ["TT"] = "特立尼达和多巴哥", ["BS"] = "巴哈马", ["BM"] = "百慕大", ["KY"] = "开曼群岛"
    };

    private static readonly Dictionary<string, string> CountryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Taiwan"] = "台湾", ["Hong Kong"] = "香港", ["Macau"] = "澳门", ["Macao"] = "澳门",
        ["Japan"] = "日本", ["United States"] = "美国", ["Singapore"] = "新加坡",
        ["South Korea"] = "韩国", ["Korea"] = "韩国", ["Republic of Korea"] = "韩国",
        ["United Kingdom"] = "英国", ["Germany"] = "德国", ["France"] = "法国",
        ["Netherlands"] = "荷兰", ["Canada"] = "加拿大", ["Australia"] = "澳大利亚",
        ["New Zealand"] = "新西兰", ["Switzerland"] = "瑞士", ["Sweden"] = "瑞典",
        ["Norway"] = "挪威", ["Finland"] = "芬兰", ["Denmark"] = "丹麦",
        ["Ireland"] = "爱尔兰", ["Italy"] = "意大利", ["Spain"] = "西班牙",
        ["Poland"] = "波兰", ["Austria"] = "奥地利", ["Belgium"] = "比利时",
        ["Czechia"] = "捷克", ["Czech Republic"] = "捷克", ["Portugal"] = "葡萄牙",
        ["Romania"] = "罗马尼亚", ["Turkey"] = "土耳其", ["Israel"] = "以色列",
        ["United Arab Emirates"] = "阿联酋", ["India"] = "印度", ["Thailand"] = "泰国",
        ["Malaysia"] = "马来西亚", ["Vietnam"] = "越南", ["Philippines"] = "菲律宾",
        ["Indonesia"] = "印度尼西亚", ["Brazil"] = "巴西", ["Mexico"] = "墨西哥",
        ["Argentina"] = "阿根廷", ["Chile"] = "智利", ["South Africa"] = "南非",
        ["Russia"] = "俄罗斯", ["Ukraine"] = "乌克兰", ["China"] = "中国"
    };

    private static readonly Dictionary<string, string> Cities = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Hsinchu"] = "新竹市", ["Hsinchu City"] = "新竹市",
        ["Taipei"] = "台北市", ["Taipei City"] = "台北市",
        ["New Taipei"] = "新北市", ["New Taipei City"] = "新北市",
        ["Taichung"] = "台中市", ["Taichung City"] = "台中市",
        ["Taoyuan"] = "桃园市", ["Taoyuan City"] = "桃园市",
        ["Kaohsiung"] = "高雄市", ["Kaohsiung City"] = "高雄市",
        ["Tainan"] = "台南市", ["Tainan City"] = "台南市",
        ["Keelung"] = "基隆市", ["Keelung City"] = "基隆市",
        ["Changhua"] = "彰化县",
        ["Tokyo"] = "东京", ["Osaka"] = "大阪", ["Saitama"] = "埼玉", ["Chiba"] = "千叶",
        ["Seoul"] = "首尔", ["Busan"] = "釜山",
        ["Singapore"] = "新加坡", ["Hong Kong"] = "香港", ["Macau"] = "澳门", ["Macao"] = "澳门",
        ["Los Angeles"] = "洛杉矶", ["San Jose"] = "圣何塞", ["Santa Clara"] = "圣克拉拉",
        ["San Francisco"] = "旧金山", ["Seattle"] = "西雅图", ["Phoenix"] = "菲尼克斯",
        ["Dallas"] = "达拉斯", ["Chicago"] = "芝加哥", ["New York"] = "纽约",
        ["Ashburn"] = "阿什本", ["Miami"] = "迈阿密", ["Atlanta"] = "亚特兰大",
        ["Denver"] = "丹佛", ["Fremont"] = "弗里蒙特", ["Mountain View"] = "山景城",
        ["Palo Alto"] = "帕洛阿尔托", ["Sunnyvale"] = "森尼韦尔",
        ["Las Vegas"] = "拉斯维加斯", ["Portland"] = "波特兰", ["Boston"] = "波士顿",
        ["London"] = "伦敦", ["Manchester"] = "曼彻斯特",
        ["Frankfurt"] = "法兰克福", ["Frankfurt am Main"] = "法兰克福",
        ["Munich"] = "慕尼黑", ["München"] = "慕尼黑", ["Berlin"] = "柏林",
        ["Amsterdam"] = "阿姆斯特丹", ["Paris"] = "巴黎", ["Marseille"] = "马赛",
        ["Zurich"] = "苏黎世", ["Zürich"] = "苏黎世",
        ["Sydney"] = "悉尼", ["Melbourne"] = "墨尔本", ["Brisbane"] = "布里斯班",
        ["Toronto"] = "多伦多", ["Vancouver"] = "温哥华", ["Montreal"] = "蒙特利尔",
        ["Bangkok"] = "曼谷", ["Kuala Lumpur"] = "吉隆坡", ["Manila"] = "马尼拉",
        ["Jakarta"] = "雅加达", ["Mumbai"] = "孟买", ["Dublin"] = "都柏林",
        ["Stockholm"] = "斯德哥尔摩", ["Warsaw"] = "华沙", ["Milan"] = "米兰",
        ["Rome"] = "罗马", ["Madrid"] = "马德里", ["Vienna"] = "维也纳",
        ["Brussels"] = "布鲁塞尔", ["Istanbul"] = "伊斯坦布尔", ["Dubai"] = "迪拜",
        ["Sao Paulo"] = "圣保罗", ["São Paulo"] = "圣保罗"
    };

    public static string CountryName(string? countryCode, string? countryName = null)
    {
        var code = countryCode?.Trim();
        if (!string.IsNullOrEmpty(code) && Countries.TryGetValue(code, out var zh))
            return zh;
        var name = countryName?.Trim();
        if (!string.IsNullOrEmpty(name))
            return CountryNames.TryGetValue(name, out var zhName) ? zhName : name;
        if (!string.IsNullOrEmpty(code))
        {
            string upper = code.ToUpperInvariant();
            if (upper.Length == 2 && char.IsAsciiLetterUpper(upper[0]) && char.IsAsciiLetterUpper(upper[1]))
            {
                try
                {
                    var region = new RegionInfo(upper);
                    if (!string.IsNullOrWhiteSpace(region.DisplayName))
                        return region.DisplayName;
                }
                catch { }
            }
            return upper;
        }
        return "";
    }

    internal static string CityName(string? cityName)
    {
        var name = cityName?.Trim();
        if (string.IsNullOrEmpty(name)) return "";
        return Cities.TryGetValue(name, out var zh) ? zh : name;
    }

    internal static string Format(string? countryCode, string? countryName, string? regionName, string? cityName)
    {
        string country = CountryName(countryCode, countryName);
        string rawCity = !string.IsNullOrWhiteSpace(cityName) ? cityName.Trim()
            : !string.IsNullOrWhiteSpace(regionName) ? regionName.Trim() : "";
        string city = CityName(rawCity);
        if (country.Length > 0 && city.Length > 0)
        {
            if (city.Equals(country, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(countryName) && rawCity.Equals(countryName.Trim(), StringComparison.OrdinalIgnoreCase)) ||
                (CountryNames.TryGetValue(rawCity, out var asCountry) && asCountry == country))
                return country;
            return $"{country} · {city}";
        }
        return country.Length > 0 ? country : city;
    }
}
