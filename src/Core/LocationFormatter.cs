using System.Globalization;

namespace RouteProtect.Core;

public static class LocationFormatter
{
    private static readonly Dictionary<string, string> CountriesZh = new(StringComparer.OrdinalIgnoreCase)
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

    private static readonly Dictionary<string, string> CountriesEn = new(StringComparer.OrdinalIgnoreCase)
    {
        ["TW"] = "Taiwan", ["HK"] = "Hong Kong", ["MO"] = "Macao", ["JP"] = "Japan", ["US"] = "United States",
        ["SG"] = "Singapore", ["KR"] = "South Korea", ["GB"] = "United Kingdom", ["UK"] = "United Kingdom", ["DE"] = "Germany", ["FR"] = "France",
        ["NL"] = "Netherlands", ["CA"] = "Canada", ["AU"] = "Australia", ["NZ"] = "New Zealand", ["CH"] = "Switzerland",
        ["SE"] = "Sweden", ["NO"] = "Norway", ["FI"] = "Finland", ["DK"] = "Denmark", ["IE"] = "Ireland",
        ["IT"] = "Italy", ["ES"] = "Spain", ["PL"] = "Poland", ["AT"] = "Austria", ["BE"] = "Belgium",
        ["CZ"] = "Czechia", ["PT"] = "Portugal", ["RO"] = "Romania", ["TR"] = "Turkey", ["IL"] = "Israel",
        ["AE"] = "United Arab Emirates", ["IN"] = "India", ["TH"] = "Thailand", ["MY"] = "Malaysia", ["VN"] = "Vietnam",
        ["PH"] = "Philippines", ["ID"] = "Indonesia", ["BR"] = "Brazil", ["MX"] = "Mexico", ["AR"] = "Argentina",
        ["CL"] = "Chile", ["ZA"] = "South Africa", ["RU"] = "Russia", ["UA"] = "Ukraine", ["CN"] = "China",
        ["BG"] = "Bulgaria", ["GR"] = "Greece", ["HU"] = "Hungary", ["SK"] = "Slovakia", ["SI"] = "Slovenia",
        ["HR"] = "Croatia", ["RS"] = "Serbia", ["EE"] = "Estonia", ["LV"] = "Latvia", ["LT"] = "Lithuania",
        ["IS"] = "Iceland", ["LU"] = "Luxembourg", ["CY"] = "Cyprus", ["MT"] = "Malta", ["MD"] = "Moldova",
        ["AL"] = "Albania", ["BA"] = "Bosnia and Herzegovina", ["MK"] = "North Macedonia", ["ME"] = "Montenegro", ["BY"] = "Belarus",
        ["GE"] = "Georgia", ["AM"] = "Armenia", ["AZ"] = "Azerbaijan", ["KZ"] = "Kazakhstan", ["UZ"] = "Uzbekistan",
        ["KG"] = "Kyrgyzstan", ["MN"] = "Mongolia", ["SA"] = "Saudi Arabia", ["QA"] = "Qatar", ["KW"] = "Kuwait",
        ["BH"] = "Bahrain", ["OM"] = "Oman", ["JO"] = "Jordan", ["LB"] = "Lebanon", ["IQ"] = "Iraq",
        ["IR"] = "Iran", ["SY"] = "Syria", ["EG"] = "Egypt", ["MA"] = "Morocco", ["TN"] = "Tunisia",
        ["DZ"] = "Algeria", ["NG"] = "Nigeria", ["KE"] = "Kenya", ["GH"] = "Ghana", ["ET"] = "Ethiopia",
        ["CO"] = "Colombia", ["PE"] = "Peru", ["UY"] = "Uruguay", ["EC"] = "Ecuador", ["VE"] = "Venezuela",
        ["PA"] = "Panama", ["CR"] = "Costa Rica", ["DO"] = "Dominican Republic", ["PR"] = "Puerto Rico", ["CU"] = "Cuba",
        ["PK"] = "Pakistan", ["BD"] = "Bangladesh", ["LK"] = "Sri Lanka", ["NP"] = "Nepal", ["KH"] = "Cambodia",
        ["LA"] = "Laos", ["MM"] = "Myanmar", ["BN"] = "Brunei", ["KP"] = "North Korea", ["AD"] = "Andorra",
        ["LI"] = "Liechtenstein", ["MC"] = "Monaco", ["SM"] = "San Marino", ["GI"] = "Gibraltar", ["IM"] = "Isle of Man",
        ["JE"] = "Jersey", ["GG"] = "Guernsey", ["FO"] = "Faroe Islands", ["GL"] = "Greenland", ["BO"] = "Bolivia",
        ["PY"] = "Paraguay", ["GT"] = "Guatemala", ["SV"] = "El Salvador", ["HN"] = "Honduras", ["NI"] = "Nicaragua",
        ["JM"] = "Jamaica", ["TT"] = "Trinidad and Tobago", ["BS"] = "Bahamas", ["BM"] = "Bermuda", ["KY"] = "Cayman Islands"
    };

    private static readonly Dictionary<string, string> CountriesRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["TW"] = "Тайвань", ["HK"] = "Гонконг", ["MO"] = "Макао", ["JP"] = "Япония", ["US"] = "США",
        ["SG"] = "Сингапур", ["KR"] = "Южная Корея", ["GB"] = "Великобритания", ["UK"] = "Великобритания", ["DE"] = "Германия", ["FR"] = "Франция",
        ["NL"] = "Нидерланды", ["CA"] = "Канада", ["AU"] = "Австралия", ["NZ"] = "Новая Зеландия", ["CH"] = "Швейцария",
        ["SE"] = "Швеция", ["NO"] = "Норвегия", ["FI"] = "Финляндия", ["DK"] = "Дания", ["IE"] = "Ирландия",
        ["IT"] = "Италия", ["ES"] = "Испания", ["PL"] = "Польша", ["AT"] = "Австрия", ["BE"] = "Бельгия",
        ["CZ"] = "Чехия", ["PT"] = "Португалия", ["RO"] = "Румыния", ["TR"] = "Турция", ["IL"] = "Израиль",
        ["AE"] = "ОАЭ", ["IN"] = "Индия", ["TH"] = "Таиланд", ["MY"] = "Малайзия", ["VN"] = "Вьетнам",
        ["PH"] = "Филиппины", ["ID"] = "Индонезия", ["BR"] = "Бразилия", ["MX"] = "Мексика", ["AR"] = "Аргентина",
        ["CL"] = "Чили", ["ZA"] = "ЮАР", ["RU"] = "Россия", ["UA"] = "Украина", ["CN"] = "Китай",
        ["BG"] = "Болгария", ["GR"] = "Греция", ["HU"] = "Венгрия", ["SK"] = "Словакия", ["SI"] = "Словения",
        ["HR"] = "Хорватия", ["RS"] = "Сербия", ["EE"] = "Эстония", ["LV"] = "Латвия", ["LT"] = "Литва",
        ["IS"] = "Исландия", ["LU"] = "Люксембург", ["CY"] = "Кипр", ["MT"] = "Мальта", ["MD"] = "Молдова",
        ["AL"] = "Албания", ["BA"] = "Босния и Герцеговина", ["MK"] = "Северная Македония", ["ME"] = "Черногория", ["BY"] = "Беларусь",
        ["GE"] = "Грузия", ["AM"] = "Армения", ["AZ"] = "Азербайджан", ["KZ"] = "Казахстан", ["UZ"] = "Узбекистан",
        ["KG"] = "Киргизия", ["MN"] = "Монголия", ["SA"] = "Саудовская Аравия", ["QA"] = "Катар", ["KW"] = "Кувейт",
        ["BH"] = "Бахрейн", ["OM"] = "Оман", ["JO"] = "Иордания", ["LB"] = "Ливан", ["IQ"] = "Ирак",
        ["IR"] = "Иран", ["SY"] = "Сирия", ["EG"] = "Египет", ["MA"] = "Марокко", ["TN"] = "Тунис",
        ["DZ"] = "Алжир", ["NG"] = "Нигерия", ["KE"] = "Кения", ["GH"] = "Гана", ["ET"] = "Эфиопия",
        ["CO"] = "Колумбия", ["PE"] = "Перу", ["UY"] = "Уругвай", ["EC"] = "Эквадор", ["VE"] = "Венесуэла",
        ["PA"] = "Панама", ["CR"] = "Коста-Рика", ["DO"] = "Доминикана", ["PR"] = "Пуэрто-Рико", ["CU"] = "Куба",
        ["PK"] = "Пакистан", ["BD"] = "Бангладеш", ["LK"] = "Шри-Ланка", ["NP"] = "Непал", ["KH"] = "Камбоджа",
        ["LA"] = "Лаос", ["MM"] = "Мьянма", ["BN"] = "Бруней", ["KP"] = "КНДР", ["AD"] = "Андорра",
        ["LI"] = "Лихтенштейн", ["MC"] = "Монако", ["SM"] = "Сан-Марино", ["GI"] = "Гибралтар", ["IM"] = "Остров Мэн",
        ["JE"] = "Джерси", ["GG"] = "Гернси", ["FO"] = "Фарерские о-ва", ["GL"] = "Гренландия", ["BO"] = "Боливия",
        ["PY"] = "Парагвай", ["GT"] = "Гватемала", ["SV"] = "Сальвадор", ["HN"] = "Гондурас", ["NI"] = "Никарагуа",
        ["JM"] = "Ямайка", ["TT"] = "Тринидад и Тобаго", ["BS"] = "Багамы", ["BM"] = "Бермуды", ["KY"] = "Каймановы о-ва"
    };

    private static readonly Dictionary<string, string> EnglishNameToCode = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Taiwan"] = "TW", ["Hong Kong"] = "HK", ["Macau"] = "MO", ["Macao"] = "MO",
        ["Japan"] = "JP", ["United States"] = "US", ["Singapore"] = "SG",
        ["South Korea"] = "KR", ["Korea"] = "KR", ["Republic of Korea"] = "KR",
        ["United Kingdom"] = "GB", ["Germany"] = "DE", ["France"] = "FR",
        ["Netherlands"] = "NL", ["Canada"] = "CA", ["Australia"] = "AU",
        ["New Zealand"] = "NZ", ["Switzerland"] = "CH", ["Sweden"] = "SE",
        ["Norway"] = "NO", ["Finland"] = "FI", ["Denmark"] = "DK",
        ["Ireland"] = "IE", ["Italy"] = "IT", ["Spain"] = "ES",
        ["Poland"] = "PL", ["Austria"] = "AT", ["Belgium"] = "BE",
        ["Czechia"] = "CZ", ["Czech Republic"] = "CZ", ["Portugal"] = "PT",
        ["Romania"] = "RO", ["Turkey"] = "TR", ["Türkiye"] = "TR", ["Israel"] = "IL",
        ["United Arab Emirates"] = "AE", ["India"] = "IN", ["Thailand"] = "TH",
        ["Malaysia"] = "MY", ["Vietnam"] = "VN", ["Philippines"] = "PH",
        ["Indonesia"] = "ID", ["Brazil"] = "BR", ["Mexico"] = "MX",
        ["Argentina"] = "AR", ["Chile"] = "CL", ["South Africa"] = "ZA",
        ["Russia"] = "RU", ["Ukraine"] = "UA", ["China"] = "CN"
    };

    private static readonly Dictionary<string, string> CitiesZh = new(StringComparer.OrdinalIgnoreCase)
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
        ["Brussels"] = "布鲁塞尔", ["Istanbul"] = "伊斯坦布尔", ["Ankara"] = "安卡拉",
        ["Izmir"] = "伊兹密尔", ["İzmir"] = "伊兹密尔", ["Antalya"] = "安塔利亚",
        ["Dubai"] = "迪拜", ["Helsinki"] = "赫尔辛基", ["Prague"] = "布拉格",
        ["Athens"] = "雅典", ["Sofia"] = "索非亚", ["Bucharest"] = "布加勒斯特",
        ["Yekaterinburg"] = "叶卡捷琳堡", ["Moscow"] = "莫斯科",
        ["Saint Petersburg"] = "圣彼得堡", ["St. Petersburg"] = "圣彼得堡",
        ["Almaty"] = "阿拉木图", ["Astana"] = "阿斯塔纳",
        ["Nuremberg"] = "纽伦堡", ["Nürnberg"] = "纽伦堡", ["Falkenstein"] = "法尔肯施泰因",
        ["Sao Paulo"] = "圣保罗", ["São Paulo"] = "圣保罗"
    };

    private static readonly Dictionary<string, string> CitiesRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Taipei"] = "Тайбэй", ["Taipei City"] = "Тайбэй",
        ["Tokyo"] = "Токио", ["Osaka"] = "Осака",
        ["Seoul"] = "Сеул", ["Busan"] = "Пусан",
        ["Singapore"] = "Сингапур", ["Hong Kong"] = "Гонконг", ["Macau"] = "Макао", ["Macao"] = "Макао",
        ["Los Angeles"] = "Лос-Анджелес", ["San Jose"] = "Сан-Хосе",
        ["San Francisco"] = "Сан-Франциско", ["Seattle"] = "Сиэтл", ["Phoenix"] = "Финикс",
        ["Dallas"] = "Даллас", ["Chicago"] = "Чикаго", ["New York"] = "Нью-Йорк",
        ["Miami"] = "Майами", ["Atlanta"] = "Атланта", ["Denver"] = "Денвер",
        ["Las Vegas"] = "Лас-Вегас", ["Portland"] = "Портленд", ["Boston"] = "Бостон",
        ["London"] = "Лондон", ["Manchester"] = "Манчестер",
        ["Frankfurt"] = "Франкфурт", ["Frankfurt am Main"] = "Франкфурт",
        ["Munich"] = "Мюнхен", ["München"] = "Мюнхен", ["Berlin"] = "Берлин",
        ["Amsterdam"] = "Амстердам", ["Paris"] = "Париж", ["Marseille"] = "Марсель",
        ["Zurich"] = "Цюрих", ["Zürich"] = "Цюрих",
        ["Sydney"] = "Сидней", ["Melbourne"] = "Мельбурн", ["Brisbane"] = "Брисбен",
        ["Toronto"] = "Торонто", ["Vancouver"] = "Ванкувер", ["Montreal"] = "Монреаль",
        ["Bangkok"] = "Бангкок", ["Kuala Lumpur"] = "Куала-Лумпур", ["Manila"] = "Манила",
        ["Jakarta"] = "Джакарта", ["Mumbai"] = "Мумбаи", ["Dublin"] = "Дублин",
        ["Stockholm"] = "Стокгольм", ["Warsaw"] = "Варшава", ["Milan"] = "Милан",
        ["Rome"] = "Рим", ["Madrid"] = "Мадрид", ["Vienna"] = "Вена",
        ["Brussels"] = "Брюссель", ["Istanbul"] = "Стамбул", ["Ankara"] = "Анкара",
        ["Izmir"] = "Измир", ["İzmir"] = "Измир", ["Antalya"] = "Анталья",
        ["Dubai"] = "Дубай", ["Helsinki"] = "Хельсинки", ["Prague"] = "Прага",
        ["Athens"] = "Афины", ["Sofia"] = "София", ["Bucharest"] = "Бухарест",
        ["Yekaterinburg"] = "Екатеринбург", ["Moscow"] = "Москва",
        ["Saint Petersburg"] = "Санкт-Петербург", ["St. Petersburg"] = "Санкт-Петербург",
        ["Almaty"] = "Алматы", ["Astana"] = "Астана",
        ["Nuremberg"] = "Нюрнберг", ["Nürnberg"] = "Нюрнберг", ["Falkenstein"] = "Фалькенштайн",
        ["Sao Paulo"] = "Сан-Паулу", ["São Paulo"] = "Сан-Паулу"
    };

    private static string? LookupByCode(string code) => L10n.Current switch
    {
        AppLanguage.En => CountriesEn.TryGetValue(code, out var en) ? en : null,
        AppLanguage.Ru => CountriesRu.TryGetValue(code, out var ru) ? ru
            : CountriesEn.TryGetValue(code, out var enFallback) ? enFallback : null,
        _ => CountriesZh.TryGetValue(code, out var zh) ? zh : null
    };

    internal static string ResolveCountryCode(string? countryCode, string? countryName = null)
    {
        var code = countryCode?.Trim();
        if (code is { Length: 2 } && char.IsAsciiLetter(code[0]) && char.IsAsciiLetter(code[1]))
        {
            string upper = code.ToUpperInvariant();
            if (upper == "UK") upper = "GB";
            if (upper is not ("XX" or "T1"))
                return upper;
        }

        var name = countryName?.Trim();
        if (!string.IsNullOrEmpty(name))
        {
            if (EnglishNameToCode.TryGetValue(name, out var mapped))
                return string.Equals(mapped, "UK", StringComparison.OrdinalIgnoreCase) ? "GB" : mapped.ToUpperInvariant();
            foreach (var kv in CountriesEn)
            {
                if (string.Equals(kv.Value, name, StringComparison.OrdinalIgnoreCase))
                    return string.Equals(kv.Key, "UK", StringComparison.OrdinalIgnoreCase) ? "GB" : kv.Key.ToUpperInvariant();
            }
        }
        return "";
    }

    public static string CountryName(string? countryCode, string? countryName = null)
    {
        var code = countryCode?.Trim();
        if (!string.IsNullOrEmpty(code) && LookupByCode(code) is { } mapped)
            return mapped;

        var name = countryName?.Trim();
        if (!string.IsNullOrEmpty(name))
        {
            if (EnglishNameToCode.TryGetValue(name, out var nameCode) && LookupByCode(nameCode) is { } byName)
                return byName;
            return name;
        }

        if (!string.IsNullOrEmpty(code))
        {
            string upper = code.ToUpperInvariant();
            if (upper.Length == 2 && char.IsAsciiLetterUpper(upper[0]) && char.IsAsciiLetterUpper(upper[1]))
            {
                try
                {
                    var region = new RegionInfo(upper);
                    string candidate = L10n.Current == AppLanguage.En ? region.EnglishName : region.DisplayName;
                    if (!string.IsNullOrWhiteSpace(candidate))
                        return candidate;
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
        return L10n.Current switch
        {
            AppLanguage.En => name,
            AppLanguage.Ru => CitiesRu.TryGetValue(name, out var ru) ? ru : name,
            _ => CitiesZh.TryGetValue(name, out var zh) ? zh : name
        };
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
                (EnglishNameToCode.TryGetValue(rawCity, out var cityCode) &&
                 LookupByCode(cityCode) is { } asCountry &&
                 asCountry.Equals(country, StringComparison.OrdinalIgnoreCase)))
                return country;
            return $"{country} · {city}";
        }
        return country.Length > 0 ? country : city;
    }
}
