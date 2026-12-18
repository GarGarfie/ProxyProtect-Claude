using static RouteProtect.Core.L10n;

namespace RouteProtect.Core;

public enum CoworkServiceState { Unknown, Missing, Stopped, Running }
public enum CoworkState { Unknown, NotInstalled, Stopped, Cached, Standby, Active, External }

// Current observations only. An installed service, a disk image or a log entry alone cannot establish VM activity.
public sealed record CoworkVmStatus(
    CoworkServiceState Service, bool? VmRunning, long? ServiceMemory, long? ImageBytes, bool? DiskAttached,
    int? PublicTcp, DateTime? LastStarted, DateTime? LastStopped, bool HostUsesTun = false)
{
    public static CoworkVmStatus Unknown { get; } = new(CoworkServiceState.Unknown, null, null, null, null, null, null, null);
    public (CoworkServiceState Direct, CoworkServiceState Store)? Channels { get; init; }

    public CoworkState State => Service switch
    {
        CoworkServiceState.Running when PublicTcp > 0 => CoworkState.External,
        _ when VmRunning == true => CoworkState.Active,
        CoworkServiceState.Unknown => CoworkState.Unknown,
        _ when VmRunning is null => CoworkState.Unknown,
        CoworkServiceState.Running when PublicTcp == 0 => CoworkState.Standby,
        CoworkServiceState.Running => CoworkState.Unknown,
        _ when ImageBytes > 0 => CoworkState.Cached,
        _ when ImageBytes is null => CoworkState.Unknown,
        CoworkServiceState.Stopped => CoworkState.Stopped,
        _ => CoworkState.NotInstalled
    };

    public bool RiskWarning => State is CoworkState.Active or CoworkState.External;

    public string Label => State switch
    {
        CoworkState.NotInstalled => T("未安装", "Not installed", "Нет службы"),
        CoworkState.Stopped => T("服务已停止", "Stopped", "Остановлена"),
        CoworkState.Cached => T("镜像已缓存", "Cached", "Образ на диске"),
        CoworkState.Standby => T("服务待命", "Standby", "Ожидание"),
        CoworkState.Active => T("本地 VM 运行中", "VM active", "ВМ запущена"),
        CoworkState.External => T("服务外连", "Public TCP", "Внешний TCP"),
        _ => T("无法确认", "Unknown", "Нет данных")
    };

    public string Summary => Channels?.Store is CoworkServiceState.Running or CoworkServiceState.Stopped
        ? Observation + T(" 检测到商店版服务。请另查桌面保护状态，虚拟机内部流量不在保护范围内。",
            " Store service detected. Check Desktop protection separately. VM traffic is outside its scope.",
            " Обнаружена служба Microsoft Store. Проверьте защиту Desktop отдельно. Трафик внутри ВМ не защищён.")
        : Observation;

    private string Observation => State switch
    {
        CoworkState.NotInstalled => T("未发现本机 Cowork 服务或镜像。", "No local Cowork service or image found.", "Локальная служба и образ Cowork не найдены."),
        CoworkState.Stopped => T("后台服务已停止，未检测到活动虚拟机。", "Service stopped. No active VM detected.", "Служба остановлена. Активная ВМ не обнаружена."),
        CoworkState.Cached => T("本地保留了镜像，未检测到活动虚拟机。", "Images are stored locally. No active VM detected.", "Образ сохранён. Активная ВМ не обнаружена."),
        CoworkState.Standby => T("未检测到活动虚拟机或服务公网 TCP 连接。", "No active VM or public TCP connection from the service detected.", "Активная ВМ и внешние TCP-соединения службы не обнаружены."),
        CoworkState.Active => T("本地虚拟机正在运行，内部网络路径尚未核实。", "Local VM running. Its network route is unverified.", "Локальная ВМ запущена. Её сетевой маршрут не проверен."),
        CoworkState.External => T($"发现 {PublicTcp} 条专用通道外的服务公网 TCP 连接。", $"Observed {PublicTcp} public TCP connection(s) from the service outside the dedicated tunnel.", $"Внешние TCP-соединения службы вне выделенного туннеля: {PublicTcp}.") +
            (HostUsesTun ? T("尚未确认是否经过 TUN。", " TUN routing is unverified.", " Маршрут через TUN не подтверждён.") : ""),
        _ => T("本次检测信息不完整，请展开查看。", "Some checks were inconclusive. Expand for details.", "Часть проверок не завершена. Откройте подробности.")
    };

    public IEnumerable<(string Name, string Value)> Details()
    {
        string unknown = T("无法确认", "Unknown", "Нет данных");
        string none = T("无记录", "No record", "Нет записи");
        string Size(long? n) => n switch
        {
            null => unknown, 0 => "0 MiB", >= 1073741824 => $"{n / 1073741824d:0.00} GiB",
            _ => $"{n / 1048576d:0.0} MiB"
        };
        string ServiceStatus(CoworkServiceState state) => state switch
        {
            CoworkServiceState.Missing => T("未安装", "Not installed", "Не установлена"),
            CoworkServiceState.Stopped => T("已停止", "Stopped", "Остановлена"),
            CoworkServiceState.Running => T("运行中", "Running", "Запущена"),
            _ => unknown
        };
        bool idle = Service is CoworkServiceState.Missing or CoworkServiceState.Stopped;
        if (Channels is { } channels && (channels.Direct != CoworkServiceState.Missing || channels.Store != CoworkServiceState.Missing))
        {
            if (channels.Direct != CoworkServiceState.Missing)
                yield return (T("官网版服务", "Direct download", "Служба с сайта"), ServiceStatus(channels.Direct));
            if (channels.Store != CoworkServiceState.Missing)
                yield return (T("商店版服务", "Microsoft Store", "Microsoft Store"), ServiceStatus(channels.Store));
        }
        else
            yield return (T("后台服务", "Service", "Служба"), ServiceStatus(Service));
        yield return (T("服务内存", "Service memory", "Память службы"), idle ? "—" : Size(ServiceMemory));
        yield return (T("本地虚拟机", "Local VM", "Локальная ВМ"), VmRunning switch
        {
            true => T("运行中", "Running", "Запущена"),
            false => T("未检测到运行", "No activity detected", "Активность не обнаружена"),
            null => unknown
        });
        yield return (T("服务公网 TCP", "Public TCP (service)", "Внешний TCP службы"), idle ? "—" : PublicTcp?.ToString() ?? unknown);
        yield return (T("虚拟磁盘", "Virtual disks", "Виртуальные диски"), DiskAttached switch
        {
            true => T("已挂载", "Attached", "Подключены"),
            false => T("未见挂载", "None attached", "Не подключены"),
            null => unknown
        });
        yield return (T("本地镜像大小", "Local image size", "Объём образов"), Size(ImageBytes));
        yield return (T("最近启动记录", "Last VM start", "Последний запуск"), LastStarted?.ToString("yyyy-MM-dd HH:mm:ss") ?? none);
        yield return (T("最近停止记录", "Last VM stop", "Последняя остановка"), LastStopped?.ToString("yyyy-MM-dd HH:mm:ss") ?? none);
    }

    public string Report => $"{Label} · {Summary} " + string.Join(" · ", Details().Select(x => $"{x.Name} {x.Value}"));
}
