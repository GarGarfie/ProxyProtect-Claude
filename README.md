<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh-active.svg" alt="简体中文（当前语言）" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en.svg" alt="English" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru.svg" alt="Русский" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="CC-RouteProtect" width="100%">
</p>

<h1 align="center">Claude Desktop 网络诊断与代理保护</h1>

<p align="center">保护服务跟随 v2rayN 或 Mihomo 的当前节点，检测到代理中断、切为直连或节点变更时暂停 Claude 联网。</p>

<p align="center">
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.5"><img src="docs/readme/platform.svg" alt="Windows 11 · x64 · v0.4.0-preview.5"></a>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#网络检测">网络检测</a> ·
  <a href="#兼容情况">兼容性</a> ·
  <a href="#数据与隐私">隐私</a> ·
  <a href="#star-走势">Star 走势</a>
</p>

<p align="center"><strong>仅供隔离测试。未安装保护服务时只能诊断，真实流量路径仍待抓包验证。</strong></p>

<p align="center">
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.5/CC-RouteProtect-0.4.0-preview.5-win-x64.zip"><img src="docs/readme/download-zh.svg" alt="下载 Windows x64 预览包"></a>
  <br>
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.5/CC-RouteProtect-0.4.0-preview.5-win-x64.zip.sha256">SHA-256 校验文件</a> ·
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.5">发行说明</a> ·
  <a href="docs/TestReport.md">测试记录</a>
</p>

## 快速开始

1. **解压运行**。完整解压 ZIP，打开 `app` 文件夹中的 `CC-RouteProtect.exe`，无需另装 .NET。
2. **选择代理**。在「代理管理」中选择 v2rayN 或 Mihomo（如 Clash Verge Rev），核对当前配置后保存。
3. **立即自检**。点击「立即自检」，查看代理冲突和当前节点的检测结果。自检会读取本机配置和回环控制接口。

试用界面不会安装保护服务或修改系统代理。未安装服务时，Claude 仍可能直连。

![仪表盘离线预览，未连接保护服务](docs/dashboard.png)

仪表盘根据待确认、验证中、已保护、自动阻断、手动阻断和隔离测试六种状态切换「文学少女」插画。图片随程序提供，无需联网。请根据横幅左侧的状态和原因判断能否联网。

### 代理设置与服务安装

v2rayN 使用 sing-box 的 `binConfigs\config.json`。Clash Verge Rev 使用实际生效的 Mihomo YAML，Rule 模式还需填写要跟随的策略组。请勿粘贴订阅地址或密码。

默认要求系统代理开启并指向本机对应端口。仅在使用 TUN 时手动选择该模式。保存后会周期性读取节点状态，不修改客户端或系统代理配置。

**安装服务前请阅读[验证指南](docs/Verification.md)。** 发行包里可打开 `app/Verification.md`，也可在「设置」中查看。安装会在本机所有账户上添加持久联网限制，未验证前可能导致 Claude 及其辅助工具一直无法联网。仅关闭窗口、退出程序或停用服务均不会删除限制。请先在可还原的隔离环境中验证。

安装和卸载服务请使用同一账户，以管理员身份运行 64 位 Windows PowerShell 5.1。如需撤销限制，先退出 Claude 和托盘中的 CC-RouteProtect，再运行发行包内的 `Uninstall.ps1`。卸载后会保留本地偏好与事件记录。

本项目独立开发，与 Anthropic 无隶属关系。工具旨在减少意外直连，不能保证账号状态。请遵守所在地区适用的规则和服务条款。

## 网络检测

「网络检测」提供 18 个可单独运行的检查项。每项附有来源、检测时间和有效期，可筛选需关注、需重测和待检测项。切换节点、修改配置或网络状态变化时，旧结果会失效。请从「保护记录」查看节点切换、出口变化和阻断事件。

| 操作 | 检查范围 |
| --- | --- |
| 本机快检 | 12 项本机检查，包含回环故障模拟、进程连接、系统事件、代理冲突、TUN、安装条件、环境变化、语言和时区。只使用本机资源和本机代理控制器 |
| 通道检测 | 进程、旧连接、保护状态、IPv6，以及通过专用代理测量连接、TLS、首字节耗时和站点响应 |
| 联网深检 | 以上各项及出口对比、网络属性、服务故障和 IP 信誉。运行前列出访问范围，未建立受控通道时跳过联网项 |
| 预览报告 | 保存前查看 JSON。报告包含检测结果、服务状态和近期事件，可能包含完整节点地址和出口 IP。分享前请检查内容 |
| 官方支持地区、WebRTC 自检 | 两个独立的外部浏览器入口。浏览器使用自己的网络设置，可能直连。WebRTC 页面再次点击开始后才请求 Cloudflare STUN，服务方可能看到真实公网 IP |

01 通过本机回环连接模拟代理退出、端口仍开但变为直连、旧连接残留。它不会更改正在使用的代理或防火墙，也不会自动批准任何 Claude 版本。02、05、06、07 依赖可识别的进程和 Windows 现有日志。短连接、权限不足、未开启的日志均可能留下观察盲区。程序不会开启系统审计。UDP 443 只提示可能使用 QUIC。

## 命令行

在解压后的 app 目录运行以下命令。联网检查需要同目录的桌面端先建立专用通道，并显式传入联网参数。独立模式只读本机设置和已有记录。返回码 0 表示已生成报告，请查看每项 Level 和 Stale 判断结果。返回码 1 表示调用失败，2 表示参数或授权不完整。

~~~powershell
.\ccrp.exe --help
.\ccrp.exe --check local
.\ccrp.exe --check 08
.\ccrp.exe --check tunnel --allow-network
.\ccrp.exe --check deep --allow-network
~~~

## 运行逻辑

- 服务将当前软件包的主程序、已发现的辅助程序、包 SID 和专用引擎纳入 WFP 规则。日常代理客户端继续独立运行。
- 通过检测后，Claude 主程序只能访问受限的回环端口。独立 sing-box 只配置一个当前节点的 TCP 出站，系统放行精确的远端 IP 和端口。默认不允许直接访问聊天目标。
- 原节点、模式或配置改变时先撤销放行并关闭专用进程。两次一致的状态读取、专用 HTTPS 探测和最终复检成功后才放行。外部控制状态约每 500 毫秒读取一次，活动连接的服务租约读超时为 1 秒。实际断流时间有调度与网络延迟，不保证零间隔。
- 代理故障恢复后会自动重试。点击「阻断 Claude 联网」会保存手动状态，必须点击「恢复联网」并通过检查才能继续。不会自动重发消息。关闭窗口仅隐藏到托盘，完全退出会中止专用通道。
- 放行前检查旧 TCP 连接，运行中核对受保护进程的双栈连接与专用端点。发现通道外连接或无法读取连接表时暂停放行。首页分别显示版本验收、规则确认和实时观测。没有观察到 Claude 连接时，不能据此判断实际通信路径。
- Claude 版本更新时撤销已有放行并尝试追加新路径限制。Windows 全信任应用的包 SID 匹配和路径变更存在覆盖风险。请勿在更新期间使用 Claude，升级后必须重新检查安装及抓包结果。外部浏览器、系统代发的 DNS、外部工具、Code、Cowork、MCP 等不在已验证范围内。软件包内的部分辅助工具会被禁止联网。
- 该设计假设本机系统、管理员、代理客户端及节点可信。同一用户下的恶意进程、篡改控制接口、内核驱动或其他强制转发软件可能超出保护边界。

## 兼容情况

| 项目 | 已实现与限制 |
| --- | --- |
| Claude | Windows 11 x64 的 Claude_pzs8sxrjxfjjc 软件包。实机联网与更新期间的阻断仍待抓包验证 |
| v2rayN | sing-box 的本机 HTTP 或 mixed 端口及回环 Clash API。需要对应客户端运行。配置仅有 proxy 标签时显示协议与服务器地址 |
| Mihomo | 本机控制器和内联节点。Rule 跟随所选组，Global 跟随 GLOBAL。支持嵌套 Selector、URLTest、Fallback。无法确定唯一节点时停止放行 |
| 节点 | Shadowsocks AEAD 与部分 obfs-local、标准 TLS 的 TCP VLESS / Trojan。暂不支持 Reality、链式代理、外部 provider、额外传输层 |
| 网络 | 支持固定系统代理。可选 TUN 要求可核实的虚拟路由和唯一物理上行。PAC、假 IP、无法核验的端口或接口会被拒绝 |

**当前验证进度** · 已通过离线 WFP 策略结构测试、代理适配测试、模拟状态切换和真实 sing-box 本机回环测试。尚无经过管理员实机抓包认证的应用版本。不要把模拟测试通过当作防泄漏证明。

## 数据与隐私

仪表盘、网络检测、JSON 报告、命令行和新建的出口记录均保留完整地址。启用自动出口查询并取得有效结果后，仪表盘会持续显示 IP。浏览器自检显示浏览器返回的候选地址，有时只能得到 mDNS 主机名。旧版已经隐藏的地址片段无法恢复。分享截图、JSON 或 CSV 文件前请核对其中的地址。

代理凭据仅在进程内存和本机匿名标准输入管道中传递。读取客户端已有的配置，不复制订阅库。工作进程禁用日志。用户设置与本机事件保存在 %LOCALAPPDATA%\CC-RouteProtect，卸载时保留。

本机事件最多保存 500 条，保留期限可选 1 天、7 天或 30 天，默认 7 天。首次启动此版本会按保留期限清理旧记录。已经验收并连接的环境会保留一份对比记录，节点、软件包和网卡标识经摘要处理。「清空记录」同时清除历史、对比记录和本次检测结果，保留代理设置和手动阻断偏好。

系统可能需要解析代理服务器自身的域名。受控通道启用时，通过该通道向 https://claude.ai/ 发出无 Cookie 的 HEAD 请求验证 HTTPS 可达性。可选的持续出口查询通过 [Country.is](https://country.is/) 检查 IP 和地区。同一节点出口变化时提醒，切换节点单独记录。

单次联网检测与持续查询独立。12 对照 claude.ai 的追踪结果和 Country.is，仅比较同一地址族。13 和 22 会将 Country.is 返回的代理出口 IP 提交给 [Proxycheck](https://proxycheck.io/api/) 查询。18 使用 [Claude Status](https://status.claude.com/api)。服务方能看到代理出口 IP，服务不可用或没有返回字段时显示未知。查询不会降级为直连。HTTP 403、IP 标签和地理差异不会单独改变放行决定。

## 源码构建

在 Windows x64、PowerShell 7 和 .NET 10 SDK 下运行下面的命令。首次构建会下载 NuGet 依赖及固定哈希的引擎。构建不会请求管理员权限。

~~~powershell
.\Build.ps1 -TestOnly
.\Build.ps1
~~~

脚本运行测试并在 artifacts 生成自包含发行包与 SHA-256 校验文件。独立运行离线测试可用 dotnet run --project tests/Tests.csproj。额外参数 --live-read 仅供本机已配置 v2rayN 和 Claude 时做只读检查。详见 [第三方组件](docs/ThirdParty.md)。

## Star 走势

<a href="https://www.star-history.com/?repos=GarGarfie%2FCC-RouteProtect&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/CC-RouteProtect&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="CC-RouteProtect 在 GitHub 上的 Star 数量变化" src="https://api.star-history.com/chart?repos=GarGarfie/CC-RouteProtect&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
