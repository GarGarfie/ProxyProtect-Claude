<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh-active.svg" alt="简体中文（当前语言）" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en.svg" alt="English" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru.svg" alt="Русский" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="ProxyProtect-Claude" width="100%">
</p>

<h1 align="center">Claude Desktop 与 Claude Code / CLI 的代理保护与网络诊断</h1>

<p align="center">在 Windows 上将 Claude 限制在指定通道内。检测到代理中断、切换直连或所选 VPN 网卡断开时，保护服务会阻断受保护程序的联网请求。</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.3.1"><img src="docs/readme/platform.svg" alt="Windows 10 / 11 · x64 · v1.3.1"></a>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#主要功能">主要功能</a> ·
  <a href="#支持范围与代理方法">支持范围</a> ·
  <a href="#常用命令行">命令行</a> ·
  <a href="#使用说明与免责声明">使用说明</a> ·
  <a href="#star-走势">Star 走势</a>
</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-Setup-1.3.1-win-x64.exe"><img src="docs/readme/download-zh.svg" alt="下载 Windows x64 安装程序"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-Setup-1.3.1-win-x64.exe.sha256">安装程序 SHA-256</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-1.3.1-win-x64.zip">便携 ZIP 包</a>（<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-1.3.1-win-x64.zip.sha256">SHA-256</a>） ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.3.1">发行说明</a>
</p>

## 快速开始

> **v1.3.1** 改进了 v2rayN 内核重启后的端口核验和保护服务续约。新增独立进程联网验证，客户端启动后会自动回收已用完的更新缓存。
>
> 安装程序未签名，Windows 可能显示「未知发布者」。请先核对上方的 SHA-256。升级时请同步更新客户端和保护服务。

1. **安装或便携运行**
   - **安装版（推荐）**：下载运行 `ProxyProtect-Claude-Setup-1.3.1-win-x64.exe`，按向导安装即可自动配置保护服务，后续可在 Windows「设置 → 应用」中卸载。
   - **安装目录** 默认为 `C:\Program Files\ProxyProtect-Claude`，也可在本地固定磁盘上新建专用目录，如 `D:\ProxyProtect-Claude`。升级默认沿用原目录。
   - **便携版**：解压 `ProxyProtect-Claude-1.3.1-win-x64.zip`，运行 `app\ProxyProtect-Claude.exe`（首页可直接一键安装保护服务）。
2. **自动识别或选择代理**：首次启动会自动探测运行中的代理；也可在「代理管理」点击 **「自动识别本机代理」**，或手动选择 5 种接入模式之一。
3. **确认状态并启动** 等仪表盘显示「保护已就绪」，再点击「启动 Claude」或「启动 Claude Code」。看到「已观测到受保护连接」表示程序已连接专用端口。未安装保护服务时仅能运行诊断，无法阻断直连。

![仪表盘界面预览](docs/dashboard.png)

## 主要功能

点击仪表盘「连接详情」旁的节点评级，可查看五项风险依据。在「网络检测 → 11 环境变化对比」中点击变化摘要，可对照上次验证与本次检测的记录。手动检测访问 `claude.ai` 或 `status.claude.com` 前会请求确认。单独运行 STUN 和 IPv6 检测时会直接尝试连接检测服务，对方可能看到本机公网 IP。

- **防直连与断流保护**：用 Windows 防火墙（WFP）把 Claude Desktop（含包内辅助程序）和官方签名的 Claude Code 限制在专用本地通道里；代理掉线、切回直连、切换网络或休眠唤醒时自动暂停联网。按需可开启「开机联网保护」「退出后保持持久阻断规则」和「同步官方桌面代理策略」。
- **Claude Code 与本地 MCP 管理**：自动找出本机各个安装来源的 `claude.exe` 并离线校验 `Anthropic, PBC` 签名，异常文件可在左下角点开定位并查看处理办法；支持 PowerShell 包装函数、双重 Hook 门禁、IDE 代理设置同步，也可在「设置」里按需勾选单个本地 MCP 走专用通道（支持一键还原）。
- **第三方应用保护** 在「设置 → 第三方应用保护」中按需勾选 Orca、Cursor 或 Windsurf。完全退出所选应用及其后台进程，待仪表盘显示「规则生效」后点击「通过代理启动」。规则会限制所列程序的所有模型、更新和本地连接。应用升级或专用端口变化后请重新检查。新路径在识别前可能联网，独立工具、WSL 和远程主机不在此范围内。域名提示来自 TCP 连接与本机 DNS 缓存的比对，共享 IP 可能误报。
- **命令行工具 · Agent Harness** 在「设置 → 第三方应用保护」中切换到命令行工具，可选择 Hermes Agent、OpenCode CLI 或 Goose CLI。退出原来的会话并等待规则生效，点击「通过代理启动」选择项目文件夹。仅覆盖识别到的 Windows 专属程序路径。Hermes 需要能核实的独立 Python 运行时。共享 Python、Node.js、WSL、容器和外部工具不受这些规则保护。常见 npm 安装的 OpenClaw、Pi 仅提供识别提示。
- **实时状态与 25 项网络检测**：仪表盘一屏查看出口地区、IP 与运营商、受保护组件、活跃连接、实时拦截日志及外连风险；「网络检测」包含本机快检、通道检测（含 STUN/WebRTC 和公网 IPv6 检查）与联网深检（出口交叉核验、证书劫持检查、异常自动断流）。
- **网络路径独立性检查（31）** 在本机只读核对 Claude Desktop 的代理启动参数、代理策略和已建立的 TCP 连接。通道异常或上游无法核验后，可重测查看自动阻断期间的 WFP 公网拦截证据。检查不会主动断网。未发现代理参数、没有连接或只观察到一次拦截，都不足以证明无代理通信成功或所有联网路径均已阻断。
- **系统路由模式（实验性）** 在「代理管理」中可启用 Claude Desktop 专用入口。需要配套保护服务和 v2rayN 独立节点，需从仪表盘受控启动。仅转发带域名的 TLS 443，域名经所选节点交给 Cloudflare DoH 解析。Windows 原生按应用选路尚未开放，VPNv2 仅提供只读检查。详见[使用与验证](docs/SystemRouting.md)及[实施计划](docs/SystemRoutePlan.md)。
- **联网验证专用通道** 确认后，独立测试进程经专用通道访问 Cloudflare，验证临时入口的断开和恢复。Cloudflare 可看到出口 IP。测试不发送 Claude 消息，也不能证明 Claude 的实际联网路径。
- 在「节点详情 → 出口概览」点击 **检查登录路径**。程序通过已核验的 Windows 本机系统代理和 Claude 专用通道分别查询 `icanhazip.com`，必要时改用 `api.ipify.org`。无法确认系统代理时跳过该路径，不会改用直连。检测结果保留两分钟。日常浏览器不受 Claude 的自动阻断规则保护，扩展和分流规则可能改变登录时的实际出口。
- **节点详情** 展示归属、时区、网络与隐私特征、路由和本机出口历史，无需个人密钥。确认出口后，程序通过专用通道将出口 IP 提交给 [proxycheck.io](https://proxycheck.io/api/) 和 [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/network-info.html)。风险分越高表示该来源报告的风险越大，不能据此预测封号。RIPEstat 提供 BGP 前缀和起源 ASN，使用时请遵守[服务条款](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/)。
- **手动复核** 点 [IPFinal](https://ipfinal.com/) 或 [IPIP.LA](https://ipip.la/) 会在默认浏览器打开网站首页。网站看到的是浏览器出口，程序不会自动抓取网页或把节点 IP 拼入链接。
- **更新本工具** 请先保存工作。可在「设置 → 版本与更新」点「完全退出 Claude」，也可以直接点「退出 Claude 并更新」。确认后先下载并校验，再关闭当前会话中的 Claude Desktop 和 Claude Code。未能正常退出的进程会被强制结束。使用 v1.1.9 时请先在「网络检测 → 保护状态与验证详情」点击「结束所有 Claude 进程」。
- **Claude 更新后** 若首页提示重新核验，请保存工作，从托盘退出 Claude 并结束 Claude Code 会话。也可以点「结束所有 Claude 进程」。确认后，工具会强制结束当前用户会话中仍在运行且已核验的 Claude Desktop 和 Claude Code 进程，未保存的内容可能丢失。这个按钮也在「网络检测 → 保护状态与验证详情」中。
- 进程退出后，工具会自动重新核验。如果 Claude 已完成更新但保护服务仍未接管，点击「重启保护服务」并确认管理员提示。等首页显示「保护已就绪」后再启动 Claude。
- **辅助工具**：内置独立配置的「安全登录浏览器」（禁用 QUIC、非代理 WebRTC 和扩展）、一键清理残留进程、先盘点后确认的桌面登录痕迹清理，以及自动检查更新。
- **更新缓存**　从 1.3.1 起，客户端正常启动后会自动回收已用完的更新解压目录。正在使用的文件、设置、保护记录和回滚资料会保留。

## 支持范围与代理方法

| 模式 | 支持的客户端 | 隔离说明 |
| --- | --- | --- |
| **v2rayN** | v2rayN（sing-box / Xray 内核） | 仅放行当前选中节点的远端 IP 与端口 |
| **Clash / Mihomo 家族** | Clash Verge Rev、Mihomo Party、FlClash、Nyanpasu 等 | 跟随所选策略组或全局节点，仅放行对应节点 IP 与端口 |
| **sing-box 通用内核** | Hiddify、NekoBox、Karing 及独立 sing-box | 读取本机配置与控制接口，仅放行当前出站节点 |
| **通用本地代理** | 任意本地 HTTP / SOCKS5 代理客户端 | 仅放行指定的本地代理端口并核对监听进程 |
| **通用 VPN 虚拟网卡** | WireGuard、OpenVPN、Tailscale 等虚拟网卡 VPN | 仅允许经目标 VPN 虚拟网卡出站，断连即阻断 |

前三种节点模式支持 Shadowsocks、VLESS（含 Reality）、Trojan、VMess、Hysteria2 和 TUIC 协议。

- **保护范围** 包括已由服务接管的 Claude Desktop、包内辅助程序、宿主机上的 `cowork-svc.exe` 和通过 `Anthropic, PBC` 签名核验的 `claude.exe`。
- **不在单进程 WFP 范围内**：外部普通浏览器、Cowork Linux 虚拟机与第三方本地 MCP 子进程（本地 MCP 可在「设置」中按需开启定向代理，或由代理客户端开启全局 TUN 接管）。
- **Cowork 本机状态** 在仪表盘的「运行环境与联网风险」中显示。点「查看详情」可核对后台服务、内存、虚拟机、磁盘挂载、镜像大小、服务公网 TCP 连接和最近启停记录。服务待命和镜像缓存不触发告警。服务外连表示观察到专用通道外的公网 TCP 连接，无法据此判断系统 TUN 的实际路由。云端任务和虚拟机内部网络不在本机检测范围内。
- **Microsoft Store 版 Claude Desktop** 支持识别 Windows x64 包族 `AnthropicPBC.Claude_fnn82j28hfe8t`。保护服务核验 `%ProgramFiles%\WindowsApps` 下包内 `app\Claude.exe` 的数字签名。只有核验通过且规则已生效的本机路径才受保护。商店版的断线与恢复尚未完成实机验收。
- **Cowork 服务检测** 分别查询官网版 `CoworkVMService` 和商店版 `CoworkVMServiceStore`。仅凭服务状态无法判断桌面客户端是否已受保护。保护规则不覆盖虚拟机内部流量或云端任务。

## 常用命令行

在 `app` 目录中运行 `ppc.exe`。联网检测需要桌面端已建立保护通道并传入 `--allow-network`。

~~~powershell
.\ppc.exe --check local                 # 本机快检（离线）
.\ppc.exe --check 31                    # 网络路径独立性检查（只读）
.\ppc.exe --check-system-route          # 系统路由兼容性检查（只读）
.\ppc.exe --test-system-route           # 本机回环自测（离线）
.\ppc.exe --test-live-route --allow-network  # 联网验证专用通道（Cloudflare）
.\ppc.exe --check deep --allow-network  # 联网深检（需已建立保护通道）
.\ppc.exe claude [参数...]              # 经保护通道启动 Claude Code
.\ppc.exe --hook-gate                   # Hook 门禁检查（通道异常时阻断）
.\ppc.exe --browser                     # 打开隔离的安全登录浏览器
.\ppc.exe --clean-orphans               # 清理异常残留进程
.\ppc.exe --install-shell               # 安装 PowerShell 包装函数
.\ppc.exe --install-hook                # 安装 Claude Code 双重 Hook 门禁
.\ppc.exe --install-ide-env             # 同步 IDE 插件代理与隐私设置
.\ppc.exe --rules clash|singbox|v2rayn  # 导出代理规则（--help 查看全部命令）
~~~

## 使用说明与免责声明

- **自动核验与卸载** 默认情况下，服务会在安装或更新 Claude Desktop 后自动核验 Anthropic 数字签名并接管通过核验的版本。可通过 Windows「设置 → 应用」卸载，或以管理员身份运行 `Uninstall.ps1`。个人配置与记录会保留。
- **免责声明**：工具旨在减少意外直连，无法保证账号状态，请遵守所在地区法规与服务条款。

## 欢迎贡献

欢迎任何形式的贡献——无论是提交 Bug 反馈、功能建议、改进代码、完善翻译，还是把这份说明页改得更清晰易懂，都可以直接提 Issue 或 Pull Request。

## 许可证

ProxyProtect-Claude 自身源代码采用 [MIT 许可证](LICENSE)。随发行包附带的第三方组件遵循各自原有许可证，详见 [docs/ThirdParty.md](docs/ThirdParty.md) 与 [licenses/](licenses/) 目录。

## Star 走势

<a href="https://www.star-history.com/?repos=GarGarfie%2FProxyProtect-Claude&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="ProxyProtect-Claude 在 GitHub 上的 Star 数量变化" src="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
