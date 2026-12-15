<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh-active.svg" alt="简体中文（当前语言）" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en.svg" alt="English" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru.svg" alt="Русский" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="ProxyProtect-Claude" width="100%">
</p>

<h1 align="center">Claude Desktop 与 Claude Code / CLI 的代理保护与网络诊断</h1>

<p align="center"> 检测到代理中断、直连或网卡断开时禁止 Claude 联网，保护服务支持 v2rayN、Clash / Mihomo 家族、sing-box 通用内核、通用本地代理与 VPN 虚拟网卡。</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0"><img src="docs/readme/platform.svg" alt="Windows 11 · x64 · v1.1.0"></a>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#核心功能">核心功能</a> ·
  <a href="#支持范围与安全边界">支持范围</a> ·
  <a href="#常用命令行">命令行</a> ·
  <a href="#使用说明与免责声明">使用说明</a> ·
  <a href="#star-走势">Star 走势</a>
</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe"><img src="docs/readme/download-zh.svg" alt="下载 Windows x64 安装程序"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe.sha256">安装程序 SHA-256</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip">便携 ZIP 包</a>（<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip.sha256">SHA-256</a>） ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0">发行说明</a> ·
  <a href="docs/TestReport.md">测试报告</a>
</p>

## 快速开始

1. **安装或便携运行**
   - **安装版（推荐）**：下载运行 `ProxyProtect-Claude-Setup-1.1.0-win-x64.exe`，按向导安装即可自动配置保护服务，后续可在 Windows「设置 → 应用」中卸载。
   - **便携版**：解压 `ProxyProtect-Claude-1.1.0-win-x64.zip`，运行 `app\ProxyProtect-Claude.exe`（首页可直接一键安装保护服务）。
2. **自动识别或选择代理**：首次启动会自动探测运行中的代理；也可在「代理管理」点击 **「自动识别本机代理」**，或手动选择 5 种接入模式之一。
3. **确认状态并启动**：待仪表盘显示绿色 **「已保护」** 后，点击右上角「启动 Claude」「启动 Claude Code」或「安全登录浏览器」即可。

界面内置 **简体中文 / English / Русский**（自动跟随系统语言，可在「设置」免重启切换），所有设置改动即时自动保存。未安装服务时仅提供诊断，不会阻断直连。

![仪表盘界面预览](docs/dashboard.png)

仪表盘会随保护状态切换插画与状态提示，所有素材本地离线加载。

## 核心功能

- **内核级防直连与自动断流**：通过 Windows 防火墙内核规则（WFP）将 Claude Desktop（含包内辅助程序）与官方签名 Claude Code 锁在专用回环通道内；代理掉线、切直连、网络/Wi-Fi 切换或休眠唤醒时自动断流。支持按需开启「开机早期防漏」「退出后保持持久阻断规则」与「同步官方桌面代理策略」。
- **Claude Code / CLI 与本地 MCP 保护**：全渠道自动发现本机 `claude.exe` 并离线校验 `Anthropic, PBC` 签名，异常项可在左下角一键定位并查看处理指引；内置 PowerShell 包装函数、双重 Hook 门禁、IDE 防漏变量同步，以及按需勾选、可无损还原的「本地 MCP 定向代理」。
- **实时仪表盘与 21 项网络检测**：侧栏精简为 5 页（仪表盘 / 代理管理 / 网络检测 / 保护记录 / 设置），仪表盘直览出口地区、IP/运营商、受保护组件、双栈活跃连接、实时拦截日志与分级防漏风险；「网络检测」涵盖本机快检、通道检测（含 STUN/WebRTC 与公网 IPv6 防漏）和联网深检（多源出口核验、MITM 检测与异常自动熔断）。
- **实用防漏工具**：内置隔离配置的「安全登录浏览器」（禁用 QUIC、非代理 WebRTC 与扩展）、一键清理残留进程、先盘点后确认的桌面登录痕迹清理，以及自动检查更新。

## 支持范围与安全边界

| 模式 | 支持客户端 | 隔离级别与说明 |
| --- | --- | --- |
| **v2rayN** | v2rayN（sing-box / Xray 内核） | 精细节点级：仅放行当前选中节点的远端 IP 与端口 |
| **Clash / Mihomo 家族** | Clash Verge Rev、Mihomo Party、FlClash、Nyanpasu 等 | 精细节点级：跟随所选策略组或全局节点 |
| **sing-box 通用内核** | Hiddify、NekoBox、Karing 及独立 sing-box | 精细节点级：读取本机配置与回环控制接口 |
| **通用本地代理** | 任意本地 HTTP / SOCKS5 代理客户端 | 回环端口级：仅放行指定本地代理端口并核验进程 |
| **通用 VPN 虚拟网卡** | WireGuard、OpenVPN、Tailscale 等虚拟网卡 VPN | 网卡级 Kill-Switch：仅允许经目标 VPN 网卡出站 |

精细节点模式支持 Shadowsocks、VLESS（含 Reality）、Trojan、VMess、Hysteria2 与 TUIC 协议。

- **受保护**：Claude Desktop（商店版与官方独立版，含包内辅助程序与宿主机 `cowork-svc.exe`）及通过 `Anthropic, PBC` 签名的 `claude.exe`。
- **不在单进程 WFP 范围内**：外部普通浏览器、Cowork Linux 虚拟机与第三方本地 MCP 子进程（本地 MCP 可在「设置」中按需开启定向代理，或由代理客户端开启全局 TUN 接管）。

## 常用命令行

在 `app` 目录中运行 `ppc.exe`（联网检测需桌面端已建立保护通道并传入 `--allow-network`）：

~~~powershell
.\ppc.exe --check local                 # 本机快检（离线）
.\ppc.exe --check deep --allow-network  # 联网深检（需已建立保护通道）
.\ppc.exe claude [参数...]              # 经保护通道启动 Claude Code
.\ppc.exe --hook-gate                   # Hook 门禁检查（通道异常时阻断）
.\ppc.exe --browser                     # 打开隔离的安全登录浏览器
.\ppc.exe --clean-orphans               # 清理异常残留进程
.\ppc.exe --install-shell               # 安装 PowerShell 包装函数
.\ppc.exe --install-hook                # 安装 Claude Code 双重 Hook 门禁
.\ppc.exe --install-ide-env             # 同步 IDE 插件防漏环境变量
.\ppc.exe --rules clash|singbox|v2rayn  # 导出代理规则（--help 查看全部命令）
~~~

## 使用说明与免责声明

- **验证与卸载**：首次安装或 Claude Desktop 升级后请参考 [验证指南](docs/Verification.md) 完成本机核验（真机实测见 [测试报告](docs/TestReport.md)）；卸载可直接通过 Windows「设置 → 应用」或以管理员运行 `Uninstall.ps1`（会保留个人配置与记录）。
- **免责声明**：本项目独立开发，与 Anthropic 无隶属关系；工具旨在减少意外直连，无法保证账号状态，请遵守所在地区法规与服务条款。

## 许可证

ProxyProtect-Claude 自身源代码采用 [MIT 许可证](LICENSE)。随发行包附带的第三方组件（包括以 GPL-3.0 许可的 `sing-box`、.NET 运行时等）继续遵循各自原有许可证，详见 [docs/ThirdParty.md](docs/ThirdParty.md) 与 [licenses/](licenses/) 目录。

## Star 走势

<a href="https://www.star-history.com/?repos=GarGarfie%2FProxyProtect-Claude&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="ProxyProtect-Claude 在 GitHub 上的 Star 数量变化" src="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
