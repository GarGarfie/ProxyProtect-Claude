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
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.7"><img src="docs/readme/platform.svg" alt="Windows 10 / 11 · x64 · v1.1.7"></a>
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
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.7/ProxyProtect-Claude-Setup-1.1.7-win-x64.exe"><img src="docs/readme/download-zh.svg" alt="下载 Windows x64 安装程序"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.7/ProxyProtect-Claude-Setup-1.1.7-win-x64.exe.sha256">安装程序 SHA-256</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.7/ProxyProtect-Claude-1.1.7-win-x64.zip">便携 ZIP 包</a>（<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.7/ProxyProtect-Claude-1.1.7-win-x64.zip.sha256">SHA-256</a>） ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.7">发行说明</a>
</p>

## 快速开始

> **v1.1.7 更新说明** 新版安装包支持自选目录，并新增第三方应用和命令行工具保护。已安装早期 v1.1.7 的用户不会收到同版本更新提示。请完全退出 Claude Desktop 和 Claude Code，重新下载安装程序并覆盖安装。

1. **安装或便携运行**
   - **安装版（推荐）**：下载运行 `ProxyProtect-Claude-Setup-1.1.7-win-x64.exe`，按向导安装即可自动配置保护服务，后续可在 Windows「设置 → 应用」中卸载。
   - **安装目录** 默认为 `C:\Program Files\ProxyProtect-Claude`，也可在本地固定磁盘上新建专用目录，如 `D:\ProxyProtect-Claude`。升级默认沿用原目录。
   - **便携版**：解压 `ProxyProtect-Claude-1.1.7-win-x64.zip`，运行 `app\ProxyProtect-Claude.exe`（首页可直接一键安装保护服务）。
2. **自动识别或选择代理**：首次启动会自动探测运行中的代理；也可在「代理管理」点击 **「自动识别本机代理」**，或手动选择 5 种接入模式之一。
3. **确认状态并启动**：待仪表盘显示绿色 **「已保护」** 后，点击右上角「启动 Claude」「启动 Claude Code」或「安全登录浏览器」即可。注意，未安装服务时仅能提供诊断服务，不会阻断直连。

![仪表盘界面预览](docs/dashboard.png)

## 主要功能

点击仪表盘「连接详情」旁的节点评级，可查看五项风险依据。在「网络检测 → 11 环境变化对比」中点击变化摘要，可对照上次验证与本次检测的记录。手动检测访问 `claude.ai` 或 `status.claude.com` 前会请求确认。单独运行 STUN 和 IPv6 防漏检测时会直接尝试连接检测服务，对方可能看到本机公网 IP。

- **防直连与断流保护**：用 Windows 防火墙（WFP）把 Claude Desktop（含包内辅助程序）和官方签名的 Claude Code 限制在专用本地通道里；代理掉线、切回直连、切换网络或休眠唤醒时自动暂停联网。按需可开启「开机早期防漏」「退出后保持持久阻断规则」和「同步官方桌面代理策略」。
- **Claude Code 与本地 MCP 管理**：自动找出本机各个安装来源的 `claude.exe` 并离线校验 `Anthropic, PBC` 签名，异常文件可在左下角点开定位并查看处理办法；支持 PowerShell 包装函数、双重 Hook 门禁、IDE 防漏变量同步，也可在「设置」里按需勾选单个本地 MCP 走专用通道（支持一键还原）。
- **第三方应用保护** 在「设置 → 第三方应用保护」中按需勾选 Orca、Cursor 或 Windsurf。完全退出所选应用及其后台进程，待仪表盘显示「规则生效」后点击「通过代理启动」。规则会限制所列程序的所有模型、更新和本地连接。应用升级或专用端口变化后请重新检查。新路径在识别前可能联网，独立工具、WSL 和远程主机不在此范围内。域名提示来自 TCP 连接与本机 DNS 缓存的比对，共享 IP 可能误报。
- **命令行工具 · Agent Harness** 在「设置 → 第三方应用保护」中切换到命令行工具，可选择 Hermes Agent、OpenCode CLI 或 Goose CLI。退出原来的会话并等待规则生效，点击「通过代理启动」选择项目文件夹。仅覆盖识别到的 Windows 专属程序路径。Hermes 需要能核实的独立 Python 运行时。共享 Python、Node.js、WSL、容器和外部工具不受这些规则保护。常见 npm 安装的 OpenClaw、Pi 仅提供识别提示。
- **实时状态与 21 项网络检测**：仪表盘一屏查看出口地区、IP 与运营商、受保护组件、活跃连接、实时拦截日志及外连风险；「网络检测」包含本机快检、通道检测（含 STUN/WebRTC 和公网 IPv6 检查）与联网深检（出口交叉核验、证书劫持检查、异常自动断流）。
- **辅助工具**：内置独立配置的「安全登录浏览器」（禁用 QUIC、非代理 WebRTC 和扩展）、一键清理残留进程、先盘点后确认的桌面登录痕迹清理，以及自动检查更新。

## 支持范围与代理方法

| 模式 | 支持的客户端 | 隔离说明 |
| --- | --- | --- |
| **v2rayN** | v2rayN（sing-box / Xray 内核） | 仅放行当前选中节点的远端 IP 与端口 |
| **Clash / Mihomo 家族** | Clash Verge Rev、Mihomo Party、FlClash、Nyanpasu 等 | 跟随所选策略组或全局节点，仅放行对应节点 IP 与端口 |
| **sing-box 通用内核** | Hiddify、NekoBox、Karing 及独立 sing-box | 读取本机配置与控制接口，仅放行当前出站节点 |
| **通用本地代理** | 任意本地 HTTP / SOCKS5 代理客户端 | 仅放行指定的本地代理端口并核对监听进程 |
| **通用 VPN 虚拟网卡** | WireGuard、OpenVPN、Tailscale 等虚拟网卡 VPN | 仅允许经目标 VPN 虚拟网卡出站，断连即阻断 |

前三种节点模式支持 Shadowsocks、VLESS（含 Reality）、Trojan、VMess、Hysteria2 和 TUIC 协议。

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

- **自动核验与卸载** 默认情况下，服务会在安装或更新 Claude Desktop 后自动核验 Anthropic 数字签名并接管通过核验的版本。可通过 Windows「设置 → 应用」卸载，或以管理员身份运行 `Uninstall.ps1`。个人配置与记录会保留。
- **免责声明**：本项目独立开发，与 Anthropic 无隶属关系；工具旨在减少意外直连，无法保证账号状态，请遵守所在地区法规与服务条款。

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
