<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh-active.svg" alt="简体中文（当前语言）" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en.svg" alt="English" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru.svg" alt="Русский" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="ProxyProtect-Claude" width="100%">
</p>

<h1 align="center">Claude Desktop 与 Claude Code / CLI 网络诊断与代理保护</h1>

<p align="center">保护服务支持 v2rayN、Clash / Mihomo 家族、sing-box 通用内核、通用本地代理与 VPN 虚拟网卡，检测到代理中断、切为直连或网卡断开时暂停 Claude 联网。</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0"><img src="docs/readme/platform.svg" alt="Windows 11 · x64 · v1.1.0"></a>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#网络检测">网络检测</a> ·
  <a href="#兼容情况">兼容性</a> ·
  <a href="#数据与隐私">隐私</a> ·
  <a href="#star-走势">Star 走势</a>
</p>

<p align="center"><strong>v1.0.0 已完成 Windows 11 x64 真机 <code>pktmon</code> 内核抓包防漏验收（详见 <a href="docs/TestReport.md">测试报告</a>）。未安装保护服务时仅提供诊断；每台主机安装后仍需按 <a href="docs/Verification.md">验证指南</a> 针对本机 <code>Claude.exe</code> SHA-256 本地签署 <code>Verified</code>。</strong></p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe"><img src="docs/readme/download-zh.svg" alt="下载 Windows x64 安装程序"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe.sha256">安装程序 SHA-256</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip">便携 ZIP 包</a>（<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip.sha256">SHA-256</a>） ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0">发行说明</a> ·
  <a href="docs/TestReport.md">测试报告</a>
</p>

## 快速开始

1. **安装或便携运行**。
   - **推荐（一键安装程序）**：下载并运行 `ProxyProtect-Claude-Setup-1.1.0-win-x64.exe`（核对 `.sha256`；安装向导支持**简体中文 / English / Русский**三语自动适配系统语言；因未购买商业代码签名证书，Windows SmartScreen 首次提示时请先校验哈希再点「更多信息 → 仍要运行」）。安装向导会自动部署 `C:\Program Files\ProxyProtect-Claude`、注册 `ProxyProtectClaude` 保护服务并在覆盖升级且 `Claude.exe` SHA-256 未变时自动保留已签署的 `Verified` 状态，后续也可在 Windows「设置 → 应用」中标准卸载。
   - **便携版（仅诊断 / 手动安装）**：完整解压 `ProxyProtect-Claude-1.1.0-win-x64.zip`，打开 `app` 文件夹中的 `ProxyProtect-Claude.exe`（无需另装 .NET）；首页会直接提供「一键安装保护服务」入口。
2. **自动识别或选择代理**。在「代理管理」中可直接点击**「自动识别本机代理」**自动探测正在运行的 v2rayN、Clash / Mihomo 家族、sing-box 通用内核、通用本地代理或 VPN 虚拟网卡并自动填充配置，或手动从 5 种模式中任选一种后保存。程序界面完整支持**简体中文 / English / Русский**（默认自动跟随 Windows 系统语言，可在「设置 → 界面语言 · Language · Язык」中免重启即时切换），「设置」页中的全部开关与输入项均即时自动保存生效，无需额外点击「保存设置」。
3. **立即自检**。点击「立即自检」，查看代理冲突和当前节点的检测结果。自检会读取本机配置和回环控制接口。

试用界面不会安装保护服务或修改系统代理。未安装服务时，Claude 仍可能直连。

![仪表盘离线预览，未连接保护服务](docs/dashboard.png)

仪表盘根据待确认、验证中、已保护、自动阻断、手动阻断和隔离测试六种状态切换「文学少女」插画。图片随程序提供，无需联网。请根据横幅左侧的状态和原因判断能否联网。

### 代理设置与服务安装

「代理管理」提供三档共 5 种接入模式：

- **精细协议解析模式**（`v2rayN` sing-box / Xray、`Clash / Mihomo` 家族、`sing-box` 通用内核）：读取本机配置与回环控制器（v2rayN 使用 `binConfigs\config.json` 或自动识别 Xray 配置；Clash Verge Rev / Mihomo Party / FlClash / Clash Nyanpasu / Clash Party 等使用实际生效的 Mihomo YAML，Rule 模式需填写策略组；Hiddify / NekoBox / Karing 等使用 sing-box JSON）。独立 `sing-box` 仅获 WFP 放行至单个选定节点的精确远端 IP 与端口。默认要求系统代理指向本机对应端口，使用 TUN 时手动切换；请勿粘贴订阅地址或密码。
- **通用本地代理**（HTTP / SOCKS5）：自动跟随 Windows 系统代理或手动指定 `127.0.0.1` 端口（可自动检测）。独立 `sing-box` 仅获 WFP 放行至该本地代理回环端口并持续核验监听进程 PID，适合其余任意本地代理客户端；外网分流由上级代理负责。
- **通用 VPN 虚拟网卡**（WireGuard / OpenVPN / Tailscale / 商业 VPN 等）：自动识别默认路由虚拟网卡或手动选择网卡。WFP 通过 `NET_LUID` 网卡级规则将独立 `sing-box` 严格绑定至目标 VPN 虚拟网卡（禁止物理网卡直连与 UDP 绕行），并经 VPN 网卡通过 DoH 解析域名，实现网卡级 Kill-Switch。

保存后会周期性核验节点、端口或虚拟网卡状态，不修改客户端或系统代理配置。

**安装服务前请阅读[验证指南](docs/Verification.md)。** 发行包里可打开 `app/Verification.md`，也可在「设置」中查看。安装会在本机所有账户上添加持久联网限制，覆盖 Claude Desktop（支持 MSIX 包及其全部辅助程序含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe`，亦支持通过 `Anthropic, PBC` 签名的独立版/Squirrel 安装与 `Update.exe`）以及已发现的 Claude Code（`claude.exe`），未验证前可能导致它们一直无法联网。默认在「设置 → 启动、退出与通知」中开启**「退出后保持持久阻断规则」**（关闭窗口、退出托盘或停用服务均保持限制）；若希望退出托盘时自动解除阻断并在下次启动恢复，可关闭该项；如需在系统启动 BFE 初始化早期即防漏，可在「设置 → 后台保护服务」按需开启**「开机早期防漏（WFP Boot-Time）」**。请先在可还原的隔离环境中验证。

安装和卸载服务请使用同一账户，以管理员身份运行 64 位 Windows PowerShell 5.1。如需撤销限制，先退出 Claude 和托盘中的 ProxyProtect-Claude，再运行发行包内的 `Uninstall.ps1`。卸载后会保留本地偏好与事件记录。

本项目独立开发，与 Anthropic 无隶属关系。工具旨在减少意外直连，不能保证账号状态。请遵守所在地区适用的规则和服务条款。

## 网络检测

「网络检测」提供 21 个可单独运行的检查项。每项附有来源、检测时间和有效期，可筛选需关注、需重测和待检测项。切换节点、修改配置或网络状态变化时，旧结果会失效。侧栏精简为 **5 个主页面**（仪表盘、代理管理、网络检测、保护记录、设置），其中**「仪表盘」**下方直接整合了**受保护组件状态**（含全渠道 `claude.exe` 异常项置顶明细与一键「打开目录」）、**实时活跃 TCP 连接表**、**实时 WFP 内核拦截日志**（通过 `FwpmNetEventSubscribe4` 直接订阅内核丢包，无需开启 `auditpol`）、**运行环境与防漏风险**（派生子进程外网连接审计、Cowork VM WinNAT 提醒、官方桌面代理策略状态、48h/30d 出口稳定度与环境变量污染检查）、Boot-Time 开机防漏状态以及孤儿残留进程清理，且左下角「保护范围」中的 `异常 N ›` 支持一键点击定位；请从「保护记录」查看节点切换、出口变化和阻断事件。

| 操作 | 检查范围 |
| --- | --- |
| 本机快检 | 13 项本机检查，包含回环故障模拟、进程连接、内核拦截与系统事件、12 项 Claude 生态全域名代理冲突与环境变量污染审计（09）、TUN、安装条件、环境变化、语言与时区-出口国家匹配（24）、Desktop 启动参数/派生子进程外网连接/Cowork VM/桌面代理策略/WSL2 代理综合核对（26）。只使用本机资源和本机代理控制器 |
| 通道检测 | 进程、旧连接、保护状态、IPv6、**国内外交叉校验 RFC 5389 UDP/WebRTC STUN 直连泄漏探测（25）**、**公网 IPv6 直连与双栈防漏探测（27）**，以及通过专用代理测量连接、TLS 证书签发者 MITM 检测与 HTTP 403 限流识别（17）、首字节耗时和站点响应 |
| 联网深检 | 以上各项及出口对比、网络属性（含离线 81 项 ASN 机房/住宅分层）、服务故障和 IP 信誉。运行前列出访问范围，未建立受控通道时跳过联网项 |
| 预览报告 | 保存前查看 JSON。报告包含检测结果、服务状态和近期事件，可能包含完整节点地址和出口 IP。分享前请检查内容 |
| 安全登录浏览器、官方支持地区与 WebRTC 自检 | 仪表盘与托盘提供**「安全登录浏览器」**，使用独立隔离配置目录经专用代理启动 Edge/Chrome（禁用 QUIC、非代理 UDP WebRTC、扩展与后台常驻，并自动清理过期隔离浏览器进程）；另保留两个独立的外部浏览器检测入口（外部浏览器使用自身网络，WebRTC 页面点击开始后才请求 Cloudflare STUN） |

01 通过本机回环连接模拟代理退出、端口仍开但变为直连、旧连接残留。它不会更改正在使用的代理或防火墙，也不会自动批准任何 Claude 版本。02、07 在保护服务连接时优先结合 WFP 内核实时拦截事件流（无需开启系统审计），其余历史事件仍受权限与日志保留范围限制。25 通过国内（`stun.miwifi.com` / `stun.chat.bilibili.com`）与国际（`stun.cloudflare.com` / `stun.l.google.com`）双路 STUN 交叉探测分流直连泄漏；27 探测本机是否存在可直连公网的 IPv6 出口。UDP 443 只提示可能使用 QUIC。

## 命令行

在解压后的 app 目录运行以下命令。联网检查需要同目录的桌面端先建立专用通道，并显式传入联网参数。独立模式只读本机设置和已有记录。返回码 0 表示成功/放行，1 表示调用失败，2 表示参数缺失、授权不完整或 Hook 门禁拒绝，3 表示保护通道未就绪或未找到有效签名程序。

~~~powershell
.\ppc.exe --help
.\ppc.exe --check local
.\ppc.exe --check 26
.\ppc.exe --check tunnel --allow-network
.\ppc.exe --check deep --allow-network
.\ppc.exe --claude-code
.\ppc.exe --proxy-env
.\ppc.exe claude [参数...]
.\ppc.exe --hook-gate
.\ppc.exe --browser [URL]
.\ppc.exe --clean-orphans
.\ppc.exe --install-shell / --uninstall-shell
.\ppc.exe --install-hook / --uninstall-hook
.\ppc.exe --install-ide-env [--port 30000-46000] / --uninstall-ide-env
.\ppc.exe --wsl-check
.\ppc.exe --env-audit
.\ppc.exe --rules clash|singbox|v2rayn
.\ppc.exe --cleanup-inspect
.\ppc.exe --cleanup-apply --root <目录>
~~~

## Claude Code / CLI 保护

ProxyProtect-Claude 支持对 **Claude Code / CLI（`claude.exe`）** 进行全渠道网络保护。程序会自动发现 npm（含 `~/.npmrc` `prefix` 与 `NPM_CONFIG_PREFIX`）、WinGet（含 `WinGet\Links` 目标解析）、原生安装器（含 `~/.local/bin`、`~/.claude/bin`、`~/.claude/local` 及版本化 `<ver>.exe`）、NVM / fnm / Volta / pnpm / Bun / Scoop、VS Code / Cursor / Windsurf / Antigravity / JetBrains 编辑器插件以及 Claude Desktop 内置目录（含 `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude-code` 两级目录与 `claude-code-spare`，也可在「设置」追加自定义路径）中的 `claude.exe`，并对每个副本执行**离线 `Anthropic, PBC` Authenticode 签名校验**。未签名、非官方签名或已损坏的副本始终保持 WFP 阻断，绝不允许接入专用通道。

将 Claude Code 接入专用通道并集成开发工作流的方式：

1. **受管 CLI 启动器与双重 Hook 门禁（推荐）**：运行 `.\ppc.exe claude [参数...]`（通道未就绪时故障关闭拒绝启动；就绪时清空 `NO_PROXY` 并自动注入 `HTTP_PROXY` / `HTTPS_PROXY` 及 7 项官方防漏/禁遥测环境变量）。可在「设置 → Claude Code / CLI 保护」或命令行一键安装 **PowerShell `$PROFILE` 封装**（`--install-shell`）与 **`~/.claude/settings.json` 双重 Hook 门禁**（`SessionStart` + `UserPromptSubmit`，`--install-hook` / `--hook-gate`，通道异常时在启动会话或提交提示词前毫秒级拦阻）。
2. **可选固定回环端口（`30000–46000`）、IDE 防漏环境同步与生态规则导出**：可在「设置」指定固定监听端口、一键同步 **VS Code / Cursor / JetBrains IDE 插件防漏环境变量**（`--install-ide-env` / `--uninstall-ide-env`）、复制 `~/.claude/settings.json` 代理 `env` 片段、导出 12 项 **Claude 生态全域名代理规则**（Clash / sing-box / v2rayN，`--rules`），并通过「设置」或 `--wsl-check` / `--env-audit` 检查 WSL2 与环境变量污染风险。

**安全边界说明**：WFP 规则覆盖整个 Claude Desktop MSIX 包（或独立版目录及 `Update.exe`）内全部 `.exe` 辅助程序（含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe` 持续阻断）以及已发现的 `claude.exe` 自身进程；由 Claude Code 派生的子开发工具（如 `git`、`npm`、`python`、Shell、第三方本地 MCP）、外部普通浏览器以及 Cowork Hyper-V/HNS Linux 虚拟机内部流量不在单进程 WFP 阻断范围内，但「仪表盘」的「运行环境与防漏风险」与检查项 `26` 会对派生子进程与 MCP 外连进行分级审计（区分**高危外连**——浏览器子进程或直连 Anthropic/Cloudflare 网段——与常规**第三方外连**）并提示 Cowork VM WinNAT 风险；需要经专用通道出海的本地 MCP 还可在「设置 → 本地 MCP 定向代理」中按服务逐项启用定向代理（支持无损还原，默认不改动任何 MCP）。

## 运行逻辑

- 服务将 Claude Desktop 主程序与包/安装目录内全部 `.exe` 辅助程序（含宿主机 `cowork-svc.exe`、`github-mcp-server.exe` 或独立版 `Update.exe`）、包 SID（MSIX）、全渠道已发现的 Claude Code（`claude.exe`）与专用引擎纳入 WFP 规则；可选开启**开机早期防漏（WFP Boot-Time）**在系统 BFE 启动阶段即施加阻断，同时订阅 `FwpmNetEventSubscribe4` 内核实时丢包流以便即时观测违规直连。另可在「设置 → 后台保护服务」按需开启**「同步官方 Claude Desktop 代理策略」**（写入 `HKCU\SOFTWARE\Policies\Claude\egressProxyUrl`，支持直接从开始菜单/任务栏安全启动 Claude Desktop；检测管理员 HKLM/PAC 或外部修改冲突时自动避让不覆盖，并在退出或关闭时自动还原）。日常代理客户端继续独立运行。
- 通过检测后，Claude 主程序（启动时附带 `--proxy-server`、`--disable-quic`、`--dns-prefetch-disable`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`）及通过离线 `Anthropic, PBC` 签名校验的 `claude.exe` 只能访问受限的专用回环端口（未签名或损坏的 `claude.exe` 始终保持阻断）。独立 `sing-box` 的外联权限按接入模式严格收敛：精细协议模式仅放行单个选定节点的精确远端公网 IP 与端口（TCP，或 Hysteria2 / TUIC 的 UDP）；通用本地代理模式仅放行目标本地代理回环端口（`127.0.0.1:<端口>`）并持续核验监听 PID，无外网直连权限；通用 VPN 虚拟网卡模式通过 WFP `NET_LUID` 将引擎锁定在指定 VPN 虚拟网卡，物理网卡直连与 UDP 绕行全部禁止。
- 支持**出口风控、多源核验与自动熔断（ExitPolicy）**：通过 `claude.ai/cdn-cgi/trace`、`api.country.is`、`1.1.1.1/cdn-cgi/trace` 多源交叉核验出口 IP 与国家，并检测 HTTPS 证书签发者是否存在 TLS MITM 劫持及 `claude.ai` 是否返回 HTTP `403`。可在「设置」配置允许出口国家/地区白名单（ISO 代码）、锁定出口 IP 或 CIDR 及「出口进入禁区或偏离策略时自动熔断阻断」（开启时在 WFP 放行前先完成出口核验，命中不支持地区、白名单外国家、锁定 IP 变更或 HTTP `403` 时零放行直接熔断并锁定提示）；结合离线 81 项机房/云 ASN 分层、**48 小时/30 天出口 IP 稳定度分层**（48h 变动 `>= 3` 次预警，30d 分为稳定/注意/警告/严重）与 7 天跨区高频变动提醒（Geo-Velocity），在仪表盘提示风险。
- 监听 Windows 网络地址/可用性变更、`wlanapi` Wi-Fi 漫游/重连与系统休眠唤醒（含时钟跳变检测），网络或睡眠唤醒后立即触发复检（启用自动熔断、本地代理或 VPN 网卡模式时先即时暂停放行再重新核验，消除切换盲区）。原节点、模式、上级代理或虚拟网卡状态改变时先撤销放行并关闭专用进程。两次一致的状态读取、专用 HTTPS 探测和最终复检成功后才放行。外部控制状态约每 500 毫秒读取一次，活动连接的服务租约读超时为 4 秒。实际断流时间有调度与网络延迟，不保证零间隔。
- 代理故障恢复后会自动重试。点击「阻断 Claude 联网」会保存手动状态，必须点击「恢复联网」并通过检查才能继续。不会自动重发消息。关闭窗口仅隐藏到托盘，完全退出会中止专用通道；「退出后保持持久阻断规则」默认开启，若在「设置」中关闭该项，从托盘退出程序时将自动解除本机持久 WFP 阻断并在下次启动程序时自动恢复。
- 放行前检查旧 TCP 连接，运行中核对受保护进程的双栈连接、启动参数审计、派生子进程外网连接与孤儿残留进程（可一键「清理残留进程」或运行 `--clean-orphans`，自动排除 `cowork-svc.exe`、CLI 与交互式 Shell）。设置页与 CLI（`--cleanup-inspect` / `--cleanup-apply`）还提供**先盘点后确认的本地登录痕迹安全清理**，仅清理目标认证缓存与 `config.json` 内 5 项登录键，退出检查与重解析点校验通过后执行，并对 `claude_desktop_config.json`（MCP）、`git-worktrees.json`、`Local State`、`Preferences` 等保留文件做前后 SHA-256 校验。
- Claude 版本更新时撤销已有放行并尝试追加新路径限制。Windows 全信任应用的包 SID 匹配和路径变更存在覆盖风险。请勿在更新期间使用 Claude，升级后必须重新检查安装及抓包结果。WFP 规则涵盖包/安装目录内全部 `.exe`（含宿主机 `cowork-svc.exe`）与 `claude.exe` 自身；由 Claude Code 派生的子开发工具（`git`、`npm`、`python`、Shell、第三方本地 MCP）、外部普通浏览器、系统代发的 DNS 以及 Cowork Linux 虚拟机内部流量不在单进程 WFP 范围内。
- 该设计假设本机系统、管理员、代理客户端/VPN 网卡及节点可信。同一用户下的恶意进程、篡改控制接口、内核驱动或其他强制转发软件可能超出保护边界。

## 兼容情况

| 项目 | 已实现与限制 |
| --- | --- |
| Claude Desktop | 支持 Windows 11 x64 MSIX `Claude_pzs8sxrjxfjjc`（扫描整个包根目录阻断全部 `.exe` 含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe`）以及通过 `Anthropic, PBC` 签名的官方独立/Squirrel 安装（含 `Update.exe`）。已在 `Claude_19.9903.1.0_x64__pzs8sxrjxfjjc` 完成真机 `pktmon` 抓包与 MSIX 后台更新 2 秒拦截实测（详见[测试报告](docs/TestReport.md)）；Cowork Linux 虚拟机内部流量不在单进程 WFP 范围内 |
| Claude Code | 全渠道自动发现 npm（含 `~/.npmrc`）、WinGet（含 Links 目标解析）、原生安装（含 `~/.claude/{bin,local}` 与 `<ver>.exe`）、NVM / fnm / Volta / pnpm / Bun / Scoop、VS Code / Cursor / Windsurf / Antigravity / JetBrains 插件、Desktop 内置 `Claude-Data` 两级目录及自定义路径中的 `claude.exe`，离线校验 `Anthropic, PBC` 签名；支持 `ppc.exe claude`、PowerShell 封装、`settings.json` Hook 门禁、固定端口（`30000–46000`）与 WSL2 代理检查 |
| v2rayN（精细模式） | 支持 `sing-box`（HTTP/mixed 端口 + 回环 Clash API）与 `Xray` 内核自动识别解析。精细节点级 WFP 精确 IP+端口放行 |
| Clash / Mihomo 家族（精细模式） | 支持 Clash Verge Rev、Mihomo Party、Clash Party、Clash Nyanpasu、FlClash、Sparkle 与独立 Mihomo。Rule 跟随所选策略组，Global 跟随 GLOBAL，支持嵌套 Selector/URLTest/Fallback；无法确定唯一节点时停止放行 |
| sing-box 通用内核（精细模式） | 支持 Hiddify、NekoBox / NekoRay、Karing 及独立 `sing-box`（本机配置 + 回环 Clash API）；精细节点级放行 |
| 通用本地代理（回环代理模式） | 支持任意提供本地 HTTP / SOCKS5 监听的代理客户端（自动跟随系统代理或手动指定 `127.0.0.1:<端口>`）。WFP 限制专用引擎仅连该回环端口并核验监听 PID；**边界**：实际外网路由与节点选择由上级代理客户端负责，不独立校验远端单节点 IP |
| 通用 VPN 虚拟网卡（网卡级 Kill-Switch） | 支持 WireGuard、OpenVPN、Tailscale 及各类虚拟网卡 VPN（自动识别默认路由虚拟网卡或手动选择）。WFP 通过 `NET_LUID` 将专用引擎锁定至目标 VPN 虚拟网卡并经 VPN 使用 DoH 解析，物理网卡直连与 UDP 绕行禁止；**边界**：信任该虚拟网卡的隧道出口路由 |
| 节点协议（精细模式） | Shadowsocks（AEAD / 2022 及部分 obfs-local）、VLESS（TCP / Reality / WebSocket / gRPC / HTTPUpgrade + xtls-rprx-vision）、Trojan（TCP / WebSocket / gRPC）、VMess（`alter_id=0`，TCP / WS / gRPC / HTTPUpgrade）、Hysteria2（UDP）、TUIC（UDP）。拒绝 `insecure`/`skip-cert-verify`、链式代理、外部 provider 与 multiplex/smux |
| 网络联动 | 精细模式支持固定系统代理或显式 TUN（要求可核实虚拟路由与唯一物理上行）；通用本地代理与通用 VPN 虚拟网卡直接核验回环端口或虚拟网卡状态。拒绝 PAC、假 IP 与无法核验的端口或接口 |

**实测验收进度（v1.0.0）** · 已完成 15/15 自动化测试套件（含离线 WFP 策略结构、代理适配、模拟状态切换与锁定 `sing-box 1.14.9` 真机回环）以及 Windows 11 x64 管理员实机 `pktmon` 内核级抓包验收（32,600 包、C1–C5 5/5 零泄漏通过、`666 ms` 会话硬断流、MSIX 更新 2 秒自动拦截、21/21 联网深检通过；目标 `Claude_19.9903.1.0_x64__pzs8sxrjxfjjc` + `Claude Code 2.1.159`，详见[测试报告](docs/TestReport.md)）。每台主机安装后仍需按[验证指南](docs/Verification.md)针对本机 `Claude.exe` SHA-256 本地签署 `Verified`。

## 数据与隐私

仪表盘、网络检测、JSON 报告、命令行和新建的出口记录均保留完整地址。专用通道建立并取得有效结果后，仪表盘会自动持续显示出口 IP、ASN 机房/住宅分层，并在当前节点下方显示节点所在地区/城市（如「台湾 · 新竹市」）。浏览器自检显示浏览器返回的候选地址，有时只能得到 mDNS 主机名。旧版已经隐藏的地址片段无法恢复。分享截图、JSON 或 CSV 文件前请核对其中的地址。

代理凭据仅在进程内存和本机匿名标准输入管道中传递。读取客户端已有的配置，不复制订阅库。工作进程禁用日志。用户设置与本机事件保存在 `%LOCALAPPDATA%\ProxyProtect-Claude`，卸载时保留（从早期预览版升级首次启动时，若新目录尚无 `settings.json`，将自动一次性迁移旧版 `%LOCALAPPDATA%\CC-RouteProtect\settings.json` 偏好配置）。

本机事件最多保存 500 条，保留期限可选 1 天、7 天、30 天或永不（不按时间清理，仍受 500 条上限约束），默认 7 天。启用定时保留时，首次启动此版本会按保留期限清理旧记录。已经验收并连接的环境会保留一份对比记录，节点、软件包和网卡标识经摘要处理。「清空记录」同时清除历史、对比记录和本次检测结果，保留代理设置和手动阻断偏好。

系统可能需要解析代理服务器自身的域名。受控通道启用时，通过该通道向 https://claude.ai/ 发出无 Cookie 的 HEAD 请求验证 HTTPS 可达性、校验证书签发者并区分 Cloudflare 匿名 `cf-mitigated: challenge` 与真实 HTTP 403 拒绝；同时默认自动经专用通道依次通过 `https://claude.ai/cdn-cgi/trace`、[Country.is](https://country.is/) 与 `https://1.1.1.1/cdn-cgi/trace` 多源交叉核验出口 IP 与国家代码，并对每个不同的出口 IP 通过 [Proxycheck](https://proxycheck.io/api/) 查询一次地区/城市位置与 ASN 分层（在仪表盘当前节点下方显示，如「台湾 · 新竹市」）。同一节点出口变化与 48h/30d 高频变动时会提醒，切换节点单独记录。

单次联网检测与持续查询独立。12 对照 claude.ai 的追踪结果和 Country.is，仅比较同一地址族。13 和 22 会将 Country.is 返回的代理出口 IP 提交给 [Proxycheck](https://proxycheck.io/api/) 查询。12、13、16、17、22 严格仅经专用通道执行。18 使用 [Claude Status](https://status.claude.com/api)，专用通道就绪时优先经专用通道查询，专用通道不可用时可回退至经核验的本机代理客户端端口查询（来源标为 `status.claude.com（经本机代理）`），绝不降级为直连。服务方能看到代理出口 IP，服务不可用或没有返回字段时显示未知。HTTP 403、IP 标签和地理差异不会单独改变放行决定。

「设置」页底部提供「版本与更新」卡片以显示当前版本号，默认开启「启动后自动检查更新（每 6 小时检查一次）」（全部设置项更改后即时自动保存生效），也可手动点击「检查更新」查询 GitHub Releases API（`GarGarfie/ProxyProtect-Claude`）。检查更新与自动更新下载会按顺序自动回退线路：优先经专用通道，专用通道不可用时回退至已配置的本机代理客户端端口（如 v2rayN / Mihomo / sing-box / 通用本地代理），最后回退至系统代理或直连。发现新版本时，左侧栏版本号下方会显示「有新版本，点击更新」与「更新」按钮，「设置」页同步显示更新按钮；点击后下载对应发行包 `.zip` 并按 `.sha256` 文件严格校验摘要，通过后自动完成便携版或已安装服务版的更新。

## 源码构建

在 Windows x64、Windows PowerShell 5.1 / PowerShell 7 和 .NET 10 SDK 下运行下面的命令。首次构建会下载 NuGet 依赖及固定哈希的引擎。构建不会请求管理员权限。

~~~powershell
.\Build.ps1 -TestOnly
.\Build.ps1
~~~

脚本运行测试并在 `artifacts` 生成自包含便携 ZIP、Inno Setup 6 安装程序（如本机已安装 `ISCC.exe`；可用 `-SkipInstaller` 跳过或 `-RequireInstaller` 强制要求）及对应 SHA-256 校验文件。独立运行离线测试可用 dotnet run --project tests/Tests.csproj。额外参数 --live-read 仅供本机已配置 v2rayN 和 Claude 时做只读检查。详见 [第三方组件](docs/ThirdParty.md)。

## 许可证

ProxyProtect-Claude 自身源代码采用 [MIT 许可证](LICENSE)。随发行包附带的第三方组件（包括以 GPL-3.0 许可的 `sing-box`、.NET 运行时等）继续遵循各自原有许可证，详见 [docs/ThirdParty.md](docs/ThirdParty.md) 与 [licenses/](licenses/) 目录。

## Star 走势

<a href="https://www.star-history.com/?repos=GarGarfie%2FProxyProtect-Claude&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="ProxyProtect-Claude 在 GitHub 上的 Star 数量变化" src="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
