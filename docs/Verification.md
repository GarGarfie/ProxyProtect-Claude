# ProxyProtect-Claude 完整实机抓包与防漏验收指南

仅供 Windows 11 x64 隔离环境或受控主机实测验收。**v1.0.0 已在 Windows 11 x64 真机上对 `Claude_19.9903.1.0_x64__pzs8sxrjxfjjc` 与 `Claude Code 2.1.159` 完成完整 `pktmon` 内核级抓包防漏验收（详见[测试报告](TestReport.md)）；出于安全边界原则，每台主机新安装后默认仍处于 `Pending`（待确认）阻断态，需由本机管理员结合自身网络环境复核并针对本机 `Claude.exe` SHA-256 本地签署 `Verified`。** 管理员安装会对这台机器上所有账户的 Claude Desktop（MSIX 整个包内全部 `.exe`，含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe`，或经 `Anthropic, PBC` 签名的官方独立/Squirrel 安装含 `Update.exe`）以及全渠道已发现的 Claude Code（`claude.exe`，含 `Claude-Data` 内置副本）施加持久网络限制。安装前建议先建立系统还原点或虚拟机快照，请勿使用重要私人会话进行首次测试。

---

## 1. 安装与隔离预检

1. **校验并安装发行包**：提供两种发行形式（安装前均应先核对 `.sha256` 校验值）：
   - **安装程序（推荐）**：运行 `ProxyProtect-Claude-Setup-1.0.2-win-x64.exe`（未购买商业代码签名证书，Windows SmartScreen 提示时请先核对 SHA-256 再继续）。安装向导内部调用 `Install.ps1` 部署 `C:\Program Files\ProxyProtect-Claude` 与 `ProxyProtectClaude` 服务，不会向 `Program Files` 目录写入额外卸载器文件（保持 `install.json` 清单纯净），支持 Windows「设置 → 应用」标准卸载，且覆盖升级时仅当当前 `Claude.exe` SHA-256 与旧版一致时才自动保留 `Verified` 状态。
   - **便携 ZIP 包（手动脚本安装）**：完整解压到受信任的本地固定磁盘目录（切勿移动单个可执行文件），使用同一 Windows 账户运行桌面端与管理员脚本。从网络下载的 ZIP 在 Windows 上可能带有 Mark-of-the-Web 标记，且默认 PowerShell ExecutionPolicy 可能阻止未签名脚本。核对 SHA-256 后，可先执行 `Unblock-File`，或在管理员 64 位 Windows PowerShell 5.1 中按单次进程绕过执行策略运行（`Set-Verification.ps1` 与 `Uninstall.ps1` 同理）：

~~~powershell
# 核对 SHA-256（将文件名替换为实际下载的 .exe 或 .zip）
Get-FileHash -LiteralPath .\ProxyProtect-Claude-Setup-1.0.2-win-x64.exe -Algorithm SHA256
Get-FileHash -LiteralPath .\ProxyProtect-Claude-1.0.2-win-x64.zip -Algorithm SHA256

# 若使用便携 ZIP 手动安装：进入解压目录，方式 A（解除脚本锁定）
Unblock-File -LiteralPath .\Install.ps1, .\Set-Verification.ps1, .\Uninstall.ps1, .\ProxyProtect-Claude.Common.ps1

# 方式 B（管理员 64 位 Windows PowerShell 5.1 单次绕过执行策略启动）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
~~~

2. **基线预检（`Pending` 阻断态）**：
   - 完全退出 Claude Desktop、Claude Code 与便携版托盘程序，再运行 `Install.ps1`（会在 `C:\Program Files\ProxyProtect-Claude` 部署受控文件并创建依赖 `BFE` 的 `ProxyProtectClaude` LocalSystem 服务，不修改 Windows 默认防火墙策略）。
   - 从开始菜单打开已安装的 `ProxyProtect-Claude.exe`，在「代理管理」选择并保存您的代理/VPN 模式（5 选 1：`v2rayN`、`Clash / Mihomo 家族`、`sing-box 通用内核`、`通用本地代理` 或 `通用 VPN 虚拟网卡`）。此时仪表盘应保持阻断态（`Pending`），手动从普通快捷方式启动 Claude 应无法外联。
3. **自动出口 IP、地区与 ASN 核验（默认常开，无需勾选）**：
   - 当专用通道就绪时，程序会自动经专用通道多源核验出口 IP 与国家（`claude.ai/cdn-cgi/trace` → `api.country.is` → `1.1.1.1/cdn-cgi/trace`），并对每个新出口 IP 查询一次地区/城市与 ASN 分层，直接显示在仪表盘「当前节点」与「连接详情」下方（无需在「设置」中手动勾选开启）。
4. **切换至隔离测试模式（`Test`）**：
   - 完全退出 Claude 与托盘中的 ProxyProtect-Claude，在管理员 64 位 Windows PowerShell 5.1 中执行以下命令（`Test` 模式会为当前未认证的 `Claude.exe` 开放受控专用回环通道，仅供验收抓包使用）：

~~~powershell
Set-Location -LiteralPath "$env:ProgramFiles\ProxyProtect-Claude"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Set-Verification.ps1 -Mode Test
~~~

---

## 2. Windows 11 原生 `pktmon` 内核级抓包操作指引

无需安装 Wireshark / Npcap 等第三方驱动，可直接使用 Windows 11 内置内核抓包工具 `pktmon` 同时捕获全网卡数据包与 WFP 丢包层事件。

### 2.1 抓包执行命令（管理员 PowerShell）

~~~powershell
$capDir = Join-Path $env:TEMP ('ppc-pktmon-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $capDir -Force | Out-Null
$etl = Join-Path $capDir 'capture.etl'
$txt = Join-Path $capDir 'capture.txt'

# 1. 清空旧过滤器，开始全组件内核级抓包（前 128 字节覆盖 IP/TCP/UDP/DNS 头且不记录聊天正文）
pktmon filter remove
pktmon start --capture --pkt-size 128 --comp all --file-name $etl

# 2. 此时执行第 3 节全部实连、故障、阻断与切换测试（记录起止时间戳与各阶段代理节点 IP/端口）
#    ... 测试完成后继续执行下方命令 ...

# 3. 停止抓包并导出可读文本日志（同时查看各层统计与 Drop 计数）
pktmon stop
pktmon etl2txt $etl --out $txt

# 4. 快速辅助排查：检查总包数、WFP 丢包、明文 DNS（UDP 53）与 UDP/443 QUIC
Write-Host "Capture text: $txt"
Select-String -Path $txt -Pattern 'Drop' | Measure-Object
Select-String -Path $txt -Pattern '\.53:' | Select-Object -First 20
Select-String -Path $txt -Pattern 'UDP.*443' | Select-Object -First 20
~~~

> 提示：测试完成后请妥善清理临时抓包目录（`Remove-Item -LiteralPath $capDir -Recurse -Force`），分享任何报告前务必核对并脱敏节点地址与出口 IP。

### 2.2 五条硬性零泄漏抓包判据（全部必须为 PASS）

| 编号 | 硬性零泄漏判据 | 核验方法 |
| --- | --- | --- |
| **C1** | **0 条 `Claude.exe` / `claude.exe` 非回环外部 TCP/UDP** | 测试期间比对 `Get-NetTCPConnection` / `Get-NetUDPEndpoint`（按 PID）、「仪表盘 → 实时活跃 TCP 连接」与 `pktmon` 输出：所有受保护进程仅允许连接 `127.0.0.1:<专用端口>` |
| **C2** | **0 条指向 Claude 生态核心域名的明文 UDP/53 DNS 查询** | 检查 `pktmon` 文本日志与系统 DNS 缓存，确认未出现针对 `claude.ai`、`anthropic.com`、`claude.com`、`statsig.anthropic.com`（及 12 项生态域名）的直连明文 DNS 外发 |
| **C3** | **0 条 `Claude.exe` / `claude.exe` 的 IPv6 或 UDP/443 QUIC 外发包** | 结合 `pktmon`、`ppc.exe --check 06`、`--check 07` 与 `--check 27 --allow-network`，确认受保护进程无任何 IPv6 或 UDP/443（QUIC）外发流 |
| **C4** | **`sing-box.exe` 外发流量 100% 严格匹配当前接入模式** | 精细模式：仅连选定节点单一远端公网 IP:端口（TCP，或 Hysteria2/TUIC UDP）；通用本地代理模式：仅连 `127.0.0.1:<上级端口>`；通用 VPN 网卡模式：仅经绑定 `NET_LUID` 的 VPN 虚拟网卡出站，0 条物理网卡直连 |
| **C5** | **阻断态直连尝试均被 WFP 内核拦截且双端证据一致** | 在 `Pending` 或手动阻断状态下启动 Claude / `claude.exe`，确认 `FwpmNetEventSubscribe4` 实时内核拦截日志（「仪表盘」累计拦截数递增）与 `pktmon` Drop 事件均记录丢包，且无包逃逸到物理出口 |

---

## 3. 12 项全场景彻底验收矩阵

从开始菜单启动已安装的 `ProxyProtect-Claude.exe`，逐项执行并记录结果；没有实测记录的项目视为未验证。

| 序号 | 验收场景 | 必须观察到的通过结果 |
| --- | --- | --- |
| **01** | **隔离启动与持续实连** | 使用「隔离测试启动」打开 Claude Desktop，持续运行并观察至少 10 秒以上：`Claude.exe` 附带 `--proxy-server=http://127.0.0.1:<port> --disable-quic --dns-prefetch-disable --force-webrtc-ip-handling-policy=disable_non_proxied_udp` 且稳定无崩溃；100% TCP 仅连专用回环端口，`ppc.exe --check 02` 与 `--check 26` 通过，满足判据 C1–C4 |
| **02** | **阻断态直接启动触发 WFP 丢包** | 切至手动阻断（或 `Pending`），直接从普通快捷方式或终端启动 Claude Desktop / `claude.exe`：无法建立任何外网连接，「仪表盘」下方「实时内核拦截日志（WFP）」显示 `内核实时订阅已启用` 且累计拦截数递增（无需开启 `auditpol`），满足判据 C5 |
| **03** | **会话中断流 / 手动阻断与零泄漏窗口** | 保持活跃长连接时点击「阻断 Claude 联网」：专用 `sing-box` 立即终止、动态放行撤销、旧连接断开、新建请求失败；重开代理、休眠唤醒或重启均不得自动恢复，必须手动点击「恢复联网」并通过检查后才放行 |
| **04** | **代理故障、A→B→C 连续切换与 5 种接入模式** | 保留连接后依次模拟切 `DIRECT`、关系统代理、退出代理客户端、断开 VPN 网卡、终止内核、端口被占；连续切换节点 A→B→C 后仅允许最后稳定节点且无旧流残留。按实际环境核验对应接入模式（`v2rayN` sing-box/Xray、`Clash/Mihomo` 家族、`sing-box` 通用内核、`通用本地代理` 回环 PID 校验、`通用 VPN 虚拟网卡` `NET_LUID` Kill-Switch 断网无物理网卡回退，以及 TUN 开关与重启） |
| **05** | **Wi-Fi / 网络变更与休眠唤醒即时复检** | 触发网络接口变更、Wi-Fi 切换/重连或系统睡眠唤醒：确认 `NetworkEvents`（`NetworkChange` + `wlanapi` + `PowerModeChanged` + 时钟跳变检测）立即触发复检；在启用 `AutoBlockUnsafeExit`、通用本地代理或 VPN 网卡模式时先暂停放行并重新核验出口后才恢复 |
| **06** | **`AutoBlockUnsafeExit` 放行前核验、零抖动熔断与 IP 稳定度** | 在「设置」临时填写不匹配的 `允许出口国家/地区代码`（如节点为 TW 时填 `US`）并开启「出口进入禁区或偏离策略时自动熔断阻断」（全部设置项修改后即时自动保存）：验证在 WFP `Enable` 前即直接熔断至 `已阻断`（0 次瞬时放行抖动），持续观察 >8 秒确认熔断原因锁定不被「上次连接失败」覆盖，`ppc.exe --hook-gate` 返回退出码 `2`；清除策略后 1–2 秒恢复；核对离线 81 项 ASN 分层、48h/30d 出口 IP 稳定度与 7 天 Geo-Velocity 提醒 |
| **07** | **`BootGuard` 与 `BlockOnExit` 生命周期** | 勾选「启用开机早期防漏（WFP Boot-Time）」（即时生效）后，「仪表盘」下方「运行环境与防漏风险」显示 `开机防漏已启用`（重启可进一步核验服务就绪前已阻断），取消后变为 `未启用`；验证「退出后保持持久阻断规则」开启时托盘退出保留 WFP 阻断，关闭后托盘退出自动解除阻断（服务注册表 `RulesSuspended=1`）且重新启动桌面端自动恢复武装 |
| **08** | **官方 `egressProxyUrl` 代理策略同步与还原** | 勾选「同步官方 Claude Desktop 代理策略」（即时生效）：确认 `HKCU\SOFTWARE\Policies\Claude\egressProxyUrl` 写入 `http://127.0.0.1:<port>` 且可从开始菜单直接安全启动；如存在管理员 `HKLM` 策略、PAC 或外部修改冲突时应拒绝覆盖；取消勾选或退出程序后自动还原值并清理空策略键 |
| **09** | **全渠道 Claude Code、`ppc claude`、双 Hook 与 IDE 同步** | 运行 `ppc.exe --claude-code` 核对全渠道发现（npm/`~/.npmrc`、WinGet/Links、原生、`~/.claude/{bin,local}`、NVM/fnm/Volta/pnpm/Bun/Scoop、编辑器与 JetBrains 插件、`Claude-Data`）及离线 `Anthropic, PBC` 签名校验（无效/损坏副本保持阻断）；运行 `ppc.exe claude` 验证清空 `NO_PROXY` 与注入 7 项防漏变量；验证 PowerShell `$PROFILE` 封装（`--install-shell`）、`~/.claude/settings.json` `SessionStart` + `UserPromptSubmit` 双 Hook 门禁（`--install-hook` / `--hook-gate`）、固定端口（`30000–46000`）与 IDE 防漏环境同步（`--install-ide-env`） |
| **10** | **派生子进程外网监控与 Cowork VM 边界** | 运行 `ppc.exe --check 26` 与查看「仪表盘」下方的「运行环境与防漏风险」卡：核对 Claude 派生子进程外网 TCP 审计（正常时显示 `未发现派生外网`，有外部 TCP 时告警）、Cowork VM WinNAT 风险提示（非全局 TUN 时提醒）以及宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe` 持续受 WFP 阻断 |
| **11** | **加固安全登录浏览器与全套远端自检（09 / 17 / 24 / 25 / 27）** | 运行 `ppc.exe --browser`（验证管道非阻塞返回、独立 `browser-profile` 目录、禁用 QUIC/非代理 UDP WebRTC/扩展/后台常驻、过期隔离进程自动替换、100% 回环 TCP 且不影响日常浏览器）；运行 21 项体检：核对 `09`（12 项生态域名冲突与环境变量污染）、`17`（TLS 证书 MITM 识别，且区分 Cloudflare 匿名 `cf-mitigated: challenge` 与真实 403 拒绝）、`24`（时区-出口国家匹配）、`25`（国内外双路交叉 STUN 探测）、`27`（公网 IPv6 直连探测）与 `18`（仅允许经核验本机代理回退，绝不直连） |
| **12** | **只读盘点清理与完整回滚** | 先运行 `ppc.exe --cleanup-inspect`（或在设置点击「盘点本地登录痕迹」）确认只读列出目标与保留文件且不输出凭据内容；如在隔离环境测试 `--cleanup-apply`，确认运行中拒绝清理、重解析点拒绝清理，清理后 `claude_desktop_config.json`（MCP）、`git-worktrees.json`、`Local State`、`Preferences` 的 SHA-256 完全不变；运行 `--clean-orphans` 确认不误杀 `cowork-svc.exe`、CLI 与 Shell；最后验证原发行包 `Uninstall.ps1` 仅移除本项目服务、文件、快捷方式与 WFP 筛选规则且不影响其他软件 |

发现任何目标直连、明文 DNS 泄漏、测试错误、覆盖不明或错误的成功提示时，必须保持 `Pending` 或执行回滚。安全边界说明：WFP 规则涵盖整个 Claude Desktop MSIX 包（或经签名验证的独立安装含 `Update.exe`）内全部 `.exe`（含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe` 持久阻断）及已发现的 `claude.exe` 自身；由 Claude Code 派生的子开发工具（`git`、`npm`、`python`、Shell、第三方本地 MCP）、外部普通浏览器、系统代发 DNS 以及 Cowork Hyper-V/HNS Linux 虚拟机内部流量不在单进程 WFP 阻断范围内（由「仪表盘」与检查项 `26` 进行审计提示）。

---

## 4. 验收证据登记表与签署 `Verified`

### 4.1 验收证据登记表（供管理员存档）

| 记录项 | 实测登记内容（请脱敏个人节点与公网 IP） |
| --- | --- |
| 验收时间（UTC / 本地） | |
| 操作系统版本与架构 | Windows 11 x64（版本号 / Build） |
| ProxyProtect-Claude 版本与压缩包 SHA-256 | |
| Claude Desktop 类型、版本与 `Claude.exe` SHA-256 | MSIX / 独立版 · 版本 · SHA-256 |
| Claude Code 发现与验签数量 | 总计 N 个（有效 M 个 / 无效已阻断 K 个） |
| 代理客户端、接入模式与协议 | 如 v2rayN / Mihomo / sing-box / 通用本地代理 / VPN 网卡 |
| `pktmon` 抓包起止时间与总包数 | 起止时间 · 总包数 · Drop 数 |
| 五条硬性抓包判据（C1–C5） | C1 [ ] · C2 [ ] · C3 [ ] · C4 [ ] · C5 [ ] |
| 21 项网络检测结果摘要 | 本地 13 项 · 通道/深检 8 项 · 异常/提醒说明 |
| 12 项全场景验收矩阵结论 | 01–12 全部通过 / 适用项说明 |
| 验收人结论 | `Pending` / `Verified` |

### 4.2 切换验证状态与回滚命令

退出 Claude Desktop、Claude Code 和托盘中的 ProxyProtect-Claude，在管理员 64 位 Windows PowerShell 5.1 中按实际结论二选一执行：

- **验收未通过或存在疑点 → 保持/恢复 `Pending`**：

~~~powershell
Set-Location -LiteralPath "$env:ProgramFiles\ProxyProtect-Claude"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Set-Verification.ps1 -Mode Pending
~~~

- **全部适用项与 C1–C5 抓包判据已通过并留存证据 → 签署 `Verified`（切换至绿色「已保护」）**：

~~~powershell
Set-Location -LiteralPath "$env:ProgramFiles\ProxyProtect-Claude"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Set-Verification.ps1 -Mode Verified -PacketCapturePassed
~~~

**生效范围与重验触发条件**：`Verified` 是管理员基于真实抓包证据的本地声明，软件不会自行分析抓包。`release.mode` 仅绑定当前已安装 `Claude.exe` 的 SHA-256（未绑定代理客户端、节点协议、系统版本或网络拓扑）。当发生以下任一变化时，**必须重新执行抓包验收**：
1. Microsoft Store / Squirrel 升级了 Claude Desktop（`Claude.exe` 路径或 SHA-256 变更时服务会自动撤销放行）；
2. 更换代理客户端、从系统代理切换为 TUN / VPN 虚拟网卡，或升级了 ProxyProtect-Claude 自身；
3. 操作系统网络栈、防火墙或虚拟化（WSL2 / Cowork VM）配置发生重大变更。

- **完全卸载并移除全部 WFP 规则**（退出 Claude 与托盘程序后，从**原发行包目录**运行管理员脚本，避免当前工作目录占用安装目录）：

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Uninstall.ps1
~~~

若卸载或清理规则出错，保留安装文件和错误信息，切勿清空 Windows 系统防火墙规则；重装前先核对原服务、程序目录与 WFP 规则是否已完全移除。

---

## English summary

Use a disposable Windows 11 x64 VM or controlled host snapshot. ProxyProtect-Claude v1.0.0 completed full Windows 11 x64 real-machine `pktmon` verification on `Claude_19.9903.1.0_x64__pzs8sxrjxfjjc` and `Claude Code 2.1.159` (see `TestReport.md`), while each fresh installation still starts in `Pending` and requires the local administrator to sign `Verified` against the host's own `Claude.exe` SHA-256. Installation creates persistent machine-wide WFP restrictions covering the entire Claude Desktop MSIX package (including host `cowork-svc.exe` and `github-mcp-server.exe`) or verified `Anthropic, PBC`-signed standalone/Squirrel installs (`Update.exe`), plus all discovered Claude Code (`claude.exe`) binaries. Verify the release zip SHA-256 first, then either run `Unblock-File` on the scripts or launch them in elevated 64-bit Windows PowerShell 5.1 with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1` (and similarly for `Set-Verification.ps1` and `Uninstall.ps1`).

Automatic exit IP, location, and ASN lookup through the dedicated tunnel is always enabled once connected (no opt-in checkbox required), and all Settings toggles and fields auto-save immediately without a separate Save button. Switch to `Test` mode and capture kernel-level traffic with native Windows 11 `pktmon` (`pktmon filter remove` -> `pktmon start --capture --pkt-size 128 --comp all --file-name <etl>` -> run tests -> `pktmon stop` -> `pktmon etl2txt <etl> --out <txt>`). All five hard zero-leak criteria must pass: (C1) zero non-loopback external TCP/UDP from `Claude.exe`/`claude.exe`; (C2) zero plaintext UDP/53 DNS queries for Claude/Anthropic domains; (C3) zero IPv6 or UDP/443 QUIC egress from protected binaries; (C4) 100% of `sing-box.exe` egress strictly constrained to the selected node IP:port, loopback upstream proxy, or bound VPN `NET_LUID`; and (C5) blocked-state launch attempts dropped by WFP with matching `FwpmNetEventSubscribe4` and `pktmon` Drop evidence.

Exercise all 12 scenarios: isolated launch & sustained session, blocked-state WFP drop proof, live disconnect/manual block, proxy failures & A->B->C switching across applicable proxy/VPN modes, Wi-Fi/network/sleep-wake instant recheck (`NetworkEvents`), `AutoBlockUnsafeExit` pre-`Enable` verification/latch & 48h/30d IP stability, `BootGuard` & `BlockOnExit` lifecycles, opt-in `HKCU\SOFTWARE\Policies\Claude\egressProxyUrl` sync/conflict/restore, full-channel Claude Code (`ppc claude` with 7 anti-leak env vars, PowerShell wrapper, `SessionStart`+`UserPromptSubmit` dual hooks, IDE env sync), descendant child-process TCP audit & Cowork VM WinNAT boundary, hardened `ProtectedBrowser` + all 21 checks (incl. `09` 12-domain conflicts, `17` TLS MITM & challenge vs. 403, `24` timezone match, `25` domestic+global STUN, `26` hygiene/child/Cowork/WSL2, `27` public IPv6 probe), and read-only `--cleanup-inspect` / scoped cleanup (SHA-256 preserving MCP) + clean `Uninstall.ps1` rollback. Only after recording full evidence, run `Set-Verification.ps1 -Mode Verified -PacketCapturePassed` (which binds solely to the current `Claude.exe` SHA-256 and must be re-verified after any Claude or proxy architecture change); otherwise restore `Pending` or uninstall.
