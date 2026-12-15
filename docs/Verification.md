# CC-RouteProtect 验证指南

仅供 Windows 11 x64 隔离测试。**本预览版没有已认证的 Claude 版本。** 管理员安装会对这台机器上所有账户的 Claude Desktop（MSIX 全包程序含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe`，或经 `Anthropic, PBC` 签名的独立版/Squirrel 安装含 `Update.exe`）以及全渠道已发现的 Claude Code（`claude.exe`，含 `Claude-Data` 内置副本）施加持久网络限制，可能使它们无法联网。安装前请先建立可还原的虚拟机快照，不要在日常使用的主机上直接切到测试模式。

## 1. 准备与安装

1. 将完整发行包解压到受信任的本地目录。核对压缩包 SHA-256。使用同一账户运行桌面端和管理员脚本，不要将单个可执行文件移出发行目录。
2. 在隔离环境准备打包版 Claude、代理客户端和两个可以区分的测试节点，禁止使用私人会话。打开受信任的网络抓包工具，覆盖客体全部联网接口、虚拟网卡、物理出口和 DNS。建立基线，记录软件包版本、系统版本、代理客户端、节点协议、网卡及规则模式。不要保留聊天正文或凭据。
3. 完全退出 Claude。通过界面「设置」安装服务或在发行目录用管理员 Windows PowerShell 5.1 运行 Install.ps1。安装脚本不会改变默认防火墙策略。它在 Program Files 下安装 CC-RouteProtect，并创建依赖 BFE 的 CCRouteProtect 服务。
4. 从托盘退出便携版本，再用开始菜单打开已安装程序。选择代理配置，保存后应保持阻断。检查服务和规则。手动从普通快捷方式启动测试版 Claude，确认不会发生目标外联，再退出 Claude。

从网络下载的发行压缩包在 Windows 上可能带有 Mark-of-the-Web 标记，且系统默认的 PowerShell ExecutionPolicy 可能会阻止未签名脚本运行。请先核对压缩包 SHA-256，确认无误后可先对脚本执行 `Unblock-File`，或在管理员 64 位 Windows PowerShell 5.1 中按单次进程绕过执行策略启动（`Set-Verification.ps1` 与 `Uninstall.ps1` 同理）：

~~~powershell
Unblock-File -LiteralPath .\Install.ps1, .\Set-Verification.ps1, .\Uninstall.ps1, .\CC-RouteProtect.Common.ps1
# 或直接绕过当前进程的执行策略运行：
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Set-Verification.ps1 -Mode Test
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Uninstall.ps1
~~~

## 2. 仅在隔离环境测试

退出 Claude 和托盘应用。用管理员 Windows PowerShell 5.1 运行以下命令。测试模式会给尚未认证的程序开放专用通道，可能暴露真实连接。不要将它用于日常账号。

~~~powershell
Set-Location -LiteralPath "$env:ProgramFiles\CC-RouteProtect"
.\Set-Verification.ps1 -Mode Test
~~~

从开始菜单打开应用，使用「隔离测试启动」。记录每项的通过、失败、时间差和外部观察结果。没有记录的项目视为未验证。

| 测试 | 必须看到的结果 |
| --- | --- |
| 启动与聊天 | Claude 的联网进程仅访问专用回环端口。引擎在精细模式下仅连接所选节点 IP 和对应 TCP/UDP（Hysteria2/TUIC）端口，在通用本地代理模式下仅连接指定回环上游端口，在通用 VPN 网卡模式下仅经绑定 `NET_LUID` 的 VPN 虚拟网卡出站。未发生聊天目标的系统 DNS、IPv6、QUIC、UDP 或其他出口直连 |
| 假正常 | 在共享分流中让检测网站走代理，单独让测试目标直连。受控目标只能经过指定节点或不可达 |
| 故障与断流 | 保留长连接后切 DIRECT、关闭系统代理、退出代理客户端、断开 VPN 虚拟网卡、终止内核、占用端口、断开上游。观察旧连接终止和新建失败，分别记录发现延迟及阻断延迟 |
| 切换与恢复 | 连续切换 A、B、C，只允许最后稳定节点。禁止出现旧流残留或直连。手动阻断后重开代理、唤醒或重启都不得自动恢复 |
| 生命周期 | 关闭界面、从托盘退出、异常终止桌面控制器、服务停止、系统重启、Wi-Fi 漫游/网络切换和休眠唤醒（`NetworkEvents` + 时钟跳变即时复检）。默认开启「退出后保持持久阻断规则」时确认专用进程退出、动态放行消失、持久阻断仍在；若在「设置」中关闭该项，确认从托盘退出自动解除持久阻断且下次启动自动恢复；如启用「开机早期防漏（WFP Boot-Time）」，重启验证服务就绪前已受阻断；如启用「同步官方 Claude Desktop 代理策略（`HKCU\SOFTWARE\Policies\Claude\egressProxyUrl`）」，验证生效、冲突避让及退出/关闭后自动还原 |
| TUN 与通用模式 | 单独检查精细模式 TUN（开关、重启、网卡冲突、实际物理出口、重复代理），以及 5 种接入模式（v2rayN sing-box/Xray、Clash/Mihomo 家族、sing-box 通用内核、通用本地代理回环 PID 校验、通用 VPN 虚拟网卡 `NET_LUID` Kill-Switch 断网无物理网卡回退）。仅通过系统代理测试不能证明 TUN 或 VPN 网卡可靠 |
| 连接证据与内核拦截 | 比对首页连接摘要、「连接状态」实时页（含 `FwpmNetEventSubscribe4` 实时 WFP 内核拦截日志、派生子进程外网连接审计、Cowork VM WinNAT 提醒、桌面代理策略与 48h/30d 出口稳定度）及实际网卡抓包。确认无需开启 `auditpol` 即可观测内核丢包 |
| 联网检查与风控策略 | 未确认时不发起可选请求。通道关闭时运行联网检测，观察 `12/13/16/17/22` 跳过且无直连回退、`18` 仅允许经核验本机代理回退且绝不直连；验证检查项 `09`（12 项生态域名冲突与环境变量污染）、`17`（TLS 证书 MITM 检测与 HTTP 403）、`24`（时区-出口国家匹配）、`25`（国内外双路 RFC 5389 UDP/WebRTC STUN 交叉探测）、`26`（启动参数/子进程外网/Cowork VM/WSL2）、`27`（公网 IPv6 直连探测）以及「出口风控与自动熔断」（多源 `cdn-cgi/trace` + 放行前校验 + 熔断锁定 + 81 项 ASN + 48h/30d 稳定度与 7 天 Geo-Velocity）。检测期间切换节点，旧结果必须失效 |
| 命令行与报告 | 核对桌面端与同目录 `ccrp.exe` 的单项结果及 `--hook-gate`、`--clean-orphans`、`--browser`、`--wsl-check`、`--env-audit`、`--rules`、`--install-ide-env`、`--cleanup-inspect` / `--cleanup-apply`。检查完整 IPv4/IPv6、未知项、失效时间及清除后的记录。确认 JSON/CSV 不含代理凭据。联网参数缺失时应拒绝对应命令 |
| Claude Code / CLI | 验证全渠道发现（npm/`~/.npmrc`、WinGet/Links、原生、`~/.claude/{bin,local}`、NVM/fnm/Volta/pnpm/Bun/Scoop、编辑器与 JetBrains 插件、`Claude-Data`）、`ccrp.exe claude`（含 7 项防漏环境变量与清空 `NO_PROXY`）、PowerShell 封装（`--install-shell`）、`~/.claude/settings.json` 双重 Hook 门禁（`SessionStart` + `UserPromptSubmit`，`--install-hook`/`--hook-gate`）、IDE 防漏环境同步（`--install-ide-env`）与固定端口；核对有效 `Anthropic, PBC` 签名与无效副本；抓包确认 `claude.exe` 仅连接 `127.0.0.1:<port>` 且无任何外部直连 |
| 安全登录浏览器、进程卫生与登录痕迹清理 | 验证「安全登录浏览器」（`ccrp.exe --browser`）使用独立配置目录经专用通道访问（禁用 QUIC/非代理 UDP WebRTC/扩展/后台常驻，自动替换过期隔离进程）；验证「清理残留进程」（`--clean-orphans`）仅终止孤儿残留子进程而不误杀 `cowork-svc.exe`、CLI 与 Shell；验证「本地登录痕迹安全清理」（先 `--cleanup-inspect` 盘点，关闭 Claude 后 `--cleanup-apply` 清理并核对 `claude_desktop_config.json` 等保留文件 SHA-256 不变） |
| 软件更新 | 在测试副本升级 Claude，重新检查应用、子进程和系统代发的流量。出现新路径立即停止使用并重新安装、重新验证。无法证明升级窗口无泄漏时，不得宣称覆盖更新 |
| 回滚 | 检查其他应用的分流没有改变。卸载后只有本项目的服务、文件、快捷方式与筛选规则被删除 |

发现任何目标直连、DNS 泄漏、测试错误、覆盖不明或错误的成功提示时，保持 Pending 或回滚。WFP 规则涵盖整个 Claude Desktop MSIX 包内 `.exe`（含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe` 持久阻断）及已发现的 `claude.exe` 自身；由 Claude Code 派生的子开发工具（`git`、`npm`、`python`、Shell、第三方本地 MCP）、外部浏览器、系统服务代发以及 Cowork Hyper-V/HNS Linux 虚拟机内部流量不在单进程 WFP 阻断范围内。

## 3. 记录结论与回滚

退出 Claude 和托盘应用。以下命令互为替代，按实际结果选用。Verified 是管理员对抓包结果的声明，软件不会自行分析抓包。它只记录本机 Claude.exe 的 SHA-256，未绑定代理、应用辅助文件、系统版本或网络条件。任何条件改变都要重新验证。

~~~powershell
Set-Location -LiteralPath "$env:ProgramFiles\CC-RouteProtect"
.\Set-Verification.ps1 -Mode Pending
~~~

仅在全部适用项目已通过并保存真实证据后，在同一管理员目录运行以下命令。

~~~powershell
.\Set-Verification.ps1 -Mode Verified -PacketCapturePassed
~~~

要完全移除规则，退出 Claude 和托盘程序，使用原发行包目录中的管理员脚本，避免当前工作目录占用安装目录。

~~~powershell
.\Uninstall.ps1
~~~

若卸载或清理规则出错，保留安装文件和错误信息。不要清空系统防火墙规则。重装前先核对原服务、程序与网络规则是否已移除。

## English summary

Use a disposable Windows VM and capture on the host and guest. Installation creates persistent machine-wide restrictions. Run Install.ps1 as the same user in elevated 64-bit Windows PowerShell 5.1. Downloaded release zips on Windows may carry Mark-of-the-Web and the default PowerShell ExecutionPolicy may block unsigned scripts: verify the SHA-256 checksum first, then either run `Unblock-File` on the scripts or launch them with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1` (and similarly for `Set-Verification.ps1` and `Uninstall.ps1`). Exit the portable tray app. Default mode is Pending. Test mode enables an uncertified tunnel for isolated validation only. Verify the actual Claude process tree (MSIX full-package helpers incl. host `cowork-svc.exe` or verified non-MSIX/Squirrel `Update.exe`, vs. Cowork Linux VM WinNAT advisory and descendant child-process external TCP audit), all five proxy/VPN modes (direct node TCP/UDP, `LocalProxy` loopback PID checks, and `VpnInterface` `NET_LUID` kill-switch), Wi-Fi/network/sleep-wake instant recheck, opt-in `HKCU\SOFTWARE\Policies\Claude\egressProxyUrl` sync/restore, direct-route overrides, DNS, IPv6 direct probe (Check 27), domestic+global STUN (Check 25), TLS MITM issuer + HTTP 403 (Check 17), 12-domain ecosystem conflicts & env pollution (Check 09), timezone alignment (Check 24), launch-flag/child-TCP/Cowork/WSL2 audit (Check 26), real-time WFP kernel drop log (`FwpmNetEventSubscribe4`), optional `BootGuard` & multi-source `ExitPolicy` pre-`Enable` auto-cut + 48h/30d IP stability, hardened `ProtectedBrowser`, scoped Desktop login cleanup preserving MCP, `BlockOnExit` on/off lifecycle, TUN, full-channel Claude Code / CLI (`ccrp.exe claude` with 7 anti-leak env vars, PowerShell wrapper, `SessionStart` + `UserPromptSubmit` dual hooks, IDE env sync, ecosystem rules export, fixed-port env, valid vs invalid `Anthropic, PBC` signatures, and zero direct external connections from `claude.exe`), updates and rollback. Verified records a human assertion for one executable hash. Never select it without evidence. Restore Pending or use the original bundle's Uninstall.ps1 if any condition fails.
