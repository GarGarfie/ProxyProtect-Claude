# CC-RouteProtect 验证指南

仅供 Windows 11 x64 隔离测试。**本预览版没有已认证的 Claude 版本。** 管理员安装会对这台机器上所有账户的 Claude Desktop 整个 MSIX 包内程序（含宿主机 `cowork-svc.exe` 与 `github-mcp-server.exe`）以及已发现的 Claude Code（`claude.exe`，含 `Claude-Data` 内置副本）施加持久网络限制，可能使它们无法联网。安装前请先建立可还原的虚拟机快照，不要在日常使用的主机上直接切到测试模式。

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
| 生命周期 | 关闭界面、从托盘退出、异常终止桌面控制器、服务停止、系统重启、网络切换和休眠唤醒。默认开启「退出后保持持久阻断规则」时确认专用进程退出、动态放行消失、持久阻断仍在；若在「设置」中关闭该选项，确认从托盘退出自动解除持久阻断且下次启动程序自动恢复 |
| TUN 与通用模式 | 单独检查精细模式 TUN（开关、重启、网卡冲突、实际物理出口、重复代理），以及 5 种接入模式（v2rayN sing-box/Xray、Clash/Mihomo 家族、sing-box 通用内核、通用本地代理回环 PID 校验、通用 VPN 虚拟网卡 `NET_LUID` Kill-Switch 断网无物理网卡回退）。仅通过系统代理测试不能证明 TUN 或 VPN 网卡可靠 |
| 连接证据 | 比对首页连接摘要、「连接状态」实时页与实际网卡抓包。核对被拦截、已许可、已发出和未观测各状态。禁用或不可读的日志必须显示证据不足 |
| 联网检查 | 未确认时不发起可选请求。通道关闭时逐项运行联网检测，观察 `12/13/16/17/22` 跳过且无直连回退、`18` 仅允许经核验本机代理回退且绝不直连。检测期间切换节点，旧结果必须失效 |
| 命令行与报告 | 核对桌面端与同目录 ccrp.exe 的单项结果。检查完整 IPv4 和 IPv6、未知项、失效时间及清除后的记录。确认 JSON 和 CSV 保留新出口地址且不含代理凭据。联网参数缺失时应拒绝对应命令 |
| Claude Code / CLI | 验证 `ccrp.exe claude` 启动器（通道未就绪时拒绝启动，就绪时注入 `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`）、固定端口（`30000–46000`）及 `~/.claude/settings.json` 代理片段（含 `Claude-Data` 内置 `claude.exe`）；核对有效 `Anthropic, PBC` 签名与未签名/损坏副本（仅有效签名可访问 `127.0.0.1:<port>`，无效副本始终阻断）；抓包确认 `claude.exe` 仅连接 `127.0.0.1:<port>` 且无任何外部直连 |
| 额外浏览器 | 只在独立测试浏览器里验证地区链接与 WebRTC。打开本地页面时不应自动向 STUN 服务发请求 |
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

Use a disposable Windows VM and capture on the host and guest. Installation creates persistent machine-wide restrictions. Run Install.ps1 as the same user in elevated 64-bit Windows PowerShell 5.1. Downloaded release zips on Windows may carry Mark-of-the-Web and the default PowerShell ExecutionPolicy may block unsigned scripts: verify the SHA-256 checksum first, then either run `Unblock-File` on the scripts or launch them with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1` (and similarly for `Set-Verification.ps1` and `Uninstall.ps1`). Exit the portable tray app. Default mode is Pending. Test mode enables an uncertified tunnel for isolated validation only. Verify the actual Claude process tree (including full MSIX package helpers and host `cowork-svc.exe` blocking vs. Cowork Linux VM boundary), all five proxy/VPN modes (direct node TCP/UDP, `LocalProxy` loopback PID checks, and `VpnInterface` `NET_LUID` kill-switch), direct-route overrides, DNS, IPv6, UDP, existing sessions, process crashes, `BlockOnExit` on/off lifecycle, TUN, live Connection Status view, Claude Code / CLI (`ccrp.exe claude`, fixed-port `HTTP_PROXY`/`HTTPS_PROXY`, `~/.claude/settings.json` snippet for `Claude-Data` built-in `claude.exe`, valid vs invalid `Anthropic, PBC` signatures, and zero direct external connections from `claude.exe`), updates and rollback. Verified records a human assertion for one executable hash. Never select it without evidence. Restore Pending or use the original bundle's Uninstall.ps1 if any condition fails.
