# 方案 C　Windows 本机按应用网络保护实施计划

## 交付目标与边界

运行和验收均在 Windows 本机完成。现有专用代理模式继续作为默认选项。方案 C 的目标是让 Windows 将指定应用的连接送入受控通道，应用无需由本工具配置代理。通道失效时阻断新旧通信，同时保持其他应用的默认路由、代理和 DNS 不变。

首批范围为官网版与微软商店版 Claude Desktop 主程序、一个 v2rayN 独立节点和 TCP 443。两种安装渠道分别验收。包内辅助程序、Claude Code、第三方工具、浏览器和 Cowork 不沿用主程序的验收结论。未验证的地址族和协议不得放行。

**当前进度** 已提供可选的受控启动路径。启动参数将 Desktop 的 TLS 443 请求交给本机专用入口，WFP 按程序限制可用端口。入口通过已选节点执行 DoH 解析和数值 IP 转发。该路径保留了应用级域名映射。Windows 原生 VPNv2 分流仍在只读检查阶段，不能通过受控启动的测试推断原生选路有效。

## 1.3.1 系统组件评估与验收边界

### C4.6 分发评估

| 候选方案 | 分发条件与技术能力 | 本版判断 |
| --- | --- | --- |
| [Windows VPNv2](https://learn.microsoft.com/en-us/windows/client-management/mdm/vpnv2-csp) | Windows 自带策略支持按应用筛选。需要真实的 VPN 提供方、适用的配置以及应用身份匹配 | 保留分用户和设备的只读检查。已有 v2rayN 节点不能充当一份已验证的 VPNv2 连接 |
| [Wintun](https://www.wintun.net/) | 官方提供预签名二进制包，分发时应使用官方版本并遵守包内许可。它提供三层虚拟网卡 | 网卡本身不能保证只接管目标应用。本版不捆绑、不修改默认路由 |
| [WinDivert](https://reqrypt.org/windivert-doc.html) | [项目许可](https://github.com/basil00/WinDivert/blob/master/LICENSE) 提供 LGPLv3 或 GPLv2 选项。网络包层没有进程 ID | 不能只根据包层观察证明应用归属，不作为本版放行依据 |
| [WFP 连接重定向](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection) | 需要内核 Callout 驱动、开发工具和[符合 Windows 要求的驱动签名](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) | 适合后续按应用接管评估。现有服务负责过滤，项目中尚无可分发的重定向驱动 |

### C4.7 至 C4.10 验收

- **C4.7** 已接入 [Windows RAS 连接枚举](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasenumconnectionsw) 与[连接状态查询](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetconnectstatusw)。只对唯一精确匹配的 VPNv2 规则核对同名活动连接，检查前后连接标识必须一致。仍需单独验证提供方身份、实际应用路径、DNS 隔离与断线恢复。本版不启用原生接管，兼容性报告的 `CanActivate` 保持为假。
- **C4.7.5** 已接入 [RAS 协商地址](https://learn.microsoft.com/en-us/windows/win32/api/ras/nf-ras-rasgetprojectioninfoex) 与 [Windows 单播地址表](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getunicastipaddresstable) 的交叉核验。只在接口身份稳定时按地址族比对现有连接，不改 Windows 路由。可单独使用[联网验证专用通道](SystemRouting.md#联网验证专用通道)测试受限进程、指定通道、DNS 和临时入口的撤销与恢复。当前不能从中推断 Claude 的系统级流量接管已经生效。
- **C4.8** 通过已配置的官方代理策略启动属于应用级兼容路径。专用入口仍需要域名映射。两条路径的测试结果均不能代替原生无配置启动验收。
- **C4.9** 在同一用户会话中先运行 `tools\Test-NetworkCoexistence.ps1`，将 JSON 保存到本地。升级后传入 `-BaselinePath` 重新运行。默认仅检查路由、DNS、系统代理和本机回环。需要联网对照时单独执行 `tools\Test-NetworkCoexistence.ps1 -AllowNetwork`。该选项会启动已安装版的专用通道验证，并由普通 PowerShell 在测试前、同时和结束后各向 Cloudflare 发一次 HTTPS HEAD 请求。要求测试子进程的实际生命周期覆盖中间请求，主内核和网络配置不变，前后保护规则有效且测试进程退出。缺少任何证据时不能记为通过。结果只覆盖该次对照，无法推断所有应用的通信情况。
- **C4.10** 已安装目录的 `app\ppc.exe --check-system-route` 分别输出 `DirectDesktopTraffic` 与 `StoreDesktopTraffic`。未安装、未启动、空闲和无法核验是不同状态。对每个渠道单独记录请求回执、旧流中断、新请求被阻断和恢复后的新连接。

## 组成和接口

| 部件 | 职责 | 失败时的行为 |
| --- | --- | --- |
| 节点读取 | 只从已保存设置与本机 v2rayN 的实际运行配置提取单一节点。检查内核归属、节点版本、协议和目标端口 | 直连、未知出站、多级跳转、节点变更时中止，绝不回退普通网络 |
| 路由提供方 | 核对 Windows 应用身份、提供方归属、有效选路规则与实际出接口。用户选择的 VPN 接口只表明期望出口，仍须观测目标应用及非目标应用的真实路径 | 缺少提供方或选路证据时保持原模式，不写入全局默认路由 |
| 数据传输 | 由受信任的本机提供方对接受控通道。按进程和端口限制允许的流量，其余默认拒绝 | 内核退出、节点身份变更或上游不可用时撤销放行 |
| 身份和阻断 | 后台服务独立核验进程路径、签名、包范围、隧道实际归属、节点 IP、接口和地址族。基础拒绝长期保留，放行按短租约管理 | 不能把 UI 标志、配置文件、缓存 IP、网卡在线或之前的测试记录用作授权 |
| DNS 和双栈 | 需要有适用于目标应用的解析路径证据和实际出口观察。逐个验证 IPv4、IPv6、TCP、UDP 与 QUIC | 不支持的流量默认拒绝。若系统解析器代发且无法区分来源，该场景不能标为已验证 |
| 兼容性与自测 | 本机回环自测与实际使用中的专用内核断线测试分开运行。后者会短暂中断受保护连接 | 分别记录通过、失败和未验证。回环结果不用于授权真实流量 |
| 体验与恢复 | 中英俄界面明确显示阻塞原因和恢复动作，支持命令行核对，结果不存账号、节点配置或进程参数 | 切换节点、版本、服务会话或语言后丢弃旧结果，退出行为依用户设置 |

## 系统路由接通后的启用流程

1. 初始只执行本机检查。核对应用身份、已有代理和 VPN 冲突、节点类型、可信内核、配置、提供方与各协议证据。未开始切换时，任何失败都保留现有专用代理保护。
2. 生产启用前，先请用户保存工作并退出目标应用，核对后台残留。保护服务先安装基础拒绝并验证，撤销旧放行、验证存量连接已关闭后才允许创建独立通道。
3. 节点工作进程只允许连接已批准的单一远端。确认提供方绑定和 DNS 范围后，用受控进程及非目标进程做正负对照。仅对已验证的协议及地址族建立短期例外。确认正常启动的桌面请求及远端回执后，才能显示实际观测到通信。
4. 切换网络、订阅或节点，租约过期，进程重启，接口复用，证书或版本变化，以及休眠唤醒，均使旧证明失效。先撤销例外，核对已有连接，再重新核验。已开始切换后发生异常，保持阻断并提示恢复。禁止静默切回直连。
5. 主动切回专用代理时重新核对原模式。显式退出按照用户保存的退出策略处理，服务停用与卸载分开。

## 验收与上线顺序

| 阶段 | 验收证据 | 对外开放条件 |
| --- | --- | --- |
| C1 配置与身份 | 双版本路径、有效配置、地址来源、过期检测、独立策略模型 | 只读预检 |
| C2 受控数据通路 | 普通客户端双向收发、非目标进程与端口拒绝、上游停止时新旧流中断、恢复后重新建连 | 只允许本机回环自测 |
| C3 本机专用内核断线 | 记录已建立的连接，单独中断本程序的专用内核，检查旧流关闭、新流受阻、无直连回退及恢复后重新收发 | 只验收现有专用代理模式。详见[本机验证步骤](SystemRouting.md#c3-专用内核断线与恢复) |
| C4 受控启动 | 按应用限定入口、专属 DoH、TLS 转发、凭据到期或网络变化后关闭连接 | 已接入，需分别验收官网版与商店版和配套服务 |
| C4 Windows 原生选路 | 分用户和设备读取 VPNv2，核对主程序 TCP 443 过滤条件、现行 WFP 规则和双栈连接源接口 | 已接入只读检查。待接入提供方和实际选路后独立验收 |
| C5 真实桌面验收 | 官网版及商店版分别完成正常启动、真实对话、网络切换和故障注入。接收端记录、系统事件、物理接口观测和无关应用对照相互印证 | 通过后才开放可选模式 |

每轮记录构建版本、保护模式、应用渠道、采样时间、检查项及判定原因。缺少现有连接、实际重试或恢复证据时，对应项标为未验证。C1 至 C3 通过后，仍须独立验收 C4 和 C5。

参考 [微软 VPNv2 的应用和路由策略](https://learn.microsoft.com/en-us/windows/client-management/mdm/vpnv2-csp)、[Windows VPN 安全功能](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-security-features)、[sing-box TUN](https://sing-box.sagernet.org/configuration/inbound/tun/) 和 [WFP 重新授权](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)。
