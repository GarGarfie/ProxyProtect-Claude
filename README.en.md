<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh.svg" alt="简体中文" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en-active.svg" alt="English (current language)" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru.svg" alt="Русский" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="ProxyProtect-Claude" width="100%">
</p>

<h1 align="center">Network guard for Claude Desktop and Claude Code / CLI</h1>

<p align="center">Keep Claude traffic on your chosen network path in Windows. The guard blocks protected apps when it detects a proxy outage, a switch to DIRECT, or a disconnected VPN adapter.</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.3.1"><img src="docs/readme/platform.svg" alt="Windows 10 / 11 · x64 · v1.3.1"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#supported-scope-and-proxy-modes">Supported scope</a> ·
  <a href="#command-line">Command line</a> ·
  <a href="#usage-notes-and-disclaimer">Usage notes</a> ·
  <a href="#star-history">Star history</a>
</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-Setup-1.3.1-win-x64.exe"><img src="docs/readme/download-en.svg" alt="Download Windows x64 Installer"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-Setup-1.3.1-win-x64.exe.sha256">Installer SHA-256</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-1.3.1-win-x64.zip">Portable ZIP</a> (<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.3.1/ProxyProtect-Claude-1.3.1-win-x64.zip.sha256">SHA-256</a>) ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.3.1">Release notes</a>
</p>

## Quick start

> **v1.3.1** improves port checks after v2rayN restarts its core and keeps guard renewals responsive. A separate test process can now verify tunnel connectivity. The client also cleans up old update files on startup.
>
> The installer is unsigned. Windows may show “Unknown publisher.” Check the SHA-256 above before running it. Upgrade the client and guard service together.

1. **Install or run portable**
   - **Installer (recommended):** Download and run `ProxyProtect-Claude-Setup-1.3.1-win-x64.exe`. The wizard installs the guard service and registers the app in Windows **Settings → Apps** for removal.
   - **Installation folder** — Keep the default (`C:\Program Files\ProxyProtect-Claude`) or choose a new, dedicated folder on a fixed local drive, such as `D:\ProxyProtect-Claude`. Upgrades default to the current folder.
   - **Portable:** Extract `ProxyProtect-Claude-1.3.1-win-x64.zip` and run `app\ProxyProtect-Claude.exe` (the dashboard includes a one-click **Install Service** button).
2. **Auto-detect or choose a proxy:** On first launch, the app probes running proxies automatically. You can also click **Auto-Detect Proxy** on the **Proxy** tab or choose one of the 5 modes manually.
3. **Check protection and launch.** Wait for **Protection ready** on the dashboard, then select **Launch Claude** or **Claude Code**. **Protected connection observed** means the app has connected to the dedicated port. Without the guard service, only diagnostics are available and direct connections are not blocked.

![Dashboard preview](docs/dashboard.png)

## Features

Click the node rating beside **Connection Details** to review five risk factors. In **Diagnostics**, click the change summary in check 11 to compare the last verified connection with this check. Manual checks ask before contacting `claude.ai` or `status.claude.com`. Individual STUN and IPv6 probes try direct connections without a dialog and can reveal your public IP to the test services.

- **Direct-connection blocking and auto cut-off:** Uses Windows Firewall (WFP) rules to keep Claude Desktop (including bundled helpers) and officially signed Claude Code inside a dedicated local tunnel, pausing traffic automatically if the proxy drops, switches to DIRECT, the network changes, or the PC wakes from sleep. Optional toggles include early boot protection, keeping block rules after exit, and syncing the official Desktop proxy policy.
- **Claude Code and local MCP management:** Automatically finds `claude.exe` binaries from different install sources and verifies `Anthropic, PBC` signatures offline, with a one-click jump and fix guide in the sidebar for invalid copies. Includes a PowerShell wrapper, dual Hook gates, IDE env sync, and opt-in per-service local MCP proxying in **Settings** (with one-click restore).
- **Third-party apps** In Settings → Third-party apps, select Orca, Cursor or Windsurf. Exit the app and its background processes, wait for “Rules active” on the dashboard, then choose “Start with proxy”. Restrictions affect other models, updates and local connections of the listed executables. Check again after an update or port change. A new executable may connect before detection. Separate tools, WSL and remote hosts are outside this scope. Domain hints compare TCP connections with the local DNS cache and may match shared IPs.
- **CLI tools · Agent harnesses** Under Settings → Third-party apps, switch to CLI tools and choose Hermes Agent, OpenCode CLI or Goose CLI. Close existing sessions, wait for the rules to become active, then choose “Start with proxy” and select your project folder. Only identified Windows executable paths are covered. Hermes needs a verifiable private Python runtime. Shared Python, Node.js, WSL, containers and external tools are outside these rules. Detection of standard npm installs of OpenClaw and Pi is informational only.
- **Live status and 25 network checks:** View exit region, IP/ISP, protected components, active connections, real-time block logs, and outbound risks on the **Dashboard**. **Diagnostics** includes local checks, tunnel checks (STUN/WebRTC and public IPv6), and deep checks (multi-source exit verification, certificate check, and automatic cut-off on policy mismatch).
- **Network path independence (31)** reads Claude Desktop proxy flags, proxy policy and established TCP connections locally. After tunnel failure or loss of upstream verification, retry to see evidence of public connection attempts denied by WFP during automatic blocking. The check never disconnects the tunnel. Missing flags, an idle app or a single denial cannot establish successful proxy-free communication or complete isolation.
- **System routing (experimental)** offers a dedicated Claude Desktop endpoint under **Proxy**. It requires the matching guard service, a dedicated v2rayN node and a controlled launch from the dashboard. It forwards TLS traffic on port 443 with a hostname and resolves destinations via Cloudflare DoH through the selected node. Native Windows per-app routing is not available yet. VPNv2 checks are read-only. See the [test guide](docs/SystemRouting.md) and [implementation plan](docs/SystemRoutePlan.md) in Chinese.
- **Test tunnel online** uses a separate process to contact Cloudflare through the dedicated channel after you confirm. Cloudflare can see your exit IP. The test disconnects and restores its own endpoint without sending a Claude message. It does not verify Claude’s actual traffic path.
- **Check login routes** under **Node details → Exit overview** compares the verified local Windows proxy and the Claude tunnel using `icanhazip.com`, with `api.ipify.org` as a fallback. An unverified system route is skipped without a direct request. Results expire after two minutes. Automatic blocking does not cover your regular browser. Extensions and routing rules can change the actual login path.
- **Node details** shows location, time zone, network and privacy flags, routing and local exit history. No personal keys are needed. The app sends the verified exit IP through the tunnel to [proxycheck.io](https://proxycheck.io/api/) and [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/network-info.html). Higher scores indicate higher reported risk and cannot predict account bans. RIPEstat provides BGP prefixes and origin ASNs under its [terms of use](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/).
- **Manual checks** open [IPFinal](https://ipfinal.com/) or [IPIP.LA](https://ipip.la/) in your default browser. These sites see your browser exit. The app does not scrape their pages or include the tunnel IP in the links.
- **Updating ProxyProtect-Claude** Save your work first. Under **Settings → Version & Updates**, select **Quit Claude completely** or **Quit Claude and update**. After confirmation, the updater verifies the download before closing Claude Desktop and Claude Code in the current session. Remaining confirmed processes are forced to stop. On v1.1.9, first use **Diagnostics → Protection & Verification Details → End all Claude processes**.
- **After a Claude update**, if verification is required, save your work, quit Claude from the tray and close Claude Code sessions. You can also select **End all Claude processes** on the dashboard or under **Diagnostics → Protection & Verification Details**. Once you confirm, the tool forcibly stops remaining verified Claude Desktop and Claude Code processes in your Windows session. Unsaved work may be lost.
- Verification retries automatically after exit. If the update is complete and the service still hasn't recognized Claude, select **Restart guard service** and approve the administrator prompt. Wait for **Protection ready** before launching Claude from the dashboard.
- **Helper tools:** Built-in isolated **Safe Browser** (disables QUIC, non-proxied WebRTC, and extensions), one-click orphan process cleanup, preview-before-confirm Desktop login-residue cleanup, and automatic update checks.
- **Update cache** · Starting with 1.3.1, the desktop client automatically removes spent update packages after a successful launch. It keeps active files, preferences, protection history and rollback data.

## Supported scope and proxy modes

| Mode | Supported Clients | How Traffic Is Isolated |
| --- | --- | --- |
| **v2rayN** | v2rayN (sing-box / Xray core) | Allows traffic only to the active node's remote IP and port |
| **Clash / Mihomo Family** | Clash Verge Rev, Mihomo Party, FlClash, Nyanpasu, etc. | Follows the selected policy group or GLOBAL and allows only that node's IP and port |
| **Generic sing-box Core** | Hiddify, NekoBox, Karing, and standalone sing-box | Reads the local config and control API and allows only the current outbound node |
| **Generic Local Proxy** | Any local HTTP / SOCKS5 proxy client | Allows traffic only to the specified local proxy port and checks the listening process |
| **Generic VPN Adapter** | WireGuard, OpenVPN, Tailscale, and virtual-NIC VPNs | Allows outbound traffic only through the chosen VPN adapter and blocks if it disconnects |

The first three node modes support Shadowsocks, VLESS (including Reality), Trojan, VMess, Hysteria2, and TUIC.

- **Protection covers** Claude Desktop installations managed by the guard service, their bundled helpers and host `cowork-svc.exe`, and `claude.exe` binaries signed by `Anthropic, PBC`.
- **Outside single-process WFP scope:** Normal external browsers, the Cowork Linux VM, and third-party local MCP child processes (local MCP servers can opt in to Targeted Local MCP Proxy in **Settings**, or route via global TUN in your proxy client).
- **Local Cowork** on the dashboard shows the service, memory usage, VM activity, attached disks, image size, public TCP connections and recent VM start and stop times. A standby service or cached image does not trigger a warning. Public TCP indicates a service connection outside the dedicated tunnel. Its route through a system TUN is unverified. Local checks cannot inspect cloud tasks or network activity inside the guest.
- **Claude Desktop from the Microsoft Store** can be detected on Windows x64 by its package family `AnthropicPBC.Claude_fnn82j28hfe8t`. The service verifies the digital signature of `app\Claude.exe` under `%ProgramFiles%\WindowsApps`. Protection applies only to verified local paths with active rules. Disconnection and recovery with the Store build still need testing on a physical machine.
- **Cowork service checks** report `CoworkVMService` (direct download) and `CoworkVMServiceStore` (Microsoft Store) separately. Service status alone cannot confirm Desktop protection. The rules do not cover traffic inside the VM or cloud tasks.

## Command line

Run `ppc.exe` from the `app` directory. Online checks require an active tunnel in the desktop client and the `--allow-network` flag.

~~~powershell
.\ppc.exe --check local                 # Offline local quick checks
.\ppc.exe --check 31                    # Read-only network path check
.\ppc.exe --check-system-route          # Read-only system routing checks
.\ppc.exe --test-system-route           # Offline loopback test
.\ppc.exe --test-live-route --allow-network  # Online tunnel test via Cloudflare
.\ppc.exe --check deep --allow-network  # Deep online checks (requires active tunnel)
.\ppc.exe claude [args...]              # Launch Claude Code through the protected tunnel
.\ppc.exe --hook-gate                   # Hook gate check (blocks when tunnel is down)
.\ppc.exe --browser                     # Open isolated Safe Browser
.\ppc.exe --clean-orphans               # Clean up stale orphan processes
.\ppc.exe --install-shell               # Install PowerShell wrapper function
.\ppc.exe --install-hook                # Install dual Claude Code Hook gates
.\ppc.exe --install-ide-env             # Sync IDE proxy and privacy settings
.\ppc.exe --rules clash|singbox|v2rayn  # Export proxy rules (--help for all commands)
~~~

## Usage notes and disclaimer

- **Automatic verification and removal** — By default, the service checks the Anthropic digital signature when you install or update Claude Desktop and automatically protects verified builds. To uninstall, use Windows **Settings → Apps** or run `Uninstall.ps1` as administrator. Your settings and history are preserved.
- **Disclaimer:** ProxyProtect-Claude is designed to reduce accidental direct connections and cannot guarantee account standing. Follow applicable local rules and terms of service.

## Contributing

Contributions of any kind are welcome—bug reports, feature ideas, code improvements, translation fixes, or making these docs clearer and easier to read. Feel free to open an Issue or Pull Request.

## License

ProxyProtect-Claude's own source code is licensed under the [MIT License](LICENSE). Bundled third-party components remain under their respective licenses; see [docs/ThirdParty.md](docs/ThirdParty.md) and the [licenses/](licenses/) directory.

## Star History

<a href="https://www.star-history.com/?repos=GarGarfie%2FProxyProtect-Claude&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="GitHub stars over time for ProxyProtect-Claude" src="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
