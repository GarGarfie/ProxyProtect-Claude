<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh.svg" alt="简体中文" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en-active.svg" alt="English (current language)" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru.svg" alt="Русский" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="ProxyProtect-Claude" width="100%">
</p>

<h1 align="center">Network guard for Claude Desktop and Claude Code / CLI</h1>

<p align="center">The guard service supports v2rayN, the Clash / Mihomo family, generic sing-box, generic local proxies, and VPN virtual adapters, pausing Claude traffic when the proxy drops, switches to DIRECT, or the VPN interface disconnects.</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0"><img src="docs/readme/platform.svg" alt="Windows 11 · x64 · v1.1.0"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#network-checks">Network checks</a> ·
  <a href="#compatibility">Compatibility</a> ·
  <a href="#data-and-privacy">Privacy</a> ·
  <a href="#star-history">Star history</a>
</p>

<p align="center"><strong>v1.0.0 has completed full Windows 11 x64 real-machine <code>pktmon</code> kernel packet-capture verification (see <a href="docs/TestReport.md">Test Report</a>). Portable mode is diagnostics-only; after installing the service, each host still signs <code>Verified</code> locally against its own <code>Claude.exe</code> SHA-256 per the <a href="docs/Verification.md">verification guide</a>.</strong></p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe"><img src="docs/readme/download-en.svg" alt="Download Windows x64 Installer"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe.sha256">Installer SHA-256</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip">Portable ZIP</a> (<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip.sha256">SHA-256</a>) ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0">Release notes</a> ·
  <a href="docs/TestReport.md">Test report (Chinese)</a>
</p>

## Quick start

1. **Install or run portable.**
   - **Recommended (Setup installer):** Verify the SHA-256 checksum and run `ProxyProtect-Claude-Setup-1.1.0-win-x64.exe` (supports **English / 简体中文 / Русский** auto-detected from Windows UI language; unsigned open-source build — if Windows SmartScreen prompts, verify the SHA-256 first and click *More info → Run anyway*). The wizard deploys `C:\Program Files\ProxyProtect-Claude`, installs the `ProxyProtectClaude` guard service, preserves local `Verified` status across upgrades when `Claude.exe`'s SHA-256 is unchanged, and registers clean standard uninstall in Windows Apps & Features.
   - **Portable ZIP (diagnostics / manual install):** Extract `ProxyProtect-Claude-1.1.0-win-x64.zip` and open `app/ProxyProtect-Claude.exe` (no separate .NET runtime required). The dashboard also offers a one-click **Install guard service** card on first run.
2. **Auto-detect or select your proxy / VPN.** In **Proxy Management**, click **Auto-Detect Proxy** to automatically detect running v2rayN, Clash / Mihomo family, generic sing-box, generic local proxies, or VPN virtual adapters and populate settings automatically, or manually select from the 5 modes and save. All toggles and input fields on **Settings** auto-save immediately without a separate Save button.
3. **Run a self-check.** Select **Quick Check** to review proxy conflicts and the current node. The check reads the local configuration and queries the loopback controller.

The app supports **English, Simplified Chinese (简体中文), and Russian (Русский)** with automatic Windows UI language detection and instant switching in **Settings → 界面语言 · Language · Язык** without restarting. Launching the portable app does not install the service or change your system proxy settings — Claude can still connect directly until the guard service is installed.

![Offline dashboard preview with no guard service connected](docs/dashboard.png)

The dashboard switches between six bundled illustrations for unknown, validating, protected, automatically blocked, manually blocked and isolated test states. The images load offline. Read the status and reason at the left of the banner for the current connection decision.

### Proxy settings and service installation

**代理管理** supports five client modes across three enforcement tiers:

- **Direct node-level parsing** (`v2rayN` sing-box / Xray, `Clash / Mihomo` family such as Clash Verge Rev / Mihomo Party / Clash Party / Clash Nyanpasu / FlClash / Sparkle, and generic `sing-box` such as Hiddify / NekoBox / Karing): reads the local config and loopback controller (auto-detecting Xray configs for v2rayN) and permits the dedicated `sing-box` worker to reach only the exact remote IP and port of the active node. By default the Windows system proxy must point to the local listener; select TUN explicitly if used. Keep subscription links and passwords out of config fields.
- **Generic local proxy** (`LocalProxy`, HTTP / SOCKS5): follows the Windows system proxy automatically or connects to a manually specified loopback `127.0.0.1:<port>` (with auto-detection). WFP restricts the dedicated `sing-box` worker exclusively to that loopback port while continuously verifying listener PID ownership; upstream routing stays under the parent proxy client.
- **Generic VPN virtual adapter** (`VpnInterface`, WireGuard / OpenVPN / Tailscale / commercial VPNs): auto-detects the default-route virtual adapter or lets you choose one by name. WFP binds the dedicated `sing-box` worker strictly to the VPN adapter's `NET_LUID` (blocking physical NIC direct traffic and UDP bypass) and resolves DNS over HTTPS through the VPN interface for an interface-level kill switch.

After saving, the app periodically verifies the active node, local proxy listener, or VPN adapter without changing client or system proxy settings.

**Read the [verification guide](docs/Verification.md) before installing the service.** In the ZIP, open `app/Verification.md`. Use a disposable Windows VM. Installation adds persistent, machine-wide WFP restrictions on Claude Desktop (both MSIX packages with all bundled `.exe` helpers including host `cowork-svc.exe` and `github-mcp-server.exe`, and verified `Anthropic, PBC`-signed non-MSIX/Squirrel installs including `Update.exe`) as well as all discovered Claude Code (`claude.exe`) binaries. Initial access is blocked pending verification. By default, **Keep persistent block rules on exit** (`退出后保持持久阻断规则`) is enabled in Settings so restrictions survive window close, tray exit, and service stops; disabling it releases WFP rules on tray exit and re-arms automatically on next launch. You can also enable **Boot-Time Guard** (`WFP Boot-Time`) in Settings to block Claude during early Windows boot/BFE initialization until the guard service and proxy are ready. The administrator scripts use 64-bit Windows PowerShell 5.1 under the same account. To roll back completely, exit Claude and the tray app, then run the included `Uninstall.ps1` as administrator. Local preferences and event history are retained.

This independent project has no affiliation with Anthropic. The tool cannot guarantee an account’s status. Follow applicable local rules and service terms.

## Network checks

The **网络检测** page offers 21 checks that can run individually. Each result shows its source, time and validity period. Filter by status to find missing or stale results. Changing the node, configuration or network invalidates past results. The sidebar is streamlined into **5 main tabs** (Dashboard, Proxy Management, Network Checks, History, Settings); scrolling down on **仪表盘** (Dashboard) directly displays **Protected Component Status** (including per-binary abnormal-first `claude.exe` verification details with safe **Open folder** links, also reachable in one click from the sidebar `异常 N ›` badge), **Active TCP Connections**, the **real-time WFP kernel drop log** (`FwpmNetEventSubscribe4`, no `auditpol` required), **Environment & Anti-Leak Telemetry** (descendant external TCP audit, Cowork VM WinNAT advisory, official Desktop proxy policy status, 48h/30d IP stability, and env-pollution audit), Boot-Time guard status, and orphan process cleanup. The **保护记录** page records node changes, changes in exit IP and blocks.

| Action | Scope |
| --- | --- |
| Local checks | 13 checks covering loopback failures, process connections, kernel drop & system events, 12-domain Claude ecosystem proxy-conflict & env-pollution audit (09), TUN, installation requirements, environment changes, language & timezone-vs-exit-country alignment (24), and Desktop launch flags / descendant child-process external TCP / Cowork VM / Desktop proxy policy / WSL2 proxy audit (26). Only local resources and the local proxy controller are used. |
| Tunnel checks | Processes, residual connections, guard status, IPv6, **domestic + global cross-validated RFC 5389 UDP/WebRTC STUN probe (25)**, **direct public IPv6 egress probe (27)**, and connection timing, TLS issuer MITM check + HTTP 403 detection (17), time to first byte and site responses through the dedicated proxy. |
| Deep checks | Tunnel checks plus exit IP comparisons, network attributes (including offline 81-ASN datacenter/residential tiering), service failures and IP reputation. The app lists the sites it will contact and skips online checks when the controlled tunnel is unavailable. |
| Report preview | Inspect the JSON before saving. It includes results, service status and recent events. Check for full node addresses and exit IPs before sharing. |
| Protected login browser, supported regions & WebRTC test | The dashboard and tray offer a **Protected login browser** (`安全登录浏览器`) launching Edge/Chrome with an isolated profile routed strictly through the dedicated tunnel (`--disable-quic`, WebRTC non-proxied UDP disabled, `--disable-extensions`, `--disable-background-mode`, with automatic stale isolated-profile replacement). Separate external browser links use the external browser's own network; the WebRTC page contacts Cloudflare STUN only after clicking start. |

Check 01 simulates proxy loss, a switch to DIRECT with the port still open and leftover connections on the local loopback interface. It leaves the active proxy and firewall unchanged. Checks 02 and 07 incorporate real-time kernel WFP drop events when the service is connected (without modifying system audit policy); historical log checks remain subject to permissions and retention. Check 25 cross-validates domestic (`stun.miwifi.com` / `stun.chat.bilibili.com`) and global (`stun.cloudflare.com` / `stun.l.google.com`) STUN endpoints to expose split-route direct UDP/WebRTC leaks; Check 27 probes whether the host has direct public IPv6 egress. UDP traffic on port 443 alone cannot confirm QUIC.

## Command line

Run these commands in the extracted `app` directory. To run a single check, supply its two-digit ID. Tunnel and deep checks require `--allow-network` and an active tunnel in the desktop app running from the same directory. Standalone checks only read local settings and existing records.

~~~powershell
.\ppc.exe --help
.\ppc.exe --check local
.\ppc.exe --check 26
.\ppc.exe --check tunnel --allow-network
.\ppc.exe --check deep --allow-network
.\ppc.exe --claude-code
.\ppc.exe --proxy-env
.\ppc.exe claude [args...]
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
.\ppc.exe --cleanup-apply --root <path>
~~~

Exit code `0` means success/allow, `1` indicates a failed invocation, `2` indicates incomplete arguments/authorization or a fail-closed `--hook-gate` block, and `3` indicates the tunnel is not ready or no verified binary was found.

## Claude Code / CLI

ProxyProtect-Claude provides full-channel protection for **Claude Code / CLI (`claude.exe`)**. It automatically discovers `claude.exe` binaries across npm (including `~/.npmrc` `prefix` and `NPM_CONFIG_PREFIX`), WinGet (including `WinGet\Links` final target resolution), native installers (`~/.local/bin`, `~/.claude/bin`, `~/.claude/local`, and versioned `<ver>.exe`), NVM / fnm / Volta / pnpm / Bun / Scoop, VS Code / Cursor / Windsurf / Antigravity / JetBrains plugins, and Claude Desktop built-in locations (`%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude-code` 2-level `<version>\<hash>\claude.exe` and `claude-code-spare`, plus custom paths in Settings), verifying every binary's offline `Anthropic, PBC` Authenticode signature. Unsigned, non-Anthropic, or corrupted copies remain blocked by WFP and are never permitted to use the tunnel.

Ways to route and integrate Claude Code through the dedicated tunnel:

1. **Managed CLI launcher, PowerShell wrapper & dual Hook gate (recommended)**: run `.\ppc.exe claude [args...]` (fails closed if the tunnel is not ready; clears `NO_PROXY` and injects `HTTP_PROXY`, `HTTPS_PROXY`, and 7 official Claude Code anti-leak/telemetry-disable env vars). From Settings or CLI you can install a **PowerShell `$PROFILE` wrapper** (`--install-shell`) and **dual `~/.claude/settings.json` hook gates** (`SessionStart` + `UserPromptSubmit`, `--install-hook` / `--hook-gate`) that fail closed before session start or prompt submission if the tunnel drops.
2. **Optional fixed loopback port (`30000–46000`), IDE env sync & ecosystem rules**: configure a fixed port in Settings, sync **VS Code / Cursor / JetBrains IDE anti-leak env settings** (`--install-ide-env` / `--uninstall-ide-env`), copy the `~/.claude/settings.json` proxy snippet, export 12-domain **Claude ecosystem proxy rules** (Clash / sing-box / v2rayN via `--rules`), and audit WSL2 / env pollution via Settings or `--wsl-check` / `--env-audit`.

**Security boundary**: WFP rules cover every `.exe` inside the Claude Desktop MSIX package (or verified standalone install including `Update.exe`, host `cowork-svc.exe`, and `github-mcp-server.exe`) as well as discovered `claude.exe` processes. Child dev tools spawned by Claude Code (`git`, `npm`, `python`, shells, third-party local MCP), normal external browsers, delegated DNS, and traffic inside the Cowork Hyper-V/HNS Linux VM remain outside per-process WFP blocking, while the Dashboard's Environment & Anti-Leak panel and Check `26` classify descendant child/MCP external TCP connections by risk tier (**High Risk** for browser/automation children or direct Anthropic/Cloudflare CIDRs vs. **Third-Party** for ordinary MCP services) and flag Cowork VM WinNAT risk. In **Settings → Targeted Local MCP Proxy** (`本地 MCP 定向代理`), you can also selectively route individual remote/browser MCP servers through the dedicated loopback proxy with lossless one-click restore (leaving all untouched MCP servers unmodified).

## How the guard works

The desktop app launches a dedicated `sing-box` worker restricted by WFP according to the selected mode: direct node-level modes (`v2rayN`, `Mihomo`, generic `sing-box`) permit only the active node's exact public IP and port (TCP, or UDP for Hysteria2/TUIC); `LocalProxy` permits only the verified loopback upstream proxy port (`127.0.0.1:<port>`) with continuous listener PID checks; `VpnInterface` locks the engine to the VPN virtual adapter's `NET_LUID` (blocking physical NIC direct access and UDP bypass). Claude Desktop launches with `--proxy-server`, `--disable-quic`, `--dns-prefetch-disable`, and `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, and an opt-in Settings toggle can sync the official Windows policy key `HKCU\SOFTWARE\Policies\Claude\egressProxyUrl` (respecting HKLM/PAC/external conflicts and auto-restoring on disable/exit) so Claude Desktop can also launch safely from the Start Menu or Taskbar. Real-time Wi-Fi/network/sleep-wake events (`wlanapi`, `NetworkChange`, `PowerModeChanged`, and wall-clock jump detection) trigger immediate re-verification without waiting for slow poll intervals. Optional **Boot-Time Guard** blocks Claude during early Windows BFE boot, and the service subscribes to real-time kernel WFP drops via `FwpmNetEventSubscribe4`. Optional **Exit Policy** rules use multi-source verification (`claude.ai/cdn-cgi/trace`, `api.country.is`, `1.1.1.1/cdn-cgi/trace`), TLS MITM issuer checks, HTTP `403` detection, country allowlists, locked exit IP/CIDR, pre-`Enable` hard auto-cut with latch, offline 81-ASN datacenter tiering, 48h/30d IP stability tiers, and 7-day Geo-Velocity alerts. Built-in hygiene offers one-click orphan cleanup (`--clean-orphans`) and read-only-first scoped Desktop login-residue cleanup (`--cleanup-inspect` / `--cleanup-apply`, SHA-256 verifying preserved MCP and workspace files). **Keep persistent block rules on exit** (`BlockOnExit`) defaults to on; turning it off in Settings releases WFP block rules cleanly on tray exit and re-arms on next launch. External controller state is polled roughly every 500 ms and the service lease read timeout for active connections is 4 seconds, so there is a detection interval and no zero-delay guarantee.

## Compatibility

| Component | Requirements and limitations |
| --- | --- |
| Claude Desktop | Supports Windows 11 x64 MSIX `Claude_pzs8sxrjxfjjc` (scans the full package root to block every bundled `.exe` helper including host `cowork-svc.exe` and `github-mcp-server.exe`) as well as official `Anthropic, PBC`-signed non-MSIX/Squirrel installs (including `Update.exe`). Verified with real-machine `pktmon` capture and live 2-second MSIX update interception on `Claude_19.9903.1.0_x64__pzs8sxrjxfjjc` (see [Test Report](docs/TestReport.md)); traffic inside the Cowork Linux VM over Hyper-V/HNS remains outside per-process WFP scope. |
| Claude Code | Full-channel discovery across npm (`~/.npmrc`), WinGet (incl. Links target resolution), native (`~/.claude/{bin,local}`, `<ver>.exe`), NVM / fnm / Volta / pnpm / Bun / Scoop, VS Code / Cursor / Windsurf / Antigravity / JetBrains plugins, Desktop built-in 2-level `Claude-Data` & `claude-code-spare`, and custom paths with offline `Anthropic, PBC` signature checks. Supports `ppc.exe claude`, PowerShell wrapper, `settings.json` hook gate, fixed port (`30000–46000`), and WSL2 checks. |
| v2rayN (direct tier) | Supports both `sing-box` (local HTTP/mixed listener + loopback Clash API) and auto-detected `Xray` configs with exact remote IP+port WFP enforcement. |
| Clash / Mihomo family (direct tier) | Covers Clash Verge Rev, Mihomo Party, Clash Party, Clash Nyanpasu, FlClash, Sparkle, and standalone Mihomo. Rule mode follows the selected group, Global follows GLOBAL, with nested Selector/URLTest/Fallback support. Ambiguous routing pauses access. |
| Generic sing-box (direct tier) | Covers Hiddify, NekoBox / NekoRay, Karing, and standalone `sing-box` (local config + loopback Clash API) with exact remote IP+port enforcement. |
| Generic local proxy (loopback tier) | Any local HTTP / SOCKS5 proxy client (follows Windows system proxy automatically or uses a manual `127.0.0.1:<port>`). WFP confines the engine to that loopback port and verifies listener PID; **boundary**: upstream routing and node selection depend on the parent proxy client rather than independent single-node IP pinning. |
| Generic VPN adapter (`NET_LUID` Kill-Switch) | Any virtual-NIC VPN (WireGuard, OpenVPN, Tailscale, commercial VPNs; auto-detects default-route virtual adapter or selects by name). WFP locks the engine to the VPN `NET_LUID` with DoH over the VPN interface, blocking physical NICs and UDP bypass; **boundary**: trusts the target VPN adapter's own tunnel routing. |
| Protocols (direct tier) | Shadowsocks (AEAD / 2022 and supported obfs-local), VLESS (TCP / Reality / WebSocket / gRPC / HTTPUpgrade + xtls-rprx-vision), Trojan (TCP / WebSocket / gRPC), VMess (`alter_id=0`, TCP / WS / gRPC / HTTPUpgrade), Hysteria2 (UDP), and TUIC (UDP). Rejects `insecure`/`skip-cert-verify`, proxy chains, external providers, and multiplex/smux. |
| Network mode | Direct tier supports fixed system proxy or explicit TUN (verifiable virtual route + single physical uplink); `LocalProxy` and `VpnInterface` verify the loopback listener or virtual adapter directly. PAC, fake IP, and unverifiable ports or interfaces are rejected. |

**Verification status (v1.0.0).** Passed 15/15 automated test suites (WFP policy structures, proxy/VPN adapters, simulated state transitions, and real loopback exchanges with pinned `sing-box 1.14.9`) as well as administrator-level real-machine Windows 11 x64 `pktmon` kernel packet-capture verification (32,600 packets, C1–C5 5/5 zero-leak PASS, `666 ms` live hard cut, live 2-second MSIX auto-update interception, and 21/21 deep checks on `Claude_19.9903.1.0_x64__pzs8sxrjxfjjc` + `Claude Code 2.1.159`; see [Test Report](docs/TestReport.md)). Each fresh installation still starts in `Pending` and requires the local administrator to sign `Verified` against the host's own `Claude.exe` SHA-256 per the [verification guide](docs/Verification.md).

## Data and privacy

The dashboard, diagnostic results, CLI, JSON reports and new exit history entries show full addresses when available. Review screenshots and exported JSON or CSV files before sharing. Older masked addresses cannot be reconstructed. The WebRTC page displays the candidate address supplied by the browser, which can be an mDNS hostname.

Connection credentials go to the worker through standard input. The app does not store copies of subscriptions or chat content. Settings and local history are stored in `%LOCALAPPDATA%\ProxyProtect-Claude` and retained on uninstall (on first run after upgrading from legacy preview builds, if the new directory does not yet contain `settings.json`, preferences are automatically migrated once from `%LOCALAPPDATA%\CC-RouteProtect\settings.json`). A HEAD request to claude.ai tests the dedicated path, verifies the TLS certificate issuer, and distinguishes normal anonymous Cloudflare `cf-mitigated: challenge` responses from non-challenge HTTP 403 rejections. Whenever the dedicated tunnel is connected, the app automatically cross-validates the exit IP and country code through the dedicated tunnel using `claude.ai/cdn-cgi/trace`, `api.country.is`, and `1.1.1.1/cdn-cgi/trace`, and queries proxycheck.io once per distinct exit IP to display the node's region/city location (e.g. "台湾 · 新竹市") and ASN tier underneath the current node on the dashboard — those providers see the proxy exit IP. Local history is capped at 500 records.

Retention is 1, 7, 30 days or never (no age-based expiry, still capped at 500 records), with 7 days by default. Older events are purged on startup when a timed retention period is set. Clearing history removes previous environment comparisons and diagnostic results while preserving preferences. A change of exit on the same node triggers a notice.

On-demand checks can contact claude.ai, api.country.is and status.claude.com. Network attributes and reputation checks also submit the proxy exit IP to proxycheck.io. Checks 12, 13, 16, 17, and 22 strictly require the dedicated tunnel. Check 18 (`status.claude.com`) uses the dedicated tunnel when ready, and when the dedicated tunnel is unavailable may fall back to the verified local proxy client port (`status.claude.com（经本机代理）`), never falling back to direct. Each service can see the exit IP. Optional browser links open outside the protected path. Starting the separate WebRTC test may expose the real public IP to stun.cloudflare.com.

A **Version & Updates** card at the bottom of Settings displays the current version. Automatic update checking on startup (every 6 hours) is enabled by default and can be toggled anytime (all Settings controls auto-save immediately); you can also click **Check for updates**（「检查更新」) manually to query the GitHub Releases API for `GarGarfie/ProxyProtect-Claude`. Both update checks and auto-update downloads automatically try the dedicated tunnel first, fall back to the configured local proxy client port (such as v2rayN / Mihomo / sing-box / LocalProxy) when the dedicated tunnel is unavailable, and finally fall back to system proxy or direct. When a newer release is available, a compact update notice ("有新版本，点击更新" + **Update** button) appears below the version number in the bottom-left sidebar alongside the update button in Settings, downloading the `.zip` archive and verifying it against its `.sha256` digest before automatically updating either a portable copy or an installed service copy.

## Build from source

Use Windows x64, Windows PowerShell 5.1 / PowerShell 7 and the .NET 10 SDK. The first build downloads NuGet dependencies and an engine with a pinned hash. Building does not require administrator privileges.

~~~powershell
.\Build.ps1 -TestOnly
.\Build.ps1
~~~

The full build runs the tests and writes a self-contained portable ZIP, an Inno Setup 6 `.exe` installer (when `ISCC.exe` is installed; pass `-SkipInstaller` to omit or `-RequireInstaller` to enforce), and SHA-256 checksums to `artifacts`. Use `-TestOnly` for tests alone or `dotnet run --project tests/Tests.csproj` for standalone offline tests. The optional `--live-read` flag is for read-only checks with v2rayN and Claude already configured. Review [third-party notices](docs/ThirdParty.md) before redistribution.

## License

ProxyProtect-Claude's own source code is licensed under the [MIT License](LICENSE). Bundled third-party components (including `sing-box` under GPL-3.0, the .NET runtime, and others) remain under their respective licenses; see [docs/ThirdParty.md](docs/ThirdParty.md) and the [licenses/](licenses/) directory.

## Star History

<a href="https://www.star-history.com/?repos=GarGarfie%2FProxyProtect-Claude&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="GitHub stars over time for ProxyProtect-Claude" src="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
