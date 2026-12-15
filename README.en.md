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
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0"><img src="docs/readme/platform.svg" alt="Windows 10 / 11 · x64 · v1.1.0"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#supported-scope-and-boundaries">Supported scope</a> ·
  <a href="#command-line">Command line</a> ·
  <a href="#usage-notes-and-disclaimer">Usage notes</a> ·
  <a href="#star-history">Star history</a>
</p>

<p align="center">
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe"><img src="docs/readme/download-en.svg" alt="Download Windows x64 Installer"></a>
  <br>
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-Setup-1.1.0-win-x64.exe.sha256">Installer SHA-256</a> ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip">Portable ZIP</a> (<a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/download/v1.1.0/ProxyProtect-Claude-1.1.0-win-x64.zip.sha256">SHA-256</a>) ·
  <a href="https://github.com/GarGarfie/ProxyProtect-Claude/releases/tag/v1.1.0">Release notes</a> ·
  <a href="docs/TestReport.md">Test report (Chinese)</a>
</p>

## Quick start

1. **Install or run portable**
   - **Installer (recommended):** Download and run `ProxyProtect-Claude-Setup-1.1.0-win-x64.exe`. The wizard sets up the guard service automatically and registers standard uninstall in Windows **Settings → Apps**.
   - **Portable:** Extract `ProxyProtect-Claude-1.1.0-win-x64.zip` and run `app\ProxyProtect-Claude.exe` (the dashboard includes a one-click **Install Service** button).
2. **Auto-detect or choose a proxy:** On first launch, the app probes running proxies automatically. You can also click **Auto-Detect Proxy** on the **Proxy** tab or choose one of the 5 modes manually.
3. **Verify status and launch:** Once the dashboard shows green **Protected**, click **Launch Claude**, **Claude Code**, or **Safe Browser** in the top-right bar.

The UI supports **English, 简体中文, and Русский** (auto-detected from Windows and switchable in **Settings** without restarting), and all settings auto-save immediately. Without the service installed, the app runs in diagnostics-only mode and does not block direct traffic.

![Dashboard preview](docs/dashboard.png)

The dashboard switches illustrations and status hints according to the current protection state; all artwork loads offline.

## Features

- **Direct-connection blocking and auto cut-off:** Uses Windows Firewall (WFP) rules to keep Claude Desktop (including bundled helpers) and officially signed Claude Code inside a dedicated local tunnel, pausing traffic automatically if the proxy drops, switches to DIRECT, the network changes, or the PC wakes from sleep. Optional toggles include early boot protection, keeping block rules after exit, and syncing the official Desktop proxy policy.
- **Claude Code and local MCP management:** Automatically finds `claude.exe` binaries from different install sources and verifies `Anthropic, PBC` signatures offline, with a one-click jump and fix guide in the sidebar for invalid copies. Includes a PowerShell wrapper, dual Hook gates, IDE env sync, and opt-in per-service local MCP proxying in **Settings** (with one-click restore).
- **Live status and 21 network checks:** View exit region, IP/ISP, protected components, active connections, real-time block logs, and outbound risks on the **Dashboard**. **Diagnostics** includes local checks, tunnel checks (STUN/WebRTC and public IPv6), and deep checks (multi-source exit verification, certificate check, and automatic cut-off on policy mismatch).
- **Helper tools:** Built-in isolated **Safe Browser** (disables QUIC, non-proxied WebRTC, and extensions), one-click orphan process cleanup, preview-before-confirm Desktop login-residue cleanup, and automatic update checks.

## Supported scope and boundaries

| Mode | Supported Clients | How Traffic Is Isolated |
| --- | --- | --- |
| **v2rayN** | v2rayN (sing-box / Xray core) | Allows traffic only to the active node's remote IP and port |
| **Clash / Mihomo Family** | Clash Verge Rev, Mihomo Party, FlClash, Nyanpasu, etc. | Follows the selected policy group or GLOBAL and allows only that node's IP and port |
| **Generic sing-box Core** | Hiddify, NekoBox, Karing, and standalone sing-box | Reads the local config and control API and allows only the current outbound node |
| **Generic Local Proxy** | Any local HTTP / SOCKS5 proxy client | Allows traffic only to the specified local proxy port and checks the listening process |
| **Generic VPN Adapter** | WireGuard, OpenVPN, Tailscale, and virtual-NIC VPNs | Allows outbound traffic only through the chosen VPN adapter and blocks if it disconnects |

The first three node modes support Shadowsocks, VLESS (including Reality), Trojan, VMess, Hysteria2, and TUIC.

- **Protected:** Claude Desktop (Microsoft Store and official standalone installs, including bundled helpers and host `cowork-svc.exe`) and `Anthropic, PBC`-signed `claude.exe`.
- **Outside single-process WFP scope:** Normal external browsers, the Cowork Linux VM, and third-party local MCP child processes (local MCP servers can opt in to Targeted Local MCP Proxy in **Settings**, or route via global TUN in your proxy client).

## Command line

Run `ppc.exe` inside the `app` directory (online checks require an active tunnel in the desktop app and `--allow-network`):

~~~powershell
.\ppc.exe --check local                 # Offline local quick checks
.\ppc.exe --check deep --allow-network  # Deep online checks (requires active tunnel)
.\ppc.exe claude [args...]              # Launch Claude Code through the protected tunnel
.\ppc.exe --hook-gate                   # Hook gate check (blocks when tunnel is down)
.\ppc.exe --browser                     # Open isolated Safe Browser
.\ppc.exe --clean-orphans               # Clean up stale orphan processes
.\ppc.exe --install-shell               # Install PowerShell wrapper function
.\ppc.exe --install-hook                # Install dual Claude Code Hook gates
.\ppc.exe --install-ide-env             # Sync IDE plugin anti-leak env vars
.\ppc.exe --rules clash|singbox|v2rayn  # Export proxy rules (--help for all commands)
~~~

## Usage notes and disclaimer

- **Verification and uninstall:** After first install or a Claude Desktop upgrade, follow the [Verification Guide](docs/Verification.md) (real-machine results are in the [Test Report](docs/TestReport.md)). Uninstall via Windows **Settings → Apps** or run `Uninstall.ps1` as administrator (your settings and history are preserved).
- **Disclaimer:** This is an independent project with no affiliation with Anthropic. It is designed to reduce accidental direct connections and cannot guarantee account standing; follow applicable local rules and terms of service.

## Contributing

Contributions of any kind are welcome—bug reports, feature ideas, code improvements, translation fixes, or making these docs clearer and easier to read. Feel free to open an Issue or Pull Request.

## License

ProxyProtect-Claude's own source code is licensed under the [MIT License](LICENSE). Bundled third-party components (including `sing-box` under GPL-3.0, the .NET runtime, and others) remain under their respective licenses; see [docs/ThirdParty.md](docs/ThirdParty.md) and the [licenses/](licenses/) directory.

## Star History

<a href="https://www.star-history.com/?repos=GarGarfie%2FProxyProtect-Claude&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="GitHub stars over time for ProxyProtect-Claude" src="https://api.star-history.com/chart?repos=GarGarfie/ProxyProtect-Claude&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
