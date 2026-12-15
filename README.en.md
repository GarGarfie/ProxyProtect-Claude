<p align="center">
  <a href="./README.md"><img src="docs/readme/lang-zh.svg" alt="简体中文" width="96" height="36"></a>
  <a href="./README.en.md"><img src="docs/readme/lang-en-active.svg" alt="English (current language)" width="88" height="36"></a>
  <a href="./README.ru.md"><img src="docs/readme/lang-ru.svg" alt="Русский" width="92" height="36"></a>
</p>

<p align="center">
  <img src="docs/readme/banner.png" alt="CC-RouteProtect" width="100%">
</p>

<h1 align="center">Network guard for Claude Desktop</h1>

<p align="center">The guard service follows the active v2rayN or Mihomo node and pauses Claude traffic if the proxy goes offline, switches to DIRECT or changes nodes.</p>

<p align="center">
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.5"><img src="docs/readme/platform.svg" alt="Windows 11 · x64 · v0.4.0-preview.5"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#network-checks">Network checks</a> ·
  <a href="#compatibility">Compatibility</a> ·
  <a href="#data-and-privacy">Privacy</a> ·
  <a href="#star-history">Star history</a>
</p>

<p align="center"><strong>For isolated testing only. Without the service, only diagnostics are available. Live traffic still needs packet-capture verification.</strong></p>

<p align="center">
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.5/CC-RouteProtect-0.4.0-preview.5-win-x64.zip"><img src="docs/readme/download-en.svg" alt="Download for Windows x64"></a>
  <br>
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.5/CC-RouteProtect-0.4.0-preview.5-win-x64.zip.sha256">SHA-256 checksum</a> ·
  <a href="https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.5">Release notes</a> ·
  <a href="docs/TestReport.md">Test results (Chinese)</a>
</p>

## Quick start

1. **Extract and run.** Unzip the complete package and open `app/CC-RouteProtect.exe`. No separate .NET installation is required.
2. **Select your proxy.** In **代理管理** (Proxy management), choose v2rayN or Mihomo (such as Clash Verge Rev). Check the configuration and save it.
3. **Run a self-check.** Select **立即自检** (Check now) to review proxy conflicts and the current node. The check reads the local configuration and queries the loopback controller.

The portable app has a Chinese interface. Launching it does not install the service or change your system proxy settings. Claude can still connect directly.

![Offline dashboard preview with no guard service connected](docs/dashboard.png)

The dashboard switches between six bundled illustrations for unknown, validating, protected, automatically blocked, manually blocked and isolated test states. The images load offline. Read the status and reason at the left of the banner for the current connection decision.

### Proxy settings and service installation

Use the active sing-box `binConfigs\config.json` for v2rayN or the active Mihomo YAML file for Clash Verge Rev. Rule mode requires a policy group. Keep subscription links and passwords out of these fields.

By default the Windows system proxy must point to the selected client's local listener. Select TUN explicitly if you use it. After saving, the app periodically checks the node without changing the client or system proxy settings.

**Read the [verification guide](docs/Verification.md) before installing the service.** In the ZIP, open `app/Verification.md`. Use a disposable Windows VM. Installation adds persistent, machine-wide WFP restrictions on Claude and its bundled helpers. They survive application exit and service stops. Initial access is blocked pending verification. The administrator scripts use 64-bit Windows PowerShell 5.1 under the same account. To roll back, exit Claude and the tray app, then run the included `Uninstall.ps1` as administrator. Local preferences and event history are retained.

This independent project has no affiliation with Anthropic. The tool cannot guarantee an account’s status. Follow applicable local rules and service terms.

## Network checks

The **网络检测** page offers 18 checks that can run individually. Each result shows its source, time and validity period. Filter by status to find missing or stale results. Changing the node, configuration or network invalidates past results. The **保护记录** page records node changes, changes in exit IP and blocks.

| Action | Scope |
| --- | --- |
| Local checks | 12 checks covering loopback failures, process connections, system events, proxy conflicts, TUN, installation requirements, environment changes, language and time zone. Only local resources and the local proxy controller are used. |
| Tunnel checks | Processes, residual connections, guard status, IPv6 and connection timing, TLS, time to first byte and site responses through the dedicated proxy. |
| Deep checks | Tunnel checks plus exit IP comparisons, network attributes, service failures and IP reputation. The app lists the sites it will contact and skips online checks when the controlled tunnel is unavailable. |
| Report preview | Inspect the JSON before saving. It includes results, service status and recent events. Check for full node addresses and exit IPs before sharing. |
| Supported regions and WebRTC test | Both links open in an external browser using its own network settings. The browser may connect directly. Starting the WebRTC test on its own page may reveal your public IP to Cloudflare STUN. |

Check 01 simulates proxy loss, a switch to DIRECT with the port still open and leftover connections on the local loopback interface. It leaves the active proxy and firewall unchanged. Checks 02, 05, 06 and 07 depend on identifiable processes, TCP snapshots and existing Windows logs. Short-lived connections, delegated DNS or missing permissions can limit visibility. The app does not enable system auditing. UDP traffic on port 443 alone cannot confirm QUIC.

## Command line

Run these commands in the extracted `app` directory. To run a single check, supply its two-digit ID. Tunnel and deep checks require `--allow-network` and an active tunnel in the desktop app running from the same directory. Standalone checks only read local settings and existing records.

~~~powershell
.\ccrp.exe --help
.\ccrp.exe --check local
.\ccrp.exe --check 08
.\ccrp.exe --check tunnel --allow-network
.\ccrp.exe --check deep --allow-network
~~~

Exit code `0` means the report was generated. Check the `Level` and `Stale` fields for each result. Code `1` indicates a failed invocation and `2` indicates incomplete arguments or authorization.

## How the guard works

- The service applies Windows Filtering Platform (WFP) rules to the packaged app, detected helpers, package SID and dedicated network engine. The regular proxy client keeps running independently.
- After validation, Claude is restricted to a local loopback listener. A dedicated sing-box process uses one TCP outbound to the selected node. The rules allow only its specified remote IP and port.
- A change in node, mode or configuration revokes temporary access and closes the dedicated process. Reopening requires two matching state readings, an HTTPS probe and a final check. The service polls the controller roughly every 500 ms. The read timeout for an active connection lease is one second. Network and scheduling delays can affect the time to block.
- After a proxy failure, the service retries automatically. A manual block persists until you click **恢复联网** (Resume) and validation succeeds. The app does not resend messages. Closing the window minimizes it to the tray. Exiting stops the tunnel.
- Old TCP connections are checked before granting access. During operation, the guard compares IPv4 and IPv6 connections with the dedicated endpoints. It pauses access if it finds an unexpected connection or cannot read the connection table. Version approval, rule confirmation and live traffic observations appear separately. A lack of observed connections cannot establish the route.
- When Claude updates, the service revokes access and attempts to restrict new paths. Avoid using Claude during updates and repeat installation and packet-capture checks after each upgrade. Package SID matching and path changes may affect coverage. External browsers, delegated DNS, external tools, Claude Code, Cowork and MCP are outside the verified scope. Some bundled helpers may be blocked.
- The design assumes a trusted operating system, administrator, proxy client and node. Malicious local processes, controller tampering, kernel drivers and other traffic redirection tools may bypass those assumptions.

## Compatibility

| Component | Requirements and limitations |
| --- | --- |
| Claude Desktop | Windows 11 x64 package `Claude_pzs8sxrjxfjjc`. Live traffic and blocking during upgrades still need packet-capture verification. |
| v2rayN | A running sing-box client with a local HTTP or mixed listener and a loopback Clash API. When the only tag is `proxy`, the app displays the protocol and server address. |
| Mihomo | A local controller and inline nodes. Rule mode follows the selected group. Global mode follows GLOBAL. Nested Selector, URLTest and Fallback groups are supported. Ambiguous routing pauses access. |
| Nodes | Shadowsocks AEAD, some obfs-local configurations, and VLESS or Trojan over TCP with standard TLS. Reality, proxy chains, external providers and additional transports are unsupported. |
| Network | Fixed system proxy or explicit TUN with a verifiable virtual route and a single physical uplink. PAC, fake IP and unverifiable ports or interfaces are rejected. |

**Test coverage.** Offline tests cover WFP policy structures, adapters, simulated state changes and a real sing-box exchange over loopback. No Claude version has passed administrator-level packet-capture verification for the launch path, live enforcement and DNS coverage.

## Data and privacy

The dashboard, diagnostic results, CLI, JSON reports and new exit history entries show full addresses when available. Review screenshots and exported JSON or CSV files before sharing. Older masked addresses cannot be reconstructed. The WebRTC page displays the candidate address supplied by the browser, which can be an mDNS hostname.

Connection credentials go to the worker through standard input. The app does not store copies of subscriptions or chat content. A HEAD request to claude.ai tests the dedicated path. Optional IP lookup through api.country.is exposes the proxy exit to that provider. Local history is capped at 500 records.

Retention is 1, 7 or 30 days, with 7 days by default. Older events are purged on startup. Clearing history removes previous environment comparisons and diagnostic results while preserving preferences. A change of exit on the same node triggers a notice.

On-demand checks can contact claude.ai, api.country.is and status.claude.com. Network attributes and reputation checks also submit the proxy exit IP to proxycheck.io. Each service can see the exit IP. Optional browser links open outside the protected path. Starting the separate WebRTC test may expose the real public IP to stun.cloudflare.com.

## Build from source

Use Windows x64, PowerShell 7 and the .NET 10 SDK. The first build downloads NuGet dependencies and an engine with a pinned hash. Building does not require administrator privileges.

~~~powershell
.\Build.ps1 -TestOnly
.\Build.ps1
~~~

The full build runs the tests and writes a self-contained Windows package and SHA-256 checksum to `artifacts`. Use `-TestOnly` for tests alone or `dotnet run --project tests/Tests.csproj` for standalone offline tests. The optional `--live-read` flag is for read-only checks with v2rayN and Claude already configured. Review [third-party notices](docs/ThirdParty.md) before redistribution.

## Star History

<a href="https://www.star-history.com/?repos=GarGarfie%2FCC-RouteProtect&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/CC-RouteProtect&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="GitHub stars over time for CC-RouteProtect" src="https://api.star-history.com/chart?repos=GarGarfie/CC-RouteProtect&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
