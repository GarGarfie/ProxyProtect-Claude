<p align="center">
  <a href="./README.md"><kbd>&nbsp;简体中文&nbsp;</kbd></a>
  &nbsp;
  <a href="./README.en.md"><kbd>&nbsp;<strong>✓ English</strong>&nbsp;</kbd></a>
  &nbsp;
  <a href="./README.ru.md"><kbd>&nbsp;Русский&nbsp;</kbd></a>
</p>

# CC-RouteProtect

Windows 11 x64 network guard for Claude Desktop.

CC-RouteProtect follows the active node in v2rayN or Mihomo. It checks for conflicting settings and compares public IPs. The guard service is designed to pause Claude traffic when the proxy goes offline, switches to DIRECT or changes nodes. This independent project has no affiliation with Anthropic.

**v0.4.0-preview.5 for isolated testing.** Live Windows Filtering Platform enforcement, DNS coverage and the Claude launch path have not passed packet-capture verification. This application cannot guarantee an account's status. Follow applicable local rules and service terms.

[Download for Windows x64](https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.5/CC-RouteProtect-0.4.0-preview.5-win-x64.zip) · [SHA-256](https://github.com/GarGarfie/CC-RouteProtect/releases/download/v0.4.0-preview.5/CC-RouteProtect-0.4.0-preview.5-win-x64.zip.sha256) · [Release notes](https://github.com/GarGarfie/CC-RouteProtect/releases/tag/v0.4.0-preview.5) · [Test results in Chinese](docs/TestReport.md)

![Offline dashboard preview with no guard service connected](docs/dashboard.png)

## Start without installing

The dashboard switches between six bundled illustrations for unknown, validating, protected, automatically blocked, manually blocked and isolated test states. The images load offline. Read the status and reason at the left of the banner for the current connection decision.

Extract the complete Windows bundle and launch app/CC-RouteProtect.exe. The Chinese dashboard runs without an installed .NET SDK. The self-check reads local configuration and queries the loopback controller. A portable copy cannot enforce network restrictions.

Select v2rayN with sing-box or Clash Verge Rev with Mihomo. Supply an active local JSON or YAML configuration if detection fails. Rule mode on Mihomo requires a policy group. Choose TUN explicitly if appropriate. The default expects a fixed Windows system proxy with the same local listener as the selected client.

## Network checks

The diagnostics page offers 18 individual checks, local, tunnel and deep runs, filters for stale results and a JSON preview. Local mode includes a loopback simulation of proxy loss, DIRECT and residual connections. Approval, active rules and live TCP observations are shown separately. Real enforcement still requires isolated packet capture. The monitor uses TCP snapshots and existing Windows logs, with limited visibility into short-lived flows and delegated DNS. It does not change audit policy.

In the app directory, run `ccrp.exe --help` or `ccrp.exe --check local`. Use a two-digit check ID for one item. The tunnel and deep modes require `--allow-network` and a live channel in the desktop app from the same directory. A successful command indicates report generation. Check each result for missing or stale evidence.

Retention is 1, 7 or 30 days, with 7 days by default. Older events are purged on startup. Clearing history removes previous environment comparisons and diagnostic results while preserving preferences. A change of exit on the same node triggers a notice.

On-demand checks can contact claude.ai, api.country.is and status.claude.com. Network attributes and reputation checks also submit the proxy exit IP to proxycheck.io. Each service can see the exit IP. Optional browser links open outside the protected path. Starting the separate WebRTC test may expose the real public IP to stun.cloudflare.com.

## Before enabling the service

Read app/Verification.md in the bundle or docs/Verification.md in source. Use a disposable Windows VM. Installation adds persistent, machine-wide WFP restrictions on Claude and its bundled helpers. They survive application exit and service stops. Initial access is blocked pending verification. The administrator scripts use 64-bit Windows PowerShell 5.1 under the same account. To roll back, exit Claude and the tray app, then run the included Uninstall.ps1 as administrator. Local preferences and event history are retained.

The desktop app follows one selected node and launches a dedicated TCP-only sing-box process. It withdraws temporary access on proxy loss, DIRECT, manual block, node changes or validation failure. Only the manual block requires an explicit resume. The core does not change the original routing configuration. External login browsers, delegated DNS, Code, Cowork and MCP are outside coverage. Recheck after every app upgrade. There is a detection interval and no zero-delay guarantee.

## Privacy and tests

The dashboard, diagnostic results, CLI, JSON reports and new exit history entries show full addresses when available. Review screenshots and exported JSON or CSV files before sharing. Older masked addresses cannot be reconstructed. The WebRTC page displays the candidate address supplied by the browser, which can be an mDNS hostname.

Connection credentials go to the worker through standard input. The app does not store copies of subscriptions or chat content. A HEAD request to claude.ai tests the dedicated path. Optional IP lookup through api.country.is exposes the proxy exit to that provider. Local history is capped at 500 records.

The adapter supports a subset of Shadowsocks AEAD, obfs, VLESS and Trojan over TCP. Unsupported transports, unverifiable groups, unknown controllers and ambiguous routes are rejected. The tests exercise local policy structures, synthetic adapter inputs, the controller state machine and a loopback-only encrypted proxy exchange. They do not certify real-world enforcement.

Build on Windows with .NET 10 and PowerShell 7 using Build.ps1. Use -TestOnly to run local checks without publishing. Output is in artifacts. See ThirdParty.md in the bundle or docs/ThirdParty.md in source before redistribution.

## Star History

<a href="https://www.star-history.com/?repos=GarGarfie%2FCC-RouteProtect&amp;type=date&amp;legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=GarGarfie/CC-RouteProtect&amp;type=date&amp;theme=dark&amp;legend=top-left">
    <img alt="GitHub stars over time for CC-RouteProtect" src="https://api.star-history.com/chart?repos=GarGarfie/CC-RouteProtect&amp;type=date&amp;legend=top-left" width="100%">
  </picture>
</a>
