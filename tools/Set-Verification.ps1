#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('Signed','Test','Verified','Pending')]
    [string]$Mode,
    [switch]$PacketCapturePassed
)
. (Join-Path $PSScriptRoot 'ProxyProtect-Claude.Common.ps1')

# A v1.2.1 update runner repeats Test after Install.ps1. The installer already
# kept the identical pin or selected Pending. Never issue a new pin here.
if ($Mode -eq 'Test') {
    $legacy = Get-Variable -Name rpLegacyUpgradeState -ValueOnly -ErrorAction SilentlyContinue
    if ($legacy -and $legacy.Home -eq $rpHome -and $PSScriptRoot -eq $rpHome -and
        (Get-Variable -Name wasTest -ValueOnly -ErrorAction SilentlyContinue) -eq $true) { return }
}

if ($Mode -eq 'Verified' -and -not $PacketCapturePassed) {
    throw 'Verification requires -PacketCapturePassed after a successful isolated packet capture.'
}
if ($Mode -eq 'Test') {
    Write-Warning 'Test grants network access to an unverified build. Use only on a dedicated, isolated Windows test host with packet capture. Never use a personal Claude account for testing.'
}
Assert-RouteProtectClosed
if (-not (Get-RouteProtectInstallation)) { throw 'ProxyProtect-Claude service is missing.' }
if ((Get-FileHash -LiteralPath $rpEngine -Algorithm SHA256).Hash -ne $rpWorkerHash) {
    throw 'Engine integrity check failed.'
}
if ($Mode -eq 'Signed' -or $Mode -eq 'Pending') {
    $newMode = $Mode.ToLowerInvariant()
}
else {
    $claude = Get-RouteProtectClaude
    $recordedClaude = ([IO.File]::ReadAllText((Join-Path $rpHome 'claude.path'))).Trim()
    if ($recordedClaude -ne $claude) {
        throw 'Claude has changed. Reinstall and repeat all verification tests.'
    }
    $hash = (Get-FileHash -LiteralPath $claude -Algorithm SHA256).Hash.ToUpperInvariant()
    $newMode = $Mode.ToLowerInvariant() + ':' + $hash
}
Stop-RouteProtectService
try {
    [IO.File]::WriteAllText($rpMode, $newMode, $rpUtf8)
    if (!(Test-RouteProtectServiceDisabled)) { Start-Service -Name $rpService }
}
catch {
    [IO.File]::WriteAllText($rpMode, 'pending', $rpUtf8)
    throw
}
Write-Host "ProxyProtect-Claude verification mode is $Mode."
