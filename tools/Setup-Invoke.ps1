#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$LogPath = '',
    [string]$InstallDir = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-SetupLog([string]$Message) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Write-Host $line
    if (-not [string]::IsNullOrWhiteSpace($LogPath)) {
        try {
            [IO.File]::AppendAllText($LogPath, $line + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
        } catch {}
    }
}

function Stop-AppGracefully([string]$ExpectedPath) {
    if (!(Test-Path -LiteralPath $ExpectedPath -PathType Leaf)) { return }
    Assert-RouteProtectPath $ExpectedPath
    Assert-RouteProtectOwnership $ExpectedPath
    $ProcessName = [IO.Path]::GetFileNameWithoutExtension($ExpectedPath)
    $procs = @(foreach ($process in Get-Process -Name $ProcessName -ErrorAction SilentlyContinue) {
        try {
            # Hold the handle before checking the path. Never close a new
            # process that reused the PID or another copy with the same name.
            [void]$process.Handle
            if (!$process.HasExited -and $process.MainModule.FileName -eq $ExpectedPath) { $process }
        } catch { continue }
    })
    if ($procs.Count -eq 0) { return }
    Write-SetupLog "Closing running $ProcessName ($($procs.Count) instance(s))..."
    foreach ($p in $procs) {
        try { [void]$p.CloseMainWindow() } catch {}
    }
    foreach ($p in $procs) {
        if (!$p.WaitForExit(4000) -and !$p.HasExited -and $p.MainModule.FileName -eq $ExpectedPath) {
            Stop-Process -InputObject $p -Force -ErrorAction SilentlyContinue
            if (!$p.WaitForExit(3000)) { throw "Quit $ProcessName before continuing." }
        }
    }
}

function Wait-EngineStopped([string]$Root) {
    $deadline = [DateTime]::UtcNow.AddSeconds(6)
    while ([DateTime]::UtcNow -lt $deadline) {
        $active = @(Get-RouteProtectActiveWorkers $Root)
        if ($active.Count -eq 0) { return }
        Start-Sleep -Milliseconds 250
    }
}

try {
    if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
        throw '64-bit Windows PowerShell 5.1 is required.'
    }

    if (Get-Process -Name 'Claude' -ErrorAction SilentlyContinue) {
        throw '检测到 Claude 正在运行，请先完全退出 Claude Desktop / Claude Code 后再重试。（Please quit Claude before installing or upgrading.）'
    }

    . (Join-Path $PSScriptRoot 'ProxyProtect-Claude.Common.ps1')
    $currentHome = $rpHome
    $legacyHome = Join-Path $rpProgramFiles 'CC-RouteProtect'
    $targetHome = if ($InstallDir) { Resolve-RouteProtectDirectory $InstallDir } else { $currentHome }
    $hasInstallation = Test-Path -LiteralPath $rpMarker -PathType Leaf
    if (!$hasInstallation -and (Get-Service -Name $rpService -ErrorAction SilentlyContinue)) {
        throw 'Cannot verify the existing service installation.'
    }
    if ($hasInstallation -and $currentHome -ne $targetHome) { [void](Get-RouteProtectInstallation) }
    Initialize-RouteProtectDestination $targetHome -AllowUpgrade -ValidateOnly
    Write-SetupLog "Installation directory: $targetHome"

    Assert-RouteProtectSelectedClosed
    if ($hasInstallation) { Stop-AppGracefully $rpApp }
    Stop-AppGracefully (Join-Path $legacyHome 'app\CC-RouteProtect.exe')
    Wait-EngineStopped $currentHome
    Wait-EngineStopped $legacyHome

    $upgradeState = if ($hasInstallation) { Get-RouteProtectUpgradeState } else { $null }
    Set-Location -LiteralPath $PSScriptRoot

    $legacyUninstall = Join-Path $legacyHome 'Uninstall.ps1'
    if (Test-Path -LiteralPath $legacyUninstall -PathType Leaf) {
        Assert-RouteProtectPath $legacyUninstall
        Assert-RouteProtectOwnership $legacyHome
        Assert-RouteProtectOwnership $legacyUninstall
        Write-SetupLog 'Removing legacy CC-RouteProtect installation...'
        & $legacyUninstall
    }

    Write-SetupLog 'Installing ProxyProtect-Claude...'
    if ($hasInstallation) { Write-SetupLog 'Keeping the registered service for rollback.' }
    & (Join-Path $PSScriptRoot 'Install.ps1') -InstallDir $targetHome -UpgradeState $upgradeState

    Write-SetupLog 'Setup completed successfully.'
}
catch {
    $msg = if ($null -ne $_.Exception -and -not [string]::IsNullOrWhiteSpace($_.Exception.Message)) {
        $_.Exception.Message.Trim()
    } else {
        ($_ | Out-String).Trim()
    }
    Write-SetupLog "ERROR: $msg"
    [Console]::Error.WriteLine($msg)
    exit 1
}
