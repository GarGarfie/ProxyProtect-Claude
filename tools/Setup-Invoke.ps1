#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$LogPath = ''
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

function Stop-AppGracefully([string]$ProcessName) {
    $procs = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { return }
    Write-SetupLog "Closing running $ProcessName ($($procs.Count) instance(s))..."
    foreach ($p in $procs) {
        try { [void]$p.CloseMainWindow() } catch {}
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(4)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (@(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue).Count -eq 0) { return }
        Start-Sleep -Milliseconds 200
    }
    foreach ($p in @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)) {
        try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    $deadline2 = [DateTime]::UtcNow.AddSeconds(3)
    while ([DateTime]::UtcNow -lt $deadline2) {
        if (@(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue).Count -eq 0) { return }
        Start-Sleep -Milliseconds 200
    }
}

function Wait-EngineStopped([string]$EnginePath) {
    $deadline = [DateTime]::UtcNow.AddSeconds(6)
    while ([DateTime]::UtcNow -lt $deadline) {
        $active = @(Get-CimInstance Win32_Process -Filter "Name = 'sing-box.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -eq $EnginePath })
        if ($active.Count -eq 0) { return }
        Start-Sleep -Milliseconds 250
    }
}

try {
    if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
        throw '64-bit Windows PowerShell 5.1 is required.'
    }

    if (Get-Process -Name 'Claude' -ErrorAction SilentlyContinue) {
        throw '检测到 Claude Desktop 正在运行，请先完全退出 Claude Desktop 后再重试。（Please quit Claude Desktop before installing or upgrading.）'
    }

    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $currentHome = Join-Path $programFiles 'ProxyProtect-Claude'
    $legacyHome = Join-Path $programFiles 'CC-RouteProtect'

    Stop-AppGracefully 'ProxyProtect-Claude'
    Stop-AppGracefully 'CC-RouteProtect'
    Wait-EngineStopped (Join-Path $currentHome 'engine\sing-box.exe')
    Wait-EngineStopped (Join-Path $legacyHome 'engine\sing-box.exe')

    # Preserve Verified status across upgrades ONLY when the exact same Claude.exe SHA-256 is still installed.
    $prevVerifiedHash = $null
    $modeFile = Join-Path $currentHome 'release.mode'
    $claudePathFile = Join-Path $currentHome 'claude.path'
    if ((Test-Path -LiteralPath $modeFile -PathType Leaf) -and (Test-Path -LiteralPath $claudePathFile -PathType Leaf)) {
        try {
            $modeText = ([IO.File]::ReadAllText($modeFile)).Trim()
            $prevClaude = ([IO.File]::ReadAllText($claudePathFile)).Trim()
            if ($modeText -match '^verified:([0-9A-Fa-f]{64})$' -and
                -not [string]::IsNullOrWhiteSpace($prevClaude) -and
                (Test-Path -LiteralPath $prevClaude -PathType Leaf)) {
                $candidateHash = $Matches[1].ToUpperInvariant()
                $liveHash = (Get-FileHash -LiteralPath $prevClaude -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($liveHash -eq $candidateHash) {
                    $prevVerifiedHash = $candidateHash
                    Write-SetupLog 'Existing verified Claude.exe SHA-256 matched; will preserve Verified mode after upgrade.'
                }
            }
        } catch {
            Write-SetupLog "Could not read prior verification state (continuing in Pending mode): $($_.Exception.Message)"
        }
    }

    Set-Location -LiteralPath $PSScriptRoot

    $currentUninstall = Join-Path $currentHome 'Uninstall.ps1'
    if (Test-Path -LiteralPath $currentUninstall -PathType Leaf) {
        Write-SetupLog 'Removing existing ProxyProtect-Claude installation...'
        & $currentUninstall
    }

    $legacyUninstall = Join-Path $legacyHome 'Uninstall.ps1'
    if (Test-Path -LiteralPath $legacyUninstall -PathType Leaf) {
        Write-SetupLog 'Removing legacy CC-RouteProtect installation...'
        & $legacyUninstall
    }

    Write-SetupLog 'Installing ProxyProtect-Claude...'
    & (Join-Path $PSScriptRoot 'Install.ps1')

    if (-not [string]::IsNullOrWhiteSpace($prevVerifiedHash)) {
        $newClaudePathFile = Join-Path $currentHome 'claude.path'
        if (Test-Path -LiteralPath $newClaudePathFile -PathType Leaf) {
            $newClaude = ([IO.File]::ReadAllText($newClaudePathFile)).Trim()
            if (-not [string]::IsNullOrWhiteSpace($newClaude) -and (Test-Path -LiteralPath $newClaude -PathType Leaf)) {
                $newHash = (Get-FileHash -LiteralPath $newClaude -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($newHash -eq $prevVerifiedHash) {
                    Write-SetupLog 'Restoring Verified mode for unchanged Claude.exe SHA-256...'
                    & (Join-Path $currentHome 'Set-Verification.ps1') -Mode Verified -PacketCapturePassed
                }
            }
        }
    }

    Write-SetupLog 'Setup completed successfully.'
}
catch {
    Write-SetupLog "ERROR: $($_.Exception.Message)"
    throw
}
