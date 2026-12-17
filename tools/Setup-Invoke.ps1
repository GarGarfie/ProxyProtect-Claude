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
    Initialize-RouteProtectDestination $targetHome -AllowUpgrade
    $selectedApps = @(Get-RouteProtectAppSelection)
    Write-SetupLog "Installation directory: $targetHome"

    Stop-AppGracefully 'ProxyProtect-Claude'
    Stop-AppGracefully 'CC-RouteProtect'
    Wait-EngineStopped (Join-Path $currentHome 'engine\sing-box.exe')
    Wait-EngineStopped (Join-Path $legacyHome 'engine\sing-box.exe')

    # Preserve explicit prior verification mode across upgrades:
    # - verified:<sha256> or test:<sha256> when the same Claude.exe SHA-256 is still installed
    # - explicit pending (never silently loosen an explicit manual Pending lock)
    # - fresh install or prior signed stays in signed mode from Install.ps1
    $prevModeKind = ''
    $prevPinnedHash = $null
    $modeFile = Join-Path $currentHome 'release.mode'
    $claudePathFile = Join-Path $currentHome 'claude.path'
    if (Test-Path -LiteralPath $modeFile -PathType Leaf) {
        try {
            $modeText = ([IO.File]::ReadAllText($modeFile)).Trim()
            $prevClaude = if (Test-Path -LiteralPath $claudePathFile -PathType Leaf) {
                ([IO.File]::ReadAllText($claudePathFile)).Trim()
            } else { '' }
            if ($modeText -match '^(verified|test):([0-9A-Fa-f]{64})$') {
                $kind = $Matches[1].ToLowerInvariant()
                $candidateHash = $Matches[2].ToUpperInvariant()
                if (-not [string]::IsNullOrWhiteSpace($prevClaude) -and (Test-Path -LiteralPath $prevClaude -PathType Leaf)) {
                    $liveHash = (Get-FileHash -LiteralPath $prevClaude -Algorithm SHA256).Hash.ToUpperInvariant()
                    if ($liveHash -eq $candidateHash) {
                        $prevModeKind = $kind
                        $prevPinnedHash = $candidateHash
                        Write-SetupLog "Existing $kind Claude.exe SHA-256 matched; will preserve $kind mode after upgrade."
                    }
                }
            }
            elseif ($modeText -ieq 'pending') {
                $prevModeKind = 'pending'
                Write-SetupLog 'Existing explicit Pending mode detected; will preserve Pending mode after upgrade.'
            }
            elseif ($modeText -ieq 'signed') {
                $prevModeKind = 'signed'
            }
        } catch {
            Write-SetupLog "Could not read prior verification state: $($_.Exception.Message)"
        }
    }

    Set-Location -LiteralPath $PSScriptRoot

    if ($hasInstallation) {
        Write-SetupLog 'Removing existing ProxyProtect-Claude installation...'
        & (Join-Path $PSScriptRoot 'Uninstall.ps1')
    }

    $legacyUninstall = Join-Path $legacyHome 'Uninstall.ps1'
    if (Test-Path -LiteralPath $legacyUninstall -PathType Leaf) {
        Write-SetupLog 'Removing legacy CC-RouteProtect installation...'
        & $legacyUninstall
    }

    Write-SetupLog 'Installing ProxyProtect-Claude...'
    & (Join-Path $PSScriptRoot 'Install.ps1') -InstallDir $targetHome -ThirdPartyApps $selectedApps

    if ($prevModeKind -eq 'verified' -or $prevModeKind -eq 'test') {
        $newClaudePathFile = Join-Path $targetHome 'claude.path'
        if (Test-Path -LiteralPath $newClaudePathFile -PathType Leaf) {
            $newClaude = ([IO.File]::ReadAllText($newClaudePathFile)).Trim()
            if (-not [string]::IsNullOrWhiteSpace($newClaude) -and (Test-Path -LiteralPath $newClaude -PathType Leaf)) {
                $newHash = (Get-FileHash -LiteralPath $newClaude -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($newHash -eq $prevPinnedHash) {
                    if ($prevModeKind -eq 'verified') {
                        Write-SetupLog 'Restoring Verified mode for unchanged Claude.exe SHA-256...'
                        & (Join-Path $targetHome 'Set-Verification.ps1') -Mode Verified -PacketCapturePassed
                    } else {
                        Write-SetupLog 'Restoring Test mode for unchanged Claude.exe SHA-256...'
                        & (Join-Path $targetHome 'Set-Verification.ps1') -Mode Test
                    }
                }
            }
        }
    }
    elseif ($prevModeKind -eq 'pending') {
        Write-SetupLog 'Restoring explicit Pending mode...'
        & (Join-Path $targetHome 'Set-Verification.ps1') -Mode Pending
    }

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
