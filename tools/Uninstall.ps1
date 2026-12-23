#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$FromSetup, [string]$LogPath = '')
trap {
    if ($LogPath) { [IO.File]::WriteAllText($LogPath, $_.Exception.Message, [Text.UTF8Encoding]::new($true)) }
    throw
}
. (Join-Path $PSScriptRoot 'ProxyProtect-Claude.Common.ps1')

# Older in-app runners call the new bundle's Uninstall.ps1 before Install.ps1.
# Leave the installed tree, service and rules for the transactional replacement.
if (!$FromSetup -and $PSScriptRoot -ne $rpHome) {
    foreach ($variable in 'rpLegacyUpgradeState','upgradeState') {
        $state = Get-Variable -Name $variable -ValueOnly -ErrorAction SilentlyContinue
        if ($state -is [hashtable] -and $state.Home -eq $rpHome) {
            if (!(Get-RouteProtectInstallation)) { throw 'Cannot verify service before upgrade.' }
            Assert-RouteProtectClosed
            return
        }
    }
}
Assert-RouteProtectSelectedClosed
Write-Warning 'Uninstalling removes the machine-wide ProxyProtect-Claude network restrictions. Claude will be able to connect without this protection.'
if ($FromSetup) {
    if ($PSScriptRoot -ne $rpHome) { throw 'The installation path has changed.' }
    if (Get-Process -Name 'Claude' -ErrorAction SilentlyContinue) { throw 'Please quit Claude before uninstalling.' }
    foreach ($p in @(Get-Process -Name 'ProxyProtect-Claude' -ErrorAction SilentlyContinue)) {
        if ($p.Path -eq $rpApp) {
            try { [void]$p.CloseMainWindow() } catch {}
            if (!$p.WaitForExit(4000)) {
                Stop-Process -InputObject $p -Force -ErrorAction SilentlyContinue
                [void]$p.WaitForExit(3000)
            }
        }
    }
}
Assert-RouteProtectClosed -WaitForWorker
Remove-RouteProtectService
if (Test-Path -LiteralPath $rpShortcut) {
    Assert-RouteProtectPath $rpShortcut
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($rpShortcut)
    if ($link.TargetPath -eq $rpApp) { Remove-Item -LiteralPath $rpShortcut }
}
$runKeyPath = 'Software\Microsoft\Windows\CurrentVersion\Run'
$value = $null
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($runKeyPath, $false)
if ($null -ne $key) {
    try {
        $value = $key.GetValue('ProxyProtect-Claude', $null)
    }
    finally {
        $key.Dispose()
    }
}
if ($value -is [string] -and $value -match ('^"?' + [regex]::Escape($rpApp) + '"?(?:\s+--(?:tray|minimized))?$')) {
    Remove-ItemProperty -LiteralPath ('HKCU:\' + $runKeyPath) -Name 'ProxyProtect-Claude'
}
Remove-RouteProtectFiles
Write-Host 'ProxyProtect-Claude removed. Per-user settings and local history have been retained.'
