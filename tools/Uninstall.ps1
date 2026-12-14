#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'CC-RouteProtect.Common.ps1')

Write-Warning 'Uninstalling removes the machine-wide CC-RouteProtect network restrictions. Claude will be able to connect without this protection.'
Assert-RouteProtectClosed
Remove-RouteProtectService
if (Test-Path -LiteralPath $rpShortcut) {
    Assert-RouteProtectPath $rpShortcut
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($rpShortcut)
    if ($link.TargetPath -eq $rpApp) { Remove-Item -LiteralPath $rpShortcut }
}
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$value = Get-ItemPropertyValue -LiteralPath $runKey -Name 'CC-RouteProtect' -ErrorAction SilentlyContinue
if ($value -and $value -match ('^"?' + [regex]::Escape($rpApp) + '"?(?:\s+--(?:tray|minimized))?$')) {
    Remove-ItemProperty -LiteralPath $runKey -Name 'CC-RouteProtect'
}
Remove-RouteProtectFiles
Write-Host 'CC-RouteProtect removed. Per-user settings and local history have been retained.'
