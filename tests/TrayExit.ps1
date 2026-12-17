#requires -Version 7.6
# Optional interactive Windows smoke test. Use pwsh -STA after building Release.
# Only the temporary test icon is registered. Never starts the client or service.
[CmdletBinding()]
param(
    [string]$DesktopAssembly = (Join-Path $PSScriptRoot '..\src\Desktop\bin\Release\net10.0-windows\ProxyProtect-Claude.dll')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows -or [Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    throw 'Run this test on Windows with pwsh -STA in a desktop session.'
}
Add-Type -AssemblyName System.Windows.Forms
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $DesktopAssembly).Path)
$tips = $assembly.GetType('RouteProtect.Desktop.ProtectionNotifications', $true)
$static = [Reflection.BindingFlags]'NonPublic,Static'
$hide = $tips.GetMethod('HideTray', $static)
$identity = $tips.GetMethod('TryIdentity', $static)
$shell = $tips.GetMethod('Shell_NotifyIconW', $static)
$added = [Windows.Forms.NotifyIcon].GetField('_added', [Reflection.BindingFlags]'NonPublic,Instance')
if (!$hide -or !$identity -or !$shell -or !$added) { throw 'Unexpected tray implementation.' }

$icon = [Windows.Forms.NotifyIcon]::new()
$native = $null
function Test-TrayRegistration {
    # NIM_MODIFY with no flags checks the same (window, id) without changing any fields.
    return $shell.Invoke($null, @([uint32]1, $native))
}
try {
    $icon.Icon = [Drawing.SystemIcons]::Application
    $icon.Text = 'ProxyProtect tray test'
    $icon.Visible = $true
    $parameters = @($icon, $null)
    if (!$identity.Invoke($null, $parameters)) { throw 'No native icon identity.' }
    $native = $parameters[1]
    if (!(Test-TrayRegistration)) { throw 'Explorer did not register the test icon.' }
    $hide.Invoke($null, @($icon))
    if ($icon.Visible -or (Test-TrayRegistration)) { throw 'Normal hide left a tray icon.' }

    $icon.Visible = $true
    if (!(Test-TrayRegistration)) { throw 'Icon did not return after cancelling exit.' }
    # Simulate a lost NIM_DELETE. WinForms believes the icon has gone, but the
    # notification area still has it. Setting Visible=false alone cannot fix this.
    $added.SetValue($icon, $false)
    $icon.Visible = $false
    if (!(Test-TrayRegistration)) { throw 'Could not simulate a missed delete.' }
    $hide.Invoke($null, @($icon))
    if (Test-TrayRegistration) { throw 'Native retry left the test icon registered.' }
    $hide.Invoke($null, @($icon))
    $icon.Visible = $true
    if (!(Test-TrayRegistration)) { throw 'Icon did not return after retry.' }
    'PASS Explorer tray removal, cancelled exit, missed delete, retry and restore'
}
finally {
    if ($null -ne $native) { [void]$shell.Invoke($null, @([uint32]2, $native)) }
    $icon.Dispose()
}
