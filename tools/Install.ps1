#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([string]$InstallDir = '', [string[]]$ThirdPartyApps = @(), [switch]$KeepServiceDisabled,
    [hashtable]$UpgradeState)
. (Join-Path $PSScriptRoot 'ProxyProtect-Claude.Common.ps1')
$destinationRoot = if ($InstallDir) { Resolve-RouteProtectDirectory $InstallDir } else { $rpHome }
if (!$PSBoundParameters.ContainsKey('UpgradeState')) {
    $legacy = Get-Variable -Name rpLegacyUpgradeState -ValueOnly -ErrorAction SilentlyContinue
    if ($legacy -and $legacy.Home -eq $rpHome) { $UpgradeState = $legacy }
}
if ($UpgradeState) {
    if ($rpHome -ne $UpgradeState.Home -or !(Get-RouteProtectInstallation)) { throw 'Cannot verify the original installation.' }
    # Read service parameters from the validated source, never from the new package.
    $UpgradeState = Get-RouteProtectUpgradeState
    $KeepServiceDisabled = $UpgradeState.Disabled
    $ThirdPartyApps = $UpgradeState.ThirdPartyApps
} else { Set-RouteProtectHome $destinationRoot }

Write-Warning 'This installs a LocalSystem service and persistent machine-wide WFP rules covering Claude Desktop (including pre-protection before installation), discovered Claude Code (claude.exe) binaries and selected third-party applications for all accounts.'
Assert-RouteProtectClosed -AllowPortable
Assert-RouteProtectPath $PSScriptRoot
Assert-RouteProtectPath $rpProgramFiles
Assert-RouteProtectPath ([IO.Path]::GetDirectoryName($rpShortcut))
if (!$UpgradeState -and ((Test-Path -LiteralPath $rpShortcut) -or
    (Get-Service -Name $rpService -ErrorAction SilentlyContinue))) {
    throw 'Existing shortcut or service detected. Uninstall the existing copy first.'
}
$claude = Get-RouteProtectClaude -Optional
foreach ($required in 'app\ProxyProtect-Claude.exe','service\ProxyProtect.Service.exe',
    'engine\sing-box.exe','Uninstall.ps1','Set-Verification.ps1','ProxyProtect-Claude.Common.ps1') {
    Assert-RouteProtectPath (Join-Path $PSScriptRoot $required)
}
if ((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'engine\sing-box.exe') -Algorithm SHA256).Hash -ne $rpWorkerHash) {
    throw 'Unsupported engine. Use the pinned release bundle.'
}
$payload = @(foreach ($dir in 'app','service','engine') {
    $source = Join-Path $PSScriptRoot $dir
    Get-Item -LiteralPath $source
    Get-RouteProtectTree $source
})
foreach ($filename in 'Uninstall.ps1','Set-Verification.ps1','ProxyProtect-Claude.Common.ps1') {
    $payload += Get-Item -LiteralPath (Join-Path $PSScriptRoot $filename)
}

$createdService = $false
$createdShortcut = $false
$createdEntries = [Collections.Generic.List[string]]::new()
Initialize-RouteProtectDestination $destinationRoot -AllowUpgrade:([bool]$UpgradeState) -ValidateOnly
$writeRoot = if ($UpgradeState) { New-RouteProtectWorkDirectory $destinationRoot } else { $rpHome }
try {
    foreach ($item in $payload) {
        $relative = $item.FullName.Substring($PSScriptRoot.Length + 1)
        if ($relative -eq 'engine\route-test.exe') { throw 'Unexpected test worker in package.' }
        $destination = [IO.Path]::GetFullPath((Join-Path $writeRoot $relative))
        if (-not $destination.StartsWith(($writeRoot + '\'),[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Unexpected package path.'
        }
        if ($item.PSIsContainer) { [IO.Directory]::CreateDirectory($destination) | Out-Null }
        else { [IO.File]::Copy($item.FullName, $destination, $false) }
        $createdEntries.Add($relative)
    }
    New-RouteProtectTestWorker $writeRoot $createdEntries
    [IO.File]::WriteAllText((Join-Path $writeRoot 'owner.sid'), $rpSid.Value, $rpUtf8)
    $createdEntries.Add('owner.sid')
    [IO.File]::WriteAllText((Join-Path $writeRoot 'claude.path'), $claude, $rpUtf8)
    $createdEntries.Add('claude.path')
    $releaseMode = Resolve-RouteProtectUpgradeMode $UpgradeState $claude
    [IO.File]::WriteAllText((Join-Path $writeRoot 'release.mode'), $releaseMode, $rpUtf8)
    $createdEntries.Add('release.mode')
    $manifest = @{
        Product='ProxyProtect-Claude/v1'; Owner=$rpSid.Value; Root=$destinationRoot
        ServiceHash=(Get-FileHash -LiteralPath (Join-Path $writeRoot 'service\ProxyProtect.Service.exe') -Algorithm SHA256).Hash
        Entries=$createdEntries.ToArray()
    }
    [IO.File]::WriteAllText((Join-Path $writeRoot 'install.json'), ($manifest | ConvertTo-Json -Depth 4), $rpUtf8)
    $createdEntries.Add('install.json')
    foreach ($entry in Get-RouteProtectTree $writeRoot) {
        $childAcl = Get-Acl -LiteralPath $entry.FullName
        if ($childAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $rpAdmins.Value) {
            $childAcl.SetOwner($rpAdmins)
            Set-Acl -LiteralPath $entry.FullName -AclObject $childAcl
        }
    }
    if ((Get-FileHash -LiteralPath (Join-Path $writeRoot 'engine\sing-box.exe') -Algorithm SHA256).Hash -ne $rpWorkerHash) {
        throw 'Engine changed during installation.'
    }
    Assert-RouteProtectClosed -AllowPortable
    if ($UpgradeState) {
        Invoke-RouteProtectSwap $UpgradeState $writeRoot $destinationRoot
        if ($destinationRoot -ne $UpgradeState.Home) {
            try { Update-RouteProtectShortcuts $UpgradeState $rpApp }
            catch { Write-Warning 'Installation moved. Check the shortcut and automatic startup in Settings.' }
        }
        Write-Host 'ProxyProtect-Claude upgraded. Service parameters retained.'
        return
    }
    if (Get-RouteProtectInstallation) { throw 'Unexpected service appeared during installation.' }
    $startup = if ($KeepServiceDisabled) { 'Disabled' } else { 'Automatic' }
    New-Service -Name $rpService -BinaryPathName ('"' + $rpServiceExe + '"') -DependsOn 'BFE' -StartupType $startup -DisplayName 'ProxyProtect-Claude' | Out-Null
    $createdService = $true
    $selected = [string[]]@(Select-RouteProtectAppIds $ThirdPartyApps)
    if ($selected.Count) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SYSTEM\CurrentControlSet\Services\$rpService\Parameters")
        try {
            $key.SetValue('ThirdPartyApps', $selected, [Microsoft.Win32.RegistryValueKind]::MultiString)
        }
        finally { $key.Dispose() }
    }
    if (!$KeepServiceDisabled) { Start-Service -Name $rpService }
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($rpShortcut)
    $link.TargetPath = $rpApp
    $link.WorkingDirectory = [IO.Path]::GetDirectoryName($rpApp)
    $link.Save()
    $createdShortcut = $true
    try {
        if (-not ('RouteProtectInstall.ShellNotify' -as [type])) {
            Add-Type -Namespace 'RouteProtectInstall' -Name 'ShellNotify' -MemberDefinition '[DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);'
        }
        [RouteProtectInstall.ShellNotify]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
        $ie4uinit = [IO.Path]::Combine([Environment]::SystemDirectory, 'ie4uinit.exe')
        if (Test-Path -LiteralPath $ie4uinit) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $ie4uinit
            $psi.Arguments = '-show'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            if ($null -ne $proc) {
                try { [void]$proc.WaitForExit(3000) }
                finally { $proc.Dispose() }
            }
        }
    }
    catch {
        # Best-effort Shell icon cache refresh; never fail installation.
    }
    if ($KeepServiceDisabled) {
        Write-Host 'ProxyProtect-Claude installed. The protection service remains disabled.'
    } elseif ($releaseMode -ne 'signed') {
        Write-Host ("ProxyProtect-Claude installed in {0} mode." -f $releaseMode.Split(':')[0])
    } elseif ([string]::IsNullOrWhiteSpace($claude)) {
        Write-Host 'ProxyProtect-Claude installed in signed mode (pre-protection active). Claude Desktop will be adopted automatically once installed.'
    } else {
        Write-Host 'ProxyProtect-Claude installed in signed mode for the detected Claude Desktop and Claude Code binaries.'
    }
}
catch {
    if ($UpgradeState) { throw }
    $failure = $_
    if ($createdService) { Remove-RouteProtectService }
    if ($createdShortcut) { Remove-Item -LiteralPath $rpShortcut }
    Remove-RouteProtectFiles -CreatedEntries ($createdEntries.ToArray())
    throw $failure
} finally {
    if ($UpgradeState -and (!$UpgradeState.ContainsKey('CleanupAllowed') -or $UpgradeState.CleanupAllowed)) {
        try { Remove-RouteProtectWorkDirectory $writeRoot $destinationRoot }
        catch { Write-Warning "Could not remove staging directory at $writeRoot. $($_.Exception.Message)" }
    }
}
