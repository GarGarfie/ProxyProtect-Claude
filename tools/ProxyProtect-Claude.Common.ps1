#requires -Version 5.1
#requires -RunAsAdministrator
param([string]$PrepareDirectory = '', [string]$ValidationLog = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use an elevated, 64-bit Windows PowerShell 5.1 window for the Claude account.'
}
$rpProgramFiles = [Environment]::GetFolderPath('ProgramFiles')
$rpService = 'ProxyProtectClaude'
$rpShortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'ProxyProtect-Claude.lnk'
$rpSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$rpAdmins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$rpSystem = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$rpUtf8 = [Text.UTF8Encoding]::new($false)
$rpWorkerHash = '3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C'

function Resolve-RouteProtectDirectory([string]$Directory) {
    if ($Directory -notmatch '^[a-zA-Z]:\\[^\\]' -or
        $Directory.Substring(3) -match '[\p{Cc}"<>:/|?*%\u2018-\u201f]') {
        throw 'Choose an absolute folder on a local fixed drive, for example D:\ProxyProtect-Claude.'
    }
    $full = $Directory.TrimEnd('\')
    if ($full.Length -gt 180) { throw 'Select a shorter installation path (up to 180 characters).' }
    foreach ($part in $full.Substring(3).Split('\')) {
        if (!$part -or $part -match '[. ]$|^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3]) *(\.|$)') {
            throw 'Choose a folder without reserved names, relative components or trailing dots/spaces.'
        }
    }
    if ([IO.Path]::GetFullPath($full) -ne $full) { throw 'Use a canonical installation path.' }
    return $full
}

function Get-RouteProtectHome {
    # This machine-wide SCM value is also used by GuardProtocol.Home. Never
    # infer a privileged installation from the location of a portable script.
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$rpService")
    if ($null -eq $key) { return Join-Path $rpProgramFiles 'ProxyProtect-Claude' }
    try {
        $image = $key.GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } finally { $key.Dispose() }
    if ($image -isnot [string] -or $image -notmatch '^"([^"]*[^"\\])\\service\\ProxyProtect\.Service\.exe"\z') {
        throw 'Unexpected ProxyProtectClaude service path.'
    }
    return Resolve-RouteProtectDirectory $Matches[1]
}

function Set-RouteProtectHome([string]$Directory) {
    $script:rpHome = Resolve-RouteProtectDirectory $Directory
    $script:rpServiceExe = Join-Path $rpHome 'service\ProxyProtect.Service.exe'
    $script:rpApp = Join-Path $rpHome 'app\ProxyProtect-Claude.exe'
    $script:rpEngine = Join-Path $rpHome 'engine\sing-box.exe'
    $script:rpMode = Join-Path $rpHome 'release.mode'
    $script:rpMarker = Join-Path $rpHome 'install.json'
}
Set-RouteProtectHome (Get-RouteProtectHome)

# The standalone installer cannot load the .NET service. InstallPaths.ps1
# checks this list against ThirdPartyCatalog.Ids in the service source.
function Get-RouteProtectSupportedAppIds {
    'orca','cursor','windsurf','hermes','opencode','goose'
}

function Select-RouteProtectAppIds([string[]]$Ids) {
    if ($null -eq $Ids) { return }
    # Emit each known ID once. IndexOf uses exact, ordinal string equality.
    foreach ($id in Get-RouteProtectSupportedAppIds) {
        if ([Array]::IndexOf($Ids, $id) -ge 0) { $id }
    }
}

# Preserve only machine-approved product IDs on upgrade, never executable paths.
function Get-RouteProtectAppSelection {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$rpService\Parameters")
    if ($null -eq $key) { return }
    try {
        $ids = $key.GetValue('ThirdPartyApps', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($ids -is [string[]]) { Select-RouteProtectAppIds $ids }
    } finally { $key.Dispose() }
}

function Assert-RouteProtectPath([string]$ItemPath) {
    $current = [IO.Path]::GetFullPath($ItemPath)
    if ($current -notmatch '^[a-zA-Z]:\\') { throw 'Local drive paths are required.' }
    while ($current) {
        if ([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) {
            throw "Unsafe link in path $current"
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}

function Get-RouteProtectTree([string]$Directory) {
    # Inspect each entry before descending, including hidden items.
    foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Unsafe link in package $($entry.FullName)"
        }
        $entry
        if ($entry.PSIsContainer) { Get-RouteProtectTree $entry.FullName }
    }
}

function Get-RouteProtectClaude {
    param(
        [switch]$Optional
    )
    # Match the service and desktop preference, without comparing versions across channels.
    $channels = @(
        @{ Name = 'Claude'; Publisher = 'pzs8sxrjxfjjc' },
        @{ Name = 'AnthropicPBC.Claude'; Publisher = 'fnn82j28hfe8t' }
    )
    foreach ($allUsers in @($false, $true)) {
        foreach ($channel in $channels) {
            $family = $channel.Name + '_' + $channel.Publisher
            $packages = @(Get-AppxPackage -Name $channel.Name -AllUsers:$allUsers | Where-Object {
                $_.PackageFamilyName -eq $family -and $_.Architecture -eq 'X64'
            })
            if ($packages.Count -gt 0) { break }
        }
        if ($packages.Count -gt 0) { break }
    }
    if ($packages.Count -gt 1) { throw 'Expected a single x64 Claude package in the selected channel.' }
    if ($packages.Count -eq 1) {
        $package = $packages[0]
        $pattern = '^' + [regex]::Escape($channel.Name) + '_[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+_x64__' + $channel.Publisher + '$'
        if ($package.PackageFullName -notmatch $pattern) {
            throw 'Unexpected Claude package name.'
        }
        $expected = Join-Path (Join-Path $rpProgramFiles 'WindowsApps') $package.PackageFullName
        if ($package.InstallLocation -ne $expected) { throw 'Unsupported Claude package directory.' }
        $exe = Join-Path $expected 'app\Claude.exe'
        Assert-RouteProtectPath $exe
        return $exe
    }

    $localAppData = [Environment]::GetFolderPath('LocalApplicationData')
    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($localAppData)) {
        $squirrelRoot = Join-Path $localAppData 'AnthropicClaude'
        if (Test-Path -LiteralPath $squirrelRoot -PathType Container) {
            Assert-RouteProtectPath $squirrelRoot
            $appDirs = @(Get-ChildItem -LiteralPath $squirrelRoot -Directory -Filter 'app-*' | Sort-Object -Property @(
                @{ Expression = {
                    $verText = ($_.Name.Substring(4) -split '-', 2)[0]
                    $parsed = $null
                    if ([version]::TryParse($verText, [ref]$parsed)) { $parsed } else { [version]'0.0.0.0' }
                }; Descending = $true },
                @{ Expression = { $_.Name }; Descending = $true }
            ))
            foreach ($dir in $appDirs) {
                $candidates += Join-Path $dir.FullName 'Claude.exe'
            }
        }
        $candidates += Join-Path $localAppData 'Programs\Claude\Claude.exe'
    }
    $candidates += Join-Path $rpProgramFiles 'Anthropic\Claude\Claude.exe'

    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        $full = [IO.Path]::GetFullPath($candidate)
        Assert-RouteProtectPath $full
        if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne [IO.DriveType]::Fixed) {
            throw "Fixed local drive is required for $full"
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $full
        if ($null -eq $sig -or $sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
            continue
        }
        $simpleName = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        if ($sig.SignerCertificate.Subject -like '*Anthropic, PBC*' -and $simpleName -eq 'Anthropic, PBC') {
            return $full
        }
    }

    if ($Optional) { return '' }
    throw 'No supported x64 Claude Desktop installation (MSIX or Anthropic-signed executable) was found for this user.'
}

function Assert-RouteProtectClosed([switch]$AllowPortable) {
    if (Get-Process -Name Claude -ErrorAction SilentlyContinue) {
        throw 'Quit Claude before continuing.'
    }
    $portable = Join-Path $PSScriptRoot 'app\ProxyProtect-Claude.exe'
    $guis = @(Get-CimInstance Win32_Process -Filter "Name = 'ProxyProtect-Claude.exe'")
    foreach ($gui in $guis) {
        if (-not $AllowPortable -or $guis.Count -ne 1 -or $gui.ExecutablePath -ne $portable) {
            throw 'Exit all other ProxyProtect-Claude instances from the system tray first.'
        }
    }
    $active = Get-CimInstance Win32_Process -Filter "Name = 'sing-box.exe'" |
        Where-Object { $_.ExecutablePath -eq $rpEngine }
    if ($active) { throw 'The dedicated worker is still running. Exit ProxyProtect-Claude and retry.' }
}

function Assert-RouteProtectOwnership([string]$ItemPath) {
    $acl = Get-Acl -LiteralPath $ItemPath
    $trusted = @($rpAdmins.Value, $rpSystem.Value)
    if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {
        throw "Unexpected owner of $ItemPath"
    }
    $writes = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $writes) -and
            $trusted -notcontains $rule.IdentityReference.Value) { throw "Insecure permissions on $ItemPath" }
    }
}

function Assert-RouteProtectParent([string]$Directory) {
    # A protected leaf is insufficient if a user can delete it from the
    # parent, or can move/replace one of its ancestors.
    $trusted = @($rpAdmins.Value, $rpSystem.Value, 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $acl = Get-Acl -LiteralPath $Directory
    if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {
        throw "The folder owner can replace the service path: $Directory"
    }
    $unsafe = [Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    if ($Directory -ne [IO.Path]::GetPathRoot($Directory)) {
        $unsafe = $unsafe -bor [Security.AccessControl.FileSystemRights]'Delete, WriteAttributes'
    }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and
            !($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ($rule.FileSystemRights -band $unsafe) -and $trusted -notcontains $rule.IdentityReference.Value) {
            throw "Other users can replace the service path under $Directory"
        }
    }
}

function New-RouteProtectDirectory([string]$Directory, [switch]$Parent) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($rpAdmins)
    $reader = if ($Parent) { [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545') } else { $rpSid }
    foreach ($identity in $rpSystem,$rpAdmins,$reader) {
        $rights = if ($identity.Value -eq $reader.Value) { 'ReadAndExecute' } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity,$rights,'ContainerInherit,ObjectInherit','None','Allow'))
    }
    # Windows PowerShell 5.1 creates the directory with its final DACL.
    [void][IO.Directory]::CreateDirectory($Directory, $acl)
    Assert-RouteProtectPath $Directory
    Assert-RouteProtectOwnership $Directory
}

function Initialize-RouteProtectDestination([string]$Directory, [switch]$AllowUpgrade) {
    $target = Resolve-RouteProtectDirectory $Directory
    $legacy = Join-Path $rpProgramFiles 'CC-RouteProtect'
    $data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ProxyProtect-Claude'
    foreach ($reserved in $legacy,$data,$rpHome) {
        if ($target -eq $legacy -or $target -eq $data -or
            $target.StartsWith(($reserved + '\'),[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Select a dedicated folder outside existing installation and data directories.'
        }
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($target))
    if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -notin 'NTFS','ReFS') {
        throw 'Select a fixed local NTFS or ReFS drive.'
    }
    $current = $drive.RootDirectory.FullName
    Assert-RouteProtectPath $current
    Assert-RouteProtectParent $current
    foreach ($part in [IO.Path]::GetDirectoryName($target).Substring(3).Split('\')) {
        if (!$part) { continue }
        $current = Join-Path $current $part
        if (![IO.Directory]::Exists($current)) { New-RouteProtectDirectory $current -Parent }
        Assert-RouteProtectPath $current
        Assert-RouteProtectParent $current
    }
    if (![IO.Directory]::Exists($target)) { New-RouteProtectDirectory $target }
    Assert-RouteProtectPath $target
    Assert-RouteProtectOwnership $target
    if ($AllowUpgrade -and $target -eq $rpHome -and [IO.File]::Exists($rpMarker)) {
        [void](Get-RouteProtectInstallation)
    } elseif (@(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
        throw 'The destination is not empty. Select a new dedicated folder.'
    }
}

function Get-RouteProtectInstallation {
    Assert-RouteProtectPath $rpMarker
    Assert-RouteProtectOwnership $rpHome
    Assert-RouteProtectOwnership $rpMarker
    $manifest = [IO.File]::ReadAllText($rpMarker) | ConvertFrom-Json
    if ($manifest.Product -ne 'ProxyProtect-Claude/v1' -or $manifest.Root -ne $rpHome -or
        $manifest.Owner -ne $rpSid.Value) { throw 'Installation owner or product marker does not match.' }
    $files = @(Get-RouteProtectTree $rpHome)
    foreach ($file in $files) {
        Assert-RouteProtectOwnership $file.FullName
        if ($file.FullName -eq $rpMarker) { continue }
        $relative = $file.FullName.Substring($rpHome.Length + 1)
        if ($manifest.Entries -notcontains $relative) { throw "Unrecognized installation entry $relative" }
    }
    if ((Get-FileHash -LiteralPath $rpServiceExe -Algorithm SHA256).Hash -ne $manifest.ServiceHash) {
        throw 'Service binary integrity check failed.'
    }
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name = '$rpService'"
    if ($service -and ($service.PathName -ne ('"' + $rpServiceExe + '"') -or
        $service.StartName -ne 'LocalSystem')) { throw 'Unexpected service identity.' }
    return $service
}

function Stop-RouteProtectService {
    $controller = Get-Service -Name $rpService
    if ($controller.Status -ne 'Stopped') {
        Stop-Service -InputObject $controller
        $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
    }
}

function Remove-RouteProtectService {
    $service = Get-RouteProtectInstallation
    if ($service) { Stop-RouteProtectService }
    & $rpServiceExe '--uninstall-rules'
    if ($LASTEXITCODE -ne 0) { throw 'WFP cleanup failed. Installation retained for recovery.' }
    if ($service) {
        & ([IO.Path]::Combine([Environment]::SystemDirectory,'sc.exe')) delete $rpService
        if ($LASTEXITCODE -ne 0) { throw 'Windows could not delete the service.' }
    }
}

function Remove-RouteProtectFiles([string[]]$CreatedEntries) {
    # Normal uninstall is bound to the verified manifest. Failed installation
    # may only roll back files that this invocation created.
    Assert-RouteProtectPath $rpHome
    Assert-RouteProtectOwnership $rpHome
    if ((Get-Item -LiteralPath $rpHome -Force).FullName -ne (Resolve-RouteProtectDirectory $rpHome)) {
        throw 'Unexpected installation path.'
    }
    if (!$PSBoundParameters.ContainsKey('CreatedEntries')) {
        [void](Get-RouteProtectInstallation)
        $manifest = [IO.File]::ReadAllText($rpMarker) | ConvertFrom-Json
        $CreatedEntries = @($manifest.Entries) + 'install.json'
    }
    $entries = @(Get-RouteProtectTree $rpHome | Sort-Object { $_.FullName.Length } -Descending)
    foreach ($entry in $entries) {
        if (-not $entry.FullName.StartsWith(($rpHome + '\'),[StringComparison]::OrdinalIgnoreCase) -or
            $CreatedEntries -notcontains $entry.FullName.Substring($rpHome.Length + 1)) {
            throw 'Unexpected entry. Installation retained.'
        }
    }
    foreach ($entry in $entries) {
        if ($entry.PSIsContainer) { [IO.Directory]::Delete($entry.FullName, $false) }
        else { Remove-Item -LiteralPath $entry.FullName -Force }
    }
    [IO.Directory]::Delete($rpHome, $false)
}

# Inno calls this before it creates {app} or touches the previous installation.
if ($PrepareDirectory) {
    try {
        Initialize-RouteProtectDestination $PrepareDirectory -AllowUpgrade
    } catch {
        if ($ValidationLog) { [IO.File]::WriteAllText($ValidationLog, $_.Exception.Message, [Text.UTF8Encoding]::new($true)) }
        exit 1
    }
}
