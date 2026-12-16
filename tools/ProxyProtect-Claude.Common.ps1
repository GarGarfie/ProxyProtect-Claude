#requires -Version 5.1
#requires -RunAsAdministrator
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use an elevated, 64-bit Windows PowerShell 5.1 window for the Claude account.'
}
$rpProgramFiles = [Environment]::GetFolderPath('ProgramFiles')
$rpHome = Join-Path $rpProgramFiles 'ProxyProtect-Claude'
$rpService = 'ProxyProtectClaude'
$rpServiceExe = Join-Path $rpHome 'service\ProxyProtect.Service.exe'
$rpApp = Join-Path $rpHome 'app\ProxyProtect-Claude.exe'
$rpEngine = Join-Path $rpHome 'engine\sing-box.exe'
$rpMode = Join-Path $rpHome 'release.mode'
$rpMarker = Join-Path $rpHome 'install.json'
$rpShortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'ProxyProtect-Claude.lnk'
$rpSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$rpAdmins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$rpSystem = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$rpUtf8 = [Text.UTF8Encoding]::new($false)
$rpWorkerHash = '3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C'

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
    $packages = @(Get-AppxPackage -Name 'Claude' | Where-Object {
        $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' -and $_.Architecture -eq 'X64'
    })
    if ($packages.Count -eq 0) {
        $packages = @(Get-AppxPackage -AllUsers -Name 'Claude' | Where-Object {
            $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' -and $_.Architecture -eq 'X64'
        })
    }
    if ($packages.Count -gt 1) { throw 'Expected a single supported x64 Claude package for this user.' }
    if ($packages.Count -eq 1) {
        $package = $packages[0]
        if ($package.PackageFullName -notmatch '^Claude_\d+\.\d+\.\d+\.\d+_x64__pzs8sxrjxfjjc$') {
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

function Remove-RouteProtectFiles {
    # Never recursively delete an arbitrary path. Only remove the files and
    # empty directories within the verified, fixed Program Files destination.
    Assert-RouteProtectPath $rpHome
    if ((Get-Item -LiteralPath $rpHome -Force).FullName -ne (Join-Path $rpProgramFiles 'ProxyProtect-Claude')) {
        throw 'Unexpected installation path.'
    }
    $entries = @(Get-RouteProtectTree $rpHome | Sort-Object { $_.FullName.Length } -Descending)
    foreach ($entry in $entries) {
        if (-not $entry.FullName.StartsWith(($rpHome + '\'),[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Unexpected entry outside installation.'
        }
        if ($entry.PSIsContainer) { [IO.Directory]::Delete($entry.FullName, $false) }
        else { Remove-Item -LiteralPath $entry.FullName -Force }
    }
    [IO.Directory]::Delete($rpHome, $false)
}
