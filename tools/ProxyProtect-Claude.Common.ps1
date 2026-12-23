#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName = 'Setup')]
param(
    [Parameter(ParameterSetName = 'Setup')][string]$PrepareDirectory = '',
    [Parameter(ParameterSetName = 'Setup')][string]$ValidationLog = '',
    [Parameter(ParameterSetName = 'Service', Mandatory = $true)]
    [ValidateSet('Enable', 'Disable')][string]$ServiceAction,
    [Parameter(ParameterSetName = 'Update', Mandatory = $true)][string]$FinishDesktopUpdate,
    [Parameter(ParameterSetName = 'Update', Mandatory = $true)][string]$ExpectedPackage
)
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
    $script:rpTestEngine = Join-Path $rpHome 'engine\route-test.exe'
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

function Get-RouteProtectRegistryValue($Root, [string]$Path, [string]$Name) {
    $key = $Root.OpenSubKey($Path)
    if ($null -eq $key) { return }
    try { $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $key.Dispose() }
}

# Read only after the installed product, directory and owner have been validated.
# Carry settings in memory across uninstall, including when Setup moves the client.
function Get-RouteProtectUpgradeState {
    $mode = 'pending'
    $previousClaude = ''
    try {
        $mode = [IO.File]::ReadAllText($rpMode).Trim()
        if ($mode -match '^(verified|test):') {
            $previousClaude = [IO.File]::ReadAllText((Join-Path $rpHome 'claude.path')).Trim()
        }
    } catch { $mode = 'pending' }
    $boot = Get-RouteProtectRegistryValue ([Microsoft.Win32.Registry]::LocalMachine) "SYSTEM\CurrentControlSet\Services\$rpService\Parameters" 'BootGuard'
    $run = Get-RouteProtectRegistryValue ([Microsoft.Win32.Registry]::CurrentUser) 'Software\Microsoft\Windows\CurrentVersion\Run' 'ProxyProtect-Claude'
    $suffix = $null
    $exe = [regex]::Escape($rpApp)
    if ($run -is [string] -and $run -match ('^(?:"' + $exe + '"|' + $exe + ')(?:\s+(--(?:tray|minimized)))?\z')) {
        $suffix = if ($Matches[1]) { ' ' + $Matches[1] } else { '' }
    }
    return @{
        Home = $rpHome
        Mode = $mode
        Claude = $previousClaude
        AutoStartSuffix = $suffix
        AutoStartValue = $run
        BootGuard = $boot -is [int] -and $boot -eq 1
        Disabled = Test-RouteProtectServiceDisabled
        ThirdPartyApps = @(Get-RouteProtectAppSelection)
    }
}

function Resolve-RouteProtectUpgradeMode([hashtable]$State, [string]$Claude) {
    if ($null -eq $State -or $State.Mode -eq 'signed') { return 'signed' }
    if (!$Claude -or ![string]::Equals($State.Claude, $Claude, [StringComparison]::OrdinalIgnoreCase) -or
        $State.Mode -notmatch '^(verified|test):([0-9a-f]{64})\z') { return 'pending' }
    $kind = $Matches[1].ToLowerInvariant()
    $pin = $Matches[2].ToUpperInvariant()
    try {
        if ((Get-FileHash -LiteralPath $Claude -Algorithm SHA256 -ErrorAction Stop).Hash -eq $pin) {
            return $kind + ':' + $pin
        }
    } catch { }
    return 'pending'
}

function Restore-RouteProtectAutoStart($Key, [hashtable]$State, [string]$App) {
    if ($null -eq $State.AutoStartSuffix -or $State.AutoStartSuffix -notin '',' --tray',' --minimized') { return }
    # Never overwrite another value created while Setup was running.
    if ($null -eq $Key.GetValue('ProxyProtect-Claude', $null)) {
        $Key.SetValue('ProxyProtect-Claude', ('"' + $App + '"' + $State.AutoStartSuffix), [Microsoft.Win32.RegistryValueKind]::String)
    }
}

function Update-RouteProtectShortcuts([hashtable]$State, [string]$App) {
    if ($null -ne $State.AutoStartSuffix) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\Microsoft\Windows\CurrentVersion\Run')
        try {
            if ($key.GetValue('ProxyProtect-Claude',$null) -ceq $State.AutoStartValue) {
                $key.SetValue('ProxyProtect-Claude', ('"'+$App+'"'+$State.AutoStartSuffix), [Microsoft.Win32.RegistryValueKind]::String)
            }
        } finally { $key.Dispose() }
    }
    if (Test-Path -LiteralPath $rpShortcut) { Assert-RouteProtectPath $rpShortcut }
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($rpShortcut)
    if ($link.TargetPath -and $link.TargetPath -ne (Join-Path $State.Home 'app\ProxyProtect-Claude.exe')) { return }
    $link.TargetPath = $App
    $link.WorkingDirectory = [IO.Path]::GetDirectoryName($App)
    $link.Save()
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
    # Resolve the current user's package before consulting other accounts.
    # Prefer the direct MSIX within a scope and tolerate overlapping update versions.
    $appsRoot = Join-Path $rpProgramFiles 'WindowsApps'
    foreach ($allUsers in $false,$true) {
        foreach ($family in 'Claude_pzs8sxrjxfjjc','AnthropicPBC.Claude_fnn82j28hfe8t') {
            $name,$publisher = $family.Split('_')
            $packages = Get-AppxPackage -Name $name -AllUsers:$allUsers | Where-Object {
                $_.PackageFamilyName -eq $family -and $_.Architecture -eq 'X64'
            } | Sort-Object -Property { [version]$_.Version } -Descending
            foreach ($package in $packages) {
                $version = [version]$package.Version
                $fullName = '{0}_{1}_x64__{2}' -f $name,$version,$publisher
                if ($version.Revision -lt 0 -or ![string]::Equals($package.PackageFullName, $fullName, [StringComparison]::OrdinalIgnoreCase)) {
                    throw 'Unexpected Claude package name.'
                }
                if (!$package.InstallLocation) { continue }
                $expected = Join-Path $appsRoot $fullName
                if (![string]::Equals($package.InstallLocation, $expected, [StringComparison]::OrdinalIgnoreCase)) {
                    throw 'Unsupported Claude package directory.'
                }
                $exe = Join-Path $expected 'app\Claude.exe'
                if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
                Assert-RouteProtectPath $exe
                return $exe
            }
        }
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

# Never terminate a third-party application. Check only selected products,
# including Orca workers, Windsurf's language server and Hermes private hosts.
function Assert-RouteProtectSelectedClosed {
    $products = @{
        orca = 'Orca.exe','orca-sidecar.exe','orca-terminal-host.exe'
        cursor = 'Cursor.exe'
        windsurf = 'Windsurf.exe','language_server_windows_x64.exe'
        hermes = 'hermes.exe','hermes-acp.exe','python.exe','python3.exe','pythonw.exe','node.exe'
        opencode = 'opencode.exe'
        goose = 'goose.exe'
    }
    $names = @{}
    foreach ($id in Get-RouteProtectAppSelection) {
        foreach ($name in $products[$id]) { $names[$name] = $id }
    }
    if (!$names.Count) { return }
    $filter = ($names.Keys | ForEach-Object { "Name = '$_'" }) -join ' OR '
    foreach ($proc in Get-CimInstance Win32_Process -Filter $filter -ErrorAction Stop) {
        $id = $names[$proc.Name]
        if (!$id) { continue }
        if ($proc.ExecutablePath) {
            if ($proc.Name -in 'python.exe','python3.exe','pythonw.exe','node.exe' -and
                $proc.ExecutablePath -notmatch '\\(?:\.hermes|AppData\\Local\\hermes)\\tools\\[^\\]+\\(?:python[3w]?|node)\.exe$') { continue }
            if ($proc.Name -eq 'language_server_windows_x64.exe' -and
                $proc.ExecutablePath -notmatch '\\Windsurf\\resources\\app\\extensions\\windsurf\\bin\\') { continue }
        }
        throw [InvalidOperationException]::new("Protected application still running: $id ($($proc.Name)). Save your work, quit the application and retry.")
    }
}

function Get-RouteProtectActiveWorkers([string]$Root) {
    $paths = @((Join-Path $Root 'engine\sing-box.exe'), (Join-Path $Root 'engine\route-test.exe'))
    Get-CimInstance Win32_Process -Filter "Name = 'sing-box.exe' OR Name = 'route-test.exe'" |
        Where-Object { $_.ExecutablePath -in $paths }
}

function Assert-RouteProtectClosed([switch]$AllowPortable, [switch]$WaitForWorker) {
    Assert-RouteProtectSelectedClosed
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
    # The installed GUI closes its own tunnel only after the user accepts UAC.
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    do {
        $active = Get-RouteProtectActiveWorkers $rpHome
        if (!$active -or !$WaitForWorker) { break }
        Start-Sleep -Milliseconds 120
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($active) { throw 'A proxy or test worker is still running. Exit ProxyProtect-Claude and retry.' }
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

function New-RouteProtectDirectory([string]$Directory, [switch]$Parent, [switch]$Private) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($rpAdmins)
    $reader = if ($Parent) { [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545') } else { $rpSid }
    foreach ($identity in $rpSystem,$rpAdmins,$reader) {
        if ($Private -and $identity.Value -eq $reader.Value) { continue }
        $rights = if ($identity.Value -eq $reader.Value) { 'ReadAndExecute' } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity,$rights,'ContainerInherit,ObjectInherit','None','Allow'))
    }
    # Windows PowerShell 5.1 creates the directory with its final DACL.
    [void][IO.Directory]::CreateDirectory($Directory, $acl)
    Assert-RouteProtectPath $Directory
    Assert-RouteProtectOwnership $Directory
}

function Initialize-RouteProtectDestination([string]$Directory, [switch]$AllowUpgrade, [switch]$ValidateOnly) {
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
        # v1.2.1 generated an updater that calls this preflight, then uninstalls
        # before calling Install.ps1 without an explicit upgrade snapshot.
        if (!$ValidateOnly) { $script:rpLegacyUpgradeState = Get-RouteProtectUpgradeState }
    } elseif (@(Get-ChildItem -LiteralPath $target -Force).Count -gt 0) {
        throw 'The destination is not empty. Select a new dedicated folder.'
    }
}

# Only setup creates this optional identity in the protected destination. Its
# source is the same verified worker, never a second executable from the archive.
function New-RouteProtectTestWorker([string]$Root, [Collections.Generic.List[string]]$Entries) {
    $worker = Join-Path $Root 'engine\sing-box.exe'
    $relative = 'engine\route-test.exe'
    $testWorker = Join-Path $Root $relative
    Assert-RouteProtectOwnership $Root
    Assert-RouteProtectPath $worker
    if (Test-Path -LiteralPath $testWorker) { throw 'Reserved test worker path is occupied.' }
    $source = [IO.File]::OpenRead($worker)
    try {
        if ((Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ne $rpWorkerHash) {
            throw 'Engine changed during installation.'
        }
        $created = $false
        try {
            $output = [IO.File]::Open($testWorker, 'CreateNew', 'Write', 'None')
            $created = $true
            $Entries.Add($relative)
            try { $source.CopyTo($output) } finally { $output.Dispose() }
            if ((Get-FileHash -LiteralPath $testWorker -Algorithm SHA256).Hash -ne $rpWorkerHash) {
                throw 'Test worker integrity check failed.'
            }
        } catch {
            if ($created) {
                [IO.File]::Delete($testWorker)
                [void]$Entries.Remove($relative)
            }
            Write-Warning 'Optional loopback test worker unavailable. Continuing with normal protection.'
        }
    } finally { $source.Dispose() }
}

function Get-RouteProtectInstallation {
    Assert-RouteProtectPath $rpMarker
    Assert-RouteProtectOwnership $rpHome
    Assert-RouteProtectOwnership $rpMarker
    $manifest = [IO.File]::ReadAllText($rpMarker) | ConvertFrom-Json
    if ($manifest.Product -ne 'ProxyProtect-Claude/v1' -or $manifest.Root -ne $rpHome -or
        $manifest.Owner -ne $rpSid.Value) { throw 'Installation owner or product marker does not match.' }
    $files = @(Get-RouteProtectTree $rpHome)
    # Quarantining the optional test image must not block repair, service control
    # or uninstall. No other missing or unlisted entry is accepted.
    $expected = @($manifest.Entries).Count + 1
    if ($manifest.Entries -contains 'engine\route-test.exe' -and $files.FullName -notcontains $rpTestEngine) {
        $expected--
    }
    if ($files.Count -ne $expected) { throw 'Installation is incomplete.' }
    foreach ($file in $files) {
        Assert-RouteProtectOwnership $file.FullName
        if ($file.FullName -eq $rpTestEngine -and $file.PSIsContainer) { throw 'Test worker is not a file.' }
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

function Test-RouteProtectServiceDisabled {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name = '$rpService'"
    return $null -ne $service -and $service.StartMode -eq 'Disabled'
}

function Stop-RouteProtectService {
    $controller = Get-Service -Name $rpService
    if ($controller.Status -ne 'Stopped') {
        Stop-Service -InputObject $controller
        $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
    }
}

function Clear-RouteProtectRules {
    & $rpServiceExe '--uninstall-rules'
    if ($LASTEXITCODE -ne 0) { throw 'WFP cleanup failed. Installation retained for recovery.' }
}

function Set-RouteProtectServiceState {
    param([Parameter(Mandatory = $true)][ValidateSet('Enable', 'Disable')][string]$Action)
    $service = Get-RouteProtectInstallation
    if (!$service) { throw 'Protection service is not installed.' }
    if ($service.State -notin 'Running','Stopped' -or $service.StartMode -notin 'Auto','Manual','Disabled') {
        throw 'The service is changing state or has an unexpected startup type.'
    }
    # The installed UI stays open. Reject other instances and running clients.
    Assert-RouteProtectClosed -AllowPortable -WaitForWorker
    # The dedicated worker can take several seconds to exit after elevation.
    # Never apply an old snapshot to a replacement or a concurrently changed service.
    $current = Get-RouteProtectInstallation
    if (!$current -or $current.State -ne $service.State -or $current.StartMode -ne $service.StartMode) {
        throw 'The protection service changed while waiting. Retry the action.'
    }
    $wasRunning = $service.State -eq 'Running'
    $startup = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }[$service.StartMode]
    try {
        if ($Action -eq 'Enable') {
            Set-Service -Name $rpService -StartupType Automatic
            if (!$wasRunning) { Start-Service -Name $rpService }
            (Get-Service -Name $rpService).WaitForStatus('Running', [TimeSpan]::FromSeconds(25))
        } else {
            # Keep the service registration, install tree and machine settings intact.
            Set-Service -Name $rpService -StartupType Disabled
            Stop-RouteProtectService
            Assert-RouteProtectClosed -AllowPortable
            Clear-RouteProtectRules
        }
    } catch {
        $failure = $_
        if (!(Get-RouteProtectInstallation)) { throw 'Protection service missing during recovery.' }
        Set-Service -Name $rpService -StartupType $startup
        if ($wasRunning -and $startup -ne 'Disabled') { Start-Service -Name $rpService }
        if ($Action -eq 'Enable' -and !$wasRunning) {
            # Start-Service may have succeeded even when waiting for Running failed.
            Stop-RouteProtectService
            if ($startup -eq 'Disabled') { Clear-RouteProtectRules }
        }
        throw $failure
    }
}

function Remove-RouteProtectService {
    $service = Get-RouteProtectInstallation
    if ($service) { Stop-RouteProtectService }
    Clear-RouteProtectRules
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

# A sibling on the same volume allows moves without recopying data. Keep
# both installation roots in place with their trusted ACLs for the whole swap.
function New-RouteProtectWorkDirectory([string]$Root, [switch]$Private) {
    $parent = [IO.Path]::GetDirectoryName($Root)
    Assert-RouteProtectPath $Root
    Assert-RouteProtectOwnership $Root
    while ($parent) {
        Assert-RouteProtectParent $parent
        $parent = [IO.Path]::GetDirectoryName($parent)
    }
    $path = Join-Path ([IO.Path]::GetDirectoryName($Root)) ('.ppc-' + [Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $path) { throw 'Staging path already exists.' }
    New-RouteProtectDirectory $path -Private:$Private
    if (@(Get-ChildItem -LiteralPath $path -Force).Count) { throw 'Staging directory is not empty.' }
    return $path
}

function Remove-RouteProtectWorkDirectory([string]$Path, [string]$Root) {
    if ([IO.Path]::GetFullPath($Path) -ne $Path -or $Path -eq $Root -or
        [IO.Path]::GetDirectoryName($Path) -ne [IO.Path]::GetDirectoryName($Root) -or
        [IO.Path]::GetFileName($Path) -cnotmatch '^\.ppc-[0-9a-f]{32}\z') { throw 'Invalid work folder.' }
    # Only the caller's current staging/backup folder is eligible. A scanner
    # can briefly hold a file after the swap. Recheck the tree and ACLs after
    # each wait, and never add new entries to the original removal set.
    $delays = 100,250,500
    $pending = @{}
    for ($attempt = 0; ; $attempt++) {
        Assert-RouteProtectPath $Path
        Assert-RouteProtectOwnership $Path
        $entries = @(Get-RouteProtectTree $Path | Sort-Object { $_.FullName.Length } -Descending)
        foreach ($entry in $entries) {
            if (!$entry.FullName.StartsWith(($Path + '\'),[StringComparison]::OrdinalIgnoreCase) -or
                ($attempt -and (!$pending.ContainsKey($entry.FullName) -or
                    $pending[$entry.FullName] -ne $entry.PSIsContainer))) {
                throw 'Unexpected work folder entry.'
            }
            Assert-RouteProtectOwnership $entry.FullName
            if (!$attempt) { $pending[$entry.FullName] = $entry.PSIsContainer }
        }
        try {
            foreach ($entry in $entries) {
                if ($entry.PSIsContainer) { [IO.Directory]::Delete($entry.FullName,$false) }
                else { Remove-Item -LiteralPath $entry.FullName -Force -ErrorAction Stop }
                $pending.Remove($entry.FullName)
            }
            [IO.Directory]::Delete($Path,$false)
            return
        } catch {
            $cause = $_.Exception.GetBaseException()
            # Sharing/lock violations and files still mapped by another process.
            if ($attempt -ge $delays.Count -or $cause -isnot [IO.IOException] -or
                ($cause.HResult -band 0xffff) -notin 32,33,1224) { throw }
            Start-Sleep -Milliseconds $delays[$attempt]
        }
    }
}

function Move-RouteProtectEntries([string]$From, [string]$To, [Collections.Stack]$Undo) {
    foreach ($root in $From,$To) {
        Assert-RouteProtectPath $root
        Assert-RouteProtectOwnership $root
    }
    foreach ($item in @(Get-ChildItem -LiteralPath $From -Force)) {
        $src = $item.FullName
        $dst = Join-Path $To $item.Name
        Assert-RouteProtectPath $src
        if ($item.PSIsContainer) { [IO.Directory]::Move($src,$dst) }
        else { [IO.File]::Move($src,$dst) }
        $Undo.Push(@{ Source=$src; Destination=$dst; Folder=$item.PSIsContainer })
    }
}

function Undo-RouteProtectMoves([Collections.Stack]$Undo) {
    while ($Undo.Count) {
        $item = $Undo.Peek()
        Assert-RouteProtectPath $item.Destination
        Assert-RouteProtectPath ([IO.Path]::GetDirectoryName($item.Source))
        if ($item.Folder) { [IO.Directory]::Move($item.Destination,$item.Source) }
        else { [IO.File]::Move($item.Destination,$item.Source) }
        [void]$Undo.Pop()
    }
}

function Set-RouteProtectServiceRoot([string]$From,[string]$To) {
    $svc = Get-CimInstance Win32_Service -Filter "Name = '$rpService'"
    $old = '"' + (Join-Path $From 'service\ProxyProtect.Service.exe') + '"'
    $new = Join-Path $To 'service\ProxyProtect.Service.exe'
    if (!$svc -or $svc.State -ne 'Stopped' -or $svc.StartName -ne 'LocalSystem' -or $svc.PathName -ne $old) {
        throw 'Service identity changed during upgrade.'
    }
    Assert-RouteProtectPath $new
    Assert-RouteProtectOwnership $new
    $change = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{PathName=('"'+ $new +'"')}
    if ($change.ReturnValue -ne 0) { throw "Cannot update service path: $($change.ReturnValue)" }
}

function Start-RouteProtectVerified([bool]$ShouldRun,[string]$Startup) {
    $service = Get-RouteProtectInstallation
    if (!$service) { throw 'Protection service disappeared during upgrade.' }
    if ($ShouldRun) {
        if ($service.State -ne 'Running') { Start-Service -Name $rpService }
        $ctl = Get-Service -Name $rpService
        try { $ctl.WaitForStatus('Running', [TimeSpan]::FromSeconds(25)) }
        finally { $ctl.Dispose() }
    }
    $current = Get-RouteProtectInstallation
    $expected = if ($ShouldRun) { 'Running' } else { 'Stopped' }
    if (!$current -or $current.State -ne $expected -or $current.StartMode -ne $Startup -or
        (Get-RouteProtectHome) -ne $rpHome) { throw 'Service state verification failed.' }
}

function Invoke-RouteProtectSwap([hashtable]$State,[string]$Stage,[string]$Target) {
    $old = $State.Home
    if ($old -ne $rpHome -or $old -ne (Get-RouteProtectHome)) { throw 'Installation directory changed.' }
    $svc = Get-RouteProtectInstallation
    if (!$svc -or $svc.State -notin 'Running','Stopped' -or
        $svc.StartMode -notin 'Auto','Manual','Disabled' -or
        ($svc.StartMode -eq 'Disabled') -ne $State.Disabled) { throw 'Unexpected service state.' }
    $moved = $old -ne $Target
    if ($moved -and @(Get-ChildItem -LiteralPath $Target -Force).Count) { throw 'Destination no longer empty.' }
    $wasRunning = $svc.State -eq 'Running'
    $undo = [Collections.Stack]::new()
    Assert-RouteProtectClosed -AllowPortable
    $backup = New-RouteProtectWorkDirectory $old -Private
    $switched = $false
    # A return, interruption or failure during rollback must leave both
    # recovery locations available. Only a verified outcome permits cleanup.
    $State.CleanupAllowed = $false
    try {
        try {
            # Preserve the registration, all service parameters and persistent
            # rules. Never invoke the normal uninstall path during an upgrade.
            Stop-RouteProtectService
            Assert-RouteProtectClosed -AllowPortable
            if (!(Get-RouteProtectInstallation)) { throw 'Previous installation missing.' }
            Move-RouteProtectEntries $old $backup $undo
            Move-RouteProtectEntries $Stage $Target $undo
            if ($moved) {
                Set-RouteProtectServiceRoot $old $Target
                $switched = $true
                Set-RouteProtectHome $Target
            }
            Start-RouteProtectVerified (!$State.Disabled) $svc.StartMode
            $State.CleanupAllowed = $true
        } catch {
            $failure = $_.Exception.Message
            try {
                if ($undo.Count) {
                    Stop-RouteProtectService
                    Undo-RouteProtectMoves $undo
                    if ($switched) { Set-RouteProtectServiceRoot $Target $old }
                    Set-RouteProtectHome $old
                }
                Start-RouteProtectVerified $wasRunning $svc.StartMode
                $State.CleanupAllowed = $true
            } catch {
                throw "Upgrade failed: $failure. Recovery incomplete: $($_.Exception.Message). Recovery locations: $old, $backup, $Stage and $Target."
            }
            throw "Upgrade failed: $failure. Previous installation restored."
        }
    } finally {
        if ($State.CleanupAllowed) {
            try { Remove-RouteProtectWorkDirectory $backup $old }
            catch { Write-Warning "Could not remove previous files at $backup. $($_.Exception.Message)" }
        }
    }
}

function Test-RouteProtectUserPackage([string]$Package) {
    $name,$version,$arch,$resource,$publisher = $Package.Split('_')
    $registered = @(Get-AppxPackage -Name $name | Where-Object { $_.PackageFamilyName -eq ($name + '_' + $publisher) })
    return $registered.Count -eq 1 -and $registered[0].PackageFullName -eq $Package -and
        $registered[0].Architecture -eq 'X64' -and $registered[0].InstallLocation -eq "$rpProgramFiles\WindowsApps\$Package"
}

function Test-RouteProtectCoworkPath($Service, [string]$Name, [string]$Package) {
    if (!$Service -or $Service.Name -ne $Name -or $Service.StartMode -notin 'Auto','Manual') { return $false }
    $exe = "$rpProgramFiles\WindowsApps\$Package\app\resources\cowork-svc.exe"
    if ($Service.PathName -ne ('"' + $exe + '"')) { return $false }
    Assert-RouteProtectPath $exe
    return (Test-Path -LiteralPath $exe -PathType Leaf)
}

function Complete-RouteProtectDesktopUpdate([string]$Target, [string]$Expected) {
    $service = Get-RouteProtectInstallation
    if (!$service -or $service.State -ne 'Running') { return 2 }
    $families = @{ 'Claude_pzs8sxrjxfjjc' = 'CoworkVMService'; 'AnthropicPBC.Claude_fnn82j28hfe8t' = 'CoworkVMServiceStore' }
    foreach ($package in $Expected,$Target) {
        if ($package -cnotmatch '\A(Claude|AnthropicPBC\.Claude)_([0-9]{1,5}(?:\.[0-9]{1,5}){3})_x64__([0-9a-z]{13})\z') { return 1 }
        $family = $Matches[1] + '_' + $Matches[3]
        $version = [version]$Matches[2]
        if ($package -ceq $Expected) { $oldFamily = $family; $oldVersion = $version }
        if (!$families.ContainsKey($family) -or $version.ToString() -cne $Matches[2] -or
            $version.Major -gt 65535 -or $version.Minor -gt 65535 -or
            $version.Build -gt 65535 -or $version.Revision -gt 65535) { return 1 }
    }
    if ($family -cne $oldFamily -or $version -le $oldVersion) { return 1 }
    $name = $families[$family]
    $app = "$rpProgramFiles\WindowsApps\$Target\app\Claude.exe"
    Assert-RouteProtectPath $app
    $sig = Get-AuthenticodeSignature -LiteralPath $app
    if (!$sig -or $sig.Status -ne 'Valid' -or !$sig.SignerCertificate -or $sig.SignerCertificate.Subject -notlike '*Anthropic, PBC*' -or
        $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ne 'Anthropic, PBC') { return 1 }

    $code = 2
    $restore = $false
    try {
        try {
            $events = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-AppXDeploymentServer/Operational'; Id = 658 } -MaxEvents 200
            if (!($events | Where-Object { $_.Message -and $_.Message.Contains($Expected) -and $_.Message.Contains($Target) })) { return 4 }
        } catch { return 4 }
        for ($attempt = 0; $attempt -lt 2; $attempt++) {
            # Windows can complete the pending registration as soon as the last process exits.
            if ($attempt -and (Test-RouteProtectUserPackage $Target)) { $code = 0; break }
            if (!(Test-RouteProtectUserPackage $Expected) -or (Get-CimInstance Win32_Process -Filter "Name = 'Claude.exe'") -or
                (Get-Service -Name $rpService).Status -ne 'Running') { break }
            if ($attempt) {
                $current = Get-CimInstance Win32_Service -Filter "Name = '$name'"
                if (!(Test-RouteProtectCoworkPath $current $name $Expected) -or $current.State -ne 'Stopped') { break }
            }
            try {
                $null = Add-AppxPackage -Register -MainPackage $Target -ErrorAction Stop
                if (Test-RouteProtectUserPackage $Target) { $code = 0 }
                break
            } catch {
                if ($_.Exception.HResult -ne 0x80073D02 -and "$_" -notmatch '\b0x80073D02\b') { $code = 1; break }
                if ($attempt) { break }
            }

            # Only an idle service belonging to the exact old package may be interrupted.
            $cowork = Get-CimInstance Win32_Service -Filter "Name = '$name'"
            if (!(Test-RouteProtectCoworkPath $cowork $name $Expected) -or $cowork.State -ne 'Running' -or $cowork.ProcessId -le 4) { break }
            $workers = @(Get-CimInstance Win32_Process)
            $owner = @($workers | Where-Object { $_.ProcessId -eq $cowork.ProcessId })
            if ($owner.Count -ne 1 -or $owner[0].ExecutablePath -ne $cowork.PathName.Trim('"') -or
                ($workers | Where-Object { $_.Name -in 'Claude.exe','vmwp.exe' -or $_.Name -like 'vmmem*' -or
                    $_.ParentProcessId -eq $cowork.ProcessId }) -or
                (Get-NetTCPConnection | Where-Object { $_.OwningProcess -eq $cowork.ProcessId }) -or
                (Get-NetUDPEndpoint | Where-Object { $_.OwningProcess -eq $cowork.ProcessId })) { break }
            $controller = Get-Service -Name $name
            try {
                if ($controller.Status -ne 'Running' -or $controller.DependentServices.Count -or !$controller.CanStop -or
                    !(Test-RouteProtectUserPackage $Expected) -or (Get-Service -Name $rpService).Status -ne 'Running') { break }
                # The process and socket queries can take time. Check for new work just before stopping.
                $busy = "Name = 'Claude.exe' OR Name = 'vmwp.exe' OR Name LIKE 'vmmem%' OR ParentProcessId = $($cowork.ProcessId)"
                if (Get-CimInstance Win32_Process -Filter $busy) { break }
                $current = Get-CimInstance Win32_Service -Filter "Name = '$name'"
                if (!$current -or $current.Name -ne $name -or $current.State -ne 'Running' -or
                    $current.ProcessId -ne $cowork.ProcessId -or $current.PathName -ne $cowork.PathName -or
                    $current.StartMode -ne $cowork.StartMode) { break }
                $restore = $true
                Stop-Service -InputObject $controller -NoWait
                $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
            } finally { $controller.Dispose() }
        }
    } catch { $code = 2 }
    finally {
        if ($restore) {
            try {
                # SCM and AppX can temporarily disagree after an update or a rollback.
                # Only restart the service for the package actually registered to this user.
                if (Test-RouteProtectUserPackage $Target) { $registered = $Target }
                elseif (Test-RouteProtectUserPackage $Expected) { $registered = $Expected; if (!$code) { $code = 2 } }
                else { throw 'Claude package identity changed.' }
                $current = Get-CimInstance Win32_Service -Filter "Name = '$name'"
                if (!(Test-RouteProtectCoworkPath $current $name $registered)) { throw 'Cowork service identity changed.' }
                if ($current.State -eq 'Stop Pending') {
                    # A timed-out stop may still complete. Do not leave an idle service down.
                    (Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
                    $current = Get-CimInstance Win32_Service -Filter "Name = '$name'"
                    if (!(Test-RouteProtectCoworkPath $current $name $registered)) { throw 'Cowork service identity changed.' }
                }
                if ($current.State -eq 'Stopped') { Start-Service -Name $name }
                (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(15))
                $current = Get-CimInstance Win32_Service -Filter "Name = '$name'"
                if (!(Test-RouteProtectCoworkPath $current $name $registered) -or $current.State -ne 'Running' -or
                    $current.ProcessId -le 4) { throw 'Cowork did not resume.' }
            } catch { $code = 3 }
        }
    }
    return $code
}

if ($FinishDesktopUpdate) {
    if ($PSScriptRoot -ne $rpHome) { exit 1 }
    try { exit (Complete-RouteProtectDesktopUpdate $FinishDesktopUpdate $ExpectedPackage) }
    catch { exit 1 }
}

if ($ServiceAction) {
    if ($PSScriptRoot -ne $rpHome) { throw 'Run the service action from the installed directory.' }
    try { Set-RouteProtectServiceState -Action $ServiceAction }
    catch {
        if ($_.Exception.Message.StartsWith('Protected application still running:')) { exit 12 }
        throw
    }
}

# Inno calls this before it creates {app} or touches the previous installation.
if ($PrepareDirectory) {
    try {
        Initialize-RouteProtectDestination $PrepareDirectory -AllowUpgrade -ValidateOnly
    } catch {
        if ($ValidationLog) { [IO.File]::WriteAllText($ValidationLog, $_.Exception.Message, [Text.UTF8Encoding]::new($true)) }
        exit 1
    }
}
