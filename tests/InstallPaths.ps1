#requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Load only the named functions. Never execute the elevated script's entry point.
$source = Join-Path $PSScriptRoot '..\tools\ProxyProtect-Claude.Common.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$functions = $ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] }
foreach ($name in 'Get-RouteProtectSupportedAppIds','Select-RouteProtectAppIds',
    'Get-RouteProtectUpgradeState','Resolve-RouteProtectUpgradeMode','Restore-RouteProtectAutoStart',
    'Resolve-RouteProtectDirectory','Set-RouteProtectHome','Assert-RouteProtectPath',
    'Get-RouteProtectTree','Assert-RouteProtectOwnership','Assert-RouteProtectParent',
    'New-RouteProtectTestWorker','Get-RouteProtectActiveWorkers',
    'Initialize-RouteProtectDestination','Get-RouteProtectInstallation','Remove-RouteProtectFiles',
    'Assert-RouteProtectSelectedClosed','Invoke-RouteProtectSwap','Move-RouteProtectEntries',
    'Undo-RouteProtectMoves','Remove-RouteProtectWorkDirectory',
    'Set-RouteProtectServiceState','Test-RouteProtectServiceDisabled','Get-RouteProtectClaude',
    'Test-RouteProtectUserPackage','Test-RouteProtectCoworkPath','Complete-RouteProtectDesktopUpdate') {
    $definition = @($functions | Where-Object Name -eq $name)
    if ($definition.Count -ne 1) { throw "Missing or duplicate function: $name" }
    . ([scriptblock]::Create($definition[0].Extent.Text))
}

function Assert-Rejected([scriptblock]$Operation, [string]$Reason) {
    try { & $Operation } catch {
        if ($_.Exception.Message -notmatch $Reason) { throw }
        return
    }
    throw "Expected rejection ($Reason): $Operation"
}

& {
    function Get-RouteProtectAppSelection { $selected }
    function Get-CimInstance($ClassName,$Filter,$ErrorAction) {
        if ($ClassName -ne 'Win32_Process' -or $ErrorAction -ne 'Stop') { throw 'Unexpected process query.' }
        if ($Filter.Contains("'$simulatedName'")) { @{ Name=$simulatedName; ExecutablePath=$file } }
    }
    foreach ($case in @(
        'orca|orca-terminal-host.exe','orca|Orca.exe','orca|orca-sidecar.exe','cursor|Cursor.exe',
        'windsurf|Windsurf.exe','windsurf|resources\app\extensions\windsurf\bin\language_server_windows_x64.exe',
        'hermes|.hermes\tools\python-3.12.1-win32-x64\python.exe','hermes|AppData\Local\hermes\tools\node-22.1.2-win32-x64\node.exe',
        'hermes|.hermes\tools\python-3.12.1-win32-x64\python3.exe',
        'hermes|AppData\Local\hermes\tools\python-3.12.1-win32-x64\pythonw.exe',
        'hermes|hermes-acp.exe','opencode|opencode.exe','goose|goose.exe'
    )) {
        $id,$path = $case.Split('|')
        $file = "C:\Profiles\Tester\Windsurf\$path"
        $simulatedName = [IO.Path]::GetFileName($file)
        $selected = @()
        Assert-RouteProtectSelectedClosed
        $selected = @($id)
        Assert-Rejected { Assert-RouteProtectSelectedClosed } 'Protected application still running'
        $file = $null
        Assert-Rejected { Assert-RouteProtectSelectedClosed } 'Protected application still running'
        if ($simulatedName -in 'node.exe','python.exe','python3.exe','pythonw.exe','language_server_windows_x64.exe') {
            $file = "C:\Other\$simulatedName"
            Assert-RouteProtectSelectedClosed
        }
    }
}
Write-Host 'PASS: selected third-party process checks and private runtime distinction'

# Check client/installer agreement without loading .NET 10 into Windows PowerShell.
$catalog = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\src\Shared\ThirdPartyCatalog.cs'))
$definition = [regex]::Match($catalog, '(?s)\bIds\s*\{\s*get;\s*\}\s*=\s*Array\.AsReadOnly<string>\s*\(\s*\[(.*?)\]\s*\)')
if (!$definition.Success) { throw 'Cannot read ThirdPartyCatalog.Ids from source.' }
$clientIds = @([regex]::Matches($definition.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
$setupIds = @(Get-RouteProtectSupportedAppIds)
if ((($clientIds | Sort-Object) -join ',') -cne (($setupIds | Sort-Object) -join ',')) {
    throw "Installer IDs ($setupIds) and ThirdPartyCatalog.Ids ($clientIds) differ."
}
$untrusted = @('node','python','HERMES','goose ','opencode.exe','C:\Tools\hermes.exe','..\orca',
    ('cur' + [char]0 + 'sor'),'*','')
if (@(Select-RouteProtectAppIds $untrusted).Count -or @(Select-RouteProtectAppIds @()).Count -or
    @(Select-RouteProtectAppIds $null).Count) { throw 'Invalid or empty selection enabled protection.' }
$inputIds = @('goose','hermes','opencode','hermes') + $untrusted
$preserved = [string[]]@(Select-RouteProtectAppIds $inputIds)
if ((($preserved | Sort-Object) -join ',') -cne 'goose,hermes,opencode' -or
    (@(Select-RouteProtectAppIds @('hermes','hermes')) -join ',') -cne 'hermes' -or
    (@(Select-RouteProtectAppIds ($clientIds + $clientIds)) -join ',') -cne ($setupIds -join ',')) {
    throw 'Application selection did not survive normalization and deduplication.'
}
Write-Host 'PASS: client and installer agree on third-party app IDs and upgrade filtering'

# Mock the package catalog and files. No registration, installation or real package paths are required.
& {
    $rpProgramFiles = 'C:\Program Files'
    function New-PackageFixture([string]$Family, [string]$Version) {
        $name,$publisher = $Family.Split('_')
        $fullName = '{0}_{1}_x64__{2}' -f $name,$Version,$publisher
        [pscustomobject]@{
            Name = $name; PackageFamilyName = $Family; PackageFullName = $fullName
            Version = $Version; Architecture = 'X64'
            InstallLocation = "$rpProgramFiles\WindowsApps\$fullName"
        }
    }
    function Get-AppxPackage([string]$Name, [switch]$AllUsers) {
        if ($Name -notin 'Claude','AnthropicPBC.Claude') { throw "Unexpected package query: $Name" }
        $packages = if ($AllUsers) { $machinePackages } else { $userPackages }
        foreach ($p in $packages) { if ($p.Name -eq $Name) { $p } }
    }
    function Test-Path([string]$LiteralPath, [string]$PathType) {
        return $PathType -eq 'Leaf' -and $available -contains $LiteralPath
    }
    function Assert-RouteProtectPath([string]$ItemPath) {
        if ($ItemPath -eq $unsafePath) { throw 'Unsafe link' }
        if ($available -notcontains $ItemPath) { throw "Unexpected path: $ItemPath" }
    }
    $direct = New-PackageFixture 'Claude_pzs8sxrjxfjjc' '19.1.2.0'
    $store = New-PackageFixture 'AnthropicPBC.Claude_fnn82j28hfe8t' '19.1.10.0'
    $old = New-PackageFixture $store.PackageFamilyName '19.1.9.0'
    $directExe = "$($direct.InstallLocation)\app\Claude.exe"
    $storeExe = "$($store.InstallLocation)\app\Claude.exe"
    $oldExe = "$($old.InstallLocation)\app\Claude.exe"
    $available = @($directExe,$storeExe,$oldExe)
    $unsafePath = ''
    $machinePackages = @($direct)
    $userPackages = @($old,$store)
    if ((Get-RouteProtectClaude) -ne $storeExe) { throw 'Current user Store and numeric version precedence' }
    $userPackages += $direct
    if ((Get-RouteProtectClaude) -ne $directExe) { throw 'Direct MSIX precedence with both editions' }
    $available = @($oldExe)
    if ((Get-RouteProtectClaude) -ne $oldExe) { throw 'Incomplete MSIX update must skip missing files' }
    $available = @($storeExe)
    $machinePackages = @($store)
    $userPackages = @()
    if ((Get-RouteProtectClaude) -ne $storeExe) { throw 'Machine-wide Store fallback' }
    $unsafePath = $storeExe
    Assert-Rejected { Get-RouteProtectClaude } 'Unsafe link'
    $unsafePath = ''
    $machinePackages = @()
    $other = New-PackageFixture 'AnthropicPBC.Claude_pzs8sxrjxfjjc' $store.Version
    $arm = New-PackageFixture $store.PackageFamilyName $store.Version
    $arm.Architecture = 'Arm64'
    $available += "$($other.InstallLocation)\app\Claude.exe"
    $userPackages = @($arm,$other)
    if ((Get-RouteProtectClaude -Optional) -ne '') { throw 'Unexpected publisher or architecture' }
    Assert-Rejected { Get-RouteProtectClaude } 'No supported'
    function Get-AuthenticodeSignature([string]$LiteralPath) {
        if ($LiteralPath -ne $legacyExe) { throw 'Unexpected signature query' }
        $certificate = [pscustomobject]@{ Subject = 'CN="Anthropic, PBC"' }
        $certificate | Add-Member ScriptMethod GetNameInfo { 'Anthropic, PBC' }
        return [pscustomobject]@{ Status = 'Valid'; SignerCertificate = $certificate }
    }
    $legacyExe = "$rpProgramFiles\Anthropic\Claude\Claude.exe"
    $available += $legacyExe
    if ((Get-RouteProtectClaude) -ne $legacyExe) { throw 'Signed non-MSIX fallback' }
    $userPackages = @($store)
    # In-memory fixtures only. Never invoke deployment, service control or event queries on the host.
    & {
        $rpService = 'ProxyProtectClaude'
        $fixture = @{}
        function Get-RouteProtectInstallation { @{ State = 'Running' } }
        function Get-AppxPackage($Name) {
            if ($Name -ne $oldPkg.Name -or $args.Count) { throw 'Unexpected package query' }
            $fixture.Registered
        }
        function Get-WinEvent($FilterHashtable,$MaxEvents) {
            if ($FilterHashtable.Id -eq 658) { @{ Message = $fixture.Message } }
        }
        function Get-CimInstance($ClassName,$Filter) {
            if ($ClassName -eq 'Win32_Service' -and $Filter -eq "Name = '$serviceName'") {
                $fixture.ServiceReads++
                if ($fixture['NewPid'] -and $fixture.ServiceReads -eq 2) { $fixture.Service.ProcessId=456 }
                return $fixture.Service.Clone()
            }
            if ($ClassName -ne 'Win32_Process') { throw 'Unexpected service' }
            if ($Filter) {
                if ($fixture['Claude']) { @{ Name='Claude.exe' } }
                if ($fixture['LateChild'] -and $Filter -like '*ParentProcessId = 123*') { @{ Name='worker.exe' } }
                return
            }
            @{ Name='cowork-svc.exe'; ProcessId=123; ParentProcessId=5; ExecutablePath=$oldWorker }
            if ($fixture['Vm']) { @{ Name='vmwp.exe'; ProcessId=234; ParentProcessId=5 } }
            if ($fixture['Child']) { @{ Name='worker.exe'; ProcessId=234; ParentProcessId=123 } }
        }
        function Get-NetTCPConnection {
            if ($fixture['NoTcpData']) { throw 'Cannot read sockets' }
            if ($fixture['Tcp']) { @{ OwningProcess=123 } }
        }
        function Get-NetUDPEndpoint { if ($fixture['Udp']) { @{ OwningProcess=123 } } }
        function Get-Service($Name) {
            if ($Name -eq $rpService) { return @{ Status='Running' } }
            if ($Name -ne $serviceName) { throw 'Unexpected service' }
            $ctrl = [pscustomobject]@{ Status=$fixture.Service.State; DependentServices=@(); CanStop=$true }
            if ($fixture['Dependent']) { $ctrl.DependentServices=@('AnotherService') }
            $ctrl | Add-Member ScriptMethod WaitForStatus {
                param($status,$timeout)
                if ($fixture['StopTimeout'] -and $fixture.Service.State -eq 'Stop Pending') {
                    if (!$fixture['Disposed']) { throw 'Stop timed out' }
                    if ($status -eq 'Stopped') { $fixture.Service.State='Stopped' }
                }
                if ($fixture.Service.State -ne $status) { throw 'Wrong state' }
            }
            $ctrl | Add-Member ScriptMethod Dispose { $fixture.Disposed=$true }
            return $ctrl
        }
        function Stop-Service($InputObject,[switch]$NoWait) {
            $fixture.Actions += 'S'
            if (!$NoWait -or $args.Count) { throw 'Unexpected stop flags' }
            $fixture.Service.State='Stopped'
            if ($fixture['StopTimeout']) { $fixture.Service.State='Stop Pending' }
            if ($fixture['AutoCommit']) { $fixture.Registered=$newPkg; $fixture.Service.PathName='"' + $newWorker + '"' }
        }
        function Start-Service($Name) {
            if ($Name -ne $serviceName) { throw 'Wrong service' }
            $fixture.Actions += 'R'
            if ($fixture['NoRestart']) { throw 'Start failed' }
            $fixture.Service.State='Running'
            if ($fixture['Replaced']) { $fixture.Service.PathName='"C:\Other.exe"' }
        }
        function Add-AppxPackage([switch]$Register,$MainPackage,$ErrorAction) {
            if (!$Register -or $MainPackage -ne $newName -or $args.Count) { throw 'Unexpected deployment command' }
            $fixture.Actions += 'A'
            if ($fixture['OtherError']) { throw 'HRESULT 0x80070005' }
            if ($fixture.Actions -eq 'A' -and !$fixture['Easy']) { throw 'HRESULT 0x80073D02' }
            if ($fixture.Actions -eq 'ASA' -and !$fixture['Disposed']) { throw 'Service handle retained' }
            if ($fixture['Fail']) { throw 'Deployment failed' }
            if ($fixture['BadRollback']) { $fixture.Service.PathName='"' + $newWorker + '"'; throw 'Deployment failed' }
            $fixture.Registered = $newPkg
            if ($fixture['StalePath']) { return }
            if ($fixture['WrongService']) { $fixture.Service.Name='OtherService' }
            if ($fixture['AutoStart']) { $fixture.Service.State='Running' }
            $fixture.Service.PathName = if ($fixture['Unsafe']) { '"C:\Other.exe"' } else { '"' + $newWorker + '"' }
        }
        foreach ($serviceName in 'CoworkVMService','CoworkVMServiceStore') {
            $family = if ($serviceName -eq 'CoworkVMService') { $direct.PackageFamilyName } else { $store.PackageFamilyName }
            $oldPkg = New-PackageFixture $family '19.1.9.0'
            $newPkg = New-PackageFixture $family '19.1.10.0'
            $oldName = $oldPkg.PackageFullName
            $newName = $newPkg.PackageFullName
            $oldWorker = "$($oldPkg.InstallLocation)\app\resources\cowork-svc.exe"
            $newWorker = "$($newPkg.InstallLocation)\app\resources\cowork-svc.exe"
            $legacyExe = "$($newPkg.InstallLocation)\app\Claude.exe"
            $available = @($legacyExe,$oldWorker,$newWorker)
            foreach ($case in 'Easy','Retry','Tcp','Udp','NoTcpData','Vm','Child','LateChild','NewPid','Dependent',
                'Stopped','Disabled','Claude','NoEvent','Unsafe','Fail','Rollback','WrongFamily','OtherError',
                'BadRollback','AutoCommit','AutoStart','StalePath','WrongService','NoRestart','Replaced','StopTimeout') {
                $fixture = @{ Actions=''; Registered=$oldPkg; Message="{$oldName} {$newName}"; ServiceReads=0
                    Service=@{ Name=$serviceName; State='Running'; StartMode='Auto'; PathName='"' + $oldWorker + '"'; ProcessId=123 } }
                $fixture[$case] = $true
                if ($case -eq 'NoEvent') { $fixture.Message=$oldName }
                if ($case -eq 'Stopped') { $fixture.Service.State='Stopped' }
                if ($case -eq 'Disabled') { $fixture.Service.StartMode='Disabled' }
                $request = switch ($case) {
                    'Rollback' { $oldName }
                    'WrongFamily' { $other.PackageFullName }
                    default { $newName }
                }
                $actual = Complete-RouteProtectDesktopUpdate $request $oldName
                $expectedResult = switch ($case) {
                    'Easy' { '0:A' }
                    'Retry' { '0:ASAR' }
                    'AutoCommit' { '0:ASR' }
                    'AutoStart' { '0:ASA' }
                    'StopTimeout' { '2:ASR' }
                    'OtherError' { '1:A' }
                    { $_ -in 'Unsafe','StalePath','BadRollback','WrongService' } { '3:ASA' }
                    { $_ -in 'NoRestart','Replaced' } { '3:ASAR' }
                    'Fail' { '1:ASAR' }
                    { $_ -in 'Rollback','WrongFamily' } { '1:' }
                    'NoEvent' { '4:' }
                    'Claude' { '2:' }
                    default { '2:A' }
                }
                if ("$($actual):$($fixture.Actions)" -ne $expectedResult) {
                    throw "$case ($serviceName) returned $actual and $($fixture.Actions), expected $expectedResult"
                }
            }
        }
    }
    Write-Host 'PASS: deferred Desktop updates, idle-only Cowork retry and verified service recovery'
    $store.InstallLocation = 'C:\Temp\untrusted'
    Assert-Rejected { Get-RouteProtectClaude } 'Unsupported Claude package directory'
    $store.PackageFullName = $direct.PackageFullName
    Assert-Rejected { Get-RouteProtectClaude } 'Unexpected Claude package name'
}
Write-Host 'PASS: Store and direct MSIX selection, update overlap and package validation'

# No physical drive required for these lexical checks.
$folder = "Bob's [Apps] $([char]0x4e2d)$([char]0x6587)"
foreach ($valid in 'C:\Program Files\ProxyProtect-Claude',"D:\$folder",('Z:\' + 'a' * 177)) {
    if ((Resolve-RouteProtectDirectory "$valid\") -cne $valid) { throw "Path changed: $valid" }
}
foreach ($invalid in 'C:\','D:relative','\\server\share\app','\\?\C:\app','C:\a\..\b','C:\.\b',
    'C:\a\\b','C:\bad.\app','C:\bad ','C:\x:stream','C:\%TEMP%\app','C:\a|b','C:\CON.txt',
    'C:\NUL .log','C:\CONIN$','C:\Lpt9\app',("C:\COM" + [char]0xb2),('C:\' + 'a' * 178)) {
    Assert-Rejected { Resolve-RouteProtectDirectory $invalid } 'absolute folder|reserved names|shorter installation path'
}

# Synthetic permissions and service metadata. No registry, service or ACL changes.
$rpAdmins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$rpSystem = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$rpSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$rpService = 'ProxyProtectClaude'
$unsafe = ''
function Get-Acl([string]$LiteralPath) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $rights = if ($LiteralPath -eq $unsafe) { 'FA' } else { 'FR' }
    $acl.SetSecurityDescriptorSddlForm("O:BAD:(A;;$rights;;;WD)")
    return $acl
}
function Get-CimInstance { return $mockService }
function New-RouteProtectDirectory([string]$Directory, [switch]$Parent) {
    if ($Parent -or $Directory -cne $destination) { throw "Unexpected creation: $Directory" }
    [void][IO.Directory]::CreateDirectory($Directory)
}

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root = Join-Path $temp ("ppc-" + [guid]::NewGuid().ToString('N'))
$rpProgramFiles = $root
$destination = Join-Path $root $folder
$other = Join-Path $root 'sibling'
$sentinel = Join-Path $other 'install.json'
$serviceDir = Join-Path $destination 'service'
$engineDir = Join-Path $destination 'engine'
$binary = Join-Path $serviceDir 'ProxyProtect.Service.exe'
$marker = Join-Path $destination 'install.json'
[void][IO.Directory]::CreateDirectory($root)
try {
    Set-RouteProtectHome $destination
    if ($rpHome -cne $destination -or $rpServiceExe -cne $binary -or $rpMarker -cne $marker -or
        $rpApp -cne "$destination\app\ProxyProtect-Claude.exe" -or $rpEngine -cne "$destination\engine\sing-box.exe" -or
        $rpTestEngine -cne "$destination\engine\route-test.exe") {
        throw 'Incorrect paths for a custom installation.'
    }
    foreach ($nested in "$destination\app","$root\CC-RouteProtect","$root\CC-RouteProtect\new") {
        Assert-Rejected { Initialize-RouteProtectDestination $nested -AllowUpgrade } 'outside existing installation'
    }
    $unsafe = $root
    Assert-Rejected { Initialize-RouteProtectDestination $destination } 'replace the service path'
    $unsafe = $destination
    Assert-Rejected { Initialize-RouteProtectDestination $destination } 'Insecure permissions'
    $unsafe = ''
    Initialize-RouteProtectDestination $destination
    [void][IO.Directory]::CreateDirectory($other)
    [IO.File]::WriteAllText($sentinel, 'keep')
    [IO.File]::SetAttributes($sentinel, 'Hidden')
    Assert-Rejected { Initialize-RouteProtectDestination $other -AllowUpgrade } 'not empty'

    [void][IO.Directory]::CreateDirectory($serviceDir)
    [IO.File]::WriteAllText($binary, 'fixture')
    $created = @('service','service\ProxyProtect.Service.exe')
    $manifest = @{
        Product = 'ProxyProtect-Claude/v1'; Root = $destination; Owner = $rpSid.Value
        Entries = $created; ServiceHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    }
    [IO.File]::WriteAllText($marker, ($manifest | ConvertTo-Json))
    $mockService = @{ PathName = '"' + $binary + '"'; StartName = 'LocalSystem'; StartMode = 'Disabled' }
    Assert-Rejected { Initialize-RouteProtectDestination $destination } 'not empty'
    Initialize-RouteProtectDestination $destination -AllowUpgrade -ValidateOnly
    # No real registry or service changes. Exercise a real hash and an in-memory Run key.
    & {
        function Get-RouteProtectAppSelection { 'cursor','orca' }
        function Get-RouteProtectRegistryValue($Root, $Path, $Name) {
            if ($Path -eq "SYSTEM\CurrentControlSet\Services\$rpService\Parameters" -and $Name -eq 'BootGuard') { return $bootValue }
            if ($Path -eq 'Software\Microsoft\Windows\CurrentVersion\Run' -and $Name -eq 'ProxyProtect-Claude') { return $runValue }
            throw "Unexpected registry value: $Name"
        }
        $bootValue = 1
        $runValue = '"' + $rpApp + '" --tray'
        # Previous updater calls preflight without -ValidateOnly and cannot pass a snapshot itself.
        Initialize-RouteProtectDestination $destination -AllowUpgrade
        if (!$rpLegacyUpgradeState.Disabled -or !$rpLegacyUpgradeState.BootGuard -or
            ($rpLegacyUpgradeState.ThirdPartyApps -join ',') -ne 'cursor,orca' -or
            $rpLegacyUpgradeState.Mode -ne 'pending') { throw 'Lost legacy upgrade settings.' }
        $key = [pscustomobject]@{ Value = $null }
        $key | Add-Member ScriptMethod GetValue { param($name,$default) $this.Value }
        $key | Add-Member ScriptMethod SetValue { param($name,$value,$kind) $this.Value = $value }
        $newApp = 'C:\New Path\app\ProxyProtect-Claude.exe'
        Restore-RouteProtectAutoStart $key $rpLegacyUpgradeState $newApp
        if ($key.Value -cne ('"' + $newApp + '" --tray')) { throw 'Autostart path was not updated.' }
        $key.Value = 'unrelated'
        Restore-RouteProtectAutoStart $key $rpLegacyUpgradeState $newApp
        if ($key.Value -cne 'unrelated') { throw 'Autostart overwrote a new value.' }
        foreach ($runValue in $null,'other.exe',$newApp,('"' + $rpApp + '" --untrusted')) {
            if ($null -ne (Get-RouteProtectUpgradeState).AutoStartSuffix) { throw 'Unrelated startup entry selected.' }
        }
        $runValue = $rpApp
        $bootValue = '1'
        $state = Get-RouteProtectUpgradeState
        if ($state.AutoStartSuffix -cne '' -or $state.BootGuard) { throw 'Wrong startup or boot setting.' }
        if ((Resolve-RouteProtectUpgradeMode $null '') -cne 'signed') { throw 'Fresh install mode.' }
        $claudeFile = Join-Path $destination 'claude.path'
        $pin = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
        try {
            [IO.File]::WriteAllText($claudeFile, $binary)
            foreach ($mode in 'signed','pending','invalid','test:bad',("test:$pin"),("verified:$pin")) {
                [IO.File]::WriteAllText($rpMode, $mode)
                $state = Get-RouteProtectUpgradeState
                $expected = if ($mode -in 'invalid','test:bad') { 'pending' } else { $mode }
                if ((Resolve-RouteProtectUpgradeMode $state $binary) -cne $expected) { throw "Changed mode: $mode" }
                if ($mode -match '^(verified|test):') {
                    if ((Resolve-RouteProtectUpgradeMode $state '') -ne 'pending' -or
                        (Resolve-RouteProtectUpgradeMode $state $sentinel) -ne 'pending') { throw 'Pin applied to another path.' }
                    $state.Mode = 'verified:' + ('0' * 64)
                    if ((Resolve-RouteProtectUpgradeMode $state $binary) -ne 'pending') { throw 'Changed hash was approved.' }
                }
            }
        } finally {
            [IO.File]::Delete($claudeFile)
            [IO.File]::Delete($rpMode)
        }
    }
    $setup = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\tools\Setup-Invoke.ps1'))
    $install = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\tools\Install.ps1'))
    $verify = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\tools\Set-Verification.ps1'))
    # Run only the legacy parameter guards in child scopes like v1.2.1's runner.
    # Do not execute any of the elevated entry points or verification operations.
    function Get-UpgradeGuard([string]$SourceText, [string]$Prefix) {
        $t = $e = $null
        $parser = [Management.Automation.Language.Parser]::ParseInput($SourceText, [ref]$t, [ref]$e)
        if ($e.Count) { throw $e[0] }
        $guard = $parser.EndBlock.Statements | Where-Object { $_.Extent.Text.StartsWith($Prefix) } | Select-Object -First 1
        if (!$guard) { throw "Missing legacy guard: $Prefix" }
        foreach ($command in $guard.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]}, $true)) {
            if ($command.GetCommandName() -ne 'Get-Variable') { throw "Unexpected command in legacy guard: $command" }
        }
        $guard.Extent.Text
    }
    $binding = Get-UpgradeGuard $install 'if (!$PSBoundParameters.ContainsKey('
    $runLegacy = [scriptblock]::Create('param([hashtable]$UpgradeState)' + "`n" + $binding + "`n" + '$UpgradeState')
    if (!(& $runLegacy).Disabled -or $null -ne (& $runLegacy -UpgradeState $null)) {
        throw 'Legacy snapshot unavailable or new explicit settings overridden.'
    }
    $testGuard = Get-UpgradeGuard $verify 'if ($Mode -eq ''Test'')'
    $runTest = [scriptblock]::Create('$Mode = "Test"; $PSScriptRoot = $rpHome' + "`n" + $testGuard + "`n" + '$true')
    if (!(& $runTest)) { throw 'Manual verification should not be skipped.' }
    $wasTest = $true
    if (& $runTest) { throw 'Legacy updater would re-issue a test pin after installation.' }
    if (!$setup.Contains('Get-RouteProtectUpgradeState') -or $setup.Contains('Join-Path $PSScriptRoot ''Uninstall.ps1''') -or
        !$setup.Contains('-UpgradeState $upgradeState') -or $setup.Contains('Set-Verification.ps1') -or
        !$setup.Contains('Stop-Process -InputObject $p') -or !$setup.Contains('$p.MainModule.FileName -eq $ExpectedPath')) {
        throw 'Setup must preserve registration and close only the verified installation.'
    }
    foreach ($operation in 'WriteAllText((Join-Path $writeRoot ''release.mode'')', 'Invoke-RouteProtectSwap', "SetValue('ThirdPartyApps'") {
        if ($install.IndexOf($operation) -lt 0 -or $install.IndexOf($operation) -ge $install.IndexOf('Start-Service')) {
            throw "Settings not restored before service start: $operation"
        }
    }
    Write-Host 'PASS: upgrade preserves verification mode, boot protection, app selection, service state and startup registration'
    $mockService.PathName = '"C:\other.exe"'
    Assert-Rejected { Initialize-RouteProtectDestination $destination -AllowUpgrade } 'Unexpected service identity'

    # Parse only the parameter block. Neither setup nor full uninstall can be
    # selected through the service-action switch.
    $bind = [scriptblock]::Create($ast.ParamBlock.Extent.Text + [Environment]::NewLine + '$PSCmdlet.ParameterSetName')
    if ((& $bind) -ne 'Setup' -or (& $bind -PrepareDirectory $destination) -ne 'Setup' -or
        (& $bind -ServiceAction Disable) -ne 'Service' -or (& $bind -ServiceAction Enable) -ne 'Service' -or
        (& $bind -FinishDesktopUpdate 'new' -ExpectedPackage 'old') -ne 'Update') {
        throw 'Unexpected installer parameter set.'
    }
    Assert-Rejected { & $bind -ServiceAction Uninstall } '.+'
    Assert-Rejected { & $bind -ServiceAction Disable -PrepareDirectory $destination } '.+'
    Assert-Rejected { & $bind -ServiceAction Disable -FinishDesktopUpdate 'new' -ExpectedPackage 'old' } '.+'

    # Keep this test offline even if the service action gains a new command later.
    $toggle = $functions | Where-Object Name -eq 'Set-RouteProtectServiceState'
    foreach ($command in $toggle.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]}, $true)) {
        if ($command.GetCommandName() -notin 'Get-RouteProtectInstallation','Assert-RouteProtectClosed',
            'Get-Service','Set-Service','Start-Service','Stop-RouteProtectService','Clear-RouteProtectRules') {
            throw "Unexpected command in the service action: $command"
        }
    }
    & {
        $events = [Collections.Generic.List[string]]::new()
        $claudeRunning = $failCleanup = $failStart = $replaceWhileWaiting = $replaceDuringCleanup = $false
        function Assert-RouteProtectClosed([switch]$AllowPortable, [switch]$WaitForWorker) {
            if (!$AllowPortable) { throw 'The installed client must stay open.' }
            if ($claudeRunning) { throw 'Quit Claude before continuing.' }
            if ($WaitForWorker -and $replaceWhileWaiting) { $mockService.PathName = '"C:\other.exe"' }
        }
        function Set-Service($Name, $StartupType) {
            if ($Name -ne $rpService) { throw 'Wrong service.' }
            $events.Add($StartupType)
        }
        function Start-Service($Name) {
            if ($Name -ne $rpService) { throw 'Wrong service.' }
            $events.Add('Start')
            if ($failStart) { throw 'Start failed.' }
        }
        function Get-Service($Name) {
            if ($Name -ne $rpService) { throw 'Wrong service.' }
            $result = [pscustomobject]@{}
            $result | Add-Member ScriptMethod WaitForStatus { param($status, $timeout) $events.Add($status) }
            return $result
        }
        function Stop-RouteProtectService { $events.Add('Stop') }
        function Clear-RouteProtectRules {
            $events.Add('Clear')
            if ($replaceDuringCleanup) { $mockService.PathName = '"C:\other.exe"' }
            if ($failCleanup) { throw 'WFP cleanup failed.' }
        }
        function Assert-Actions($Expected) {
            if (($events -join ',') -cne $Expected) { throw "Unexpected service actions: $events" }
            $events.Clear()
        }
        Assert-Rejected { Set-RouteProtectServiceState Disable } 'Unexpected service identity'
        $mockService = $null
        if (Test-RouteProtectServiceDisabled) { throw 'New installation must default to enabled.' }
        Assert-Rejected { Set-RouteProtectServiceState Enable } 'not installed'
        $mockService = @{ PathName = '"' + $binary + '"'; StartName = 'LocalSystem'; State = 'Running'; StartMode = 'Auto' }
        if (Test-RouteProtectServiceDisabled) { throw 'Running service detected as disabled.' }
        $claudeRunning = $true
        Assert-Rejected { Set-RouteProtectServiceState Disable } 'Quit Claude'
        Assert-Actions ''
        $claudeRunning = $false
        $replaceWhileWaiting = $true
        Assert-Rejected { Set-RouteProtectServiceState Disable } 'Unexpected service identity'
        Assert-Actions ''
        $replaceWhileWaiting = $false
        $mockService.PathName = '"' + $binary + '"'
        $failCleanup = $true
        $replaceDuringCleanup = $true
        Assert-Rejected { Set-RouteProtectServiceState Disable } 'Unexpected service identity'
        Assert-Actions 'Disabled,Stop,Clear'
        $replaceDuringCleanup = $false
        $mockService.PathName = '"' + $binary + '"'
        Assert-Rejected { Set-RouteProtectServiceState Disable } 'WFP cleanup failed'
        Assert-Actions 'Disabled,Stop,Clear,Automatic,Start'
        $failCleanup = $false
        Set-RouteProtectServiceState Disable
        Assert-Actions 'Disabled,Stop,Clear'
        $mockService.State = 'Stopped'
        $mockService.StartMode = 'Disabled'
        if (!(Test-RouteProtectServiceDisabled)) { throw 'Upgrade would re-enable a disabled service.' }
        Set-RouteProtectServiceState Disable
        Assert-Actions 'Disabled,Stop,Clear'
        $failStart = $true
        Assert-Rejected { Set-RouteProtectServiceState Enable } 'Start failed'
        Assert-Actions 'Automatic,Start,Disabled,Stop,Clear'
        $failStart = $false
        Set-RouteProtectServiceState Enable
        Assert-Actions 'Automatic,Start,Running'
        $mockService.State = 'Running'
        $mockService.StartMode = 'Auto'
        Set-RouteProtectServiceState Enable
        Assert-Actions 'Automatic,Running'
        if (!(Test-Path -LiteralPath $marker) -or !(Test-Path -LiteralPath $binary)) {
            throw 'The service action removed the installation.'
        }
    }
    Write-Host 'PASS: reversible service toggle, rollback and rejection of unsafe service actions'

    # No engine is launched. Copy a synthetic payload and check the exact identity,
    # manifest behavior, process selection and rollback using the setup functions.
    [void][IO.Directory]::CreateDirectory($engineDir)
    $engineEntries = [Collections.Generic.List[string]]::new()
    foreach ($entry in ($created + 'engine' + 'engine\sing-box.exe')) { $engineEntries.Add($entry) }
    $rpWorkerHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($rpEngine, 'changed')
    Assert-Rejected { New-RouteProtectTestWorker $destination $engineEntries } 'Engine changed'
    if ([IO.File]::Exists($rpTestEngine)) { throw 'Unverified worker was copied.' }
    [IO.File]::WriteAllText($rpEngine, 'fixture')
    New-RouteProtectTestWorker $destination $engineEntries
    if ((Get-FileHash -LiteralPath $rpTestEngine -Algorithm SHA256).Hash -ne $rpWorkerHash -or
        $engineEntries -notcontains 'engine\route-test.exe') { throw 'Missing or corrupt test worker.' }
    Assert-Rejected { New-RouteProtectTestWorker $destination $engineEntries } 'occupied'
    $created = $engineEntries.ToArray()
    $manifest.Entries = $created
    [IO.File]::WriteAllText($marker, ($manifest | ConvertTo-Json))
    $mockService.PathName = '"' + $binary + '"'
    [void](Get-RouteProtectInstallation)
    [IO.File]::Delete($rpTestEngine)
    [void](Get-RouteProtectInstallation)
    [IO.File]::Delete($rpEngine)
    Assert-Rejected { Get-RouteProtectInstallation } 'incomplete'
    [IO.File]::WriteAllText($rpEngine, 'fixture')
    [void]$engineEntries.Remove('engine\route-test.exe')
    New-RouteProtectTestWorker $destination $engineEntries
    [void](Get-RouteProtectInstallation)
    & {
        function Get-CimInstance($ClassName, $Filter) {
            if ($ClassName -ne 'Win32_Process' -or !$Filter.Contains("'sing-box.exe'") -or
                !$Filter.Contains("'route-test.exe'")) { throw 'Unexpected worker query.' }
            foreach ($image in $rpEngine,$rpTestEngine,"$other\engine\route-test.exe","$other\engine\sing-box.exe") {
                @{ ExecutablePath=$image }
            }
        }
        $active = @(Get-RouteProtectActiveWorkers $destination)
        if ($active.Count -ne 2 -or $active[0].ExecutablePath -ne $rpEngine -or $active[1].ExecutablePath -ne $rpTestEngine) {
            throw 'Upgrade worker selection crossed the installation boundary.'
        }
    }
    Write-Host 'PASS: verified loopback worker staging, optional file loss and upgrade worker checks'

    # A file outside the creation list must stop rollback before any deletion.
    Assert-Rejected { Remove-RouteProtectFiles -CreatedEntries $created } 'Unexpected entry'
    if (![IO.File]::Exists($binary) -or ![IO.File]::Exists($marker)) { throw 'Partial rollback.' }
    [IO.File]::Delete($marker)
    Remove-RouteProtectFiles -CreatedEntries $created
    if ([IO.Directory]::Exists($destination) -or [IO.File]::ReadAllText($sentinel) -cne 'keep') {
        throw 'Rollback did not respect the destination boundary.'
    }
} finally {
    foreach ($file in $binary,$marker,$sentinel,"$engineDir\sing-box.exe","$engineDir\route-test.exe") {
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    foreach ($dir in $serviceDir,$engineDir,$destination,$other,$root) {
        if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir, $false) }
    }
}
Write-Host 'PASS: installation paths, upgrades and rollback'

& {
    $iss = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\tools\ProxyProtect-Claude.iss'))
    $snapshot = $iss.IndexOf('FreshSetupDirectory :=')
    $prepare = $iss.IndexOf('function PrepareToInstall')
    $run = $iss.IndexOf('procedure RunSetupInvoke')
    $cleanup = $iss.IndexOf('procedure CurStepChanged')
    if ($prepare -lt 0 -or $snapshot -lt $prepare -or $snapshot -ge $run -or $cleanup -le $run) { throw 'Missing pre-install snapshot.' }
    $before = $iss.Substring($snapshot,$run-$snapshot)
    $after = $iss.Substring($cleanup,$iss.IndexOf('procedure CurPageChanged')-$cleanup)
    foreach ($guard in 'RegKeyExists(HKLM64, ProductUninstallKey)','RegKeyExists(HKLM32, ProductUninstallKey)',
        'SYSTEM\CurrentControlSet\Services\ProxyProtectClaude','install.json') {
        if (!$before.Contains($guard) -or !$after.Contains($guard)) { throw "Missing uninstall retention check: $guard." }
    }
    if (!$before.Contains('not DirExists(') -or !$after.Contains('not FreshSetupDirectory') -or
        !$after.Contains('SetupFileAttributes(SetupDir)') -or !$after.Contains('{uninstallexe}') -or
        !$after.Contains('unins000.exe') -or $after.Contains('FindFirst') -or $after.Contains('unins*')) {
        throw 'Failed setup can target unrelated uninstall files.'
    }
}
Write-Host 'PASS: Inno preserves previous uninstaller files during failed upgrades'

# Real file swaps under a unique disposable root. Service, SCM, ACL, process
# probes and elevated folder creation are fakes. Never invoke a service command.
& {
    $fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('ppc-swap-' + [Guid]::NewGuid().ToString('N'))
    $original = Join-Path $fixtureRoot 'original'
    $changed = Join-Path $fixtureRoot 'changed'
    $stage = Join-Path $fixtureRoot 'stage'
    $backup = Join-Path $fixtureRoot ('.ppc-' + [Guid]::NewGuid().ToString('N'))
    function Assert-RouteProtectOwnership($ItemPath) {
        if (!$ItemPath.StartsWith(($fixtureRoot + '\'),[StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected fixture path.' }
    }
    function New-RouteProtectWorkDirectory($Root,[switch]$Private) {
        if (!$Private -or $Root -ne $original) { throw 'Backup must be private.' }
        [void][IO.Directory]::CreateDirectory($backup)
        return $backup
    }
    function Get-RouteProtectHome { $mock.Home }
    function Get-RouteProtectInstallation { $mock }
    function Set-RouteProtectServiceRoot($From,$To) {
        if ($From -ne $mock.Home) { throw 'Wrong installation root.' }
        $mock.Home = $To
    }
    function Stop-RouteProtectService {
        if ($mock.FailUndo -and $mock.State -eq 'Stopped') { throw 'Failed to regain service control.' }
        $mock.State='Stopped'
    }
    function Assert-RouteProtectClosed([switch]$AllowPortable) {
        if ($mock.Busy -and $mock.State -eq 'Stopped') { throw 'Late launch.' }
    }
    function Start-RouteProtectVerified([bool]$ShouldRun,[string]$Startup) {
        if ($Startup -ne $mock.StartMode) { throw 'Lost service start mode.' }
        $ver = [IO.File]::ReadAllText((Join-Path $mock.Home 'service\fixture.exe'))
        if ($ver -eq 'new' -and $mock.Fail) { throw 'Service start failed.' }
        if ($ShouldRun) { $mock.State='Running' }
    }
    foreach ($case in 'Restart','Late','Replaced','Relocate','Disabled','ChangedPath','RecoveryFailed') {
        [void][IO.Directory]::CreateDirectory("$original\service")
        [void][IO.Directory]::CreateDirectory($changed)
        [void][IO.Directory]::CreateDirectory("$stage\service")
        [IO.File]::WriteAllText("$original\service\fixture.exe",'old')
        [IO.File]::WriteAllText("$original\install.json",'old')
        [IO.File]::WriteAllText("$stage\service\fixture.exe",'new')
        [IO.File]::WriteAllText("$stage\install.json",'new')
        $target = if ($case -in 'Relocate','ChangedPath') { $changed } else { $original }
        Set-RouteProtectHome $original
        $mock = @{Home=$original; State='Running'; StartMode='Auto'; Disabled=$false; Busy=($case -eq 'Late');
            Fail=($case -in 'Restart','Relocate','RecoveryFailed'); FailUndo=($case -eq 'RecoveryFailed')}
        if ($case -eq 'Disabled') { $mock.State='Stopped'; $mock.StartMode='Disabled'; $mock.Disabled=$true }
        $snapshot = $mock.Clone()
        try {
            if ($mock.FailUndo) {
                Assert-Rejected { Invoke-RouteProtectSwap $snapshot $stage $target } 'Recovery incomplete'
                if ($snapshot.CleanupAllowed -or [IO.File]::ReadAllText("$backup\service\fixture.exe") -ne 'old' -or
                    [IO.File]::ReadAllText("$backup\install.json") -ne 'old') { throw 'Backups removed on failure.' }
                continue
            }
            if ($mock.Fail -or $mock.Busy) {
                Assert-Rejected { Invoke-RouteProtectSwap $snapshot $stage $target } 'Previous installation restored'
                if ($mock.Home -ne $original -or [IO.File]::ReadAllText("$original\install.json") -ne 'old' -or
                    [IO.File]::ReadAllText("$original\service\fixture.exe") -ne 'old') { throw "Lost previous installation: $case" }
            } else {
                Invoke-RouteProtectSwap $snapshot $stage $target
                if ($mock.Home -ne $target -or [IO.File]::ReadAllText("$target\install.json") -ne 'new') { throw "Swap failed: $case" }
            }
            if (!$snapshot.CleanupAllowed -or ($mock.State -eq 'Running') -eq $mock.Disabled -or [IO.Directory]::Exists($backup)) {
                throw "Service recovery failed: $case"
            }
            Assert-Rejected { Remove-RouteProtectWorkDirectory $original $original } 'Invalid work folder'
        } finally {
            foreach ($dir in $original,$stage,$changed,$backup) {
                if (![IO.Directory]::Exists($dir)) { continue }
                foreach ($file in "$dir\service\fixture.exe","$dir\install.json") {
                    if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
                }
                if ([IO.Directory]::Exists("$dir\service")) { [IO.Directory]::Delete("$dir\service",$false) }
                [IO.Directory]::Delete($dir,$false)
            }
            [IO.Directory]::Delete($fixtureRoot,$false)
        }
    }
}
Write-Host 'PASS: staged update, relocation, late app launch, failed restart and disabled-service retention'

# Real file locks in a disposable directory. Only replace waiting and the
# ownership probe so the test is deterministic and needs no administrator.
& {
    $fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('ppc-work-' + [Guid]::NewGuid().ToString('N'))
    $installed = Join-Path $fixtureRoot 'installed'
    $work = Join-Path $fixtureRoot ('.ppc-' + [Guid]::NewGuid().ToString('N'))
    $sibling = Join-Path $fixtureRoot ('.ppc-' + [Guid]::NewGuid().ToString('N'))
    $locked = Join-Path $work 'locked.dll'
    $later = Join-Path $work 'external.txt'
    function Assert-RouteProtectOwnership($ItemPath) {
        if ($ItemPath -ne $work -and !$ItemPath.StartsWith(($work + '\'),[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Cleanup left the current transaction.'
        }
        if ($case -eq 'ChangedOwner' -and $probe.Waits) { throw 'Unexpected owner during retry.' }
    }
    function Start-Sleep([int]$Milliseconds) {
        $probe.Waits++
        if ($probe.Waits -gt 3 -or $Milliseconds -lt 1 -or $Milliseconds -gt 500) {
            throw 'Unbounded cleanup retry.'
        }
        if ($case -ne 'Persistent') { $probe.Lock.Dispose() }
        if ($case -eq 'NewEntry') { [IO.File]::WriteAllText($later,'keep') }
    }
    [void][IO.Directory]::CreateDirectory($sibling)
    try {
        foreach ($case in 'Transient','Persistent','ChangedOwner','NewEntry') {
            [void][IO.Directory]::CreateDirectory($work)
            [IO.File]::WriteAllText($locked,'old')
            $probe = @{ Waits=0; Lock=[IO.File]::Open($locked,'Open','Read','Read') }
            try {
                if ($case -eq 'Transient') {
                    Remove-RouteProtectWorkDirectory $work $installed
                    if ($probe.Waits -ne 1 -or [IO.Directory]::Exists($work)) { throw 'Transient lock left staging files.' }
                } elseif ($case -eq 'Persistent') {
                    Assert-Rejected { Remove-RouteProtectWorkDirectory $work $installed } '.'
                    if ($probe.Waits -ne 3 -or ![IO.File]::Exists($locked)) { throw 'Persistent lock was not bounded.' }
                } elseif ($case -eq 'ChangedOwner') {
                    Assert-Rejected { Remove-RouteProtectWorkDirectory $work $installed } 'Unexpected owner during retry'
                    if ($probe.Waits -ne 1 -or ![IO.File]::Exists($locked)) { throw 'Missing ACL recheck.' }
                } else {
                    Assert-Rejected { Remove-RouteProtectWorkDirectory $work $installed } 'Unexpected work folder entry'
                    if ($probe.Waits -ne 1 -or ![IO.File]::Exists($later)) { throw 'Removed a new file during retry.' }
                }
                if (![IO.Directory]::Exists($sibling)) { throw 'Unrelated work folder removed.' }
            } finally {
                $probe.Lock.Dispose()
                foreach ($file in $locked,$later) {
                    if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
                }
                if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work,$false) }
            }
        }
    } finally {
        if ([IO.Directory]::Exists($sibling)) { [IO.Directory]::Delete($sibling,$false) }
        [IO.Directory]::Delete($fixtureRoot,$false)
    }
}
Write-Host 'PASS: bounded cleanup retries protect locked and unrelated files'

& {
    # Parse the portable runner helpers only. Do not execute the runner, its
    # commands to start applications or any downloaded package content.
    $script = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\src\Core\AppUpdater.cs'))
    $start = $script.IndexOf('function Assert-PortableDirectory')
    $end = $script.IndexOf('Wait-RouteProtectExit',$start)
    $helpers = $script.Substring($start,$end-$start).TrimEnd()
    $helpers = $helpers.Substring(0,$helpers.LastIndexOf('try {'))
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($helpers,[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    foreach ($definition in $ast.EndBlock.Statements) {
        if ($definition -isnot [Management.Automation.Language.FunctionDefinitionAst]) { throw 'Unexpected helper.' }
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('ppc-portable-' + [Guid]::NewGuid().ToString('N'))
    $old = Join-Path $fixture 'old'
    $new = Join-Path $fixture 'new'
    [void][IO.Directory]::CreateDirectory("$old\app")
    [void][IO.Directory]::CreateDirectory("$new\app")
    [void][IO.Directory]::CreateDirectory("$new\extra")
    [IO.File]::WriteAllText("$old\app\Core.dll",'v1')
    [IO.File]::WriteAllText("$old\app\personal.txt",'keep')
    [IO.File]::WriteAllText("$new\app\Core.dll",'v2')
    [IO.File]::WriteAllText("$new\extra\test.dll",'new')
    $undo = [Collections.Stack]::new()
    try {
        Copy-PortableTree $new $old $undo
        if ([IO.File]::ReadAllText("$old\app\Core.dll") -ne 'v2' -or ![IO.File]::Exists("$old\extra\test.dll")) { throw 'Portable update failed.' }
        Undo-PortableUpdate $undo
        if ([IO.File]::ReadAllText("$old\app\Core.dll") -ne 'v1' -or [IO.Directory]::Exists("$old\extra") -or
            [IO.File]::ReadAllText("$old\app\personal.txt") -ne 'keep') { throw 'Portable rollback failed.' }
        Copy-PortableTree $new $old $undo
        # Simulate unrelated content preventing deletion of an auxiliary folder.
        # This must not prevent remaining files from being restored.
        $undo.Push(@{Path="$old\app";Folder=$true})
        Assert-Rejected { Undo-PortableUpdate $undo } 'Incomplete recovery'
        if ($undo.Count -or [IO.File]::ReadAllText("$old\app\Core.dll") -ne 'v1' -or
            [IO.Directory]::Exists("$old\extra") -or [IO.File]::ReadAllText("$old\app\personal.txt") -ne 'keep') {
            throw 'A failed portable cleanup prevented the rest of rollback.'
        }
    } finally {
        foreach ($file in "$old\app\Core.dll","$old\app\personal.txt","$new\app\Core.dll","$new\extra\test.dll") {
            if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
        }
        foreach ($dir in "$old\app","$new\app","$new\extra",$old,$new,$fixture) {
            if ([IO.Directory]::Exists($dir) -and !@(Get-ChildItem -LiteralPath $dir -Force).Count) {
                [IO.Directory]::Delete($dir,$false)
            }
        }
    }
}
Write-Host 'PASS: portable update rollback preserves unrelated files'
