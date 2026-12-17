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
    'Resolve-RouteProtectDirectory','Set-RouteProtectHome','Assert-RouteProtectPath',
    'Get-RouteProtectTree','Assert-RouteProtectOwnership','Assert-RouteProtectParent',
    'Initialize-RouteProtectDestination','Get-RouteProtectInstallation','Remove-RouteProtectFiles') {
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
$binary = Join-Path $serviceDir 'ProxyProtect.Service.exe'
$marker = Join-Path $destination 'install.json'
[void][IO.Directory]::CreateDirectory($root)
try {
    Set-RouteProtectHome $destination
    if ($rpHome -cne $destination -or $rpServiceExe -cne $binary -or $rpMarker -cne $marker -or
        $rpApp -cne "$destination\app\ProxyProtect-Claude.exe" -or $rpEngine -cne "$destination\engine\sing-box.exe") {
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
    $mockService = @{ PathName = '"' + $binary + '"'; StartName = 'LocalSystem' }
    Assert-Rejected { Initialize-RouteProtectDestination $destination } 'not empty'
    Initialize-RouteProtectDestination $destination -AllowUpgrade
    $mockService.PathName = '"C:\other.exe"'
    Assert-Rejected { Initialize-RouteProtectDestination $destination -AllowUpgrade } 'Unexpected service identity'

    # A file outside the creation list must stop rollback before any deletion.
    Assert-Rejected { Remove-RouteProtectFiles -CreatedEntries $created } 'Unexpected entry'
    if (![IO.File]::Exists($binary) -or ![IO.File]::Exists($marker)) { throw 'Partial rollback.' }
    [IO.File]::Delete($marker)
    Remove-RouteProtectFiles -CreatedEntries $created
    if ([IO.Directory]::Exists($destination) -or [IO.File]::ReadAllText($sentinel) -cne 'keep') {
        throw 'Rollback did not respect the destination boundary.'
    }
} finally {
    foreach ($file in $binary,$marker,$sentinel) {
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    foreach ($dir in $serviceDir,$destination,$other,$root) {
        if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir, $false) }
    }
}
Write-Host 'PASS: installation paths, upgrades and rollback'
