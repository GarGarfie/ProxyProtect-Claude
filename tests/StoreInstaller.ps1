# Only load the discovery function. No installation or policy changes.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\tools\ProxyProtect-Claude.Common.ps1'
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$definition = $ast.Find({
    param($item)
    $item -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $item.Name -eq 'Get-RouteProtectClaude'
}, $true)
$rpProgramFiles = [Environment]::GetFolderPath('ProgramFiles')
function Assert-RouteProtectPath { param($Path) }
function Get-AppxPackage {
    param([string]$Name, [switch]$AllUsers)
    if ($requireAllUsers -and !$AllUsers) { return }
    $fixtures | Where-Object { $_.Name -eq $Name }
}
function New-TestPackage([string]$Name, [string]$Publisher) {
    $full = $Name + '_1.2.3.4_x64__' + $Publisher
    [pscustomobject]@{
        Name = $Name
        Architecture = 'X64'
        PackageFamilyName = $Name + '_' + $Publisher
        PackageFullName = $full
        InstallLocation = Join-Path $rpProgramFiles ('WindowsApps\' + $full)
    }
}
$direct = New-TestPackage 'Claude' 'pzs8sxrjxfjjc'
$store = New-TestPackage 'AnthropicPBC.Claude' 'fnn82j28hfe8t'
foreach ($requireAllUsers in @($false, $true)) {
    foreach ($case in @(
        @{ Apps = @($store); Expected = $store },
        @{ Apps = @($direct); Expected = $direct },
        @{ Apps = @($store, $direct); Expected = $direct }
    )) {
        $fixtures = $case.Apps
        $result = & $definition.Body.GetScriptBlock()
        if ($result -ne (Join-Path $case.Expected.InstallLocation 'app\Claude.exe')) {
            throw 'Unexpected installer channel selection.'
        }
    }
}
$fixtures = @($store)
$store.PackageFullName = $direct.PackageFullName
try { $null = & $definition.Body.GetScriptBlock(); throw 'Accepted mismatched package.' }
catch { if ($_.Exception.Message -ne 'Unexpected Claude package name.') { throw } }
'PASS installer: both channels, coexistence, all-users fallback, mismatched name'
