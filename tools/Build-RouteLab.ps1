#requires -Version 5.1
# Developer-only companion to Build.ps1. Never install the lab as a protection service.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:DOTNET_NOLOGO = '1'
    if (Test-Path -LiteralPath '.local\dotnet\dotnet.exe') {
        $env:DOTNET_ROOT = (Resolve-Path -LiteralPath '.local\dotnet').Path
        $env:PATH = "$env:DOTNET_ROOT;$env:PATH"
        $env:DOTNET_CLI_HOME = "$root\.local\cli"
        $env:NUGET_PACKAGES = "$root\.local\packages"
    }
    $source = Join-Path $root '.local\worker\sing-box-1.14.9-windows-amd64'
    $id = 'route-lab-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
    $build = Join-Path $root ".local\$id"
    $package = Join-Path $root "artifacts\$id\SystemRoute-Lab-win-x64"
    $out = New-Item -ItemType Directory -Path $package -ErrorAction Stop
    & dotnet publish tests/Tests.csproj -c Release -r win-x64 --self-contained true --artifacts-path $build '-p:DebugSymbols=false' '-p:DebugType=None' -o $out.FullName
    if ($LASTEXITCODE) { throw 'Failed to publish the lab.' }
    $engine = New-Item -ItemType Directory -Path "$package\engine"
    Copy-Item -LiteralPath "$source\sing-box.exe","$source\LICENSE" -Destination $engine.FullName
    Copy-Item -LiteralPath 'docs\SystemRouting.md','docs\SystemRoutePlan.md','LICENSE','docs\ThirdParty.md' -Destination $package
    Copy-Item -LiteralPath 'licenses' -Destination "$package\licenses" -Recurse

    # Local fixtures only. No adapter is created and no system routes are changed.
    & "$package\RouteProtect.Tests.exe" --managed-route-tests "$package\engine\sing-box.exe"
    if ($LASTEXITCODE) { throw 'Lab self-test failed.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($package, "$package.zip", [IO.Compression.CompressionLevel]::Fastest, $true)
    $hash = (Get-FileHash -LiteralPath "$package.zip" -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$package.zip.sha256", "$hash  $($out.Name).zip" + [Environment]::NewLine)
    Write-Output "Route lab package: $package.zip"
}
finally {
    Pop-Location
}
