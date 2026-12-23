#requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$TestOnly,
    [switch]$SkipInstaller,
    [switch]$RequireInstaller
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 can inherit the legacy ZIP backslash convention.
# Keep archive names portable and identical to the updater's verified paths.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [AppContext]::SetSwitch('Switch.System.IO.Compression.ZipFile.UseBackslash', $false)
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
Set-Location -LiteralPath $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
if (Test-Path -LiteralPath '.local\dotnet\dotnet.exe') {
    $env:DOTNET_ROOT = (Resolve-Path .local\dotnet).Path
    $env:PATH = "$env:DOTNET_ROOT;$env:PATH"
    $env:DOTNET_CLI_HOME = "$PSScriptRoot\.local\cli"
    $env:NUGET_PACKAGES = "$PSScriptRoot\.local\packages"
}
function Invoke-RouteProtectBuild {
    & dotnet @args
    if ($LASTEXITCODE -ne 0) { throw "dotnet failed with exit $LASTEXITCODE" }
}
$propsPath = Join-Path $PSScriptRoot 'Directory.Build.props'
if (-not (Test-Path -LiteralPath $propsPath)) {
    throw "Missing Directory.Build.props at $propsPath"
}
[xml]$props = [IO.File]::ReadAllText($propsPath)
$versionNode = $props.SelectSingleNode('/Project/PropertyGroup/Version')
$version = if ($null -ne $versionNode) { $versionNode.InnerText.Trim() } else { '' }
if ([string]::IsNullOrWhiteSpace($version)) {
    throw 'Missing <Version> in Directory.Build.props.'
}
$engineVersion = '1.14.9'
$engineZip = "$PSScriptRoot\.local\worker.zip"
$engineHash = '51FE912F6B357ACA1863A747E9E521603C922FDC1557EECBEF5F1271186C76F1'
$binaryHash = '3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C'
$base = "sing-box-$engineVersion-windows-amd64"
$release = "ProxyProtect-Claude-$version-win-x64"
$out = "$PSScriptRoot\artifacts"
$folder = Join-Path $out $release
$stage = Join-Path "$PSScriptRoot\.local" ('pkg-' + [Guid]::NewGuid().ToString('N'))
$cli = $null
$stageMoved = $false
try {
    New-Item -ItemType Directory -Path "$stage\engine" -Force | Out-Null
    if (-not (Test-Path -LiteralPath $engineZip)) {
        Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v$engineVersion/$base.zip" -OutFile $engineZip -UseBasicParsing
    }
    if ((Get-FileHash $engineZip).Hash -ne $engineHash) { throw "Bad cached engine zip. Check the pinned release." }
    $archive = [IO.Compression.ZipFile]::OpenRead($engineZip)
    try {
        foreach ($f in 'sing-box.exe','LICENSE') {
            $entry = $archive.GetEntry("$base/$f")
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, "$stage\engine\$f")
        }
    } finally { $archive.Dispose() }
    $worker = "$stage\engine\sing-box.exe"
    if ((Get-FileHash $worker).Hash -ne $binaryHash) { throw "Unverified worker." }
    # Publish can reuse project references from this build. Keep debug paths out of those binaries too.
    Invoke-RouteProtectBuild build ProxyProtect-Claude.slnx -c Release --no-incremental '-p:DebugType=None' '-p:DebugSymbols=false'
    Invoke-RouteProtectBuild run --project tests/Tests.csproj -c Release --no-build '--' --engine $worker
    if ($TestOnly) { return }
    foreach ($p in 'Desktop','Service') {
        $dest = if ($p -eq 'Desktop') { 'app' } else { 'service' }
        Invoke-RouteProtectBuild publish "src/$p/$p.csproj" -c Release -r win-x64 --self-contained true '-p:DebugType=None' '-p:DebugSymbols=false' -o "$stage\$dest"
    }
    # Share the app's pinned self-contained runtime with the console host.
    $cli = Join-Path $PSScriptRoot ('.local\cli-' + [Guid]::NewGuid().ToString('N'))
    Invoke-RouteProtectBuild publish 'src/Cli/Cli.csproj' -c Release -r win-x64 --self-contained true '-p:DebugType=None' '-p:DebugSymbols=false' -o $cli
    foreach ($name in 'ppc.exe','ppc.dll','ppc.deps.json','ppc.runtimeconfig.json') {
        Copy-Item -LiteralPath (Join-Path $cli $name) -Destination "$stage\app"
    }
    Copy-Item -LiteralPath 'tools\Install.ps1','tools\Set-Verification.ps1','tools\Uninstall.ps1','tools\ProxyProtect-Claude.Common.ps1','README.md','README.en.md','README.ru.md','LICENSE','docs\ThirdParty.md' -Destination $stage
    Copy-Item -LiteralPath 'licenses' -Destination "$stage\app\licenses" -Recurse
    New-Item -ItemType Directory -Path "$stage\docs" | Out-Null
    Copy-Item -LiteralPath 'docs\ThirdParty.md','docs\dashboard.png','docs\SystemRouting.md','docs\SystemRoutePlan.md' -Destination "$stage\docs"
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    # Both the release assets and the ZIP root must match the updater's exact names.
    # Keep previous builds intact by versioning the containing directory only.
    $setupBase = "ProxyProtect-Claude-Setup-$version-win-x64"
    $assetNames = @($release, "$release.zip", "$release.zip.sha256", "$setupBase.exe", "$setupBase.exe.sha256")
    if (@($assetNames | Where-Object { Test-Path -LiteralPath (Join-Path $out $_) }).Count) {
        $out = Join-Path $out ("build-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
        New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
        $folder = Join-Path $out $release
    }
    [IO.Directory]::Move($stage, $folder)
    $stageMoved = $true
    [IO.Compression.ZipFile]::CreateFromDirectory($folder, "$folder.zip", [IO.Compression.CompressionLevel]::Fastest, $true)
    $sha = (Get-FileHash "$folder.zip").Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$folder.zip.sha256", "$sha  $([IO.Path]::GetFileName($folder)).zip" + [Environment]::NewLine)
    Invoke-RouteProtectBuild run --project tests/Tests.csproj -c Release --no-build '--' --verify-assets $folder
    Write-Host "Release package: $folder.zip"

    if (-not $SkipInstaller) {
        $iscc = $null
        $isccCmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
        if ($null -ne $isccCmd) {
            $iscc = $isccCmd.Source
        } else {
            $isccCandidates = @(
                (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
                (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
                (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
            )
            foreach ($cand in $isccCandidates) {
                if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
                    $iscc = $cand
                    break
                }
            }
        }
        if ($null -eq $iscc) {
            if ($RequireInstaller) {
                throw 'Inno Setup 6 (ISCC.exe) not found. Install JRSoftware.InnoSetup or omit -RequireInstaller.'
            }
            Write-Warning 'Inno Setup 6 (ISCC.exe) not found; skipping .exe installer build. Pass -SkipInstaller to silence this warning.'
        } else {
            $issPath = Join-Path $PSScriptRoot 'tools\ProxyProtect-Claude.iss'
            & $iscc '/Qp' "/DAppVersion=$version" "/DSourceDir=$folder" "/DOutputDir=$out" "/DOutputBase=$setupBase" $issPath
            if ($LASTEXITCODE -ne 0) { throw "ISCC.exe failed with exit $LASTEXITCODE" }
            $setupExe = Join-Path $out "$setupBase.exe"
            if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) {
                throw "Expected installer output not found: $setupExe"
            }
            $setupSha = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToLowerInvariant()
            [IO.File]::WriteAllText("$setupExe.sha256", "$setupSha  $setupBase.exe" + [Environment]::NewLine)
            Write-Host "Installer package: $setupExe"
        }
    }
}
finally {
    if (-not $stageMoved -and (Test-Path -LiteralPath $stage)) {
        try { Remove-Item -LiteralPath $stage -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary directory ${stage}: $_" }
    }
    if ($null -ne $cli -and (Test-Path -LiteralPath $cli)) {
        try { Remove-Item -LiteralPath $cli -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary directory ${cli}: $_" }
    }
}
