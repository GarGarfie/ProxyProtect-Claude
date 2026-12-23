#requires -Version 5.1
# No service, real CLI, registry, network adapter or network request is used.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\tools\Test-NetworkCoexistence.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($item in $ast.EndBlock.Statements) {
    if ($item -is [Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($item.Extent.Text))
    }
}

function Assert-RouteControl($Expected, [string]$Reason) {
    if (!$Expected) { throw "Coexistence: $Reason" }
}

# Simulated snapshots use the actual collection and comparison logic.
function Get-CoexistenceRoutes { return ('1' * 64) }
function Get-CoexistenceDns {
    if ($scenario -eq 'DnsUnavailable') { throw 'secret-value' }
    if ($scenario -eq 'DnsChanged' -and $calls.Snapshots -gt 0) { return ('4' * 64) }
    return ('2' * 64)
}
function Get-CoexistenceProxy { return ('3' * 64) }
function Test-CoexistenceLoopback { return $true }
function Get-Service([string]$Name) { return [pscustomobject]@{ Status='Running' } }
function Get-CoexistenceCli { return 'secret-path' }
function Invoke-CoexistenceReport($File, $Arguments) {
    if ($Arguments -eq '--check 31') {
        return [pscustomobject]@{
            Protection=[pscustomobject]@{ State='Protected'; RulesOk=$true; TunnelOk=$true; Approved=$true; ClaudeRunning=$false }
            Checks=@([pscustomobject]@{ Id='31'; Stale=$scenario -eq 'Stale'; Level='Info' })
        }
    }
    $calls.Snapshots++
    return [pscustomobject]@{
        RuleSource='service'
        CurrentBaselineVerified=$scenario -ne 'WfpMissing' -and !($scenario -eq 'WfpLost' -and $calls.Snapshots -gt 1)
    }
}

function New-ControlFixtureProcess([int]$Id) {
    $p = [pscustomobject]@{ Id=$Id; HasExited=$false; StartTime=$script:started.AddMinutes(-1) }
    Add-Member -InputObject $p -MemberType ScriptMethod -Name Dispose -Value {}
    return $p
}

function Get-CoexistenceEnginePath($File, $Name) {
    if ($scenario -eq 'WrongPath') { return 'secret-path' }
    return $script:self
}
function Get-CoexistenceWorker($File, $WorkerPath) {
    $proc = New-ControlFixtureProcess 101
    if ($scenario -eq 'PidReused' -and $calls.Snapshots -gt 1) {
        $proc.StartTime = $proc.StartTime.AddSeconds(1)
    }
    return [pscustomobject]@{ Process=$proc; Started=$proc.StartTime; Port=33123 }
}
function Invoke-CoexistenceHead {
    $calls.Head++
    if ($scenario -eq 'BadBefore' -and $calls.Head -eq 1) { return 503 }
    if ($scenario -eq 'DuringFailure' -and $calls.Head -eq 2) { throw 'secret-value' }
    if ($scenario -eq 'ProbeEnded' -and $calls.Head -eq 2) { $calls.Cli.HasExited = $true }
    if ($scenario -eq 'DifferentAfter' -and $calls.Head -eq 3) { return 302 }
    return 301
}
function Start-CoexistenceCli($File, $Arguments) {
    if ($Arguments -cne '--test-live-route --allow-network') { throw 'Unexpected operation' }
    $calls.Cli = New-ControlFixtureProcess 201
    if ($scenario -eq 'OldHelper') { $calls.Cli.StartTime = $script:started.AddMinutes(1) }
    return [pscustomobject]@{ Process=$calls.Cli }
}
function Receive-CoexistenceCli($Run, $Timeout) {
    $Run.Process.HasExited = $true
    if ($scenario -eq 'Malformed') { return '{"Passed":"true"}' }
    if ($scenario -eq 'ProbeFailure') { return '{"Passed":false}' }
    return '{"Passed":true,"Details":["secret-value"]}'
}
function Get-CoexistenceChildren($Image) {
    if ($scenario -eq 'Busy' -or ($calls.Cli -and (!$calls.Cli.HasExited -or $scenario -eq 'NotClean'))) {
        $parentId = if ($scenario -eq 'WrongParent') { 200 } else { 201 }
        # The only process handle opened in this test belongs to this same test host.
        return [pscustomobject]@{ ProcessId=$PID; ParentProcessId=$parentId }
    }
}

$me = [Diagnostics.Process]::GetCurrentProcess()
try { $script:self = $me.MainModule.FileName; $script:started = $me.StartTime }
finally { $me.Dispose() }

$scenario = 'OK'
$calls = @{ Head=0; Snapshots=0; Cli=$null }
$local = Get-CoexistenceSnapshot
Assert-RouteControl ($local.Schema -ceq 'C4.9-v1' -and $local.Inconclusive[0] -eq 'BaselineRequired' -and
    $null -eq $local.Passed -and !$calls.Head -and !$calls.Cli) 'default snapshot made a network request or changed shape'
$baseline = $local | ConvertTo-Json -Depth 5 | ConvertFrom-Json
Assert-RouteControl ((Get-CoexistenceSnapshot -Before $baseline).Passed -and !$calls.Head -and !$calls.Cli) 'JSON baseline'

foreach ($scenario in 'OK','Stale','DnsUnavailable','WfpMissing','Busy','BadBefore','WrongParent','WrongPath',
    'OldHelper','ProbeEnded','DuringFailure','ProbeFailure','Malformed','NotClean','PidReused','DnsChanged',
    'WfpLost','DifferentAfter') {
    $calls = @{ Head=0; Snapshots=0; Cli=$null }
    $result = Invoke-CoexistenceOnline
    Assert-RouteControl ($result.Passed -is [bool] -and $result.Passed -eq ($scenario -eq 'OK')) $scenario
    Assert-RouteControl (($result | ConvertTo-Json -Depth 5) -notmatch 'secret|https?://|127\.0\.0\.1') 'output disclosed probe data'
    if ($scenario -eq 'OK') {
        Assert-RouteControl ($calls.Head -eq 3 -and $calls.Snapshots -eq 2 -and $result.Overlapped -and
            $result.HelperExited -and $result.SameWorker -and $result.After -eq 301) 'incomplete success'
    }
    if ($scenario -in 'Stale','DnsUnavailable','WfpMissing','Busy','BadBefore') {
        Assert-RouteControl (!$calls.Cli) 'probe started despite failed preflight'
    }
}
Write-Output 'PASS C4.9 offline snapshots, concurrent controls, process attribution, cleanup and failure paths'
