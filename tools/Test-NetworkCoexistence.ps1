#requires -Version 5.1
<#
.SYNOPSIS
C4.9 local networking checks and an optional concurrent online comparison.
.EXAMPLE
.\Test-NetworkCoexistence.ps1 | Set-Content -Encoding UTF8 before.json
.\Test-NetworkCoexistence.ps1 -BaselinePath .\before.json
.EXAMPLE
.\Test-NetworkCoexistence.ps1 -AllowNetwork
.NOTES
Default snapshots are local only, and both should run in the same session.
-AllowNetwork runs the installed restricted probe and three independent HTTPS
HEAD requests to Cloudflare using Windows proxy settings. Cloudflare sees the
respective exit IPs. This checks only the sampled PowerShell traffic and
network settings. Claude is not launched and its traffic remains unverified.
#>
[CmdletBinding(DefaultParameterSetName='Local')]
param(
    [Parameter(Position=0, ParameterSetName='Local')][string]$BaselinePath,
    [Parameter(ParameterSetName='Online')][switch]$AllowNetwork
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Get-CoexistenceField($Data, [string]$Name) {
    if ($Data -is [Collections.IDictionary]) { return $Data[$Name] }
    if ($null -ne $Data -and $null -ne $Data.PSObject.Properties[$Name]) {
        return $Data.PSObject.Properties[$Name].Value
    }
    return $null
}

function Get-CoexistenceDigest([string[]]$Rows) {
    if (!$Rows -or !$Rows.Count) { throw 'No observations' }
    [Array]::Sort($Rows, [StringComparer]::Ordinal)
    $json = ConvertTo-Json -InputObject $Rows -Compress
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($json))
        return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose() }
}

function Get-CoexistenceRoutes {
    $prefixes = '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1'
    $rows = foreach ($route in Get-NetRoute -PolicyStore ActiveStore) {
        if ($route.DestinationPrefix -in $prefixes) {
            $route.DestinationPrefix, $route.InterfaceIndex, $route.NextHop,
                $route.RouteMetric, $route.InterfaceMetric -join '|'
        }
    }
    Get-CoexistenceDigest $rows
}

function Get-CoexistenceDns {
    $rows = foreach ($entry in Get-DnsClientServerAddress) {
        # The server preference order within a single interface is significant.
        '{0}|{1}|{2}' -f $entry.InterfaceIndex, $entry.AddressFamily, ($entry.ServerAddresses -join ',')
    }
    Get-CoexistenceDigest $rows
}

function Get-CoexistenceProxy {
    $subkey = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $machine = [Microsoft.Win32.Registry]::LocalMachine
    $policy = $machine.OpenSubKey('Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings')
    try { $system = $null -ne $policy -and $policy.GetValue('ProxySettingsPerUser') -eq 0 }
    finally { if ($policy) { $policy.Dispose() } }
    $hive = if ($system) { $machine } else { [Microsoft.Win32.Registry]::CurrentUser }
    $settings = $hive.OpenSubKey($subkey)
    if (!$settings) { throw 'Proxy settings unavailable' }
    try {
        $rows = @("machine=$system")
        foreach ($key in 'ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL','AutoDetect') {
            $value = $settings.GetValue($key, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $rows += "$key=$value"
        }
        # Exclude the connection record's version and change counter.
        $connections = $settings.OpenSubKey('Connections')
        if ($connections) {
            try {
                $blob = $connections.GetValue('DefaultConnectionSettings')
                if ($blob -is [byte[]] -and $blob.Length -ge 12) {
                    $rows += "flags=$([BitConverter]::ToUInt32($blob,8))"
                }
            } finally { $connections.Dispose() }
        }
        Get-CoexistenceDigest $rows
    } finally { $settings.Dispose() }
}

function Test-CoexistenceLoopback {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $client = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $peer = $null
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $listener.Start(1)
        $connect = $client.ConnectAsync([Net.IPAddress]::Loopback, $listener.LocalEndpoint.Port)
        if (!$connect.Wait(3000)) { return $false }
        $accept = $listener.AcceptTcpClientAsync()
        if (!$accept.Wait(3000)) { return $false }
        $peer = $accept.Result
        if (!$peer.Client.RemoteEndPoint.Equals($client.Client.LocalEndPoint)) { return $false }
        foreach ($sender in $client, $peer) {
            $receiver = if ($sender -eq $client) { $peer } else { $client }
            $sender.SendTimeout = 3000
            $receiver.ReceiveTimeout = 3000
            $data = [byte[]]::new(64)
            $read = [byte[]]::new(64)
            $rng.GetBytes($data)
            $sender.GetStream().Write($data,0,$data.Length)
            $offset = 0
            while ($offset -lt $read.Length) {
                $n = $receiver.GetStream().Read($read,$offset,$read.Length-$offset)
                if ($n -eq 0) { return $false }
                $offset += $n
            }
            if ([Convert]::ToBase64String($read) -cne [Convert]::ToBase64String($data)) { return $false }
        }
        return $true
    } finally {
        if ($peer) { $peer.Dispose() }
        $client.Dispose()
        $listener.Stop()
        $rng.Dispose()
    }
}

function Get-CoexistenceCli {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\ProxyProtectClaude')
    if (!$key) { throw 'No service' }
    try { $image = $key.GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $key.Dispose() }
    if ($image -notmatch '^"([a-zA-Z]:\\[^"%:]+)\\service\\ProxyProtect\.Service\.exe"$') { throw 'Invalid image' }
    $root = $Matches[1]
    $file = [IO.Path]::Combine($root,'app','ppc.exe')
    if ([IO.Path]::GetFullPath($file) -ne $file -or ![IO.File]::Exists($file)) { throw 'No CLI' }
    for ($path = $file; $path; $path = [IO.Path]::GetDirectoryName($path)) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'Untrusted path' }
    }
    return $file
}

function Start-CoexistenceCli([string]$File,
    [ValidateSet('--check 31','--check-system-route','--proxy-env','--test-live-route --allow-network')][string]$Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new($File, $Arguments)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $proc = [Diagnostics.Process]::Start($info)
    [pscustomobject]@{
        Process = $proc
        OutputTask = $proc.StandardOutput.ReadToEndAsync()
        ErrorTask = $proc.StandardError.ReadToEndAsync()
    }
}

function Receive-CoexistenceCli($Run, [int]$Timeout) {
    if (!$Run.Process.WaitForExit($Timeout) -or $Run.Process.ExitCode -ne 0 -or
        !$Run.ErrorTask.Wait(2000) -or !$Run.OutputTask.Wait(2000)) { throw 'CLI unavailable' }
    return $Run.OutputTask.GetAwaiter().GetResult()
}

function Invoke-CoexistenceReport([string]$File, [ValidateSet('--check 31','--check-system-route')][string]$Arguments) {
    $run = Start-CoexistenceCli $File $Arguments
    try { return (Receive-CoexistenceCli $run 50000 | ConvertFrom-Json) }
    finally { $run.Process.Dispose() }
}

function Get-CoexistenceSnapshot([string]$BaselinePath, $Before) {
    # All failures are represented by fixed codes, never by raw exception/report text.
    $digests = [ordered]@{ Routes = $null; Dns = $null; Proxy = $null }
    $issues = @()
    $changes = @()
    try { $digests.Routes = Get-CoexistenceRoutes } catch { $issues += 'RoutesUnavailable' }
    try { $digests.Dns = Get-CoexistenceDns } catch { $issues += 'DnsUnavailable' }
    try { $digests.Proxy = Get-CoexistenceProxy } catch { $issues += 'ProxyUnavailable' }
    $loopback = $null
    try { $loopback = Test-CoexistenceLoopback } catch { $issues += 'LoopbackUnavailable' }
    $service = $null
    try {
        $service = (Get-Service -Name 'ProxyProtectClaude').Status.ToString()
        if ($service -ne 'Running') { $issues += 'ServiceNotRunning' }
    }
    catch { $issues += 'ServiceUnavailable' }

    $check = [ordered]@{}
    $route = [ordered]@{}
    $cli = $null
    try { $cli = Get-CoexistenceCli } catch { $issues += 'InstalledCliUnavailable' }
    if ($cli) {
        try {
            $report = Invoke-CoexistenceReport $cli '--check 31'
            $state = Get-CoexistenceField $report 'Protection'
            $finding = @(Get-CoexistenceField $report 'Checks' | Where-Object { $_.Id -eq '31' })
            if ($finding.Count -ne 1) { throw 'Missing check' }
            $level = Get-CoexistenceField $finding[0] 'Level'
            if ($level -is [string] -and $level -match '^[\p{L}]{1,10}$') { $check.Level = $level }
            $status = Get-CoexistenceField $state 'State'
            if ($status -is [string] -and $status -match '^[a-z]{1,20}$') { $check.State = $status }
            foreach ($name in 'RulesOk','TunnelOk','Approved','ClaudeRunning') {
                $field = Get-CoexistenceField $state $name
                if ($field -is [bool]) { $check[$name] = $field }
            }
            $stale = Get-CoexistenceField $finding[0] 'Stale'
            if ($stale -is [bool]) { $check.Stale = $stale }
            if ($check['RulesOk'] -ne $true -or $check['Stale'] -ne $false) { $issues += 'LiveRulesUnverified' }
        } catch { $issues += 'Check31Unavailable' }
        try {
            $report = Invoke-CoexistenceReport $cli '--check-system-route'
            foreach ($name in 'RuleSource','WindowsProfile','UserRules','DeviceRules','NativeVpnConnection','NativeVpnInterface','DesktopTraffic','DirectDesktopTraffic','StoreDesktopTraffic','NodeCheck','AddressSource') {
                $field = Get-CoexistenceField $report $name
                if ($field -is [string] -and $field -match '^[a-z_]{1,32}$') { $route[$name] = $field }
            }
            foreach ($name in 'CurrentBaselineVerified','CanActivate') {
                $field = Get-CoexistenceField $report $name
                if ($field -is [bool]) { $route[$name] = $field }
            }
            if ($route['CurrentBaselineVerified'] -ne $true) { $issues += 'WfpBaselineUnverified' }
        } catch { $issues += 'RouteReportUnavailable' }
    }

    if (!$BaselinePath -and !$before) { $issues += 'BaselineRequired' }
    else {
        try {
            if ($BaselinePath) {
                $item = Get-Item -LiteralPath $BaselinePath
                if ($item -isnot [IO.FileInfo] -or $item.Length -gt 65536) { throw 'Invalid file' }
                $before = Get-Content -LiteralPath $item.FullName -Encoding UTF8 -Raw | ConvertFrom-Json
            }
            if ($before.Schema -ne 'C4.9-v1') { throw 'Different format' }
            foreach ($name in $digests.Keys) {
                $previous = Get-CoexistenceField $before.Fingerprints $name
                if ($previous -isnot [string] -or $previous -notmatch '^[0-9a-f]{64}$') { $issues += "Baseline${name}Missing" }
                elseif ($digests[$name] -and $previous -ne $digests[$name]) { $changes += $name }
            }
            if ($before.Loopback -ne $true) { $issues += 'BaselineLoopbackUnverified' }
            elseif ($loopback -eq $false) { $changes += 'Loopback' }
        } catch { $issues += 'InvalidBaseline' }
    }
    $passed = $null
    if ($changes.Count -gt 0 -or $loopback -eq $false) { $passed = $false }
    elseif ($issues.Count -eq 0) { $passed = $true }
    [pscustomobject][ordered]@{
        Schema = 'C4.9-v1'
        CapturedUtc = [DateTime]::UtcNow.ToString('o')
        Fingerprints = $digests
        Loopback = $loopback
        Service = $service
        Check31 = $check
        Route = $route
        Differences = $changes
        Inconclusive = $issues
        Passed = $passed
    }
}

function Test-CoexistenceGuard($Sample) {
    if ($Sample.Service -cne 'Running' -or $Sample.Loopback -isnot [bool] -or !$Sample.Loopback) { return $false }
    $check = $Sample.Check31
    $route = $Sample.Route
    return $check['State'] -ceq 'Protected' -and
        $check['RulesOk'] -is [bool] -and $check['RulesOk'] -and
        $check['TunnelOk'] -is [bool] -and $check['TunnelOk'] -and
        $check['Approved'] -is [bool] -and $check['Approved'] -and
        $check['Stale'] -is [bool] -and !$check['Stale'] -and
        $route['RuleSource'] -ceq 'service' -and
        $route['CurrentBaselineVerified'] -is [bool] -and $route['CurrentBaselineVerified']
}

function Get-CoexistenceWorker([string]$File, [string]$WorkerPath) {
    $run = Start-CoexistenceCli $File '--proxy-env'
    try { $endpoint = (Receive-CoexistenceCli $run 5000).Trim() }
    finally { $run.Process.Dispose() }
    if ($endpoint -cnotmatch '^http://127\.0\.0\.1:([0-9]{5})$') { throw 'No verified channel' }
    $port = [int]$Matches[1]
    if ($port -lt 30000 -or $port -gt 46000) { throw 'Invalid port' }
    $listeners = @(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort $port)
    if ($listeners.Count -ne 1) { throw 'Missing or ambiguous worker' }
    $proc = [Diagnostics.Process]::GetProcessById([int]$listeners[0].OwningProcess)
    try {
        if ($proc.HasExited -or $proc.MainModule.FileName -ne $WorkerPath) { throw 'Wrong worker' }
        return [pscustomobject]@{ Process = $proc; Started = $proc.StartTime.ToUniversalTime(); Port = $port }
    } catch { $proc.Dispose(); throw }
}

function Test-CoexistenceWorker($First, $Last) {
    return !$First.Process.HasExited -and !$Last.Process.HasExited -and
        $First.Process.Id -eq $Last.Process.Id -and $First.Started -eq $Last.Started -and
        $First.Port -eq $Last.Port
}

function Invoke-CoexistenceHead {
    # Use the system proxy/PAC as an ordinary Windows application. Do not
    # inherit proxy credentials, follow redirects or reuse the last connection.
    $handler = [Net.Http.HttpClientHandler]::new()
    $client = $request = $response = $null
    try {
        $handler.UseDefaultCredentials = $false
        $handler.Credentials = $null
        $handler.UseCookies = $false
        $handler.AllowAutoRedirect = $false
        $proxy = [Net.WebRequest]::GetSystemWebProxy()
        if ($null -ne $proxy.Credentials) { throw 'Authenticated proxy not supported by this control' }
        $handler.Proxy = $proxy
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(12)
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Head, [uri]'https://cloudflare-dns.com/')
        $request.Headers.ConnectionClose = $true
        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        return [int]$response.StatusCode
    } finally {
        if ($response) { $response.Dispose() }
        if ($request) { $request.Dispose() }
        if ($client) { $client.Dispose() }
        $handler.Dispose()
    }
}

function Get-CoexistenceChildren([string]$Image) {
    # A failed lookup cannot count as a clean shutdown. CIM limits the fields
    # to the helper process and never reads command lines.
    foreach ($item in Get-CimInstance -ClassName Win32_Process -Filter "Name = 'route-test.exe'" -Property ExecutablePath,ParentProcessId,ProcessId -ErrorAction Stop) {
        if (!$item.ExecutablePath) { throw 'Unverified helper' }
        if ($item.ExecutablePath -eq $Image) { $item }
    }
}

function Invoke-CoexistenceOverlap($Run, [string]$Image, $Worker) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $parent = $Run.Process
    while (!$parent.HasExited -and $timer.ElapsedMilliseconds -lt 12000) {
        $children = @(Get-CoexistenceChildren $Image)
        if (!$children.Count) { Start-Sleep -Milliseconds 100; continue }
        if ($children.Count -ne 1 -or $children[0].ParentProcessId -ne $parent.Id) {
            throw 'Ambiguous probe'
        }
        $child = [Diagnostics.Process]::GetProcessById([int]$children[0].ProcessId)
        try {
            if ($child.HasExited -or $child.MainModule.FileName -ne $Image -or
                $child.StartTime -lt $parent.StartTime -or $parent.HasExited -or
                $Worker.Process.HasExited) { throw 'Invalid probe lifetime' }
            $start = [DateTime]::UtcNow
            $status = Invoke-CoexistenceHead
            $end = [DateTime]::UtcNow
            # Require the whole HEAD to fit inside the child process lifetime.
            # Never treat a check after helper exit as a concurrent request.
            return [pscustomobject]@{
                Status = $status
                Overlap = !$child.HasExited -and !$parent.HasExited -and !$Worker.Process.HasExited -and
                    $child.StartTime.ToUniversalTime() -le $start -and $start -le $end
            }
        } finally { $child.Dispose() }
    }
    throw 'No probe child'
}

function Test-CoexistenceEvidence($Data) {
    foreach ($name in 'Before','During','After') {
        $status = $Data[$name]
        if ($status -isnot [int] -or $status -lt 200 -or $status -ge 400 -or $status -ne $Data.Before) { return $false }
    }
    foreach ($name in 'GuardBefore','GuardAfter','Overlapped','ProbePassed','SameWorker','HelperExited','NetworkUnchanged') {
        if ($Data[$name] -isnot [bool] -or !$Data[$name]) { return $false }
    }
    return $Data.Differences.Count -eq 0 -and $Data.Inconclusive.Count -eq 0
}

function Get-CoexistenceEnginePath([string]$File, [ValidateSet('sing-box.exe','route-test.exe')][string]$Name) {
    $directory = [IO.Path]::Combine([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($File)), 'engine')
    $image = [IO.Path]::Combine($directory, $Name)
    foreach ($path in $directory, $image) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
    }
    return $image
}

function Invoke-CoexistenceOnline {
    $data = [ordered]@{
        Schema = 'C4.9-live-v1'; CapturedUtc = [DateTime]::UtcNow.ToString('o')
        Before = $null; During = $null; After = $null; Overlapped = $false
        GuardBefore = $false; GuardAfter = $false; ProbePassed = $false
        SameWorker = $false; HelperExited = $false; NetworkUnchanged = $false
        Differences = @(); Inconclusive = @(); Passed = $false
    }
    $worker = $last = $run = $null
    $stage = 'PreflightUnavailable'
    try {
        Add-Type -AssemblyName System.Net.Http
        $cli = Get-CoexistenceCli
        $mainImage = Get-CoexistenceEnginePath $cli 'sing-box.exe'
        $testImage = Get-CoexistenceEnginePath $cli 'route-test.exe'
        $first = Get-CoexistenceSnapshot
        $data.GuardBefore = Test-CoexistenceGuard $first
        if (!$data.GuardBefore -or $first.Inconclusive.Count -ne 1 -or
            $first.Inconclusive[0] -cne 'BaselineRequired') { throw 'Preflight failed' }
        $stage = 'WorkerUnavailable'
        $worker = Get-CoexistenceWorker $cli $mainImage
        $stage = 'HelperAlreadyRunning'
        if (@(Get-CoexistenceChildren $testImage).Count) { throw 'Busy' }
        $stage = 'BeforeRequestFailed'
        $data.Before = Invoke-CoexistenceHead
        if ($data.Before -lt 200 -or $data.Before -ge 400) { throw 'Control request failed' }
        $stage = 'LiveProbeFailed'
        $run = Start-CoexistenceCli $cli '--test-live-route --allow-network'
        try {
            $sample = Invoke-CoexistenceOverlap $run $testImage $worker
            $data.During = $sample.Status
            $data.Overlapped = $sample.Overlap
        } catch { $data.Inconclusive += 'DuringRequestFailed' }
        if (!$data.Overlapped) { $data.Inconclusive += 'OverlapUnverified' }
        try {
            $probe = Receive-CoexistenceCli $run 65000 | ConvertFrom-Json
            $data.ProbePassed = $probe.Passed -is [bool] -and $probe.Passed
        } catch { $data.Inconclusive += 'LiveProbeUnavailable' }
        $stage = 'CleanupUnverified'
        $data.HelperExited = $run.Process.HasExited -and @(Get-CoexistenceChildren $testImage).Count -eq 0
        if ($data.HelperExited) {
            try { $data.After = Invoke-CoexistenceHead }
            catch { $data.Inconclusive += 'AfterRequestFailed' }
        } else { $data.Inconclusive += 'CleanupUnverified' }
        $stage = 'PostflightUnavailable'
        $after = Get-CoexistenceSnapshot -Before $first
        $data.GuardAfter = Test-CoexistenceGuard $after
        $data.Differences = $after.Differences
        $data.Inconclusive += $after.Inconclusive
        $data.NetworkUnchanged = ($after.Passed -eq $true)
        if ((Get-CoexistenceCli) -ne $cli) { throw 'Install changed' }
        $last = Get-CoexistenceWorker $cli $mainImage
        $data.SameWorker = Test-CoexistenceWorker $worker $last
        $data.Passed = Test-CoexistenceEvidence $data
    } catch { $data.Inconclusive += $stage }
    finally {
        foreach ($item in $run, $worker, $last) { if ($item) { $item.Process.Dispose() } }
    }
    return [pscustomobject]$data
}

$result = if ($AllowNetwork) { Invoke-CoexistenceOnline } else { Get-CoexistenceSnapshot -BaselinePath $BaselinePath }
$json = $result | ConvertTo-Json -Depth 5
# Keep localized levels intact across a Windows PowerShell OEM console and pwsh.
[regex]::Replace($json, '[^\x00-\x7f]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
