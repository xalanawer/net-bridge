# SPDX-License-Identifier: GPL-3.0-or-later
# Run from a non-elevated PowerShell session with an active managed profile.
[CmdletBinding()]
param(
    [ValidateRange(1,4320)][int]$Minutes = 1440,
    [ValidateRange(15,3600)][int]$IntervalSeconds = 120,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]*$')][string]$SshHost = 'proxy',
    [string]$Output = (Join-Path $env:TEMP ("netbridge-soak-" + [guid]::NewGuid() + ".csv"))
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Output) { throw 'Choose a new CSV file.' }
$ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
if (!(Test-Path -LiteralPath $ssh -PathType Leaf)) { throw "Windows OpenSSH client not found at $ssh" }
$outputPath = [IO.Path]::GetFullPath($Output)
$probe = Join-Path $env:TEMP ("nb-test-" + [guid]::NewGuid() + ".exe")
$previous = $env:NETBRIDGE_LIVE_MANAGED
function Parse-RemoteBytes([string]$raw) {
    if ($raw -match '^\d+$') {
        $v = [uint64]$raw
        if ($v -lt [uint64][long]::MaxValue) { return [long]$v }
    }
    return $null
}
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    & go test -c -tags netbridge_integration -o $probe .
    if ($LASTEXITCODE) { throw 'Cannot compile the live probe.' }
    $env:NETBRIDGE_LIVE_MANAGED = '1'
    $targetLine = (& $ssh -G $SshHost 2>$null | Select-String '^hostname ' | Select-Object -First 1)
    if (!$targetLine) { throw "Could not resolve SSH HostName for '$SshHost'." }
    $target = $targetLine.Line.Substring(9).Trim()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $cycle = $failures = $consecutive = 0
    $previousTunnel = $null
    $disconnects = $reconnects = 0
    Write-Output $outputPath
    do {
        $cycle++
        $sample = $timer.Elapsed.TotalSeconds
        $remote = @(& $ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=6 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 $SshHost 'systemctl is-active netbridge-selfhost netbridge-selfhost-dns; systemctl show -p MemoryCurrent --value netbridge-selfhost; systemctl show -p MemoryCurrent --value netbridge-selfhost-dns; dig @127.0.0.1 -p 28054 example.com A +time=2 +tries=1 +noall +stats +comments' 2>$null)
        $healthy = ($LASTEXITCODE -eq 0 -and $remote.Count -ge 5 -and $remote[0] -eq 'active' -and $remote[1] -eq 'active' -and ($remote -match 'status: NOERROR'))
        $svcBytes = if ($healthy) { Parse-RemoteBytes $remote[2] } else { $null }
        $dnsBytes = if ($healthy) { Parse-RemoteBytes $remote[3] } else { $null }
        $dns = [regex]::Match(($remote -join ' '),'Query time: (\d+)').Groups[1].Value
        $ping = [Net.NetworkInformation.Ping]::new()
        try {
            $rtts = @(1..4 | ForEach-Object {
                try { $reply = $ping.Send($target,1500); if ($reply.Status -eq 'Success') { $reply.RoundtripTime } } catch {}
            })
        } finally { $ping.Dispose() }
        $diffs = @(for ($i=1; $i -lt $rtts.Count; $i++) { [math]::Abs($rtts[$i]-$rtts[$i-1]) })
        $result = (& $probe '-test.v' '-test.run=^TestManagedRelayLive$' '-test.timeout=70s' 2>&1 | Out-String)
        $ok = $LASTEXITCODE -eq 0 -and $result.Contains('--- PASS: TestManagedRelayLive')
        $stats = [regex]::Match($result, 'relay_ms=(\d+) goroutines=(\d+)')
        if (!$ok -or !$healthy) { $failures++; $consecutive++ } else { $consecutive=0 }
        $apps = @(Get-Process -Name NetBridge,netbridge-sing-box,sing-box -ErrorAction SilentlyContinue)
        $ids = @($apps.Id)
        $logs = @(Get-ChildItem "$env:LOCALAPPDATA\NetBridge" -File -Filter '*.log' -ErrorAction SilentlyContinue)
        $tun = Get-NetAdapter -Name NetBridge -ErrorAction SilentlyContinue
        $up = ($tun.Status -eq 'Up')
        if ($previousTunnel -eq $true -and -not $up) { $disconnects++ }
        if ($previousTunnel -eq $false -and $up -and $disconnects -gt 0) { $reconnects++ }
        $previousTunnel = $up
        [pscustomobject]@{
            UTC=[datetime]::UtcNow.ToString('o'); Seconds=[int]$timer.Elapsed.TotalSeconds
            Cycle=$cycle; Errors=$failures; RelayOK=$ok; VPSandDNS=$healthy
            ServiceBytes=$svcBytes; DNSBytes=$dnsBytes
            TunnelUp=$up; Disconnects=$disconnects; Reconnects=$reconnects
            HTTPSCycleMs=$stats.Groups[1].Value; ProbeGoroutines=$stats.Groups[2].Value
            UDPConfirmed=$result.Contains('STUN confirmed'); DNSms=$dns; ICMPDropPct=25*(4-$rtts.Count)
            JitterMs=($diffs | Measure-Object -Average).Average
            WorkingSet=($apps | Measure-Object WorkingSet64 -Sum).Sum
            Handles=($apps | Measure-Object Handles -Sum).Sum
            CPUSeconds=($apps | Measure-Object CPU -Sum).Sum
            TCP=@(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object OwningProcess -In $ids).Count
            UDP=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object OwningProcess -In $ids).Count
            LogBytes=($logs | Measure-Object Length -Sum).Sum
        } | Export-Csv -NoTypeInformation -Encoding UTF8 -LiteralPath $outputPath -Append
        if ($consecutive -ge 3 -or ($null -ne $svcBytes -and $svcBytes -gt 112MB) -or ($null -ne $dnsBytes -and $dnsBytes -gt 84MB)) { throw 'Stopped on service errors or memory threshold.' }
        $remain = [Math]::Min(60*$Minutes, $sample + $IntervalSeconds) - $timer.Elapsed.TotalSeconds
        if ($remain -gt 0) { Start-Sleep -Seconds ([math]::Ceiling($remain)) }
    } while ($timer.Elapsed.TotalMinutes -lt $Minutes -and !(Test-Path -LiteralPath "$outputPath.stop"))
    Write-Output "Elapsed seconds $([int]$timer.Elapsed.TotalSeconds), cycles $cycle, errors $failures"
    if ($failures) { throw 'Some cycles failed. See CSV.' }
} finally {
    $env:NETBRIDGE_LIVE_MANAGED = $previous
    Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
    Pop-Location
}
