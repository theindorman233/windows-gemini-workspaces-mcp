#Requires -Version 7.0
# One-shot watchdog for the live MCP service on 127.0.0.1:8766.
# Registered as scheduled task "WindowsGeminiMcpLiveGuard", fires every minute:
# verifies TCP listener + app-level HTTP health, rotates oversized logs, and
# periodically checks public endpoint reachability.
param(
    [int]$Port = 8766,
    [string]$TaskName = 'WindowsGeminiMcpLive',
    [int]$StartupGraceSeconds = 60,
    [string]$PublicHost = $env:MCP_PUBLIC_HOST,
    [int]$FunnelCheckIntervalSeconds = 300,
    [string]$TunnelTaskName = 'WindowsGeminiMcpTunnel',
    [string]$TunnelMetricsAddr = '127.0.0.1:20241'
)

$ErrorActionPreference = 'Continue'
$logDir = Join-Path $env:LOCALAPPDATA 'WindowsGeminiMCP'
New-Item -ItemType Directory -Force -Path $logDir -ErrorAction SilentlyContinue | Out-Null
$log = Join-Path $logDir 'guard.log'
$funnelStamp = Join-Path $logDir 'guard-funnel.ts'
$funnelFails = Join-Path $logDir 'guard-funnel.fails'
$tunnelFails = Join-Path $logDir 'guard-tunnel.fails'

function Write-GuardLog {
    param([string]$Message)
    Add-Content -LiteralPath $log -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -ErrorAction SilentlyContinue
}

# Rotate guard.log (>5 MB). server.log is rotated cleanly by start_live_task.ps1
# after stopping the old Python process so open handles are never truncated in-place.
try {
    $guardInfo = Get-Item -LiteralPath $log -ErrorAction SilentlyContinue
    if ($guardInfo -and $guardInfo.Length -gt 5MB) {
        Move-Item -LiteralPath $log -Destination "$log.1" -Force -ErrorAction Stop
    }
}
catch {
    # Non-fatal if guard.log is momentarily busy.
}

function Test-PortListening {
    param([int]$TargetPort)
    $listeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
    return @($listeners | Where-Object { $_.Port -eq $TargetPort }).Count -gt 0
}

function Test-AppHealthy {
    param([int]$TargetPort, [string]$HostHeader)
    if (-not (Test-PortListening -TargetPort $TargetPort)) { return $false }
    try {
        $uri = "http://127.0.0.1:$TargetPort/healthz"
        $resp = Invoke-WebRequest -Uri $uri -Headers @{ Host = $HostHeader } -TimeoutSec 3 -SkipHttpErrorCheck -NoProxy
        if ($resp.StatusCode -eq 200) { return $true }
        if ($resp.StatusCode -eq 404) {
            # Backward compatibility for pre-restart server instances without /healthz.
            $fallbackUri = "http://127.0.0.1:$TargetPort/.well-known/oauth-authorization-server"
            $fallback = Invoke-WebRequest -Uri $fallbackUri -Headers @{ Host = $HostHeader } -TimeoutSec 3 -SkipHttpErrorCheck -NoProxy
            return ($fallback.StatusCode -eq 200)
        }
        return $false
    }
    catch {
        return $false
    }
}

function Test-TunnelReady {
    param([string]$MetricsAddr)
    if (-not $MetricsAddr) { return $false }
    try {
        $resp = Invoke-WebRequest -Uri "http://$MetricsAddr/ready" -TimeoutSec 3 -SkipHttpErrorCheck -NoProxy
        if ($resp.StatusCode -ne 200) { return $false }
        $body = $resp.Content
        if ($body) {
            $parsed = $body | ConvertFrom-Json -ErrorAction SilentlyContinue
            if ($parsed -and $null -ne $parsed.readyConnections) {
                return ([int]$parsed.readyConnections -ge 1)
            }
        }
        return $true
    }
    catch {
        return $false
    }
}

function Ensure-TunnelHealthy {
    param([string]$TargetTaskName, [string]$MetricsAddr, [int]$GraceSeconds)
    if (-not $TargetTaskName -or -not $MetricsAddr) { return $true }
    $tunnelTask = Get-ScheduledTask -TaskName $TargetTaskName -ErrorAction SilentlyContinue
    if (-not $tunnelTask -or $tunnelTask.State -eq 'Disabled') { return $true }

    if (Test-TunnelReady -MetricsAddr $MetricsAddr) {
        $prevFails = 0
        if (Test-Path -LiteralPath $tunnelFails) {
            $raw = (Get-Content -LiteralPath $tunnelFails -Raw -ErrorAction SilentlyContinue)
            if ($raw -and $raw.Trim() -match '^\d+$') { $prevFails = [int]$raw.Trim() }
        }
        if ($prevFails -gt 0) {
            Set-Content -LiteralPath $tunnelFails -Value '0' -ErrorAction SilentlyContinue
            Write-GuardLog ("Tunnel ready recovered after {0} failed check(s)" -f $prevFails)
        }
        return $true
    }

    # Respect startup grace if the tunnel task just started.
    $taskInfo = Get-ScheduledTaskInfo -TaskName $TargetTaskName -ErrorAction SilentlyContinue
    if ($tunnelTask.State -eq 'Running' -and $taskInfo -and $taskInfo.LastRunTime -gt [DateTime]::MinValue) {
        $ageSeconds = ((Get-Date) - $taskInfo.LastRunTime).TotalSeconds
        if ($ageSeconds -ge 0 -and $ageSeconds -lt $GraceSeconds) { return $false }
    }

    $failCount = 0
    if (Test-Path -LiteralPath $tunnelFails) {
        $raw = (Get-Content -LiteralPath $tunnelFails -Raw -ErrorAction SilentlyContinue)
        if ($raw -and $raw.Trim() -match '^\d+$') { $failCount = [int]$raw.Trim() }
    }
    $failCount++
    Set-Content -LiteralPath $tunnelFails -Value ([string]$failCount) -ErrorAction SilentlyContinue
    if ($failCount -lt 2) { return $false }

    $prevState = $tunnelTask.State
    Stop-ScheduledTask -TaskName $TargetTaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    # Clean up any orphaned cloudflared child belonging to our tunnel config.
    $cfProcs = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue
    foreach ($proc in $cfProcs) {
        if ($proc.CommandLine -like '*WindowsGeminiMCP*' -or $proc.CommandLine -like "*$MetricsAddr*") {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
    # Wait briefly for task state to leave Running so MultipleInstancesPolicy=IgnoreNew does not drop Start-ScheduledTask.
    $stopDeadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $stopDeadline) {
        $cur = Get-ScheduledTask -TaskName $TargetTaskName -ErrorAction SilentlyContinue
        if (-not $cur -or $cur.State -ne 'Running') { break }
        Start-Sleep -Milliseconds 250
    }
    Start-ScheduledTask -TaskName $TargetTaskName -ErrorAction SilentlyContinue

    $deadline = (Get-Date).AddSeconds(20)
    $recovered = $false
    while ((Get-Date) -lt $deadline) {
        if (Test-TunnelReady -MetricsAddr $MetricsAddr) { $recovered = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if ($recovered) {
        Set-Content -LiteralPath $tunnelFails -Value '0' -ErrorAction SilentlyContinue
    }
    Write-GuardLog ("tunnel restart from state={0} recovered={1} (fails={2})" -f $prevState, $recovered, $failCount)
    return $recovered
}

function Test-FunnelPeriodic {
    param([string]$HostHeader, [int]$IntervalSeconds, [bool]$TunnelReady = $true)
    if (-not $HostHeader) { return }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $last = 0L
    if (Test-Path -LiteralPath $funnelStamp) {
        $raw = (Get-Content -LiteralPath $funnelStamp -Raw -ErrorAction SilentlyContinue)
        if ($raw -and $raw.Trim() -match '^\d+$') { $last = [int64]$raw.Trim() }
    }
    if (($now - $last) -lt $IntervalSeconds) { return }
    Set-Content -LiteralPath $funnelStamp -Value ([string]$now) -ErrorAction SilentlyContinue

    $probeOk = $false
    $lastError = ''
    $latencyMs = 0
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $resp = Invoke-WebRequest -Uri "https://$HostHeader/healthz" -TimeoutSec 10 -SkipHttpErrorCheck -NoProxy
            if ($resp.StatusCode -eq 200) {
                $sw.Stop()
                $latencyMs = [int]$sw.ElapsedMilliseconds
                $probeOk = $true
                break
            }
            if ($resp.StatusCode -eq 404) {
                $fallback = Invoke-WebRequest -Uri "https://$HostHeader/.well-known/oauth-authorization-server" -TimeoutSec 10 -SkipHttpErrorCheck -NoProxy
                $sw.Stop()
                $latencyMs = [int]$sw.ElapsedMilliseconds
                if ($fallback.StatusCode -eq 200) {
                    $probeOk = $true
                    break
                }
                $lastError = ("HTTP {0}" -f $fallback.StatusCode)
            }
            else {
                $sw.Stop()
                $latencyMs = [int]$sw.ElapsedMilliseconds
                $lastError = ("HTTP {0}" -f $resp.StatusCode)
            }
        }
        catch {
            $sw.Stop()
            $latencyMs = [int]$sw.ElapsedMilliseconds
            $ex = $_.Exception
            $inner = if ($ex.InnerException) { $ex.InnerException.Message } else { '' }
            $lastError = if ($inner -and $inner -ne $ex.Message) { "{0} ({1})" -f $ex.Message, $inner } else { $ex.Message }
        }
        if ($attempt -lt 2) { Start-Sleep -Seconds 2 }
    }

    $failCount = 0
    if (Test-Path -LiteralPath $funnelFails) {
        $rawFails = (Get-Content -LiteralPath $funnelFails -Raw -ErrorAction SilentlyContinue)
        if ($rawFails -and $rawFails.Trim() -match '^\d+$') { $failCount = [int]$rawFails.Trim() }
    }
    if ($probeOk) {
        if ($failCount -gt 0) {
            Set-Content -LiteralPath $funnelFails -Value '0' -ErrorAction SilentlyContinue
            Write-GuardLog ("Public endpoint recovered after {0} failed check(s) (latency={1}ms)" -f $failCount, $latencyMs)
        }
        else {
            Write-GuardLog ("Public endpoint ok (latency={0}ms)" -f $latencyMs)
        }
        return
    }
    $failCount++
    Set-Content -LiteralPath $funnelFails -Value ([string]$failCount) -ErrorAction SilentlyContinue
    if ($failCount -ge 2) {
        $isDns = ($lastError -match '不知道这样的主机|No such host|NameResolutionFailure')
        $tag = if ($isDns -and $TunnelReady) { 'INFO: Local DNS resolution failed while tunnel is ready' } else { 'WARNING: Public endpoint probe failed' }
        Write-GuardLog ("{0} ({1} consecutive checks, tunnel_ready={2}, latency={3}ms): {4}" -f $tag, $failCount, $TunnelReady, $latencyMs, $lastError)
    }
}

$healthy = Test-AppHealthy -TargetPort $Port -HostHeader $PublicHost
if (-not $healthy) {
    # Retry once after 2 seconds to avoid restarting on a transient GC/CPU hiccup.
    Start-Sleep -Seconds 2
    $healthy = Test-AppHealthy -TargetPort $Port -HostHeader $PublicHost
}

if ($healthy) {
    $tunnelOk = Ensure-TunnelHealthy -TargetTaskName $TunnelTaskName -MetricsAddr $TunnelMetricsAddr -GraceSeconds $StartupGraceSeconds
    Test-FunnelPeriodic -HostHeader $PublicHost -IntervalSeconds $FunnelCheckIntervalSeconds -TunnelReady $tunnelOk
    exit 0
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-GuardLog "task '$TaskName' not found"
    exit 1
}

if ($task.State -eq 'Running') {
    $mainInfo = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($mainInfo -and $mainInfo.LastRunTime -gt [DateTime]::MinValue) {
        $ageSeconds = ((Get-Date) - $mainInfo.LastRunTime).TotalSeconds
        if ($ageSeconds -ge 0 -and $ageSeconds -lt $StartupGraceSeconds) { exit 0 }
    }
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue

$deadline = (Get-Date).AddSeconds(60)
$recovered = $false
while ((Get-Date) -lt $deadline) {
    if (Test-AppHealthy -TargetPort $Port -HostHeader $PublicHost) { $recovered = $true; break }
    Start-Sleep -Milliseconds 500
}

Write-GuardLog ("restart from state={0} recovered={1}" -f $task.State, $recovered)
if (-not $recovered) { exit 1 }
[void](Ensure-TunnelHealthy -TargetTaskName $TunnelTaskName -MetricsAddr $TunnelMetricsAddr -GraceSeconds $StartupGraceSeconds)
