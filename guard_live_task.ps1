#Requires -Version 7.0
# One-shot watchdog for the live MCP service on 127.0.0.1:8766.
# Registered as scheduled task "WindowsGeminiMcpLiveGuard", fires every minute:
# verifies TCP listener + app-level HTTP health, rotates oversized logs, and
# periodically checks public Tailscale Funnel reachability.
param(
    [int]$Port = 8766,
    [string]$TaskName = 'WindowsGeminiMcpLive',
    [int]$StartupGraceSeconds = 60,
    [string]$PublicHost = $env:MCP_PUBLIC_HOST,
    [int]$FunnelCheckIntervalSeconds = 300
)

$ErrorActionPreference = 'SilentlyContinue'
$logDir = Join-Path $env:LOCALAPPDATA 'WindowsGeminiMCP'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'guard.log'
$serverLog = Join-Path $logDir 'server.log'
$funnelStamp = Join-Path $logDir 'guard-funnel.ts'
$funnelFails = Join-Path $logDir 'guard-funnel.fails'

function Write-GuardLog {
    param([string]$Message)
    Add-Content -LiteralPath $log -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message)
}

# Rotate guard.log (>5 MB) and server.log (>10 MB) to prevent unbounded disk growth.
$guardInfo = Get-Item -LiteralPath $log -ErrorAction SilentlyContinue
if ($guardInfo -and $guardInfo.Length -gt 5MB) {
    Move-Item -LiteralPath $log -Destination "$log.1" -Force
}
$serverInfo = Get-Item -LiteralPath $serverLog -ErrorAction SilentlyContinue
if ($serverInfo -and $serverInfo.Length -gt 10MB) {
    Copy-Item -LiteralPath $serverLog -Destination "$serverLog.1" -Force
    Clear-Content -LiteralPath $serverLog -ErrorAction SilentlyContinue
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
        $uri = "http://127.0.0.1:$TargetPort/.well-known/oauth-protected-resource"
        $resp = Invoke-WebRequest -Uri $uri -Headers @{ Host = $HostHeader } -TimeoutSec 3 -SkipHttpErrorCheck
        return ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 500)
    }
    catch {
        return $false
    }
}

function Test-FunnelPeriodic {
    param([string]$HostHeader, [int]$IntervalSeconds)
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
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        try {
            $resp = Invoke-WebRequest -Uri "https://$HostHeader/.well-known/oauth-protected-resource" -TimeoutSec 10 -SkipHttpErrorCheck
            if ($resp.StatusCode -lt 500) {
                $probeOk = $true
                break
            }
            $lastError = ("HTTP {0}" -f $resp.StatusCode)
        }
        catch {
            $lastError = $_.Exception.Message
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
        }
        return
    }
    $failCount++
    Set-Content -LiteralPath $funnelFails -Value ([string]$failCount) -ErrorAction SilentlyContinue
    if ($failCount -ge 2) {
        Write-GuardLog ("WARNING: Tailscale Funnel probe failed {0} consecutive checks while local app is healthy: {1}" -f $failCount, $lastError)
    }
}

$healthy = Test-AppHealthy -TargetPort $Port -HostHeader $PublicHost
if ($healthy) {
    Test-FunnelPeriodic -HostHeader $PublicHost -IntervalSeconds $FunnelCheckIntervalSeconds
    exit 0
}

# Retry once after 2 seconds to avoid restarting on a transient GC/CPU hiccup.
Start-Sleep -Seconds 2
if (Test-AppHealthy -TargetPort $Port -HostHeader $PublicHost) {
    exit 0
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-GuardLog "task '$TaskName' not found"
    exit 1
}

if ($task.State -eq 'Running') {
    $ageSeconds = ((Get-Date) - (Get-ScheduledTaskInfo -TaskName $TaskName).LastRunTime).TotalSeconds
    if ($ageSeconds -lt $StartupGraceSeconds) { exit 0 }
    Stop-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 2
}

Start-ScheduledTask -TaskName $TaskName

$deadline = (Get-Date).AddSeconds(60)
$recovered = $false
while ((Get-Date) -lt $deadline) {
    if (Test-AppHealthy -TargetPort $Port -HostHeader $PublicHost) { $recovered = $true; break }
    Start-Sleep -Milliseconds 500
}

Write-GuardLog ("restart from state={0} recovered={1}" -f $task.State, $recovered)
if (-not $recovered) { exit 1 }
