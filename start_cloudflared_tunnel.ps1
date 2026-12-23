param(
    [string]$TokenPath = (Join-Path $env:LOCALAPPDATA "WindowsGeminiMCP\cf-tunnel.token"),
    [string]$LogPath = (Join-Path $env:LOCALAPPDATA "WindowsGeminiMCP\cloudflared.log"),
    [string]$CloudflaredExe = (Join-Path $env:USERPROFILE "scoop\apps\cloudflared\current\cloudflared.exe"),
    [string]$MetricsAddr = "127.0.0.1:20241"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $TokenPath)) {
    throw "Cloudflare tunnel token file not found: $TokenPath"
}
if (-not (Test-Path -LiteralPath $CloudflaredExe)) {
    $shim = Join-Path $env:USERPROFILE "scoop\shims\cloudflared.exe"
    if (Test-Path -LiteralPath $shim) {
        $CloudflaredExe = $shim
    } else {
        $cmd = Get-Command cloudflared.exe -ErrorAction SilentlyContinue
        if ($cmd) {
            $CloudflaredExe = $cmd.Source
        } else {
            throw "cloudflared.exe not found at $CloudflaredExe"
        }
    }
}

$token = (Get-Content -LiteralPath $TokenPath -Raw -Encoding UTF8).Trim()
if ([string]::IsNullOrWhiteSpace($token)) {
    throw "Cloudflare tunnel token file is empty: $TokenPath"
}

$logDir = Split-Path -Parent $LogPath
if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}
try {
    $logInfo = Get-Item -LiteralPath $LogPath -ErrorAction SilentlyContinue
    if ($logInfo -and $logInfo.Length -gt 10MB) {
        Move-Item -LiteralPath $LogPath -Destination "$LogPath.1" -Force
    }
}
catch {
    # Non-fatal if another instance holds the log briefly.
}

# Avoid proxy interference for Cloudflare edge connections
$env:HTTP_PROXY = ""
$env:HTTPS_PROXY = ""
$env:ALL_PROXY = ""
$env:NO_PROXY = "*"
$env:TUNNEL_TOKEN = $token

$exitCode = 0
try {
    & $CloudflaredExe tunnel --no-autoupdate --protocol http2 --metrics $MetricsAddr --logfile $LogPath run
    $exitCode = $LASTEXITCODE
}
finally {
    Remove-Item Env:TUNNEL_TOKEN -ErrorAction SilentlyContinue
    Remove-Variable token -ErrorAction SilentlyContinue
}
exit $exitCode
