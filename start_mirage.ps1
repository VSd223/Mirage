param(
    [ValidateSet("turbo", "voip", "xhttp", "download", "video", "stealth", "mobile", "direct")]
    [string]$Profile = "turbo",
    [switch]$SystemProxy
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

$ConfigMap = @{
    "turbo"    = Join-Path $Root "configs\client_turbo.json"
    "voip"     = Join-Path $Root "configs\client_voip.json"
    "xhttp"    = Join-Path $Root "configs\client_xhttp.json"
    "download" = Join-Path $Root "configs\client_download.json"
    "video"    = Join-Path $Root "configs\client_video.json"
    "stealth"  = Join-Path $Root "configs\client_stealth_tcp.json"
    "mobile"   = Join-Path $Root "configs\client_mobile_udp.json"
    "direct"   = Join-Path $Root "configs\client_direct_byedpi.json"
}

$CfgPath = $ConfigMap[$Profile]
$ExePath = Join-Path $Root "mirage.exe"
$RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

if ($SystemProxy) {
    Set-ItemProperty -Path $RegPath -Name ProxyEnable -Value 1
    Set-ItemProperty -Path $RegPath -Name ProxyServer -Value "127.0.0.1:10899"
    Write-Host "[MIRAGE] Windows System Proxy ENABLED (127.0.0.1:10899)" -ForegroundColor Green
}

Write-Host "[MIRAGE] Starting profile '$Profile' ($CfgPath)..." -ForegroundColor Cyan
Write-Host "[MIRAGE] Local SOCKS5 / HTTP Proxy: 127.0.0.1:10899" -ForegroundColor Yellow

try {
    & $ExePath client -c $CfgPath
}
finally {
    if ($SystemProxy) {
        Set-ItemProperty -Path $RegPath -Name ProxyEnable -Value 0
        Write-Host "`n[MIRAGE] Windows System Proxy DISABLED." -ForegroundColor Yellow
    }
}
