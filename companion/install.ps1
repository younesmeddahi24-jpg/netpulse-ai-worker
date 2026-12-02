# NetPulse AI (by Zytron) — Windows 1-Click Auto-Installer & Launcher
$ErrorActionPreference = "Stop"

Write-Host "======================================================" -ForegroundColor Cyan
Write-Host " NetPulse AI Companion Installer (Windows)" -ForegroundColor Cyan
Write-Host "======================================================" -ForegroundColor Cyan

function Test-ToolPresent($CommandName, $FallbackPaths) {
    if (Get-Command $CommandName -ErrorAction SilentlyContinue) { return $true }
    foreach ($p in $FallbackPaths) {
        if (Test-Path $p) { return $true }
    }
    return $false
}

$nmapPaths = @("C:\Program Files (x86)\Nmap\nmap.exe", "C:\Program Files\Nmap\nmap.exe")
$tsharkPaths = @("C:\Program Files\Wireshark\tshark.exe", "C:\Program Files (x86)\Wireshark\tshark.exe")

if (-not (Test-ToolPresent "nmap" $nmapPaths)) {
    Write-Host "[1/3] Installing Nmap via winget..." -ForegroundColor Yellow
    winget install -e --id Insecure.Nmap --accept-package-agreements --accept-source-agreements
} else {
    Write-Host "[1/3] Nmap already installed." -ForegroundColor Green
}

if (-not (Test-ToolPresent "tshark" $tsharkPaths)) {
    Write-Host "[2/3] Installing Wireshark (tshark) via winget..." -ForegroundColor Yellow
    winget install -e --id WiresharkFoundation.Wireshark --accept-package-agreements --accept-source-agreements
} else {
    Write-Host "[2/3] Wireshark (tshark) already installed." -ForegroundColor Green
}

if (-not (Get-Command "node" -ErrorAction SilentlyContinue)) {
    Write-Error "Node.js is required to run netpulse-agent.js. Install Node.js LTS via 'winget install OpenJS.NodeJS.LTS'."
    exit 1
}

Write-Host "[3/3] Starting NetPulse Companion on http://127.0.0.1:47890 ..." -ForegroundColor Cyan
node "$PSScriptRoot\netpulse-agent.js"
