<#
.SYNOPSIS
    Safe Tier 1 Workstation launcher for WebUI Control AI (Loopback-only).
.DESCRIPTION
    Starts the local Dashboard (127.0.0.1:8765) and, when explicitly provisioned
    with distinct credentials, optionally starts the Authenticated CDP Extension
    Relay (127.0.0.1:9222).

    Security invariants:
    - Never embeds or writes hardcoded credentials.
    - Never weakens ActionPolicy, CSRF, or Basic Auth requirements.
    - Strictly binds to 127.0.0.1 (never exposes to LAN/WAN).
    - Never touches reserved Serena port 9121 or protected workspaces.
#>
[CmdletBinding()]
param(
    [int]$DashboardPort = 8765,
    [int]$RelayPort = 9222,
    [switch]$WithRelay,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ReservedPorts = @(9121, 19322)
if ($ReservedPorts -contains $DashboardPort) {
    throw "Refusing to bind Dashboard to reserved port $DashboardPort."
}
if ($WithRelay -and ($ReservedPorts -contains $RelayPort -or $RelayPort -eq $DashboardPort)) {
    throw "Refusing to bind Extension Relay to reserved or conflicting port $RelayPort."
}

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

function Resolve-Python314 {
    $candidates = @()
    if ($env:ORCHESTRA_PYTHON) { $candidates += $env:ORCHESTRA_PYTHON }
    $candidates += "C:\Python314\python.exe"
    foreach ($py in $candidates) {
        if (Test-Path $py) {
            & $py -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 14) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return $py }
        }
    }
    throw "Python 3.14+ is required (set ORCHESTRA_PYTHON or install C:\Python314\python.exe)."
}

$PythonExe = Resolve-Python314
$env:PYTHONPATH = "$RepoRoot;$($env:PYTHONPATH)"
$env:PYTHONUTF8 = "1"

Write-Host "=== WebUI Control AI - Tier 1 Workstation (127.0.0.1 only) ===" -ForegroundColor Cyan
Write-Host "RepoRoot      : $RepoRoot"
Write-Host "Python        : $PythonExe"
Write-Host "Dashboard URL : http://127.0.0.1:$DashboardPort/"
Write-Host "Operator Auth : Basic (username: operator, key from env or .runtime\keys\operator.key)"

if ($WithRelay) {
    $missing = @()
    foreach ($varName in @("ORCHESTRA_CDP_EXTENSION_ID", "ORCHESTRA_CDP_BRIDGE_TOKEN", "ORCHESTRA_CDP_WORKER_TOKEN")) {
        $val = [Environment]::GetEnvironmentVariable($varName)
        if ([string]::IsNullOrWhiteSpace($val)) { $missing += $varName }
    }
    if ($missing.Count -gt 0) {
        throw "Authenticated CDP Relay requires pre-provisioned env vars (never hardcoded): $($missing -join ', '). See SECURITY_SETUP.md."
    }
    if ($env:ORCHESTRA_CDP_BRIDGE_TOKEN -eq $env:ORCHESTRA_CDP_WORKER_TOKEN) {
        throw "ORCHESTRA_CDP_BRIDGE_TOKEN and ORCHESTRA_CDP_WORKER_TOKEN must be distinct credentials."
    }
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        throw "Node.js is required to run cdp_extension_relay.cjs."
    }
    Write-Host "Relay Endpoint: http://127.0.0.1:$RelayPort/ (authenticated)"
}

if ($DryRun) {
    Write-Host "[DryRun] Preflight checks passed. No servers started." -ForegroundColor Green
    exit 0
}

$relayProc = $null
try {
    if ($WithRelay) {
        $relayScript = Join-Path $RepoRoot "src\workers\cdp_extension_relay.cjs"
        $relayProc = Start-Process -FilePath "node" -ArgumentList @($relayScript, "--port", "$RelayPort") -WorkingDirectory $RepoRoot -PassThru -NoNewWindow
        Write-Host "Started Authenticated Extension Relay (PID $($relayProc.Id)) on 127.0.0.1:$RelayPort" -ForegroundColor Green
    }

    & $PythonExe -m src.webui.dashboard_server --port $DashboardPort
    exit $LASTEXITCODE
} finally {
    if ($null -ne $relayProc -and -not $relayProc.HasExited) {
        Write-Host "Stopping Extension Relay (PID $($relayProc.Id))..."
        Stop-Process -Id $relayProc.Id -Force -ErrorAction SilentlyContinue
    }
}
