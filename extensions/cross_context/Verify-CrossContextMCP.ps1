# Verify local MCP implementation and exercise 50 HTTP task exchanges.
# Runs no real provider API or WebUI login. No project working-directory change.
param(
    [switch]$SkipHttpBenchmark
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$python = Join-Path $root ".runtime\mcp-venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    throw "Run Setup-CrossContextMCP.ps1 first"
}
Write-Output "Running local unit, protocol, signed JWT and live HTTP loopback tests..."
& $python (Join-Path $root "verify_cross_context.py")
if ($LASTEXITCODE -ne 0) { throw "Unit/protocol tests failed" }
if (-not $SkipHttpBenchmark) {
    Write-Output "Running 50 live HTTP task round trips with test-only tokens..."
    & $python (Join-Path $root "benchmark_http_protocol.py")
    if ($LASTEXITCODE -ne 0) { throw "HTTP benchmark failed" }
}
Write-Output "Local verification complete. Live account/remote OAuth validation remains separate."
