# Start the authenticated MCP resource server on 127.0.0.1 only.
# OAuth configuration MUST be supplied by the trusted operator.
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$python = Join-Path $root ".runtime\mcp-venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    throw "Install dependencies first with Setup-CrossContextMCP.ps1"
}

$required = @(
    "CROSS_CONTEXT_OIDC_ISSUER", "CROSS_CONTEXT_RESOURCE_URL",
    "CROSS_CONTEXT_JWKS_URI", "CROSS_CONTEXT_BINDINGS",
    "CROSS_CONTEXT_ALLOWED_TARGETS"
)
foreach ($key in $required) {
    $value = [Environment]::GetEnvironmentVariable($key, "Process")
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "Missing required trusted configuration: $key"
    }
}
if ($env:CROSS_CONTEXT_HOST -and $env:CROSS_CONTEXT_HOST -ne "127.0.0.1") {
    throw "Refusing non-loopback host. Use a separate approved HTTPS gateway/tunnel."
}
$port = if ($env:CROSS_CONTEXT_PORT) { [int]$env:CROSS_CONTEXT_PORT } else { 9122 }
if ($port -eq 8765 -or $port -eq 9121 -or $port -eq 19322) {
    throw "Refusing port collision with Dashboard, Serena or Moli"
}

& $python -B (Join-Path $root "cross_context_http.py")
exit $LASTEXITCODE
