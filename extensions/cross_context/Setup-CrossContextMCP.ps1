# Install official MCP HTTP dependencies in the project-only virtual environment.
# Does not change the working directory, global Python or Serena/Tunnel settings.
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$venv = Join-Path $root ".runtime\mcp-venv"
$python = Join-Path $venv "Scripts\python.exe"
$requirements = Join-Path $root "requirements-http.txt"

$uv = Get-Command uv -ErrorAction Stop
if (-not (Test-Path -LiteralPath $python)) {
    & $uv.Source venv --python 3.13 $venv
    if ($LASTEXITCODE -ne 0) { throw "Unable to create isolated Python environment" }
}
& $uv.Source pip install --python $python -r $requirements
if ($LASTEXITCODE -ne 0) { throw "Unable to install pinned MCP dependencies" }
& $python -c "from importlib.metadata import version; print('mcp', version('mcp')); print('PyJWT', version('PyJWT'))"
if ($LASTEXITCODE -ne 0) { throw "HTTP dependency validation failed" }
