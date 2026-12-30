<#
.SYNOPSIS
    Safe Dedicated Browser Profile & Authenticated Extension Relay setup for Tier 1 Live E2E.
.DESCRIPTION
    Prepares an isolated Chromium/Edge profile under .runtime\cdp_browser_profile and
    cryptographically random local credentials under .runtime\keys (restricted via NTFS ACL
    to the current OS user only).

    Security invariants:
    - Never embeds or prints secret values to stdout, stderr, logs, or Git.
    - Never touches personal browser profiles or closes running user browsers.
    - Never exposes unauthenticated native CDP (--remote-debugging-port is NOT used).
    - Loopback-only (127.0.0.1) and refuses reserved ports (8765, 9121, 9122, 19322).
#>
[CmdletBinding()]
param(
    [ValidateSet("Init", "LaunchBrowser", "CopyBridgeToken", "DetectExtensionId", "SetExtensionId", "SelfTestRelay", "StartRelay", "CheckReadiness")]
    [string]$Action = "Init",
    [int]$RelayPort = 9222,
    [string]$ExtensionId = "",
    [switch]$RotateKeys,
    [switch]$Minimized,
    [switch]$CleanSession
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ReservedPorts = @(8765, 9121, 9122, 19322)
if ($RelayPort -lt 1024 -or $RelayPort -gt 65535 -or ($ReservedPorts -contains $RelayPort)) {
    throw "Refusing invalid or reserved RelayPort: $RelayPort"
}

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$RuntimeDir = Join-Path $RepoRoot ".runtime"
$ProfileDir = Join-Path $RuntimeDir "cdp_browser_profile"
$KeysDir = Join-Path $RuntimeDir "keys"
$ExtensionDir = Join-Path $RepoRoot "src\webui\cdp_extension"
$RelayScript = Join-Path $RepoRoot "src\workers\cdp_extension_relay.cjs"

$BridgeKeyPath = Join-Path $KeysDir "cdp_bridge.key"
$WorkerKeyPath = Join-Path $KeysDir "cdp_worker.key"
$SigningKeyPath = Join-Path $KeysDir "action_signing.key"
$ExtIdPath = Join-Path $KeysDir "cdp_extension_id.txt"

function New-UrlSafeSecret {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    $b64 = [Convert]::ToBase64String($bytes)
    return $b64.TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Protect-UserOnlyAcl([string]$Path) {
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    if (Test-Path -Path $Path -PathType Container) {
        & icacls $Path /inheritance:r /grant:r "${user}:(OI)(CI)F" 2>&1 | Out-Null
    } else {
        & icacls $Path /inheritance:r /grant:r "${user}:F" 2>&1 | Out-Null
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply user-only NTFS ACL to $Path (exit $LASTEXITCODE)"
    }
}

function Write-SecretFile([string]$Path, [string]$Value) {
    [System.IO.File]::WriteAllText($Path, $Value, [System.Text.UTF8Encoding]::new($false))
    Protect-UserOnlyAcl $Path
}

function Read-TrimmedFile([string]$Path) {
    if (-not (Test-Path $Path)) { return "" }
    return ([System.IO.File]::ReadAllText($Path, [System.Text.UTF8Encoding]::new($false))).Trim()
}

function Find-ChromiumBrowser {
    $candidates = @()
    if ($env:ORCHESTRA_BROWSER_EXE) { $candidates += $env:ORCHESTRA_BROWSER_EXE }
    $candidates += @(
        "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "C:\Program Files\Google\Chrome\Application\chrome.exe",
        "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    throw "No installed Chromium browser (Edge/Chrome/Brave) found. Set ORCHESTRA_BROWSER_EXE if installed elsewhere."
}

function Assert-RelayKeysReady {
    foreach ($p in @($BridgeKeyPath, $WorkerKeyPath, $SigningKeyPath)) {
        if (-not (Test-Path $p)) {
            throw "Missing local credential file: $p. Run '.\Setup-LiveE2E.ps1 -Action Init' first."
        }
    }
    $bridge = Read-TrimmedFile $BridgeKeyPath
    $worker = Read-TrimmedFile $WorkerKeyPath
    $signing = Read-TrimmedFile $SigningKeyPath
    $tokenRe = '^[A-Za-z0-9_-]{32,128}$'
    if ($bridge -notmatch $tokenRe -or $worker -notmatch $tokenRe -or $signing -notmatch $tokenRe) {
        throw "One or more credential files failed format validation (32-128 URL-safe chars)."
    }
    if ($bridge -eq $worker -or $bridge -eq $signing -or $worker -eq $signing) {
        throw "Credentials must be strictly distinct."
    }
    return @{
        BridgeToken = $bridge
        WorkerToken = $worker
        SigningKey  = $signing
    }
}

function Invoke-LoopbackJson {
    param(
        [string]$Uri,
        [string]$Method = "GET",
        [hashtable]$Headers = @{},
        [string]$Body = ""
    )
    $req = [System.Net.HttpWebRequest]::Create($Uri)
    $req.Method = $Method
    $req.Proxy = $null
    $req.AllowAutoRedirect = $false
    $req.Timeout = 4000
    foreach ($k in $Headers.Keys) {
        if ($k -ieq "Content-Type") {
            $req.ContentType = $Headers[$k]
        } else {
            $req.Headers.Add($k, $Headers[$k])
        }
    }
    if ($Body) {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
        $req.ContentLength = $bytes.Length
        $stream = $req.GetRequestStream()
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    }
    try {
        $resp = [System.Net.HttpWebResponse]$req.GetResponse()
        try {
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $text = $sr.ReadToEnd()
            $sr.Dispose()
            return @{ StatusCode = [int]$resp.StatusCode; Body = $text }
        } finally {
            $resp.Close()
        }
    } catch [System.Net.WebException] {
        $wResp = $_.Exception.Response
        if ($null -eq $wResp) { throw }
        $httpResp = [System.Net.HttpWebResponse]$wResp
        try {
            $sr = New-Object System.IO.StreamReader($httpResp.GetResponseStream())
            $text = $sr.ReadToEnd()
            $sr.Dispose()
            return @{ StatusCode = [int]$httpResp.StatusCode; Body = $text }
        } finally {
            $httpResp.Close()
        }
    }
}

function Find-InstalledExtensionId {
    $normExtDir = ([System.IO.Path]::GetFullPath($ExtensionDir)).TrimEnd('\').ToLowerInvariant()
    $prefFiles = @(
        (Join-Path $ProfileDir "Default\Preferences"),
        (Join-Path $ProfileDir "Default\Secure Preferences")
    )
    foreach ($pf in $prefFiles) {
        if (-not (Test-Path $pf)) { continue }
        try {
            $json = Get-Content -Path $pf -Raw -Encoding UTF8 | ConvertFrom-Json
            $settings = $json.extensions.settings
            if ($null -eq $settings) { continue }
            foreach ($prop in $settings.PSObject.Properties) {
                $id = $prop.Name
                $entry = $prop.Value
                if ($id -match '^[a-p]{32}$' -and $null -ne $entry -and $entry.PSObject.Properties['path'] -and $entry.path) {
                    $entryPath = ([System.IO.Path]::GetFullPath([string]$entry.path)).TrimEnd('\').ToLowerInvariant()
                    if ($entryPath -eq $normExtDir) {
                        return $id
                    }
                }
            }
        } catch {
            # Ignore parse error while browser is flushing Preferences
        }
    }
    return ""
}

switch ($Action) {
    "Init" {
        New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
        New-Item -ItemType Directory -Path $KeysDir -Force | Out-Null
        Protect-UserOnlyAcl $KeysDir

        $generated = @()
        $specs = @(
            @{ Name = "ORCHESTRA_CDP_BRIDGE_TOKEN"; Path = $BridgeKeyPath },
            @{ Name = "ORCHESTRA_CDP_WORKER_TOKEN"; Path = $WorkerKeyPath },
            @{ Name = "ORCHESTRA_ACTION_SIGNING_KEY"; Path = $SigningKeyPath }
        )
        foreach ($s in $specs) {
            if ($RotateKeys -or -not (Test-Path $s.Path)) {
                $secret = New-UrlSafeSecret
                Write-SecretFile -Path $s.Path -Value $secret
                $generated += $s.Name
            } else {
                Protect-UserOnlyAcl $s.Path
            }
        }

        $null = Assert-RelayKeysReady
        $manifest = Get-Content (Join-Path $ExtensionDir "manifest.json") -Raw -Encoding UTF8 | ConvertFrom-Json
        $browserExe = Find-ChromiumBrowser
        & git -C $RepoRoot check-ignore -q ".runtime/cdp_browser_profile" 2>$null
        $ignProfile = ($LASTEXITCODE -eq 0)
        & git -C $RepoRoot check-ignore -q ".runtime/keys/cdp_bridge.key" 2>$null
        $ignKeys = ($LASTEXITCODE -eq 0)
        $gitIgnored = ($ignProfile -and $ignKeys)

        Write-Host "=== Dedicated Browser Profile & Security Credentials Initialized ===" -ForegroundColor Cyan
        Write-Host "Dedicated Profile : $ProfileDir (isolated, personal browser untouched)"
        Write-Host "Keys Directory    : $KeysDir (NTFS user-only ACL applied)"
        Write-Host "Git Ignored       : $gitIgnored"
        Write-Host "Browser Detected  : $browserExe"
        Write-Host "Extension Source  : $ExtensionDir (manifest v$($manifest.version))"
        Write-Host "Generated Keys    : $(if ($generated.Count -gt 0) { $generated -join ', ' } else { 'all 3 already present (validated, distinct, untouched)' })"
        Write-Host "Secret Values     : [REDACTED - stored locally in .runtime\keys\ only]"
    }

    "LaunchBrowser" {
        if (-not (Test-Path $ProfileDir)) {
            throw "Dedicated profile does not exist yet. Run '.\Setup-LiveE2E.ps1 -Action Init' first."
        }
        if ($CleanSession) {
            # Clear stale restored tabs ONLY (never touches login cookies or Local Extension Settings)
            $sessionsDir = Join-Path $ProfileDir "Default\Sessions"
            if (Test-Path $sessionsDir) {
                Get-ChildItem -Path $sessionsDir -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
                Write-Host "Cleared stale session restore tabs in $sessionsDir (logins & extension settings preserved)." -ForegroundColor Yellow
            }
        }
        $browserExe = Find-ChromiumBrowser
        # Intentionally NO --remote-debugging-port (no unauthenticated native CDP exposed).
        $args = @(
            "--user-data-dir=$ProfileDir",
            "--no-first-run",
            "--no-default-browser-check",
            "--restore-last-session=false"
        )
        if ($Minimized) {
            $args += "--start-minimized"
        }
        $args += "edge://extensions/"
        $startParams = @{ FilePath = $browserExe; ArgumentList = $args; PassThru = $true }
        if ($Minimized) { $startParams["WindowStyle"] = "Minimized" }
        $proc = Start-Process @startParams
        Write-Host "Launched isolated browser (PID $($proc.Id)) using Dedicated Profile:" -ForegroundColor Green
        Write-Host "  Profile   : $ProfileDir"
        Write-Host "  Extension : $ExtensionDir"
        Write-Host "Next steps inside the isolated browser window:"
        Write-Host "  1. Enable 'Developer mode' -> 'Load unpacked' -> select: $ExtensionDir"
        Write-Host "  2. Run '.\Setup-LiveE2E.ps1 -Action DetectExtensionId' (or -Action SetExtensionId -ExtensionId <id>)"
        Write-Host "  3. Run '.\Setup-LiveE2E.ps1 -Action CopyBridgeToken' then paste ONLY into Extension Options (port $RelayPort)"
        Write-Host "  4. Sign in to ChatGPT / Claude / Gemini inside this dedicated profile only."
    }

    "CopyBridgeToken" {
        $creds = Assert-RelayKeysReady
        Set-Clipboard -Value $creds.BridgeToken
        Write-Host "Copied ORCHESTRA_CDP_BRIDGE_TOKEN to local clipboard (not printed). Paste ONLY into Extension Options (port $RelayPort)." -ForegroundColor Green
    }

    "DetectExtensionId" {
        $found = Find-InstalledExtensionId
        if (-not $found) {
            throw "Could not find unpacked extension '$ExtensionDir' in '$ProfileDir\Default\Preferences'. Load unpacked in the dedicated browser first, or pass -Action SetExtensionId -ExtensionId <32-char-id>."
        }
        Write-SecretFile -Path $ExtIdPath -Value $found
        Write-Host "Detected and saved ORCHESTRA_CDP_EXTENSION_ID = $found (to $ExtIdPath)" -ForegroundColor Green
    }

    "SetExtensionId" {
        $clean = $ExtensionId.Trim()
        if ($clean -notmatch '^[a-p]{32}$') {
            throw "Invalid Chromium Extension ID (must be 32 lowercase letters a-p)."
        }
        New-Item -ItemType Directory -Path $KeysDir -Force | Out-Null
        Write-SecretFile -Path $ExtIdPath -Value $clean
        Write-Host "Saved ORCHESTRA_CDP_EXTENSION_ID = $clean (to $ExtIdPath)" -ForegroundColor Green
    }

    "SelfTestRelay" {
        $creds = Assert-RelayKeysReady
        $savedExtId = Read-TrimmedFile $ExtIdPath
        $useExtId = if ($savedExtId -match '^[a-p]{32}$') { $savedExtId } else { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
        $isSynthetic = ($useExtId -ne $savedExtId)

        if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
            throw "Node.js is required on PATH."
        }

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = (Get-Command node).Source
        $psi.Arguments = "`"$RelayScript`" --port $RelayPort"
        $psi.WorkingDirectory = $RepoRoot
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables["ORCHESTRA_CDP_AUTH_PORT"] = "$RelayPort"
        $psi.EnvironmentVariables["ORCHESTRA_CDP_EXTENSION_ID"] = $useExtId
        $psi.EnvironmentVariables["ORCHESTRA_CDP_BRIDGE_TOKEN"] = $creds.BridgeToken
        $psi.EnvironmentVariables["ORCHESTRA_CDP_WORKER_TOKEN"] = $creds.WorkerToken

        $proc = [System.Diagnostics.Process]::Start($psi)
        try {
            $ready = $false
            $ver = $null
            for ($i = 0; $i -lt 30; $i++) {
                Start-Sleep -Milliseconds 150
                if ($proc.HasExited) {
                    $errText = $proc.StandardError.ReadToEnd()
                    throw "Relay exited unexpectedly (code $($proc.ExitCode)): $errText"
                }
                try {
                    $ver = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/json/version"
                    if ($ver.StatusCode -eq 200) { $ready = $true; break }
                } catch {}
            }
            if (-not $ready) { throw "Relay did not respond on 127.0.0.1:$RelayPort within timeout." }

            $verObj = $ver.Body | ConvertFrom-Json
            $unauthVerify = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/orchestra/verify-restore" -Method "POST" -Headers @{ "Content-Type" = "application/json" } -Body "{}"
            $wrongVerify = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/orchestra/verify-restore" -Method "POST" -Headers @{ "Content-Type" = "application/json"; "X-Orchestra-Worker-Token" = "wrong-token-value-for-negative-check-0000" } -Body "{}"
            $unauthList = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/json/list"
            $authList = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/json/list" -Headers @{ "X-Orchestra-Worker-Token" = $creds.WorkerToken }

            Write-Host "=== Extension Relay Startup Readiness Self-Test ===" -ForegroundColor Cyan
            Write-Host "Endpoint                      : http://127.0.0.1:$RelayPort (loopback only)"
            Write-Host "Extension ID Mode             : $(if ($isSynthetic) { 'synthetic pre-load test ID (real ID pending Load Unpacked)' } else { "pinned real ID ($useExtId)" })"
            Write-Host "/json/version HTTP            : $($ver.StatusCode)"
            Write-Host "/json/version payload         : $($ver.Body)"
            Write-Host "mode                          : $($verObj.mode)"
            Write-Host "restore_verification_supported: $($verObj.restore_verification_supported)"
            Write-Host "extension_connected           : $($verObj.extension_connected)"
            Write-Host "POST /orchestra/verify-restore (no token)   : HTTP $($unauthVerify.StatusCode) (expected 403)"
            Write-Host "POST /orchestra/verify-restore (bad token)  : HTTP $($wrongVerify.StatusCode) (expected 403)"
            Write-Host "GET  /json/list (no token)                  : HTTP $($unauthList.StatusCode) (expected 403)"
            Write-Host "GET  /json/list (valid worker token)        : HTTP $($authList.StatusCode) (expected 503 when extension offline, 200 when connected)"

            if ($ver.StatusCode -ne 200 -or $verObj.restore_verification_supported -ne $true -or
                $unauthVerify.StatusCode -ne 403 -or $wrongVerify.StatusCode -ne 403 -or
                $unauthList.StatusCode -ne 403 -or ($authList.StatusCode -notin @(200, 503))) {
                throw "Relay startup readiness check FAILED an assertion."
            }
            Write-Host "RELAY_STARTUP_READINESS: PASS" -ForegroundColor Green
        } finally {
            if ($null -ne $proc -and -not $proc.HasExited) {
                $proc.Kill()
                $proc.WaitForExit(3000) | Out-Null
            }
            $proc.Dispose()
        }
    }

    "StartRelay" {
        $creds = Assert-RelayKeysReady
        $savedExtId = Read-TrimmedFile $ExtIdPath
        if ($savedExtId -notmatch '^[a-p]{32}$') {
            throw "Real ORCHESTRA_CDP_EXTENSION_ID not configured yet. Load unpacked extension in the dedicated browser, then run '.\Setup-LiveE2E.ps1 -Action DetectExtensionId'."
        }
        $env:ORCHESTRA_CDP_AUTH_PORT = "$RelayPort"
        $env:ORCHESTRA_CDP_EXTENSION_ID = $savedExtId
        $env:ORCHESTRA_CDP_BRIDGE_TOKEN = $creds.BridgeToken
        $env:ORCHESTRA_CDP_WORKER_TOKEN = $creds.WorkerToken
        $env:ORCHESTRA_ACTION_SIGNING_KEY = $creds.SigningKey
        Write-Host "Starting Authenticated Extension Relay on 127.0.0.1:$RelayPort (Extension ID: $savedExtId)..." -ForegroundColor Cyan
        & node $RelayScript --port $RelayPort
        exit $LASTEXITCODE
    }

    "CheckReadiness" {
        $creds = Assert-RelayKeysReady
        $savedExtId = Read-TrimmedFile $ExtIdPath
        $ver = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/json/version"
        $verObj = $ver.Body | ConvertFrom-Json
        $unauthVerify = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/orchestra/verify-restore" -Method "POST" -Headers @{ "Content-Type" = "application/json" } -Body "{}"
        $authList = Invoke-LoopbackJson -Uri "http://127.0.0.1:$RelayPort/json/list" -Headers @{ "X-Orchestra-Worker-Token" = $creds.WorkerToken }

        Write-Host "=== Live Extension Relay Readiness ===" -ForegroundColor Cyan
        Write-Host "Pinned Extension ID           : $(if ($savedExtId) { $savedExtId } else { 'NOT SET' })"
        Write-Host "/json/version HTTP            : $($ver.StatusCode)"
        Write-Host "restore_verification_supported: $($verObj.restore_verification_supported)"
        Write-Host "extension_connected           : $($verObj.extension_connected)"
        Write-Host "verify-restore unauth HTTP    : $($unauthVerify.StatusCode) (expected 403)"
        Write-Host "/json/list auth HTTP          : $($authList.StatusCode)"
        if ($authList.StatusCode -eq 200) {
            $tabs = $authList.Body | ConvertFrom-Json
            Write-Host "Allowlisted WebUI Tabs Found  : $($tabs.Count)"
            foreach ($t in $tabs) {
                Write-Host "  - [$($t.id)] $($t.url)"
            }
        }
    }
}
