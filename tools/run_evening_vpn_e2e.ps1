<#
.SYNOPSIS
    One-command evening Windows TUN E2E for the cfpicker VPN engine.

.DESCRIPTION
    Checks the machine first, then hands the run to tools/vpn_engine_e2e.py.
    The wrapper itself never adds, changes or deletes a route: every system
    change happens inside the engine's platform adapter, which journals each
    action so a crash can still be rolled back.

    It does NOT touch v2RayTun, the default route, the host DNS, the firewall or
    another VPN's adapters/routes/processes.

.PARAMETER ProfileId
    Client profile id. Default: the first installed profile (the engine picks it,
    the wrapper never prints credentials).

.PARAMETER ExternalHost / ExternalPort
    Target used for the "external IP" check (default cloudflare.com:80, whose
    /cdn-cgi/trace answers with the address the server sees).

.PARAMETER DryRun
    Read-only pre-flight: print the endpoint, the physical egress, every route
    that would be created and what it captures, then exit. Changes nothing.

.PARAMETER CleanupOnly
    Roll back a journalled run and remove the test adapter, then exit.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_evening_vpn_e2e.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_evening_vpn_e2e.ps1 -CleanupOnly
#>
[CmdletBinding()]
param(
    [string]$ProfileId = "",
    [string]$ExternalHost = "cloudflare.com",
    [int]$ExternalPort = 80,
    [string]$Xray = "",
    [switch]$SkipDiagnostics,
    [switch]$DryRun,
    [switch]$CleanupOnly
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Write-Step([string]$Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "   OK   $Text" -ForegroundColor Green }
function Write-Bad([string]$Text) { Write-Host "   FAIL $Text" -ForegroundColor Red }

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-Executable([string]$Name) {
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    foreach ($candidate in @(
            (Join-Path $Root $Name),
            (Join-Path $Root "engine\$Name"),
            (Join-Path $Root "bin\$Name"),
            (Join-Path $Root "tools\$Name"))) {
        if (Test-Path $candidate) { return $candidate }
    }
    return ""
}

$python = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Bad "the virtualenv python was not found: $python"
    exit 2
}
$env:PYTHONIOENCODING = "utf-8"

# ---------------------------------------------------------------- 1. elevation
Write-Step "1/16 administrator rights"
if (-not (Test-Elevated)) {
    Write-Bad "run this from an elevated PowerShell; nothing was changed"
    exit 2
}
Write-Ok "elevated"

# ------------------------------------------------------------- 2. binaries
Write-Step "2/16 xray, Wintun and the TUN forwarder"
$xrayPath = if ($Xray) { $Xray } else { Find-Executable "xray.exe" }
$hevPath = Find-Executable "hev-socks5-tunnel.exe"
if (-not $xrayPath) { Write-Bad "xray.exe was not found (pass -Xray C:\path\xray.exe)"; exit 2 }
Write-Ok "xray: $xrayPath"
if (-not $hevPath) { Write-Bad "hev-socks5-tunnel.exe was not found next to xray"; exit 2 }
Write-Ok "hev:  $hevPath"
$wintun = Join-Path (Split-Path -Parent $hevPath) "wintun.dll"
if (-not (Test-Path $wintun)) { Write-Bad "wintun.dll was not found next to the forwarder"; exit 2 }
Write-Ok "wintun: $wintun"

if ($CleanupOnly) {
    Write-Step "cleanup only"
    & $python "tools\vpn_engine_e2e.py" --cleanup-only
    exit $LASTEXITCODE
}

# ------------------------------------------------- 3-6. read-only diagnostics
Write-Step "3/16 pre-flight diagnostics (read-only: routes, adapters, endpoint, SOCKS)"
if (-not $SkipDiagnostics) {
    & $python "tools\vpn_diagnostics.py" --no-write --label "evening-preflight"
    if ($LASTEXITCODE -ne 0) {
        Write-Bad "the pre-flight diagnostics failed; nothing was changed"
        exit 2
    }
    Write-Ok "pre-flight diagnostics collected"
}
else {
    Write-Ok "skipped (-SkipDiagnostics)"
}

Write-Step "4/16 .. 7/16 engine preflight: endpoint reachability, physical egress, bypass plan, profiles"
Write-Host "   The driver verifies these itself and exits with code 2 BEFORE any system change." -ForegroundColor DarkGray

if ($DryRun) {
    Write-Step "dry run (read-only): no route, adapter or DNS change"
    $dryArguments = @("tools\vpn_engine_e2e.py", "--dry-run", "--external-host", $ExternalHost, "--external-port", "$ExternalPort")
    if ($ProfileId) { $dryArguments += @("--profile", $ProfileId) }
    if ($xrayPath) { $dryArguments += @("--xray", $xrayPath) }
    & $python @dryArguments
    exit $LASTEXITCODE
}

# --------------------------------------------------- 8-14. the real E2E run
Write-Step "8/16 .. 14/16 connect, TUN, TCP/UDP/DNS, external IP, fail-closed, reconnect, 10 cycles"
$arguments = @("tools\vpn_engine_e2e.py", "--external-host", $ExternalHost, "--external-port", "$ExternalPort")
if ($ProfileId) { $arguments += @("--profile", $ProfileId) }
if ($xrayPath) { $arguments += @("--xray", $xrayPath) }
& $python @arguments
$runCode = $LASTEXITCODE

# --------------------------------------------------------- 15. cleanup checks
Write-Step "15/16 cleanup verification"
& $python "tools\vpn_engine_e2e.py" --cleanup-only | Out-Host

# --------------------------------------------------------- 16. final report
Write-Step "16/16 result"
$reports = Get-ChildItem -Path (Join-Path $Root "artifacts\vpn-evening") -Filter "vpn-evening-*.md" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($reports) { Write-Host "   report: $($reports.FullName)" }

switch ($runCode) {
    0 { Write-Host "`nRESULT: PASS - the tunnel carried real traffic and survived the faults." -ForegroundColor Green }
    1 { Write-Host "`nRESULT: FAIL - open the Markdown report and read the failing rows." -ForegroundColor Red }
    2 { Write-Host "`nRESULT: ABORTED - the machine is not ready; no system change was made." -ForegroundColor Yellow }
    default { Write-Host "`nRESULT: unexpected exit code $runCode" -ForegroundColor Red }
}
exit $runCode
