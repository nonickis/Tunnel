# Run the real TUN datapath test from an elevated shell.
#
# It creates one Wintun adapter and one /32 route to 203.0.113.7 (TEST-NET-3),
# both removed by the test's own teardown.  Nothing else on the machine is
# changed: DNS, the default route and other adapters are untouched.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_tun_datapath.ps1
param(
    [string]$Report = "artifacts\tun_datapath_report.json",
    [switch]$KeepLogs
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location -LiteralPath $root

$log = Join-Path $root "artifacts\tun-datapath-elevated.log"
New-Item -ItemType Directory -Force -Path (Join-Path $root "artifacts") | Out-Null

$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = "python" }

$arguments = @("tools\vpn_tun_integration.py", "--report", $Report)
if ($KeepLogs) { $arguments += "--keep-logs" }

& $python @arguments *> $log
$code = $LASTEXITCODE

Get-Content -LiteralPath $log -Tail 60
Write-Output "EXIT=$code"
exit $code
