# Build a standalone Windows application (no Python required on the target PC).
# Usage (from the repository root):
#   powershell -NoProfile -ExecutionPolicy Bypass -File desktop\build_windows.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    python -m venv (Join-Path $root ".venv")
}
& $python -m pip install --upgrade pip
& $python -m pip install pyinstaller
& $python -m PyInstaller (Join-Path $PSScriptRoot "cloudflare-picker.spec") --noconfirm --distpath (Join-Path $root "dist") --workpath (Join-Path $root "build")
Write-Host ""
Write-Host "Готово: dist\CloudflarePicker\CloudflarePicker.exe"
Write-Host "Xray не входит в сборку: положите xray.exe рядом с профилем и укажите путь в настройках."
