# First-logon provisioning for the cfpicker Windows 11 QEMU lab.
#
# Runs from the CFPSEED CD image through autounattend.xml FirstLogonCommands.
# Everything happens inside the guest: no host network, route, DNS or firewall
# setting is touched.
#
# Output: C:\vpnlab\setup.log and C:\vpnlab\READY.txt (a small JSON document).
# The host waits for READY.txt over SSH, so this script must finish even when a
# step fails; failures are recorded, not thrown.

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path 'C:\vpnlab' | Out-Null
$log = 'C:\vpnlab\setup.log'

function Say {
    param([string]$Message)
    $line = '[{0}] {1}' -f (Get-Date -Format o), $Message
    Add-Content -Path $log -Value $line -Encoding UTF8
    Write-Host $line
}

$result = [ordered]@{
    ready      = $false
    started_at = (Get-Date -Format o)
    steps      = [ordered]@{}
}

function Step {
    param([string]$Name, [scriptblock]$Body)
    try {
        $value = & $Body
        $result.steps[$Name] = @{ ok = $true; detail = "$value" }
        Say "$Name OK: $value"
    } catch {
        $result.steps[$Name] = @{ ok = $false; detail = "$($_.Exception.Message)" }
        Say "$Name FAILED: $($_.Exception.Message)"
    }
}

Say 'provisioning start'

# ---------------------------------------------------------------- seed volume
$seed = $null
foreach ($volume in Get-Volume) {
    if ($volume.FileSystemLabel -eq 'CFPSEED' -and $volume.DriveLetter) {
        $seed = "$($volume.DriveLetter):"
    }
}
Step 'seed_volume' {
    if (-not $seed) { throw 'CFPSEED volume not found' }
    $seed
}

$src = Join-Path $seed 'guest'

# ------------------------------------------------------------------- baseline
Step 'os_version' {
    $os = Get-CimInstance Win32_OperatingSystem
    "$($os.Caption) $($os.Version) build $($os.BuildNumber)"
}

Step 'hardware' {
    $cpu = Get-CimInstance Win32_Processor
    $ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
    "$($cpu.Name); $($cpu.NumberOfCores) cores; $ram GB"
}

Step 'network_adapters' {
    (Get-NetAdapter | ForEach-Object { "$($_.Name)=$($_.Status)/$($_.LinkSpeed)" }) -join '; '
}

Step 'internet' {
    $response = Invoke-WebRequest -UseBasicParsing -Uri 'http://cp.cloudflare.com/generate_204' -TimeoutSec 30
    "HTTP $($response.StatusCode) from cp.cloudflare.com"
}

Step 'dns_resolution' {
    $answer = Resolve-DnsName -Name 'www.cloudflare.com' -Type A -ErrorAction Stop |
        Where-Object { $_.IPAddress } | Select-Object -First 1
    "www.cloudflare.com -> $($answer.IPAddress)"
}

# --------------------------------------------------------------------- python
$python = 'C:\Program Files\Python313\python.exe'
Step 'python_install' {
    if (Test-Path $python) { return "already present: $(& $python --version 2>&1)" }
    $installer = Join-Path $src 'python-3.13.7-amd64.exe'
    if (-not (Test-Path $installer)) { throw "installer missing: $installer" }
    $process = Start-Process -FilePath $installer -Wait -PassThru -ArgumentList @(
        '/quiet', 'InstallAllUsers=1', 'PrependPath=1', 'Include_test=0', 'Include_launcher=1'
    )
    if ($process.ExitCode -ne 0) { throw "python installer exit code $($process.ExitCode)" }
    if (-not (Test-Path $python)) { throw 'python.exe not found after install' }
    "installed: $(& $python --version 2>&1)"
}

# ------------------------------------------------------------------- openssh
Step 'openssh_server' {
    $target = 'C:\Program Files\OpenSSH'
    if (-not (Test-Path (Join-Path $target 'sshd.exe'))) {
        New-Item -ItemType Directory -Force -Path $target | Out-Null
        Expand-Archive -Path (Join-Path $src 'OpenSSH-Win64.zip') -DestinationPath 'C:\vpnlab\openssh' -Force
        $inner = Get-ChildItem -Path 'C:\vpnlab\openssh' -Directory | Select-Object -First 1
        Copy-Item -Path (Join-Path $inner.FullName '*') -Destination $target -Recurse -Force
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $target 'Install-sshd.ps1') | Out-Null
    }
    # The inbound rule goes in before the service: a slow start (TCG) would
    # otherwise abort the step and leave SSH unreachable while sshd listens.
    if (-not (Get-NetFirewallRule -Name 'CFP-SSH' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name 'CFP-SSH' -DisplayName 'CFP lab SSH' -Protocol TCP -LocalPort 22 -Action Allow -Direction Inbound | Out-Null
    }
    Set-Service -Name sshd -StartupType Automatic
    Start-Service -Name sshd
    $shell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value $shell -PropertyType String -Force | Out-Null
    (Get-Service sshd).Status
}

Step 'admin_session' {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    "$($identity.Name) elevated=$($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
}

# -------------------------------------------------------------------- payload
Step 'project_copy' {
    $archive = Join-Path $src 'project.zip'
    if (-not (Test-Path $archive)) { throw "project.zip missing: $archive" }
    if (Test-Path 'C:\vpnlab\project') { Remove-Item -Recurse -Force 'C:\vpnlab\project' }
    Expand-Archive -Path $archive -DestinationPath 'C:\vpnlab\project' -Force
    $count = (Get-ChildItem -Path 'C:\vpnlab\project' -Recurse -File | Measure-Object).Count
    "$count files"
}

Step 'binaries' {
    $bin = 'C:\vpnlab\bin'
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    Copy-Item -Path (Join-Path $src 'bin\*') -Destination $bin -Recurse -Force
    $hashes = Get-ChildItem -Path $bin -File | ForEach-Object {
        "$($_.Name)=$((Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash)"
    }
    $hashes -join '; '
}

Step 'profile_material' {
    $uri = Join-Path $src 'profile.uri'
    if (-not (Test-Path $uri)) { return 'no profile.uri in the seed image (VPS checks will be skipped)' }
    Copy-Item -Path $uri -Destination 'C:\vpnlab\profile.uri' -Force
    & icacls.exe 'C:\vpnlab\profile.uri' /inheritance:r /grant:r 'Administrators:F' 'SYSTEM:F' | Out-Null
    'copied to C:\vpnlab\profile.uri with an Administrators-only ACL'
}

Step 'scenario_copy' {
    Copy-Item -Path (Join-Path $src 'vpn_qemu_scenario.py') -Destination 'C:\vpnlab\vpn_qemu_scenario.py' -Force
    'C:\vpnlab\vpn_qemu_scenario.py'
}

Step 'engine_import' {
    # Single quotes inside: PowerShell strips double quotes when it rebuilds the
    # argument list, which made the inner string invalid Python.
    $code = "import sys; sys.path.insert(0, r'C:\vpnlab\project\engine'); import cfpicker.vpn.engine, cfpicker.clients.store; print('engine import ok')"
    $output = & $python -c $code 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$output" }
    "$output"
}

# --------------------------------------------------------------------- ready
$result.ready = $true
$result.finished_at = (Get-Date -Format o)
$result | ConvertTo-Json -Depth 6 | Set-Content -Path 'C:\vpnlab\READY.txt' -Encoding UTF8
Say 'provisioning done'
