#!/usr/bin/env python3
"""QEMU Windows 11 VPN integration lab.

Creates and drives an **isolated** Windows 11 x64 virtual machine under QEMU so
the VPN engine's real data plane (Windows app -> Wintun -> hev-socks5-tunnel ->
SOCKS5 -> Xray -> remote VPS -> internet) can be exercised without touching the
host's network, its routes, its DNS, its firewall or the host's own VPN client.

Design rules encoded here:

* the VM lives **outside** the source tree (``D:/vpn-qemu-lab`` by default) and
  gets its own QCOW2 disk, its own UEFI variable store and its own user-mode
  (slirp) network with a single forwarded port for control;
* no host bridge, no tap device, no route/DNS/firewall change on the host;
* the official Microsoft ISO only -- no activator, no modified installer;
* the guest is provisioned from a seed CD image: Python, OpenSSH, the project
  tree as it currently stands (uncommitted changes included) and the engine
  binaries, all with recorded SHA256 hashes;
* the in-guest scenario (:mod:`tools/qemu_lab_guest/vpn_qemu_scenario.py`)
  drives the real engine, never a simplified stand-in;
* the remote VPS is the user's own endpoint, supplied as a share URI in a file
  outside the repository; the engine's own ``/32`` bypass route keeps Xray's
  connection to it out of the tunnel.

Subcommands::

    survey            # environment.json: qemu, accel, cpu, ram, disk, iso, hashes
    extract-profile   # pull a share URI from a local VPN client into the lab secret dir
    build-seed        # unattended answer file + seed ISO with the payload
    create            # qcow2 disk + writable OVMF variable store
    start / stop      # run or gracefully power off the VM
    status            # is QEMU alive, is the guest reachable over SSH
    wait              # block until the guest answers, then report
    run               # upload and run the in-guest scenario, fetch the report
    snapshot-network  # host network snapshot (network_before/after.json)
    all               # survey -> seed -> create -> start -> wait -> run -> stop

The lab does **not** automate the Windows installation as a GUI: it uses a
generated ``autounattend.xml`` (disk layout, OOBE skip, Administrator autologon,
first-logon provisioning).  Whether that succeeded is verified from READY.txt
over SSH, not assumed from the fact that QEMU started.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
GUEST = Path(__file__).resolve().parent / "qemu_lab_guest"
ART = ROOT / "artifacts" / "windows-vpn-lab"
LOGS = ART / "logs"

LAB = Path(os.environ.get("CFP_QEMU_LAB", r"D:/vpn-qemu-lab"))
QEMU_DIR = Path(os.environ.get("CFP_QEMU_HOME", r"C:/Program Files/qemu"))
QEMU = QEMU_DIR / "qemu-system-x86_64.exe"
QEMU_IMG = QEMU_DIR / "qemu-img.exe"
OVMF_CODE = QEMU_DIR / "share" / "edk2-x86_64-code.fd"
OVMF_VARS_TEMPLATE = QEMU_DIR / "share" / "edk2-i386-vars.fd"

VM_DIR = LAB / "vm"
DISK = VM_DIR / "win11-cfpicker.qcow2"
VARS = VM_DIR / "OVMF_VARS.fd"
SEED = VM_DIR / "seed.iso"
ISO = LAB / "iso" / "Win11_24H2_Enterprise_Eval_x64_en-us.iso"
ASSETS = LAB / "assets"
SECRET = LAB / "secret"
SECRET_URI = SECRET / "profile.uri"

SSH_PORT = 2222
MONITOR_PORT = 4555
GUEST_USER = "Administrator"
GUEST_PASSWORD = os.environ.get("CFP_QEMU_PASSWORD", "")
MEMORY_MB = int(os.environ.get("CFP_QEMU_MEMORY", "6144"))
SMP = int(os.environ.get("CFP_QEMU_SMP", "4"))
# TCG cannot emulate every feature a named model advertises (QEMU masks those and
# logs `CPUID...` warnings).  `max` exposes exactly what this build implements,
# which is what Windows 11 24H2 Setup needs to make progress.
CPU = os.environ.get("CFP_QEMU_CPU", "max")
DISK_GB = int(os.environ.get("CFP_QEMU_DISK_GB", "80"))

BINARIES = ("xray.exe", "hev-socks5-tunnel.exe", "wintun.dll")


# --------------------------------------------------------------------- helpers


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(command: list[str], timeout: float = 60.0, cwd: Path | None = None) -> tuple[int, str]:
    done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path}")


def qemu_argv(*, boot: str = "c", headless: bool = True, legacy: bool = False,
              cpu: str | None = None, smp: int | None = None,
              no_reboot: bool = False) -> list[str]:
    cpu = cpu or CPU
    smp = smp or SMP
    if legacy:
        argv = [
            str(QEMU),
            "-name", "cfpicker-win11-lab",
            "-machine", "pc,accel=tcg",
            "-cpu", cpu,
            "-smp", str(smp),
            "-m", str(MEMORY_MB),
            "-drive", f"file={DISK.as_posix()},format=qcow2,if=none,id=disk0,cache=writeback",
            "-device", "ide-hd,drive=disk0,bus=ide.0",
            "-drive", f"file={ISO.as_posix()},media=cdrom,if=none,id=instcd,readonly=on",
            "-device", "ide-cd,drive=instcd,bus=ide.1",
            "-drive", f"file={SEED.as_posix()},media=cdrom,if=none,id=seedcd,readonly=on",
            "-device", "ide-cd,drive=seedcd,bus=ide.1,unit=1",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22",
            "-device", "e1000,netdev=net0,mac=52:54:00:cf:bf:01",
            "-vga", "std",
            "-boot", f"order={boot}",
            "-monitor", f"tcp:127.0.0.1:{MONITOR_PORT},server=on,wait=off",
            "-serial", "none",
            # The driverless Windows install reboots several times (install ->
            # specialize -> OOBE).  `-no-reboot` turns those resets into a hard
            # power-off, which Windows Setup reports as "The computer restarted
            # unexpectedly", so it is opt-in only.
            *(["-no-reboot"] if no_reboot else []),
            "-D", (LOGS / "qemu.log").as_posix(),
        ]
        if headless:
            argv += ["-display", "none"]
        return argv
    argv = [
        str(QEMU),
        "-name", "cfpicker-win11-lab",
        "-machine", "q35,accel=tcg",
        "-cpu", cpu,
        "-smp", str(smp),
        "-m", str(MEMORY_MB),
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE.as_posix()}",
        "-drive", f"if=pflash,format=raw,file={VARS.as_posix()}",
        # One unit per IDE channel: `if=ide,index=N` also exposes an empty slave
        # unit, which makes the UEFI firmware time out on it and fall through to
        # PXE instead of booting the installation media.
        "-drive", f"file={DISK.as_posix()},format=qcow2,if=none,id=disk0,cache=writeback",
        "-device", "ide-hd,drive=disk0,bus=ide.0",
        # AHCI/ATAPI: Windows Setup loads its own AHCI driver, whereas a
        # virtio-scsi CD disappears once boot.wim's native drivers take over
        # ("A media driver your computer needs is missing").
        "-drive", f"file={ISO.as_posix()},media=cdrom,if=none,id=instcd,readonly=on",
        "-device", "ide-cd,drive=instcd,bus=ide.1",
        "-device", "qemu-xhci,id=xhci",
    ]
    if not getattr(qemu_argv, "no_seed", False) and SEED.is_file():
        argv += [
            "-drive", f"file={SEED.as_posix()},media=cdrom,if=none,id=seedcd,readonly=on",
            "-device", "usb-storage,drive=seedcd,bus=xhci.0",
        ]
    argv += [
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{SSH_PORT}-:22",
        "-device", "e1000e,netdev=net0,mac=52:54:00:cf:bf:01",
        "-vga", "std",
        "-boot", f"order={boot}",
        "-monitor", f"tcp:127.0.0.1:{MONITOR_PORT},server=on,wait=off",
        "-serial", "none",
        *(["-no-reboot"] if no_reboot else []),
        "-D", (LOGS / "qemu.log").as_posix(),
        "-d", "guest_errors",
    ]
    if headless:
        argv += ["-display", "none"]
    return argv


# ---------------------------------------------------------------------- survey


def survey(args: argparse.Namespace) -> int:
    LOGS.mkdir(parents=True, exist_ok=True)
    payload: dict = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    payload["qemu"] = {
        "binary": str(QEMU),
        "present": QEMU.is_file(),
        "version": run([str(QEMU), "--version"])[1].splitlines()[0] if QEMU.is_file() else "",
        "accelerators": [
            line.strip()
            for line in run([str(QEMU), "-accel", "help"])[1].splitlines()
            if line.strip() and not line.startswith("Accelerators")
        ],
        "qemu_img": QEMU_IMG.is_file(),
    }

    code, out = run([
        "powershell", "-NoProfile", "-Command",
        "$c=Get-CimInstance Win32_Processor; $s=Get-CimInstance Win32_ComputerSystem; "
        "$o=[ordered]@{cpu=$c.Name; cores=$c.NumberOfCores; threads=$c.NumberOfLogicalProcessors;"
        "vt_x=$c.VMMonitorModeExtensions; firmware_virtualization=$c.VirtualizationFirmwareEnabled;"
        "hypervisor_present=$s.HypervisorPresent; ram_bytes=$s.TotalPhysicalMemory};"
        "$o | ConvertTo-Json -Compress",
    ])
    try:
        host = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        host = {"error": out.strip()[-300:]}
    payload["host"] = host
    payload["acceleration"] = (
        "whpx" if host.get("hypervisor_present") and host.get("vt_x") else "tcg"
    )
    payload["acceleration_reason"] = (
        "VT-x is exposed to the OS and a hypervisor is present"
        if payload["acceleration"] == "whpx"
        else "VT-x is not usable from the OS (VirtualizationFirmwareEnabled="
        f"{host.get('firmware_virtualization')}); enabling it would require a host firmware change, "
        "so the VM runs under TCG"
    )

    code, out = run([
        "powershell", "-NoProfile", "-Command",
        "Get-PSDrive -PSProvider FileSystem | Where-Object {$_.Free -ne $null} | "
        "ForEach-Object { '{0} {1:N1} {2:N1}' -f $_.Name, ($_.Used/1GB), ($_.Free/1GB) }",
    ])
    payload["disks_gb"] = [
        {"drive": parts[0], "used": float(parts[1]), "free": float(parts[2])}
        for line in out.splitlines()
        if len(parts := line.split()) == 3
    ]
    payload["lab_root"] = {
        "path": str(LAB),
        "exists": LAB.is_dir(),
        "free_gb": next(
            (row["free"] for row in payload["disks_gb"]
             if str(LAB).upper().startswith(row["drive"].upper() + ":")),
            None,
        ),
    }

    payload["firmware"] = {
        "ovmf_code": {"path": str(OVMF_CODE), "present": OVMF_CODE.is_file(),
                      "bytes": OVMF_CODE.stat().st_size if OVMF_CODE.is_file() else 0},
        "ovmf_vars_template": {"path": str(OVMF_VARS_TEMPLATE), "present": OVMF_VARS_TEMPLATE.is_file(),
                               "bytes": OVMF_VARS_TEMPLATE.stat().st_size if OVMF_VARS_TEMPLATE.is_file() else 0},
        "secure_boot_capable": (QEMU_DIR / "share" / "edk2-x86_64-secure-code.fd").is_file(),
    }
    swtpm = shutil.which("swtpm") or shutil.which("swtpm.exe")
    payload["tpm"] = {
        "swtpm": swtpm or "",
        "windows_build_available": bool(swtpm),
        "note": (
            "swtpm has no Windows build (upstream ships source only), so an emulated TPM 2.0 "
            "is unavailable; Windows 11 is installed with the documented hardware-requirement "
            "check skipped (LabConfig), which is a hardware check, not a licensing change: the "
            "media is the official Microsoft Enterprise evaluation ISO and stays unactivated"
        ),
    }

    iso = {"path": str(ISO), "present": ISO.is_file()}
    if ISO.is_file():
        iso["bytes"] = ISO.stat().st_size
        iso["sha256"] = sha256(ISO)
        iso["source"] = (
            "official Microsoft Evaluation Center fwlink 2289031 -> "
            "software-static.download.prss.microsoft.com (Windows 11 Enterprise 24H2 en-us, "
            "build 26100.1742)"
        )
    payload["iso"] = iso

    payload["assets"] = {}
    for name in ("python-3.13.7-amd64.exe", "OpenSSH-Win64.zip"):
        path = ASSETS / name
        payload["assets"][name] = {
            "present": path.is_file(),
            "bytes": path.stat().st_size if path.is_file() else 0,
            "sha256": sha256(path) if path.is_file() else "",
        }

    payload["guest"] = {
        "user": GUEST_USER,
        "ssh_port": SSH_PORT,
        "memory_mb": MEMORY_MB,
        "smp": SMP,
        "disk_gb": DISK_GB,
        "network": "QEMU user-mode (slirp) NAT, single forwarded port 127.0.0.1:2222 -> guest:22",
        "disk": {"path": str(DISK), "present": DISK.is_file()},
        "vars": {"path": str(VARS), "present": VARS.is_file()},
        "seed": {"path": str(SEED), "present": SEED.is_file()},
        "profile_uri_present": SECRET_URI.is_file(),
    }

    blockers = []
    if not QEMU.is_file():
        blockers.append("qemu-system-x86_64.exe not found")
    if not ISO.is_file():
        blockers.append("Windows 11 ISO not downloaded")
    if not payload["firmware"]["ovmf_code"]["present"]:
        blockers.append("OVMF firmware not found")
    payload["blockers"] = blockers
    payload["verdict"] = "ready" if not blockers else "blocked"

    if args.out:
        write_json(Path(args.out), payload)
    else:
        write_json(ART / "environment.json", payload)
    print(json.dumps(payload, indent=2, ensure_ascii=False)[:2000])
    return 0


# ------------------------------------------------------------------ seed build

AUTOUNATTEND = """<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"
               xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"
               xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>3</Order>
          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>4</Order>
          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order><Type>EFI</Type><Size>300</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>2</Order><Type>MSR</Type><Size>16</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>3</Order><Type>Primary</Type><Extend>true</Extend>
            </CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add">
              <Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>2</Order><PartitionID>2</PartitionID>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label>
              <Letter>C</Letter>
            </ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/NAME</Key>
              <Value>Windows 11 Enterprise Evaluation</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>0</DiskID>
            <PartitionID>3</PartitionID>
          </InstallTo>
          <WillShowUI>Never</WillShowUI>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>cfpicker</FullName>
        <Organization>cfpicker lab</Organization>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"
               xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <ComputerName>CFPVPNLAB</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"
               xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>cmd /c net user Administrator "__PASSWORD__"</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Path>cmd /c net user Administrator /active:yes</Path>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>3</Order>
          <Path>reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v EnableLUA /t REG_DWORD /d 0 /f</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"
               xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64"
               publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"
               xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>
          <Value>__PASSWORD__</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>5</LogonCount>
        <Username>Administrator</Username>
        <Password>
          <Value>__PASSWORD__</Value>
          <PlainText>true</PlainText>
        </Password>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>cfpicker lab provisioning</Description>
          <CommandLine>cmd /c for %i in (D E F G H) do if exist %i:\\guest\\setup.ps1 powershell -NoProfile -ExecutionPolicy Bypass -File %i:\\guest\\setup.ps1</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"""


def project_zip(destination: Path) -> Path:
    import zipfile

    destination.parent.mkdir(parents=True, exist_ok=True)
    exclude_dirs = {".git", ".venv", "__pycache__", ".cache", "node_modules", "artifacts", ".pytest_cache"}
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for top in ("engine", "tools"):
            base = ROOT / top
            for path in base.rglob("*"):
                if any(part in exclude_dirs for part in path.parts):
                    continue
                if path.is_file() and path.suffix not in {".pyc"}:
                    archive.write(path, path.relative_to(ROOT).as_posix())
        for name in ("pyproject.toml", "README.md"):
            path = ROOT / name
            if path.is_file():
                archive.write(path, name)
    return destination


def engine_binaries() -> dict[str, Path]:
    """The exact binaries the guest will use, resolved from the host's cache."""
    local_appdata = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    package = (
        local_appdata
        / "Microsoft"
        / "WinGet"
        / "Packages"
        / "XTLS.Xray-core_Microsoft.Winget.Source_8wekyb3d8bbwe"
    )
    forwarder = ROOT / ".cache" / "vpn-forwarder" / "win64" / "hev-socks5-tunnel"
    found = {
        "xray.exe": package / "xray.EXE",
        "hev-socks5-tunnel.exe": forwarder / "hev-socks5-tunnel.exe",
        "wintun.dll": forwarder / "wintun.dll",
    }
    return {name: path for name, path in found.items() if path.is_file()}


def extract_profile(args: argparse.Namespace) -> int:
    """Move a share URI from a local VPN client into the lab secret directory."""
    sources = [Path(args.source)] if args.source else [
        Path(os.environ.get("APPDATA", "")) / "v2RayTun.net" / "v2RayTun" / "shared_preferences.json",
    ]
    pattern = re.compile(r'(?:vless|vmess|trojan|ss)://[^\s"\\]+')
    for source in sources:
        if not source.is_file():
            continue
        found = [match.group(0) for match in pattern.finditer(source.read_text(encoding="utf-8", errors="ignore"))]
        if not found:
            continue
        SECRET.mkdir(parents=True, exist_ok=True)
        SECRET_URI.write_text(found[0].strip() + "\n", encoding="utf-8")
        try:
            os.chmod(SECRET_URI, 0o600)
        except OSError:
            pass
        scheme, _, rest = found[0].partition("://")
        host = rest.split("@")[-1].split("/")[0]
        print(f"profile written to {SECRET_URI} (scheme={scheme}, endpoint={host}); value not printed")
        return 0
    print("no share URI found in the known client files; pass --source <file>", file=sys.stderr)
    return 1


def local_socks_http(port: int, host: str, port_target: int = 80, expect: str = "", timeout: float = 15.0) -> dict:
    """Baseline HTTP through a local SOCKS5 inbound (no TUN, no routes)."""
    import struct

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            if sock.recv(2) != b"\x05\x00":
                return {"ok": False, "detail": "SOCKS5 greeting rejected"}
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack(">H", port_target))
            reply = sock.recv(4)
            if len(reply) < 2 or reply[1] != 0:
                return {"ok": False, "detail": f"SOCKS5 connect reply {reply!r}"}
            length = {1: 4, 4: 16}.get(reply[3], 0)
            if reply[3] == 3:
                length = sock.recv(1)[0]
            if length:
                sock.recv(length)
            sock.recv(2)
            sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 8192:
                    break
        text = data.decode("latin-1", "replace")
        return {"ok": bool(text) and (not expect or expect in text),
                "detail": text.splitlines()[0][:80] if text else "empty reply",
                "bytes": len(data)}
    except OSError as exc:
        return {"ok": False, "detail": f"{type(exc).__name__}: {exc}"[:160]}


def subscription_urls(source: Path) -> list[str]:
    if not source.is_file():
        return []
    document = json.loads(source.read_text(encoding="utf-8", errors="ignore"))
    urls: list[str] = []
    for key, value in document.items():
        if not key.startswith("flutter.sub_") or not isinstance(value, str):
            continue
        try:
            entry = json.loads(value)
        except ValueError:
            continue
        url = str(entry.get("url") or "")
        if url.startswith("https://"):
            urls.append(url)
    return urls


def select_profile(args: argparse.Namespace) -> int:
    """Pick a *working* remote endpoint on the host, then store its share URI.

    Nothing is routed: Xray runs with a loopback SOCKS inbound only, so the host
    default route, DNS and the host VPN client are untouched.  The chosen URI
    (which carries the identity) is written to the lab secret directory and is
    never printed.
    """
    import tempfile
    import urllib.request

    from engine.cfpicker.clients.importer import ProfileImporter
    from engine.cfpicker.vpn.config import EngineConfigBuilder, EngineSettings

    sources = [Path(args.prefs)] if args.prefs else [
        Path(os.environ.get("APPDATA", "")) / "v2RayTun.net" / "v2RayTun" / "shared_preferences.json"
    ]
    urls: list[str] = []
    client_outbound: dict = {}
    for source in sources:
        urls.extend(subscription_urls(source))
        if args.from_client and source.is_file():
            prefs = json.loads(source.read_text(encoding="utf-8", errors="ignore"))
            selected = str(prefs.get("flutter.selected_config") or "")
            for key, value in prefs.items():
                if not key.startswith("flutter.config_") or not isinstance(value, str):
                    continue
                try:
                    entry = json.loads(value)
                except ValueError:
                    continue
                if selected and selected in key and isinstance(entry.get("xrayOutbound"), dict):
                    client_outbound = entry["xrayOutbound"]
                    print(f"using the client's selected config ({entry.get('configType')}, "
                          f"{entry.get('remarks')})")
                    break
    if client_outbound:
        urls = []
    if args.sub_url:
        urls.insert(0, args.sub_url)
    if not urls and not client_outbound:
        print("no subscription URL found; pass --sub-url or --source-uri", file=sys.stderr)
        return 1

    texts: list[tuple[str, str]] = []
    for url in urls:
        try:
            host = url.split("/")[2]
            with urllib.request.urlopen(url, timeout=30) as response:
                body = response.read(4 * 1024 * 1024).decode("utf-8", "replace")
            print(f"fetched subscription from {host}: {len(body)} bytes")
            texts.append((host, body))
        except Exception as exc:  # noqa: BLE001
            print(f"subscription {url.split('/')[2]} failed: {type(exc).__name__}: {exc}")
    if not texts and not client_outbound:
        return 1

    xray = engine_binaries().get("xray.exe")
    if xray is None:
        print("xray binary not found", file=sys.stderr)
        return 2
    version = run([str(xray), "-version"])[1].splitlines()[0]
    print(f"xray: {version}")

    importer = ProfileImporter()
    candidates = []
    if client_outbound:
        result = importer.import_json({"outbounds": [client_outbound]})
        print(f"client outbound: {len(result.items)} profiles, {len(result.failures)} failures")
        candidates.extend(result.items)
    for host, body in texts:
        result = importer.import_subscription_text(body)
        print(f"{host}: {len(result.items)} profiles, {len(result.failures)} failures")
        candidates.extend(result.items)
    if not candidates:
        return 1

    workdir = Path(tempfile.mkdtemp(prefix="cfpicker-preflight-"))
    builder = EngineConfigBuilder(EngineSettings(log_level="warning", listen_port=0, udp=True))
    chosen: tuple = ()
    try:
        for index, item in enumerate(candidates[: args.limit]):
            profile = item.profile
            label = f"{index}:{profile.protocol}/{profile.transport}/{profile.security} {profile.address}:{profile.port}"
            try:
                config = builder.build(profile, item.identity, xray_version=version, platform="windows")
            except Exception as exc:  # noqa: BLE001
                print(f"  {label}: build failed {type(exc).__name__}: {exc}")
                continue
            path = config.write(workdir / f"preflight-{index}")
            stderr_path = workdir / f"preflight-{index}.err"
            with stderr_path.open("wb") as stderr_handle:
                process = subprocess.Popen(
                    [str(xray), "run", "-c", str(path)],
                    stdout=stderr_handle, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            try:
                deadline = time.time() + 20
                probe = {"ok": False, "detail": "inbound never opened"}
                while time.time() < deadline:
                    if process.poll() is not None:
                        break
                    probe = local_socks_http(config.inbound.port, "example.com", 80, "Example Domain", timeout=15)
                    if probe.get("ok"):
                        break
                    time.sleep(1.0)
                if not probe.get("ok"):
                    probe["xray_log"] = stderr_path.read_text(encoding="utf-8", errors="replace")[-600:]
                print(f"  {label}: {probe.get('ok')} {probe.get('detail')}")
                if probe.get("xray_log"):
                    print("    xray:", " | ".join(probe["xray_log"].strip().splitlines()[-3:]))
                if probe.get("ok") and not chosen:
                    chosen = (profile, item.identity, label, probe)
            finally:
                process.kill()
                process.wait(timeout=10)
            if chosen:
                break
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    if not chosen:
        print("no profile answered through the real chain", file=sys.stderr)
        return 1

    from engine.cfpicker.clients.serializer import ProfileSerializer

    profile, identity, label, probe = chosen
    uri = ProfileSerializer.uri(profile, identity)
    SECRET.mkdir(parents=True, exist_ok=True)
    SECRET_URI.write_text(uri.strip() + "\n", encoding="utf-8")
    try:
        os.chmod(SECRET_URI, 0o600)
    except OSError:
        pass
    write_json(ART / "selected_profile.json", {
        "selected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "candidate": label,
        "address": profile.address,
        "port": profile.port,
        "protocol": profile.protocol,
        "transport": profile.transport,
        "security": profile.security,
        "preflight": probe,
        "uri_written_to": str(SECRET_URI),
        "uri_printed": False,
    })
    print(f"selected {label} -> {SECRET_URI}")
    return 0


def _iso_name(name: str, used: set[str]) -> str:
    """ISO9660 level 3 name for a file; Windows reads the Joliet name instead."""
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    clean = re.sub(r"[^A-Za-z0-9_]", "_", stem).upper()[:8] or "FILE"
    tail = re.sub(r"[^A-Za-z0-9_]", "_", ext).upper()[:3]
    candidate = f"{clean}.{tail}" if tail else clean
    index = 1
    while candidate in used:
        candidate = (f"{clean[:6]}{index:02d}.{tail}" if tail else f"{clean[:6]}{index:02d}")
        index += 1
    used.add(candidate)
    return candidate


def build_seed(args: argparse.Namespace) -> int:
    import pycdlib

    if not GUEST_PASSWORD:
        print("CFP_QEMU_PASSWORD is not set", file=sys.stderr)
        return 2
    VM_DIR.mkdir(parents=True, exist_ok=True)
    staging = LAB / "seed-staging"
    if staging.exists():
        shutil.rmtree(staging)
    guest = staging / "guest"
    (guest / "bin").mkdir(parents=True)

    (staging / "autounattend.xml").write_text(
        AUTOUNATTEND.replace("__PASSWORD__", GUEST_PASSWORD), encoding="utf-8"
    )

    for name in ("setup.ps1", "vpn_qemu_scenario.py"):
        shutil.copy2(GUEST / name, guest / name)
    for name in ("python-3.13.7-amd64.exe", "OpenSSH-Win64.zip"):
        source = ASSETS / name
        if not source.is_file():
            print(f"missing asset {source}", file=sys.stderr)
            return 2
        shutil.copy2(source, guest / name)

    binaries = engine_binaries()
    missing = [name for name in BINARIES if name not in binaries]
    if missing:
        print(f"missing engine binaries: {missing}", file=sys.stderr)
        return 2
    for name, path in binaries.items():
        shutil.copy2(path, guest / "bin" / name)

    uri_source = Path(args.profile_uri_file) if args.profile_uri_file else SECRET_URI
    if uri_source.is_file():
        shutil.copy2(uri_source, guest / "profile.uri")
        print(f"profile URI included from {uri_source} (not printed)")
    else:
        print("no profile URI: VPS checks will be reported as SKIPPED")

    archive = project_zip(guest / "project.zip")
    print(f"project archive: {archive} ({archive.stat().st_size} bytes)")

    if SEED.exists():
        SEED.unlink()
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="CFPSEED")
    iso.add_file(str(staging / "autounattend.xml"), iso_path="/AUTOUNATTEND.XML;1",
                 joliet_path="/autounattend.xml")
    iso.add_directory("/GUEST", joliet_path="/guest")
    iso.add_directory("/GUEST/BIN", joliet_path="/guest/bin")
    used_names: set[str] = set()
    for path in sorted(guest.iterdir()):
        if path.is_file():
            iso.add_file(str(path), iso_path=f"/GUEST/{_iso_name(path.name, used_names)};1",
                         joliet_path=f"/guest/{path.name}")
    used_bin: set[str] = set()
    for path in sorted((guest / "bin").iterdir()):
        iso.add_file(str(path), iso_path=f"/GUEST/BIN/{_iso_name(path.name, used_bin)};1",
                     joliet_path=f"/guest/bin/{path.name}")
    iso.write(str(SEED))
    iso.close()

    manifest = {
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seed_iso": {"path": str(SEED), "bytes": SEED.stat().st_size, "sha256": sha256(SEED)},
        "autounattend": {"path": str(staging / "autounattend.xml"),
                         "sha256": sha256(staging / "autounattend.xml")},
        "payload": {
            path.name: {"bytes": path.stat().st_size, "sha256": sha256(path)}
            for path in sorted(guest.iterdir()) if path.is_file()
        },
        "binaries": {
            name: {"source": str(binaries[name]), "bytes": binaries[name].stat().st_size,
                   "sha256": sha256(binaries[name])}
            for name in binaries
        },
        "profile_uri_included": (guest / "profile.uri").is_file(),
        "lab_password_variable": "CFP_QEMU_PASSWORD",
    }
    write_json(ART / "seed_manifest.json", manifest)
    print(f"seed image: {SEED} ({SEED.stat().st_size} bytes)")
    return 0


# ------------------------------------------------------------------ vm control


def create(args: argparse.Namespace) -> int:
    VM_DIR.mkdir(parents=True, exist_ok=True)
    if not VARS.is_file() or args.force:
        shutil.copy2(OVMF_VARS_TEMPLATE, VARS)
        print(f"OVMF variable store: {VARS} ({VARS.stat().st_size} bytes)")
    if DISK.exists() and not args.force:
        print(f"disk already exists: {DISK} ({DISK.stat().st_size} bytes)")
        return 0
    if DISK.exists():
        DISK.unlink()
    code, output = run([str(QEMU_IMG), "create", "-f", "qcow2", str(DISK), f"{DISK_GB}G"])
    print(output.strip())
    return code


def pid_file() -> Path:
    return VM_DIR / "qemu.pid"


def monitor(command: str, timeout: float = 5.0, settle: float = 0.4) -> str:
    with socket.create_connection(("127.0.0.1", MONITOR_PORT), timeout=timeout) as sock:
        sock.settimeout(timeout)
        try:
            sock.recv(4096)
        except OSError:
            pass
        if not command:
            return ""
        sock.sendall((command + "\n").encode())
        time.sleep(settle)
        chunks = b""
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks += chunk
                if b"(qemu)" in chunks:
                    break
        except OSError:
            pass
    return chunks.decode("latin-1", errors="replace")


def vm_running() -> tuple[bool, str]:
    path = pid_file()
    if not path.is_file():
        return False, "no pid file"
    pid = path.read_text(encoding="utf-8").strip()
    code, output = run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"])
    return (pid in output), pid


def start(args: argparse.Namespace) -> int:
    running, pid = vm_running()
    if running:
        print(f"already running (pid {pid})")
        return 0
    LOGS.mkdir(parents=True, exist_ok=True)
    qemu_argv.no_seed = bool(getattr(args, "no_seed", False))
    argv = qemu_argv(boot=args.boot, headless=not args.window, legacy=getattr(args, "legacy", False),
                     cpu=getattr(args, "cpu", None), smp=getattr(args, "smp", None),
                     no_reboot=getattr(args, "no_reboot", False))
    (VM_DIR / "qemu-command.json").write_text(json.dumps(argv, indent=2), encoding="utf-8")
    log = (LOGS / "qemu-stdout.log").open("ab")
    creationflags = 0
    if sys.platform.startswith("win"):
        creationflags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    process = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                               creationflags=creationflags, close_fds=True)
    pid_file().write_text(str(process.pid), encoding="utf-8")
    time.sleep(4)
    alive, _ = vm_running()
    print(json.dumps({"pid": process.pid, "alive": alive, "boot": args.boot,
                      "display": "none" if not args.window else "default"}, indent=2))
    return 0 if alive else 1


def stop(args: argparse.Namespace) -> int:
    running, pid = vm_running()
    if not running:
        print("not running")
        return 0
    try:
        monitor("system_powerdown")
        print("sent ACPI powerdown")
    except OSError as exc:
        print(f"monitor unavailable: {exc}")
    deadline = time.time() + (args.timeout or 180)
    while time.time() < deadline:
        time.sleep(3)
        alive, _ = vm_running()
        if not alive:
            print("guest powered off cleanly")
            pid_file().unlink(missing_ok=True)
            return 0
    if args.force:
        code, output = run(["taskkill", "/PID", str(pid), "/F"])
        print(f"forced: exit {code} {output.strip()[:120]}")
        pid_file().unlink(missing_ok=True)
        return 0
    print("guest has not powered off yet; rerun with --force to kill QEMU")
    return 1


def screenshot(args: argparse.Namespace) -> int:
    # The monitor is a text protocol: a path with a space breaks it, so the raw
    # dump goes to the lab directory (no spaces) and only the PNG lands in the repo.
    LOGS.mkdir(parents=True, exist_ok=True)
    scratch = LAB / "screen.ppm"
    scratch.parent.mkdir(parents=True, exist_ok=True)
    monitor(f"screendump {scratch.as_posix()}")
    if not scratch.is_file():
        print("no screendump produced", file=sys.stderr)
        return 1
    try:
        from PIL import Image

        png = LOGS / f"screen-{time.strftime('%H%M%S')}.png"
        Image.open(scratch).save(png)
        scratch.unlink(missing_ok=True)
        print(f"screen: {png}")
    except ImportError:
        print(f"screen: {scratch} (install pillow for PNG)")
    return 0


def ssh_client(timeout: float = 15.0):
    import paramiko

    if not GUEST_PASSWORD:
        raise RuntimeError("CFP_QEMU_PASSWORD is not set")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    # TCG makes the guest slow enough that sshd can take tens of seconds to
    # answer with its banner, so the transport timeouts are set explicitly
    # instead of inheriting the (short) TCP connect timeout.
    client.connect("127.0.0.1", port=SSH_PORT, username=GUEST_USER,
                   password=GUEST_PASSWORD, timeout=timeout,
                   banner_timeout=max(timeout, 120.0),
                   auth_timeout=max(timeout, 120.0),
                   allow_agent=False, look_for_keys=False)
    return client


def guest_exec(client, command: str, timeout: float = 120.0) -> tuple[int, str]:
    transport = client.get_transport()
    channel = transport.open_session(timeout=30)
    channel.settimeout(timeout)
    channel.exec_command(command)
    output = b""
    while True:
        if channel.recv_ready():
            output += channel.recv(65536)
        if channel.exit_status_ready() and not channel.recv_ready():
            break
        time.sleep(0.1)
    return channel.recv_exit_status(), output.decode("utf-8", errors="replace")


def wait_ready(args: argparse.Namespace) -> int:
    deadline = time.time() + args.timeout
    last = ""
    while time.time() < deadline:
        try:
            client = ssh_client(timeout=8)
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {exc}"
            time.sleep(10)
            continue
        try:
            code, output = guest_exec(client, "cmd /c type C:\\vpnlab\\READY.txt", timeout=30)
            if code == 0 and "ready" in output:
                write_json(LOGS / "guest-ready.json", {"output": output})
                print(output)
                return 0
            last = f"READY.txt not ready yet (exit {code})"
            try:
                code, log = guest_exec(client, "cmd /c type C:\\vpnlab\\setup.log", timeout=30)
                if log.strip():
                    (LOGS / "guest-setup.log").write_text(log, encoding="utf-8")
            except Exception:  # noqa: BLE001
                pass
        finally:
            client.close()
        time.sleep(15)
    print(f"guest did not become ready: {last}", file=sys.stderr)
    return 1


def run_scenario(args: argparse.Namespace) -> int:
    client = ssh_client(timeout=20)
    try:
        code, info = guest_exec(client, "cmd /c type C:\\vpnlab\\READY.txt", timeout=30)
        print(info[:1200])
        # Always run the scenario from the checked-out source, not from the copy
        # baked into the seed image at install time.
        scenario_source = Path(__file__).resolve().parent / "qemu_lab_guest" / "vpn_qemu_scenario.py"
        remote_script = "C:\\vpnlab\\vpn_qemu_scenario.py"
        if scenario_source.is_file():
            sftp = client.open_sftp()
            try:
                sftp.put(str(scenario_source), remote_script.replace("\\", "/"))
                print(f"uploaded {scenario_source.name}")
            except OSError as exc:
                # The seed copy is owned by the provisioning process, so the
                # upload falls back to a side name instead of overwriting it.
                remote_script = "C:\\vpnlab\\scenario_run.py"
                sftp.put(str(scenario_source), remote_script.replace("\\", "/"))
                print(f"uploaded as {remote_script} ({exc})")
            sftp.close()
        # `cmd /c ""C:\Program Files\..." ..."` loses its quotes through the
        # OpenSSH shell and exits 1 without a word, so the `py` launcher
        # (C:\Windows\py.exe, no spaces in the path) starts the scenario.
        command = (
            f"cmd /c py {remote_script} "
            f"--cycles {args.cycles}"
            + (" --skip-cycles" if args.skip_cycles else "")
        )
        print(f"running: {command}")
        # No shell redirection: the remote shell is PowerShell, whose `>` writes
        # UTF-16 and swallows the file, so the transcript is kept host-side.
        code, output = guest_exec(client, command, timeout=args.timeout)
        transcript = LOGS / "scenario.out"
        transcript.write_text(output, encoding="utf-8", errors="replace")
        print("\n".join(output.splitlines()[-60:]))
        print(f"scenario exit code: {code}")
        sftp = client.open_sftp()
        remote = "/C:/vpnlab/report.json"
        local = ART / "tun_datapath_report.json"
        local.parent.mkdir(parents=True, exist_ok=True)
        try:
            sftp.get("C:/vpnlab/report.json", str(local))
            print(f"report copied to {local}")
        except OSError as exc:
            print(f"report not available: {exc}", file=sys.stderr)
            code = code or 1
        sftp.close()
        return 0 if code == 0 else 1
    finally:
        client.close()


def snapshot_network(args: argparse.Namespace) -> int:
    """Host-side network snapshot: proves the lab did not change anything."""
    def collect() -> dict:
        code, routes = run(["route", "print", "-4"], timeout=40)
        code, adapters = run([
            "powershell", "-NoProfile", "-Command",
            "Get-NetAdapter | ForEach-Object { '{0}|{1}|{2}' -f $_.Name, $_.Status, $_.InterfaceDescription }",
        ], timeout=40)
        code, addresses = run([
            "powershell", "-NoProfile", "-Command",
            "Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { '{0}|{1}/{2}' -f $_.InterfaceAlias, $_.IPAddress, $_.PrefixLength }",
        ], timeout=40)
        code, dns = run([
            "powershell", "-NoProfile", "-Command",
            "Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { '{0}|{1}' -f $_.InterfaceAlias, ($_.ServerAddresses -join ',') }",
        ], timeout=40)
        code, vpn = run(["tasklist", "/FI", "IMAGENAME eq xraycore.exe", "/FO", "CSV", "/NH"], timeout=30)
        route_rows = [line.strip() for line in routes.splitlines() if line.strip()]
        return {
            "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "adapters": [line for line in adapters.splitlines() if line.strip()],
            "ipv4_addresses": [line for line in addresses.splitlines() if line.strip()],
            "dns_servers": [line for line in dns.splitlines() if line.strip()],
            "route_table_rows": len(route_rows),
            "route_table_sha256": hashlib.sha256("\n".join(route_rows).encode()).hexdigest(),
            "route_table": route_rows[:400],
            "host_vpn_client_running": "xraycore.exe" in vpn,
        }

    payload = collect()
    target = Path(args.out) if args.out else ART / "network_before.json"
    write_json(target, payload)
    print(json.dumps({key: payload[key] for key in
                      ("adapters", "dns_servers", "route_table_rows", "route_table_sha256",
                       "host_vpn_client_running")}, indent=2))
    return 0


SENDKEY = {"\\": "backslash", ":": "shift-semicolon", ".": "dot", "-": "minus",
           "_": "shift-minus", " ": "spc"}


def type_keys(text: str, settle: float = 0.08) -> None:
    """Type into the guest through the monitor; qemu key names are lowercase only."""
    with socket.create_connection(("127.0.0.1", MONITOR_PORT), timeout=10) as sock:
        sock.settimeout(10)
        try:
            sock.recv(4096)
        except OSError:
            pass
        for character in text:
            key = SENDKEY.get(character, character.lower())
            sock.sendall((f"sendkey {key}\n").encode())
            time.sleep(settle)
        time.sleep(0.3)
        sock.sendall(b"sendkey ret\n")
        time.sleep(0.3)
        try:
            sock.recv(65536)
        except OSError:
            pass


def shell_boot(args: argparse.Namespace) -> int:
    """Boot the installation media from the UEFI shell.

    The firmware in this QEMU build enumerates the ATAPI CD-ROM but does not
    start it (it reports a timeout and drops to the shell), so the loader is
    started explicitly.  The command is one-time: after Windows Setup has
    written its own NVRAM entry the VM boots from the disk unattended.
    """
    text = args.command
    print(f"typing: {text}")
    type_keys(text)
    print("enter sent")
    # Windows bootmgr asks "Press any key to boot from CD or DVD" for a few
    # seconds; the key has to arrive inside that window, so it is repeated.
    with socket.create_connection(("127.0.0.1", MONITOR_PORT), timeout=10) as sock:
        sock.settimeout(10)
        for _ in range(args.repeat):
            sock.sendall(b"sendkey spc\n")
            time.sleep(0.4)
    time.sleep(max(0.0, args.settle))
    screenshot(args)
    return 0


def status(args: argparse.Namespace) -> int:
    running, pid = vm_running()
    payload = {"running": running, "pid": pid if running else "",
               "ssh_open": False, "guest_ready": False}
    try:
        with socket.create_connection(("127.0.0.1", SSH_PORT), timeout=3):
            payload["ssh_open"] = True
    except OSError:
        pass
    if payload["ssh_open"]:
        try:
            client = ssh_client(timeout=10)
            code, output = guest_exec(client, "cmd /c if exist C:\\vpnlab\\READY.txt echo READY", timeout=20)
            payload["guest_ready"] = "READY" in output
            client.close()
        except Exception as exc:  # noqa: BLE001
            payload["error"] = f"{type(exc).__name__}: {exc}"
    print(json.dumps(payload, indent=2))
    return 0


# ------------------------------------------------------------------------ main


def main() -> int:
    # Guest output carries a UTF-8 BOM and Cyrillic text; the default Windows
    # console code page cannot encode it and `print` would abort the command.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("survey", help="environment.json")
    p.add_argument("--out")
    p.set_defaults(func=survey)

    p = sub.add_parser("extract-profile", help="write a share URI into the lab secret dir")
    p.add_argument("--source")
    p.set_defaults(func=extract_profile)

    p = sub.add_parser("select-profile", help="host preflight: choose a working remote endpoint")
    p.add_argument("--prefs", help="path to the VPN client preferences file")
    p.add_argument("--sub-url", help="subscription URL to use instead of the client's")
    p.add_argument("--limit", type=int, default=12)
    p.add_argument("--from-client", action="store_true",
                   help="use the VPN client's currently selected Xray outbound")
    p.set_defaults(func=select_profile)

    p = sub.add_parser("build-seed", help="answer file + seed ISO")
    p.add_argument("--profile-uri-file")
    p.set_defaults(func=build_seed)

    p = sub.add_parser("create", help="disk + UEFI variables")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=create)

    p = sub.add_parser("start", help="start QEMU")
    p.add_argument("--boot", default="d", choices=["c", "d"])
    p.add_argument("--window", action="store_true")
    p.add_argument("--no-seed", action="store_true", help="attach the install ISO only")
    p.add_argument("--legacy", action="store_true", help="SeaBIOS instead of OVMF")
    p.add_argument("--cpu", help="override the emulated CPU model (default CFP_QEMU_CPU)")
    p.add_argument("--smp", type=int, help="override the vCPU count (default CFP_QEMU_SMP)")
    p.add_argument("--no-reboot", action="store_true",
                   help="exit QEMU on guest reset instead of letting the guest reboot")
    p.set_defaults(func=start)

    p = sub.add_parser("stop", help="ACPI powerdown")
    p.add_argument("--force", action="store_true")
    p.add_argument("--timeout", type=float, default=180)
    p.set_defaults(func=stop)

    p = sub.add_parser("status", help="VM + guest reachability")
    p.set_defaults(func=status)

    p = sub.add_parser("wait", help="wait for the guest to finish provisioning")
    p.add_argument("--timeout", type=float, default=3 * 3600)
    p.set_defaults(func=wait_ready)

    p = sub.add_parser("run", help="run the in-guest scenario")
    p.add_argument("--cycles", type=int, default=10)
    p.add_argument("--skip-cycles", action="store_true")
    p.add_argument("--timeout", type=float, default=3 * 3600)
    p.set_defaults(func=run_scenario)

    p = sub.add_parser("snapshot-network", help="host network snapshot")
    p.add_argument("--out")
    p.set_defaults(func=snapshot_network)

    p = sub.add_parser("screenshot", help="screendump through the QEMU monitor")
    p.set_defaults(func=screenshot)

    p = sub.add_parser("shell-boot", help="start a loader from the UEFI shell prompt")
    p.add_argument("command", nargs="?", default="fs0:\\efi\\boot\\bootx64.efi")
    p.add_argument("--repeat", type=int, default=40, help="key presses inside the boot prompt window")
    p.add_argument("--settle", type=float, default=90.0, help="wait after the key presses")
    p.set_defaults(func=shell_boot)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
