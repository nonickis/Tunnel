"""Setup for CF Picker.

The executable contains the whole application: Python runtime, Tk, Xray, the
TUN forwarder, Wintun and the data files.  It copies them to the user's
Programs folder and makes shortcuts.  Administrator rights are not needed to
install; the app asks for them itself when it starts a TUN tunnel.

Silent install (used by tests and by scripted deployment)::

    CF-Picker-Setup.exe --silent --dir C:\\path [--no-shortcuts]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

APP_NAME = "CF Picker"
FOLDER_NAME = "CFPicker"
EXE_NAME = "CloudflarePicker.exe"


def payload_path() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "payload.zip"


def default_target() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "Programs" / FOLDER_NAME


def extract(target: Path, progress=None) -> None:
    """Unpack the bundled application; existing files are replaced."""
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(payload_path()) as archive:
        members = archive.infolist()
        total = len(members) or 1
        for index, member in enumerate(members, 1):
            archive.extract(member, target)
            if progress is not None and index % 10 == 0:
                progress(index / total)
    if progress is not None:
        progress(1.0)


def create_shortcuts(target: Path) -> None:
    exe = target / EXE_NAME
    script = (
        "$shell = New-Object -ComObject WScript.Shell\n"
        "$target = '{exe}'\n"
        "$work = '{work}'\n"
        "foreach ($dir in @([Environment]::GetFolderPath('Desktop'), "
        "[Environment]::GetFolderPath('Programs'))) {{\n"
        "  $link = $shell.CreateShortcut((Join-Path $dir '{name}.lnk'))\n"
        "  $link.TargetPath = $target\n"
        "  $link.WorkingDirectory = $work\n"
        "  $link.IconLocation = $target\n"
        "  $link.Description = 'CF Picker - VPN client'\n"
        "  $link.Save()\n"
        "}}\n"
    ).format(
        exe=str(exe).replace("'", "''"),
        work=str(target).replace("'", "''"),
        name=APP_NAME,
    )
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", script],
        creationflags=flags,
        check=False,
    )


def write_uninstaller(target: Path) -> None:
    script = target / "uninstall.cmd"
    script.write_text(
        "@echo off\r\n"
        f"taskkill /IM {EXE_NAME} /F >nul 2>&1\r\n"
        f'del "%USERPROFILE%\\Desktop\\{APP_NAME}.lnk" >nul 2>&1\r\n'
        f'del "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\{APP_NAME}.lnk" >nul 2>&1\r\n'
        "cd /d \"%TEMP%\"\r\n"
        'rmdir /s /q "%~dp0"\r\n',
        encoding="ascii",
    )


def install(target: Path, *, shortcuts: bool = True) -> Path:
    extract(target)
    write_uninstaller(target)
    if shortcuts:
        create_shortcuts(target)
    return target / EXE_NAME


def launch(target: Path) -> None:
    flags = getattr(subprocess, "DETACHED_PROCESS", 0)
    subprocess.Popen([str(target / EXE_NAME)], cwd=str(target), creationflags=flags)


def run_gui(target: Path) -> int:
    import tkinter as tk
    from tkinter import messagebox, ttk

    root = tk.Tk()
    root.title(f"{APP_NAME} — установка")
    root.geometry("480x250")
    root.minsize(460, 240)

    tk.Label(root, text=APP_NAME, font=("Segoe UI", 16, "bold")).pack(
        anchor="w", padx=18, pady=(16, 0)
    )
    tk.Label(
        root,
        text="VPN-клиент с Xray, туннелем и сканером CF IP. Всё входит в установку.",
        font=("Segoe UI", 9),
    ).pack(anchor="w", padx=18, pady=(2, 10))
    tk.Label(root, text="Папка установки", font=("Segoe UI", 8)).pack(anchor="w", padx=18)
    path_var = tk.StringVar(value=str(target))
    tk.Entry(root, textvariable=path_var).pack(fill="x", padx=18, pady=(2, 10), ipady=4)
    bar = ttk.Progressbar(root, mode="determinate", maximum=100)
    bar.pack(fill="x", padx=18)
    status = tk.Label(root, text="Права администратора не нужны.", font=("Segoe UI", 8))
    status.pack(anchor="w", padx=18, pady=(4, 10))
    row = tk.Frame(root)
    row.pack(fill="x", padx=18, pady=(0, 12))

    button = tk.Button(row, text="Установить", width=16)
    button.pack(side="left")
    tk.Button(row, text="Закрыть", width=10, command=root.destroy).pack(side="right")

    def done(dest: Path) -> None:
        bar.configure(value=100)
        status.configure(text="Готово. Ярлык на рабочем столе создан.")
        button.configure(text="Запустить", state="normal", command=lambda: run(dest))

    def run(dest: Path) -> None:
        launch(dest)
        root.destroy()

    def failed(exc: Exception) -> None:
        status.configure(text=f"Установка не удалась: {exc}")
        messagebox.showerror("Установка", str(exc), parent=root)
        button.configure(state="normal")

    def start() -> None:
        button.configure(state="disabled")
        status.configure(text="Распаковываю файлы…")

        def work(dest: Path) -> None:
            try:
                extract(dest, progress=lambda value: root.after(0, lambda v=value: bar.configure(value=v * 100)))
                write_uninstaller(dest)
                create_shortcuts(dest)
            except Exception as exc:  # noqa: BLE001 - shown in the window
                root.after(0, lambda e=exc: failed(e))
                return
            root.after(0, lambda: done(dest))

        def run_install() -> None:
            dest = Path(path_var.get().strip() or str(target))
            work(dest)

        threading.Thread(target=run_install, name="cfpicker-setup", daemon=True).start()

    button.configure(command=start)
    root.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Install CF Picker for the current user")
    parser.add_argument("--silent", action="store_true", help="no window")
    parser.add_argument("--dir", default="", help="install folder")
    parser.add_argument("--no-shortcuts", action="store_true", help="skip shortcuts")
    args = parser.parse_args()
    target = Path(args.dir).expanduser() if args.dir else default_target()
    if args.silent:
        install(target, shortcuts=not args.no_shortcuts)
        return 0
    return run_gui(target)


if __name__ == "__main__":
    raise SystemExit(main())
