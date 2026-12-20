"""Phone-like windows: one design for the main screen, servers and the scanner.

The screen mirrors the Android app instead of the tabbed engineering window:

* a mode switch (Tunnel / Picker / WAP) at the top;
* the connection state and one large action button in the middle;
* the chosen server, address, mode and local proxy port;
* switches for ads, Russian sites and Anti-DPI;
* a servers dialog and a scanner dialog, both on the same profile store, so a
  server added in one window is in the other at once.

The tabbed window (sources, profiles, VPS, Cloudflare stages) stays behind the
"Дополнительно" button and runs as a separate process (``--advanced``).
"""

from __future__ import annotations

import asyncio
import base64
import json
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any
from urllib.parse import urlparse

from cfpicker.clients.importer import ProfileImporter
from cfpicker.clients.store import ClientProfileStore
from cfpicker.clients.sync import SubscriptionSource
from cfpicker.local.pipeline import tls_probe
from cfpicker.local.pools import LocalPickerStore
from cfpicker.local.results import LocalPickerResult
from cfpicker.local.switch_queue import SwitchQueue
from cfpicker.paths import app_data_dir
from cfpicker.vpn.antidpi import preset_labels
from cfpicker.vpn.bypass import foreign_tunnels as vpn_foreign_tunnels
from cfpicker.vpn.config import EngineSettings
from cfpicker.vpn.engine import VPNEngine
from cfpicker.vpn.windows import is_elevated

try:  # packaged build: main.py puts the desktop directory on sys.path
    from address_watch import AddressWatch
    from e2e_picker import (
        PickerSession,
        TARGET_PRESETS,
        TARGET_RANGE,
        export_files,
        params_from_profile,
    )
except ImportError:  # imported as desktop.simple_window
    from desktop.address_watch import AddressWatch
    from desktop.e2e_picker import (
        PickerSession,
        TARGET_PRESETS,
        TARGET_RANGE,
        export_files,
        params_from_profile,
    )

TUN = "tun"
PROXY = "proxy-only"
WAP = "wap"
#: Subscription servers are grouped so they never mix with the Picker list.
SUB_GROUP_PREFIX = "Подписка "

BG = "#f3f5f9"
CARD = "#ffffff"
INK = "#111827"
MUTED = "#6b7280"
GREEN = "#0f8a5f"
BLUE = "#2563eb"
RED = "#c0392b"
LINE = "#e5e7eb"
SOFT = "#e4e7ee"

MODE_TITLES = {TUN: "Tunnel", PROXY: "Picker", WAP: "WAP"}
STATE_TITLES = {
    "stopped": "Отключено",
    "disconnected": "Отключено",
    "initializing": "Запуск…",
    "starting": "Запуск…",
    "connecting": "Подключение…",
    "connected": "Подключено",
    "reconnecting": "Переподключение…",
    "disconnecting": "Отключение…",
    "failed": "Ошибка",
}

WAP_PROXY = "192.168.193.192:9201"
WAP_USER = "mts"
WAP_PASS = "mts"

#: Address rotation timer choices: label shown on the screen and minutes (0 = off).
ROTATE_CHOICES = (
    ("Выкл", 0),
    ("3 мин", 3),
    ("5 мин", 5),
    ("10 мин", 10),
    ("20 мин", 20),
    ("30 мин", 30),
)


def _clamp_rotate(value: Any) -> int:
    try:
        minutes = int(value or 0)
    except (TypeError, ValueError):
        minutes = 0
    allowed = {item for _label, item in ROTATE_CHOICES}
    return minutes if minutes in allowed else 0

ANTIDPI_LABELS = preset_labels()
ANTIDPI_BY_LABEL = {label: key for key, label in ANTIDPI_LABELS}
ANTIDPI_LABEL = {key: label for key, label in ANTIDPI_LABELS}


def _first_ip(text: str) -> str:
    for match in re.findall(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", text or ""):
        parts = match.split(".")
        if all(0 <= int(part) <= 255 for part in parts) and not match.startswith(("0.", "127.")):
            return match
    return "—"


def _is_subscription_url(text: str) -> bool:
    """One http(s) link on its own line: a server subscription, not a config."""
    raw = (text or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return False
    parsed = urlparse(raw)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _fetch_ip(url: str, *, timeout: float = 8.0) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 CF-Picker"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return _first_ip(response.read(20000).decode("utf-8", "replace"))


def settings_path() -> Path:
    return app_data_dir() / "client-ui.json"


def card(parent: tk.Misc) -> tk.Frame:
    return tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)


def flat_button(
    parent: tk.Misc,
    text: str,
    command,
    *,
    bg: str = CARD,
    fg: str = INK,
    font: tuple = ("Segoe UI", 9),
    padx: int = 12,
    pady: int = 6,
) -> tk.Button:
    return tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        activebackground=bg,
        activeforeground=fg,
        bd=0,
        relief="flat",
        font=font,
        padx=padx,
        pady=pady,
        cursor="hand2",
    )


class PhoneDialog(tk.Toplevel):
    """A dialog with the same cards, colours and fonts as the main screen."""

    def __init__(self, master: "SimpleWindow", title: str, subtitle: str = "") -> None:
        super().__init__(master)
        self.app = master
        self.title(title)
        self.configure(bg=BG)
        self.transient(master)
        self.resizable(True, True)
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=18, pady=(16, 0))
        tk.Label(header, text=title, bg=BG, fg=INK, font=("Segoe UI", 16, "bold")).pack(anchor="w")
        if subtitle:
            tk.Label(
                header,
                text=subtitle,
                bg=BG,
                fg=MUTED,
                font=("Segoe UI", 9),
                wraplength=500,
                justify="left",
            ).pack(anchor="w")
        self.status = tk.Label(self, text="", bg=BG, fg=MUTED, font=("Segoe UI", 8))
        self.status.pack(side="bottom", anchor="w", padx=18, pady=(0, 12))

    def report(self, text: str) -> None:
        self.status.configure(text=text)


class ServerListDialog(PhoneDialog):
    """Shared server list: paste a link, import a file, look, choose, delete."""

    def __init__(self, master: "SimpleWindow", title: str, subtitle: str) -> None:
        super().__init__(master, title, subtitle)
        self.geometry("560x600")
        self.minsize(480, 520)
        self.grab_set()
        self.rows: list[dict[str, Any]] = []
        self.results: dict[str, dict[str, Any]] = {}
        self.busy = False
        self._queue: "queue.Queue" = queue.Queue()
        self._build()
        self.refresh()

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        box = card(self)
        box.pack(fill="x", padx=18, pady=(12, 0))
        tk.Label(
            box, text="Ссылка сервера", bg=CARD, fg=INK, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", padx=14, pady=(12, 2))
        tk.Label(
            box,
            text="Вставьте Ctrl+V: vless://, vmess://, trojan://, ss:// или подписку",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
        ).pack(anchor="w", padx=14)
        self.text = tk.Text(
            box,
            height=3,
            wrap="word",
            relief="flat",
            bg=BG,
            fg=INK,
            insertbackground=INK,
            font=("Consolas", 9),
        )
        self.text.pack(fill="x", padx=14, pady=8)
        row = tk.Frame(box, bg=CARD)
        row.pack(fill="x", padx=14, pady=(0, 12))
        flat_button(row, "Добавить", self.add_link, bg=GREEN, fg="white").pack(side="left")
        flat_button(row, "Из файла…", self.add_file).pack(side="left", padx=8)
        flat_button(row, "Из буфера", self.add_clipboard).pack(side="left")

        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=18, pady=(14, 4))
        tk.Label(
            header, text="Мои серверы", bg=BG, fg=INK, font=("Segoe UI", 10, "bold")
        ).pack(side="left")
        self.filter_var = tk.StringVar(value="Мои")
        self.filter_box = ttk.Combobox(
            header,
            textvariable=self.filter_var,
            values=["Мои", "Все"],
            state="readonly",
            width=24,
            font=("Segoe UI", 8),
        )
        self.filter_box.pack(side="right")
        self.filter_box.bind("<<ComboboxSelected>>", lambda _e: self.refresh())
        frame = card(self)
        frame.pack(fill="both", expand=True, padx=18)
        self.listbox = tk.Listbox(
            frame,
            exportselection=False,
            relief="flat",
            bd=0,
            bg=CARD,
            fg=INK,
            selectbackground="#d8e8ff",
            selectforeground=INK,
            font=("Segoe UI", 9),
            activestyle="none",
        )
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        scroll.pack(side="right", fill="y", pady=8)
        self.listbox.bind("<Double-Button-1>", lambda _e: self.use_selected())

        footer = tk.Frame(self, bg=BG)
        footer.pack(fill="x", padx=18, pady=10)
        self._actions(footer)
        flat_button(footer, "Закрыть", self.destroy).pack(side="right")

    def _actions(self, footer: tk.Frame) -> None:
        flat_button(footer, "Выбрать", self.use_selected, bg=BLUE, fg="white").pack(side="left")
        flat_button(footer, "Удалить", self.delete_selected).pack(side="left", padx=8)

    # -------------------------------------------------------------------- list
    def row_text(self, row: dict[str, Any]) -> str:
        name = str(row.get("name") or "без имени")
        address = f"{row.get('address') or '?'}:{row.get('port') or '?'}"
        kind = str((row.get("connection") or {}).get("protocol") or "")
        text = f"{name} — {address}" + (f" [{kind}]" if kind else "")
        result = self.results.get(str(row.get("profile_id") or ""))
        if result:
            text += "  ·  " + str(result.get("text") or "")
        return text

    def _subscription_groups(self, rows: list[dict[str, Any]]) -> list[str]:
        found = {
            str(group)
            for row in rows
            for group in (row.get("groups") or [])
            if str(group).startswith(SUB_GROUP_PREFIX)
        }
        return sorted(found)

    def _visible_rows(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        mode = self.filter_var.get()
        if mode == "Все":
            return rows
        if mode.startswith(SUB_GROUP_PREFIX):
            return [row for row in rows if mode in (row.get("groups") or [])]
        return [
            row
            for row in rows
            if not any(str(g).startswith(SUB_GROUP_PREFIX) for g in (row.get("groups") or []))
        ]

    def refresh(self) -> None:
        all_rows = self.app.store.list()
        values = ["Мои", "Все"] + self._subscription_groups(all_rows)
        if list(self.filter_box["values"]) != values:
            self.filter_box.configure(values=values)
        if self.filter_var.get() not in values:
            self.filter_var.set("Мои")
        self.rows = self._visible_rows(all_rows)
        self.listbox.delete(0, "end")
        for index, row in enumerate(self.rows):
            self.listbox.insert("end", self.row_text(row))
            result = self.results.get(str(row.get("profile_id") or ""))
            if result and not result.get("ok"):
                self.listbox.itemconfigure(index, foreground=RED)
        for index, row in enumerate(self.rows):
            if row.get("profile_id") == self.app.profile_id:
                self.listbox.selection_set(index)
                break
        if not self.rows:
            if self.filter_var.get() == "Мои":
                self.report("Своих серверов нет. Подписки видны в списке справа.")
            else:
                self.report("Серверов нет. Вставьте ссылку или подписку выше.")

    # ------------------------------------------------------------------ import
    def _import(self, text: str) -> None:
        text = (text or "").strip()
        if not text:
            self.report("Пустая ссылка")
            return
        if _is_subscription_url(text):
            self._import_subscription(text)
            return
        try:
            importer = ProfileImporter(known_fingerprints=set(self.app.store.fingerprints().values()))
            result = importer.import_text(text)
        except Exception as exc:  # noqa: BLE001 - user input
            self.report(f"Не получилось: {exc}")
            return
        if not result.items:
            reason = result.failures[0].message if result.failures else "нет серверов"
            self.report(f"Импорт не удался: {reason}")
            return
        added = self.app.store.import_result(result)
        self.text.delete("1.0", "end")
        self.refresh()
        self.app.refresh_tunnel_list()
        if self.app.is_connected():
            # The tunnel keeps its server: importing must not switch it.
            self.report(f"Добавлено: {len(added)}. Активный сервер не менялся.")
            self.app.log_line(f"Добавлено серверов: {len(added)}: туннель не тронут")
            return
        self.report(f"Добавлено: {len(added)}")
        self.app.refresh_servers(select=added[0].profile_id)
        self.app.log_line(f"Добавлено серверов: {len(added)}")

    def _import_subscription(self, url: str) -> None:
        """Load a subscription in the background; its servers get their own group."""
        if self.busy:
            self.report("Подождите: идёт загрузка.")
            return
        host = urlparse(url).hostname or "подписка"
        self.busy = True
        self.report(f"Загружаю подписку {host}…")

        def work() -> None:
            try:
                result = SubscriptionSource(url=url, source_id=host, label=host).fetch()
            except Exception as exc:  # noqa: BLE001 - shown on the screen
                self._queue.put(("error", exc))
                return
            self._queue.put(("ok", result, host))

        threading.Thread(target=work, name="cfpicker-subscription", daemon=True).start()
        self._poll_subscription()

    def _poll_subscription(self) -> None:
        # The poller must survive a broken event: a dead loop left the dialog
        # frozen with its buttons disabled.
        try:
            self._subscription_tick()
        except Exception as exc:  # noqa: BLE001 - the dialog must keep living
            try:
                self.report(f"Ошибка подписки: {exc}")
            except tk.TclError:
                return
        try:
            if self.winfo_exists():
                self.after(120, self._poll_subscription)
        except tk.TclError:
            pass

    def _subscription_tick(self) -> None:
        try:
            event = self._queue.get_nowait()
        except queue.Empty:
            return
        self.busy = False
        if event[0] == "error":
            self.report(f"Подписка не загружена: {event[1]}")
            return
        _, result, host = event
        if not result.items:
            reason = result.failures[0].message if result.failures else "нет серверов"
            self.report(f"Подписка не импортирована: {reason}")
            return
        group = f"{SUB_GROUP_PREFIX}{host}"
        added = self.app.store.import_result(result)
        for profile in added:
            if group not in profile.groups:
                profile.groups.append(group)
                self.app.store.save(profile, None)
        self.text.delete("1.0", "end")
        self.filter_var.set(group)
        self.refresh()
        self.app.refresh_tunnel_list()
        duplicates = len(result.duplicates)
        suffix = f". Дубликатов пропущено: {duplicates}" if duplicates else ""
        self.report(f"{group}: добавлено {len(added)}{suffix}. Активный сервер не менялся.")
        self.app.log_line(
            f"{group}: добавлено {len(added)}{suffix}. В список Picker не попадает."
        )

    def add_link(self) -> None:
        self._import(self.text.get("1.0", "end"))

    def add_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Файл с конфигами",
            parent=self,
            filetypes=[("Текст или JSON", "*.txt *.json *.conf"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            self._import(Path(path).read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            self.report(f"Файл не прочитан: {exc}")

    def add_clipboard(self) -> None:
        try:
            self._import(self.clipboard_get())
        except tk.TclError:
            self.report("Буфер пуст")

    # ----------------------------------------------------------------- actions
    def selected_row(self) -> dict[str, Any] | None:
        selection = self.listbox.curselection()
        if not selection:
            self.report("Сначала выберите сервер в списке.")
            return None
        return self.rows[int(selection[0])]

    def use_selected(self) -> None:
        row = self.selected_row()
        if row is None:
            return
        self.app.select_profile(str(row.get("profile_id") or ""))
        self.destroy()

    def delete_selected(self) -> None:
        row = self.selected_row()
        if row is None:
            return
        if self.busy:
            self.report("Подождите: идёт проверка.")
            return
        if self.app.is_connected():
            messagebox.showinfo("Удаление", "Сначала отключитесь.", parent=self)
            return
        self.app.store.delete(str(row.get("profile_id") or ""))
        if row.get("profile_id") == self.app.profile_id:
            self.app.select_profile("")
        self.refresh()
        self.app.refresh_servers()


class ServersDialog(ServerListDialog):
    def __init__(self, master: "SimpleWindow") -> None:
        super().__init__(
            master,
            "Серверы",
            "Один список для всех окон: он же виден в сканере и на главном экране.",
        )


class TargetDialog(PhoneDialog):
    """How many working addresses the scan should find per transport."""

    def __init__(self, master: tk.Misc, current: int, on_pick) -> None:
        super().__init__(
            master.app, "Цель подбора", "Цель считается на каждый транспорт."
        )
        self.geometry("400x400")
        self.grab_set()
        self.on_pick = on_pick
        box = card(self)
        box.pack(fill="x", padx=18, pady=(12, 0))
        presets = tk.Frame(box, bg=CARD)
        presets.pack(fill="x", padx=14, pady=(12, 6))
        for count in TARGET_PRESETS:
            flat_button(
                presets,
                str(count),
                lambda c=count: self._pick(c),
                bg=GREEN if count == current else SOFT,
                fg="white" if count == current else INK,
                padx=14,
            ).pack(side="left", padx=(0, 6))
        tk.Label(
            box,
            text=f"Своё число: {TARGET_RANGE[0]}–{TARGET_RANGE[1]}",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
        ).pack(anchor="w", padx=14, pady=(6, 2))
        self.custom = tk.StringVar()
        tk.Entry(
            box,
            textvariable=self.custom,
            bd=0,
            relief="flat",
            bg=BG,
            fg=INK,
            font=("Segoe UI", 10),
        ).pack(fill="x", padx=14, pady=(0, 12), ipady=6)
        footer = tk.Frame(self, bg=BG)
        footer.pack(fill="x", padx=18, pady=12)
        flat_button(footer, "Применить", self._apply, bg=GREEN, fg="white").pack(side="left")
        flat_button(footer, "Отмена", self.destroy).pack(side="right")

    def _pick(self, count: int) -> None:
        self.on_pick(count)
        self.destroy()

    def _apply(self) -> None:
        try:
            count = int(self.custom.get().strip())
        except ValueError:
            self.report(f"Нужно число от {TARGET_RANGE[0]} до {TARGET_RANGE[1]}.")
            return
        if not TARGET_RANGE[0] <= count <= TARGET_RANGE[1]:
            self.report(f"Нужно число от {TARGET_RANGE[0]} до {TARGET_RANGE[1]}.")
            return
        self._pick(count)


class E2EScannerDialog(PhoneDialog):
    """The phone's CF IP picker: TLS prefilter, strict E2E, results, export."""

    def __init__(self, master: "SimpleWindow", initial_address: str = "") -> None:
        super().__init__(
            master,
            "Сканер · CF IP",
            "Сначала TLS с проверкой сертификата, потом строгий E2E через Xray.",
        )
        self.initial_address = str(initial_address or "")
        self.geometry("700x880")
        self.minsize(620, 640)
        self.target = 3
        self.results: dict[str, dict[str, Any]] = {}
        self.session: PickerSession | None = None
        self.params: dict[str, Any] = {}
        self.profile = None
        self.identity = None
        self.running = False
        self.results_open = False
        self.last_probe: dict[str, int] = {}
        self.last_progress: dict[str, Any] = {}
        self._after_id: str | None = None
        # Pool writes are slow disk work: they run on one writer thread, and
        # the result list is redrawn at a bounded rate instead of once per
        # arriving address, so a fast scan never stalls the window.
        self._store = LocalPickerStore()
        self._queue_store = SwitchQueue(self._store.root)
        self._writer_queue: "queue.Queue[dict[str, Any] | None]" = queue.Queue()
        self._writer = threading.Thread(
            target=self._pool_writer, name="cfpicker-pool-writer", daemon=True
        )
        self._writer.start()
        self._render_due = 0.0
        self._results_dirty = False
        self._scroll()
        self._build_sections()
        self._load_profile()
        self._after_id = self.after(300, self._pump)

    # ------------------------------------------------------------------ layout
    def _scroll(self) -> None:
        wrapper = tk.Frame(self, bg=BG)
        wrapper.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(wrapper, bg=BG, highlightthickness=0)
        bar = ttk.Scrollbar(wrapper, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        bar.pack(side="right", fill="y")
        self.body = tk.Frame(self.canvas, bg=BG)
        window = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.canvas.bind(
            "<Configure>", lambda event: self.canvas.itemconfigure(window, width=event.width)
        )
        self.body.bind(
            "<Configure>",
            lambda _event: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.bind(
            "<MouseWheel>",
            lambda event: self.canvas.yview_scroll(int(-event.delta / 120), "units"),
        )

    def _section(self, title: str) -> tk.Frame:
        header = tk.Label(
            self.body, text=title, bg=BG, fg=INK, font=("Segoe UI", 10, "bold")
        )
        header.pack(anchor="w", padx=18, pady=(14, 4))
        frame = card(self.body)
        frame.pack(fill="x", padx=18)
        self._last_header = header
        return frame

    def _kv(self, parent: tk.Frame, title: str, value: str = "—") -> tk.Label:
        row = tk.Frame(parent, bg=CARD)
        row.pack(fill="x", padx=14, pady=2)
        tk.Label(row, text=title, bg=CARD, fg=MUTED, font=("Segoe UI", 8)).pack(side="left")
        label = tk.Label(
            row, text=value, bg=CARD, fg=INK, font=("Segoe UI", 8, "bold"), anchor="e"
        )
        label.pack(side="right")
        return label

    def _build_sections(self) -> None:
        info = self._section("Подбор CF IP")
        self.kv: dict[str, tk.Label] = {}
        profile_row = tk.Frame(info, bg=CARD)
        profile_row.pack(fill="x", padx=14, pady=2)
        tk.Label(profile_row, text="Профиль", bg=CARD, fg=MUTED, font=("Segoe UI", 8)).pack(
            side="left"
        )
        flat_button(profile_row, "сменить", self._choose_server, bg=SOFT, padx=6, pady=1).pack(
            side="right"
        )
        self.kv["profile"] = tk.Label(
            profile_row, text="—", bg=CARD, fg=INK, font=("Segoe UI", 8, "bold"), anchor="e"
        )
        self.kv["profile"].pack(side="right", padx=8)
        for key, title in (
            ("transports", "Транспорты"),
            ("sni", "SNI"),
            ("exit", "Ожидаемый выход"),
            ("tls", "TLS"),
            ("tls_ports", "TLS по портам"),
            ("e2e", "E2E"),
            ("subnets", "Подсети"),
        ):
            self.kv[key] = self._kv(info, title)

        self.target_button = flat_button(
            info, "", self._open_target, bg="#eef2f7", pady=7
        )
        self.target_button.pack(fill="x", padx=14, pady=(10, 0))
        self.scan_button = tk.Button(
            info,
            text="Подобрать IP",
            command=self.on_scan,
            bg=GREEN,
            fg="white",
            activebackground="#0c7350",
            activeforeground="white",
            bd=0,
            relief="flat",
            font=("Segoe UI", 11, "bold"),
            pady=10,
            cursor="hand2",
        )
        self.scan_button.pack(fill="x", padx=14, pady=(8, 0))
        self.stop_button = flat_button(info, "Остановить подбор", self.on_stop, bg=SOFT, pady=6)
        self.status_line = tk.Label(
            info,
            text="Готов к подбору",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
            wraplength=600,
            justify="left",
        )
        self.status_line.pack(fill="x", padx=14, pady=(8, 12))

        check = self._section("Проверить свой адрес")
        self.manual = tk.StringVar(value=self.initial_address)
        tk.Entry(
            check,
            textvariable=self.manual,
            bd=0,
            relief="flat",
            bg=BG,
            fg=INK,
            font=("Segoe UI", 9),
        ).pack(fill="x", padx=14, pady=(12, 6), ipady=6)
        flat_button(check, "Проверить адрес", self.on_verify, bg=BLUE, fg="white").pack(
            fill="x", padx=14
        )
        tk.Label(
            check,
            text="Тот же строгий путь: TLS с SNI и проверкой сертификата, потом E2E через ядро.",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
            wraplength=600,
            justify="left",
        ).pack(fill="x", padx=14, pady=(6, 12))

        self.results_card = self._section("Результаты · 0")
        self.results_title = self._last_header
        head = tk.Frame(self.results_card, bg=CARD)
        head.pack(fill="x", padx=14, pady=(10, 0))
        self.passed_label = tk.Label(
            head, text="Рабочих: 0", bg=CARD, fg=MUTED, font=("Segoe UI", 8)
        )
        self.passed_label.pack(side="left")
        self.toggle_button = flat_button(head, "Показать", self._toggle_results, bg=SOFT, padx=8, pady=2)
        self.toggle_button.pack(side="right")
        self.results_box = tk.Frame(self.results_card, bg=CARD)
        self.results_box.pack(fill="x", padx=14, pady=(4, 12))

        export = self._section("Экспорт")
        tk.Label(
            export,
            text="picker_results.json (сводка и каждый адрес) и stage3_payload.json "
            "(только E2E PASS).",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
            wraplength=600,
            justify="left",
        ).pack(fill="x", padx=14, pady=(10, 6))
        flat_button(export, "Сохранить отчёт", self.on_export, bg=GREEN, fg="white").pack(
            fill="x", padx=14, pady=(0, 12)
        )

        footer = tk.Frame(self, bg=BG)
        footer.pack(fill="x", padx=18, pady=(10, 10))
        flat_button(footer, "Серверы", self._open_servers, bg=CARD).pack(side="left")
        flat_button(footer, "Закрыть", self.destroy).pack(side="right")

    # ----------------------------------------------------------------- profile
    def _choose_server(self) -> None:
        if self.running:
            self.report("Подождите: идёт подбор.")
            return
        dialog = ServersDialog(self.app)
        self.app.wait_window(dialog)
        self._load_profile()

    def _open_servers(self) -> None:
        ServersDialog(self.app)

    def _load_profile(self) -> None:
        profile_id = self.app.profile_id
        if not profile_id:
            self.kv["profile"].configure(text="не выбран")
            self._set_status("Сначала добавьте сервер: кнопка «Серверы».", RED)
            self._set_running(False)
            return
        try:
            self.profile = self.app.store.get(profile_id)
            self.identity = self.app.store.identity(profile_id)
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self._set_status(f"Профиль не прочитан: {exc}", RED)
            return
        self.params = params_from_profile(self.profile)
        self.kv["profile"].configure(text=str(self.profile.name or "без имени"))
        self.kv["transports"].configure(
            text=f"{self.params['transport'].upper()} {self.params['port']}"
        )
        self.kv["sni"].configure(text=self.params["sni"] or "—")
        self.kv["exit"].configure(text=self.params["expected_exit_ip"] or "любой")
        self._render_target()
        if not self.params["supported"]:
            self._set_status(f"Подбор невозможен: {self.params['reason']}", RED)
        elif not self.running:
            self._set_status("Готов к подбору", MUTED)
        self._set_running(self.running)

    def _render_target(self) -> None:
        self.target_button.configure(
            text=f"Цель: {self.target} рабочих на транспорт · изменить"
        )
        self.scan_button.configure(text=f"Подобрать IP · цель {self.target}")

    def _open_target(self) -> None:
        if self.running:
            return
        TargetDialog(self, self.target, self._pick_target)

    def _pick_target(self, count: int) -> None:
        self.target = int(count)
        self._render_target()

    # -------------------------------------------------------------------- scan
    def _set_running(self, running: bool) -> None:
        self.running = running
        supported = bool(self.params.get("supported"))
        self.scan_button.configure(
            state="normal" if supported and not running else "disabled",
            text="Остановить подбор" if running else f"Подобрать IP · цель {self.target}",
            bg=RED if running else GREEN,
            activebackground="#a93226" if running else "#0c7350",
        )
        if running:
            self.stop_button.pack(fill="x", padx=14, pady=(6, 0))
        else:
            self.stop_button.pack_forget()

    def _set_status(self, text: str, color: str = MUTED) -> None:
        self.status_line.configure(text=text, fg=color)

    def on_scan(self) -> None:
        if self.running:
            self.on_stop()
            return
        if not self.params.get("supported"):
            self._set_status(f"Подбор невозможен: {self.params.get('reason') or 'нет профиля'}", RED)
            return
        if self.profile is None or self.identity is None:
            return
        self.results.clear()
        self.last_probe = {}
        self.last_progress = {}
        for key in ("tls", "tls_ports", "e2e", "subnets"):
            self.kv[key].configure(text="—")
        self._render_results()
        self.session = PickerSession(
            profile=self.profile,
            identity_value=self.identity.value,
            target=self.target,
        )
        self._set_running(True)
        self._set_status("Готовлю пул адресов…")
        self.session.start_scan()

    def on_stop(self) -> None:
        if self.session is not None:
            self.session.cancel()
        self._set_status("Останавливаюсь…")

    def on_verify(self) -> None:
        if self.running:
            self._set_status("Подождите: идёт подбор.", RED)
            return
        address = self.manual.get().strip()
        if not address:
            self._set_status("Введите IP из пула.", RED)
            return
        if not self.params.get("supported"):
            self._set_status(f"Проверка невозможна: {self.params.get('reason') or 'нет профиля'}", RED)
            return
        self.session = PickerSession(
            profile=self.profile,
            identity_value=self.identity.value,
            target=1,
        )
        self._set_running(True)
        self._set_status(f"Проверяю {address}…")
        self.session.start_verify(address)

    def _pump(self) -> None:
        try:
            exists = bool(self.winfo_exists())
        except tk.TclError:
            return
        if not exists:
            return
        try:
            session = self.session
            if session is not None:
                for event in session.poll():
                    try:
                        self._handle(event)
                    except Exception as exc:  # noqa: BLE001 - one bad event must not stop the pump
                        self.report(f"Событие подбора: {exc}")
            self._flush_results()
        except Exception as exc:  # noqa: BLE001 - the window must keep updating
            try:
                self.report(f"Подбор: {exc}")
            except tk.TclError:
                pass
        finally:
            try:
                if self.winfo_exists():
                    self._after_id = self.after(250, self._pump)
            except tk.TclError:
                pass

    def _flush_results(self) -> None:
        """Redraw the list at most a few times a second, never on every row."""
        if not self._results_dirty:
            return
        if time.monotonic() < self._render_due:
            return
        self._results_dirty = False
        self._render_due = time.monotonic() + 0.4
        self._render_results()

    def _handle(self, event: dict[str, Any]) -> None:
        kind = event.get("type")
        if kind == "started":
            self._set_status(f"Сканирую {event.get('candidates', 0)} адресов…")
        elif kind == "progress":
            self._show_progress(event.get("progress") or {}, event.get("probe") or {})
        elif kind == "result":
            row = event.get("row") or {}
            self.results[f"{row.get('ip')}|{row.get('transport')}"] = row
            self._remember(row)
            self._results_dirty = True
            if row.get("e2e_ok"):
                self._set_status(
                    f"Рабочий адрес: {row.get('ip')} · выход {row.get('exit_ip') or '—'}",
                    GREEN,
                )
        elif kind == "done":
            self._set_running(False)
            passed = event.get("passed", 0)
            elapsed = event.get("elapsed") or 0
            self._set_status(
                f"Готово: рабочих {passed} за {float(elapsed):.0f} с", GREEN if passed else MUTED
            )
            self._results_dirty = True
            self._render_due = 0.0
            self._flush_results()
        elif kind == "error":
            self._set_running(False)
            self._set_status(f"Ошибка: {event.get('message')}", RED)
        elif kind == "verified":
            row = event.get("row") or {}
            self._set_running(False)
            self.results[f"{row.get('ip')}|{row.get('transport')}"] = row
            self._remember(row)
            self._results_dirty = True
            self._render_due = 0.0
            self._flush_results()
            if row.get("e2e_ok"):
                rate = row.get("speed_mbps")
                speed_text = f" · {float(rate):.1f} Мбит/с" if rate else ""
                self._set_status(
                    f"Адрес работает: выход {row.get('exit_ip') or '—'} · "
                    f"{(row.get('latencies') or {}).get('e2e_ms') or row.get('e2e_latency_ms') or '—'} мс"
                    f"{speed_text}",
                    GREEN,
                )
            else:
                self._set_status(
                    f"Адрес не прошёл: {row.get('error') or 'E2E без ответа'}", RED
                )

    def _remember(self, row: dict[str, Any]) -> None:
        """Every strict PASS goes to the local pool on the writer thread."""
        if not row.get("e2e_ok") or not row.get("ip"):
            return
        if self.profile is None:
            return
        self._writer_queue.put(dict(row))

    def _pool_writer(self) -> None:
        while True:
            row = self._writer_queue.get()
            if row is None:
                return
            try:
                self._write_pool_row(row)
            except Exception:  # noqa: BLE001 - the scan must go on
                pass

    def _write_pool_row(self, row: dict[str, Any]) -> None:
        profile = self.profile
        if profile is None:
            return
        try:
            data = dict(row)
            data.setdefault("profile_id", profile.profile_id)
            # A single-address check reports the transport but not the protocol:
            # the pool is namespaced by both, so fill it from the profile.
            data.setdefault("protocol", str(profile.protocol or "vless"))
            result = LocalPickerResult.from_dict(data)
            if not result.is_strict_pass():
                return
            pool = self._store.pool(profile)
            pool.ingest(result)
            # The address answered just now: put it at the tail of the switch
            # queue, so "Сменить IP" takes a proven address first.
            self._queue_store.enqueue(
                pool.key,
                ip=str(row.get("ip") or ""),
                transport=str(row.get("transport") or profile.transport or ""),
                port=int(row.get("port") or profile.port or 0),
                verified_at=time.time(),
            )
        except Exception:  # noqa: BLE001 - the scan must go on
            return

    def _show_progress(self, progress: dict[str, Any], probe: dict[str, int]) -> None:
        self.last_probe = probe
        self.last_progress = progress
        tested = probe.get("tested", progress.get("stage1_done", 0))
        passed = probe.get("passed", sum((progress.get("stage1_pass") or {}).values()))
        self.kv["tls"].configure(text=f"проверено {tested} · прошло {passed}")
        self.kv["tls_ports"].configure(
            text=f"{self.params.get('port')}: {passed}"
        )
        self.kv["e2e"].configure(
            text=f"попыток {progress.get('admitted', 0)} · рабочих {progress.get('confirmed', 0)}"
        )
        self.kv["subnets"].configure(
            text=f"проверено {probe.get('blocks_seen', 0)} · с TLS {probe.get('blocks_tls', 0)}"
        )
        target = progress.get("target") or self.target
        self._set_status(
            f"TLS: проверено {tested} · прошло {passed} · E2E: попыток "
            f"{progress.get('admitted', 0)} · рабочих {progress.get('confirmed', 0)} из {target}"
        )

    # ----------------------------------------------------------------- results
    def _toggle_results(self) -> None:
        self.results_open = not self.results_open
        self.toggle_button.configure(text="Скрыть" if self.results_open else "Показать")
        self._render_results()

    def _render_results(self) -> None:
        for child in self.results_box.winfo_children():
            child.destroy()
        passed = sum(1 for row in self.results.values() if row.get("e2e_ok"))
        self.passed_label.configure(text=f"Рабочих: {passed}")
        self.results_title.configure(text=f"Результаты · {len(self.results)}")
        rows = list(self.results.values())
        if not rows:
            tk.Label(
                self.results_box,
                text="Пока пусто",
                bg=CARD,
                fg=INK,
                font=("Segoe UI", 9),
            ).pack(anchor="w", pady=(6, 2))
            tk.Label(
                self.results_box,
                text="Сначала TLS-проверка адреса с SNI и проверкой сертификата, затем строгий E2E через ядро.",
                bg=CARD,
                fg=MUTED,
                font=("Segoe UI", 8),
                wraplength=600,
                justify="left",
            ).pack(anchor="w")
            return
        if not self.results_open:
            tk.Label(
                self.results_box,
                text="Список скрыт, чтобы окно не росло бесконечно. Нажмите «Показать».",
                bg=CARD,
                fg=MUTED,
                font=("Segoe UI", 8),
                wraplength=600,
                justify="left",
            ).pack(anchor="w", pady=(6, 0))
            return
        for row in rows[:40]:
            block = tk.Frame(self.results_box, bg=CARD)
            block.pack(fill="x", pady=(6, 0))
            top = tk.Frame(block, bg=CARD)
            top.pack(fill="x")
            ok = bool(row.get("e2e_ok"))
            tk.Label(
                top,
                text=str(row.get("ip") or "?"),
                bg=CARD,
                fg=INK,
                font=("Segoe UI", 9, "bold" if ok else "normal"),
            ).pack(side="left")
            if ok:
                flat_button(
                    top,
                    "Применить",
                    lambda r=row: self._apply(r),
                    bg=BLUE,
                    fg="white",
                    padx=8,
                    pady=1,
                ).pack(side="right")
            latencies = row.get("latencies") or {}
            latency = (
                latencies.get("e2e_ms")
                or row.get("e2e_latency_ms")
                or row.get("latency_ms")
                or "—"
            )
            stage1 = row.get("stage1") or {}
            stage1_row = stage1.get(str(row.get("transport") or "")) or {}
            tls = (
                latencies.get("stage1_ms")
                or row.get("tls_latency_ms")
                or stage1_row.get("latency_ms")
                or "—"
            )
            rate = row.get("speed_mbps")
            speed_text = f" · {float(rate):.1f} Мбит/с" if rate else ""
            tk.Label(
                block,
                text=(
                    f"{str(row.get('transport') or '').upper()} · "
                    f"{'E2E PASS' if ok else 'E2E FAIL'} · {latency} мс · "
                    f"выход {row.get('exit_ip') or '—'} · TLS {tls} мс{speed_text}"
                ),
                bg=CARD,
                fg=MUTED,
                font=("Segoe UI", 8),
                anchor="w",
            ).pack(fill="x")
            error = row.get("error") or (row.get("stage2") or {}).get("error")
            if error and not ok:
                tk.Label(
                    block,
                    text=str(error)[:160],
                    bg=CARD,
                    fg=RED,
                    font=("Segoe UI", 7),
                    wraplength=600,
                    justify="left",
                ).pack(fill="x")

    def _apply(self, row: dict[str, Any]) -> None:
        profile_id = self.app.profile_id
        address = str(row.get("ip") or "")
        if not profile_id or not address:
            return
        try:
            self.app.store.update(profile_id, address=address)
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self.report(f"Не получилось применить: {exc}")
            return
        self.app.refresh_servers(select=profile_id)
        self._load_profile()
        self.report(f"Профиль переключён на {address}")

    # ------------------------------------------------------------------ export
    def on_export(self) -> None:
        rows = [row for row in self.results.values() if row.get("ip")]
        if not rows:
            self.report("Пока нечего сохранять: список пуст.")
            return
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Отчёт подбора",
            defaultextension=".json",
            initialfile="picker_results.json",
            filetypes=[("JSON", "*.json"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        from datetime import datetime, timezone

        probe = self.last_probe
        progress = self.last_progress
        summary = {
            "target": self.target,
            "confirmed": sum(1 for row in rows if row.get("e2e_ok")),
            "stage1_tested": probe.get("tested", progress.get("stage1_done", 0)),
            "tls_pass": probe.get("passed", 0),
            "tls_sni": self.params.get("sni", ""),
            "tls_timeout_seconds": 3.0,
            "port": self.params.get("port", 0),
            "admitted_to_e2e": progress.get("admitted", 0),
            "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        try:
            files = export_files(Path(path), summary, rows)
        except OSError as exc:
            self.report(f"Файл не записан: {exc}")
            return
        self.report(f"Сохранено: {files[0].name} и {files[1].name}")

    def destroy(self) -> None:
        if self.session is not None:
            self.session.cancel()
        if self._after_id:
            try:
                self.after_cancel(self._after_id)
            except tk.TclError:
                pass
        self._writer_queue.put(None)
        super().destroy()


class PoolDialog(PhoneDialog):
    """The local pool of working addresses: look, check, apply, remove."""

    def __init__(self, master: "SimpleWindow") -> None:
        super().__init__(
            master,
            "Пул IP",
            "Рабочие адреса выбранного сервера. «Применить» переключит профиль на этот адрес.",
        )
        self.geometry("580x640")
        self.minsize(480, 520)
        self.grab_set()
        self.nodes: list[Any] = []
        self.picker = LocalPickerStore()
        self._build()
        self.refresh()

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        head = card(self)
        head.pack(fill="x", padx=18, pady=(12, 0))
        self.count_label = tk.Label(
            head, text="Рабочих: 0", bg=CARD, fg=INK, font=("Segoe UI", 11, "bold")
        )
        self.count_label.pack(anchor="w", padx=14, pady=(10, 0))
        self.current_label = tk.Label(
            head, text="Сейчас: —", bg=CARD, fg=MUTED, font=("Segoe UI", 8)
        )
        self.current_label.pack(anchor="w", padx=14, pady=(0, 10))

        frame = card(self)
        frame.pack(fill="both", expand=True, padx=18, pady=(10, 0))
        self.listbox = tk.Listbox(
            frame,
            exportselection=False,
            relief="flat",
            bd=0,
            bg=CARD,
            fg=INK,
            selectbackground="#d8e8ff",
            selectforeground=INK,
            font=("Segoe UI", 9),
            activestyle="none",
        )
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        scroll.pack(side="right", fill="y", pady=8)
        self.listbox.bind("<Double-Button-1>", lambda _e: self.apply_selected())

        footer = tk.Frame(self, bg=BG)
        footer.pack(fill="x", padx=18, pady=(10, 0))
        flat_button(footer, "Применить", self.apply_selected, bg=BLUE, fg="white").pack(
            side="left"
        )
        flat_button(footer, "Проверить", self.verify_selected).pack(side="left", padx=8)
        flat_button(footer, "Убрать", self.remove_selected).pack(side="left")

        second = tk.Frame(self, bg=BG)
        second.pack(fill="x", padx=18, pady=(8, 10))
        flat_button(second, "Подобрать IP", self.open_scanner, bg=GREEN, fg="white").pack(
            side="left"
        )
        flat_button(second, "Очистить пул", self.clear_pool).pack(side="left", padx=8)
        flat_button(second, "Обновить", self.refresh).pack(side="left")
        flat_button(second, "Закрыть", self.destroy).pack(side="right")

    # -------------------------------------------------------------------- data
    def _profile(self) -> Any:
        try:
            return self.app.store.get(self.app.profile_id) if self.app.profile_id else None
        except Exception:  # noqa: BLE001 - shown on the screen
            return None

    def _pool(self) -> Any:
        profile = self._profile()
        return self.picker.pool(profile) if profile is not None else None

    def refresh(self) -> None:
        profile = self._profile()
        self.listbox.delete(0, "end")
        self.nodes = []
        if profile is None:
            self.count_label.configure(text="Рабочих: 0")
            self.current_label.configure(text="Сейчас: сервер не выбран")
            self.report("Сначала добавьте сервер: кнопка «Серверы».")
            return
        self.current_label.configure(
            text=f"Сейчас: {profile.address}:{profile.port} · {profile.name or 'без имени'}"
        )
        try:
            pool = self.picker.pool(profile)
            nodes = [node for node in pool.nodes(state="active") if node.usable()]
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self.report(f"Пул не прочитан: {exc}")
            return
        self.nodes = nodes
        self.count_label.configure(text=f"Рабочих: {len(nodes)}")
        for index, node in enumerate(nodes):
            latency = node.e2e_latency_ms or node.tls_latency_ms or node.latency_ms
            speed = f"{float(latency):.0f} мс" if latency else "— мс"
            extra = node.extra if isinstance(node.extra, dict) else {}
            mbps = extra.get("speed_mbps")
            rate = f" · {float(mbps):.1f} Мбит/с" if mbps else ""
            mark = "→ " if node.ip == str(profile.address) else ""
            self.listbox.insert(
                "end",
                f"{mark}{node.ip} · {node.transport.upper()} {node.port} · {speed}{rate} · "
                f"выход {node.exit_ip or '—'}",
            )
            if node.ip == str(profile.address):
                self.listbox.selection_set(index)
        if not nodes:
            self.report(
                "Пул пуст. Запустите «Подобрать IP»: каждый рабочий адрес сам попадёт сюда."
            )
        else:
            self.report("Выберите адрес и нажмите «Применить».")

    def selected_node(self) -> Any:
        selection = self.listbox.curselection()
        if not selection:
            self.report("Сначала выберите адрес в списке.")
            return None
        return self.nodes[int(selection[0])]

    # ----------------------------------------------------------------- actions
    def apply_selected(self) -> None:
        node = self.selected_node()
        if node is None:
            return
        if self.app.is_connected():
            # Hot switch: the tunnel, its routes and the forwarder stay up.
            self.grab_release()
            try:
                self.app.switch_ip(node.ip)
            finally:
                self.after(400, self._restore_grab)
            self.report(f"Переключаю на {node.ip} без отключения…")
            self.after(2500, self.refresh)
            return
        try:
            self.app.store.update(self.app.profile_id, address=node.ip)
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self.report(f"Не получилось применить: {exc}")
            return
        self.app.refresh_servers(select=self.app.profile_id)
        self.refresh()
        self.report(f"Профиль переключён на {node.ip}")
        self.app.log_line(f"IP сменён на {node.ip}")

    def verify_selected(self) -> None:
        node = self.selected_node()
        if node is None:
            return
        self.grab_release()
        dialog = E2EScannerDialog(self.app, initial_address=node.ip)
        self.wait_window(dialog)
        try:
            self.grab_set()
        except tk.TclError:
            return
        self.refresh()

    def remove_selected(self) -> None:
        node = self.selected_node()
        if node is None:
            return
        try:
            self._pool().exclude(node.node_id, "removed in the pool window")
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self.report(f"Не получилось убрать: {exc}")
            return
        self.refresh()
        self.report(f"Адрес {node.ip} убран из пула")

    def clear_pool(self) -> None:
        pool = self._pool()
        if pool is None or not self.nodes:
            self.report("Пул уже пуст.")
            return
        if not messagebox.askyesno(
            "Очистить пул", f"Убрать все адреса ({len(self.nodes)})?", parent=self
        ):
            return
        try:
            for node in list(self.nodes):
                pool.exclude(node.node_id, "pool cleared")
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self.report(f"Не получилось очистить: {exc}")
            return
        self.refresh()
        self.report("Пул очищен")

    def open_scanner(self) -> None:
        self.grab_release()
        dialog = E2EScannerDialog(self.app)
        self.wait_window(dialog)
        self._restore_grab()
        self.refresh()

    def _restore_grab(self) -> None:
        try:
            self.grab_set()
        except tk.TclError:
            pass


class ServerPickerDialog(PhoneDialog):
    """Informative server choice: group, ping, check, switch."""

    def __init__(
        self,
        master: "SimpleWindow",
        *,
        on_pick=None,
        title: str = "Выбор сервера",
    ) -> None:
        super().__init__(
            master,
            title,
            "Проверка идёт настоящим TLS-рукопожатием с именем сервера. Двойной клик — выбрать.",
        )
        self.on_pick = on_pick
        self.geometry("640x620")
        self.minsize(520, 500)
        self.grab_set()
        self.rows: list[dict[str, Any]] = []
        self._build()
        self.refresh()

    def _build(self) -> None:
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=18, pady=(12, 0))
        tk.Label(head, text="Группа", bg=BG, fg=MUTED, font=("Segoe UI", 8)).pack(side="left")
        self.group_var = tk.StringVar(value="Все")
        self.group_box = ttk.Combobox(
            head, textvariable=self.group_var, state="readonly", width=26, font=("Segoe UI", 8)
        )
        self.group_box.pack(side="right")
        self.group_box.bind("<<ComboboxSelected>>", lambda _e: self.refresh())

        frame = card(self)
        frame.pack(fill="both", expand=True, padx=18, pady=(8, 0))
        self.listbox = tk.Listbox(
            frame,
            exportselection=False,
            relief="flat",
            bd=0,
            bg=CARD,
            fg=INK,
            selectbackground="#d8e8ff",
            selectforeground=INK,
            font=("Segoe UI", 9),
            activestyle="none",
        )
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scroll.set)
        self.listbox.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        scroll.pack(side="right", fill="y", pady=8)
        self.listbox.bind("<Double-Button-1>", lambda _e: self.use_selected())
        self.count_label = tk.Label(self, text="", bg=BG, fg=MUTED, font=("Segoe UI", 8))
        self.count_label.pack(anchor="w", padx=18, pady=(4, 0))

        footer = tk.Frame(self, bg=BG)
        footer.pack(fill="x", padx=18, pady=10)
        self.check_button = flat_button(footer, "Проверить группу", self.check_group)
        self.check_button.pack(side="left")
        flat_button(footer, "Выбрать", self.use_selected, bg=BLUE, fg="white").pack(
            side="left", padx=8
        )
        flat_button(footer, "Закрыть", self.destroy).pack(side="right")

    def refresh(self) -> None:
        values = self.app.group_values()
        if list(self.group_box["values"]) != values:
            self.group_box.configure(values=values)
        if self.group_var.get() not in values:
            self.group_var.set("Все")
        selection = self.listbox.curselection()
        self.rows = self.app.group_rows(self.group_var.get())
        self.listbox.delete(0, "end")
        for row in self.rows:
            self.listbox.insert("end", self.app.server_line(row))
        active_index = next(
            (
                index
                for index, row in enumerate(self.rows)
                if row.get("profile_id") == self.app.profile_id
            ),
            None,
        )
        if active_index is not None:
            self.listbox.selection_set(active_index)
        elif selection and selection[0] < len(self.rows):
            self.listbox.selection_set(selection[0])
        working = sum(
            1
            for row in self.rows
            if (self.app.server_pings.get(str(row.get("profile_id") or "")) or {}).get("ok")
        )
        self.count_label.configure(
            text=f"Серверов: {len(self.rows)} · рабочих: {working}"
        )

    def _safe_refresh(self) -> None:
        try:
            if self.winfo_exists():
                self.refresh()
        except tk.TclError:
            pass

    def use_selected(self) -> None:
        selection = self.listbox.curselection()
        if not selection:
            self.report("Сначала выберите сервер в списке.")
            return
        profile_id = str(self.rows[int(selection[0])].get("profile_id") or "")
        if self.on_pick is not None:
            self.on_pick(profile_id)
        else:
            self.app.select_profile(profile_id)
        self.destroy()

    def check_group(self) -> None:
        ids = [str(row.get("profile_id") or "") for row in self.rows]
        if not ids:
            self.report("В этой группе нет серверов.")
            return
        self.check_button.configure(state="disabled")
        self.report(f"Проверяю {len(ids)} серверов…")

        def done() -> None:
            try:
                self.check_button.configure(state="normal")
            except tk.TclError:
                return
            self._safe_refresh()
            self.report("Проверка закончена.")

        self.app.check_servers(ids, on_update=self._safe_refresh, on_done=done)


class SimpleWindow(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Tunnel")
        self.geometry("480x940")
        self.minsize(450, 760)
        self.configure(bg=BG)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self.store = ClientProfileStore()
        self.engine: VPNEngine | None = None
        self.worker: threading.Thread | None = None
        self.busy = False
        self.profile_id = ""
        self.state = "disconnected"
        self.detail = "Кнопка проверяет адрес и поднимает туннель"
        self.socks = ""
        self.settings = self._load_settings()
        #: Last check result per profile: ``{"ok", "ms", "error"}``.
        self.server_pings: dict[str, dict[str, Any]] = {}
        self._checking: set[str] = set()
        self.tunnel_rows: list[dict[str, Any]] = []
        # Tk is not thread-safe: worker threads post callables here and the
        # main thread runs them in ``_tick``.
        self._ui_calls: "queue.Queue" = queue.Queue()
        #: The user wants the tunnel up: a dropped tunnel is restored without
        #: pressing the button again.
        self._want_connected = False
        self._switch_busy = False
        self._auto_pending = False
        self._auto_retry_at = 0.0
        self._auto_delay = 2.0
        self._seen_state = ""
        #: Last status snapshot, filled by a background thread: the window
        #: thread never calls the engine, so a slow status read cannot freeze it.
        self._status_lock = threading.Lock()
        self._status_snapshot: dict[str, Any] = {}
        self._status_stop = threading.Event()
        self._status_thread: threading.Thread | None = None
        #: Background pool watch and live rotation (Picker mode).
        self._watch: AddressWatch | None = None
        self._last_switch = 0.0
        #: What the user already checked: shown in the guide.
        self._ip_checked = False
        self._ip_text = "РФ-сайт: — · зарубежный: —"
        self._wap_proxy_ok = False
        self._wap_proxy_error = ""
        self._closing = False
        self._keep_wanted = False
        self._guide_action = None
        #: Simple guided view by default; «Все настройки» opens the full set.
        self.show_all = False

        self._apply_style()
        self._build()
        self.refresh_servers(select=str(self.settings.get("profile_id") or ""))
        self._status_thread = threading.Thread(
            target=self._status_loop, name="cfpicker-status", daemon=True
        )
        self._status_thread.start()
        self.after(200, self._tick)

    def _apply_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=("Segoe UI", 9), background=BG, foreground=INK)
        style.configure("TButton", padding=(10, 6), relief="flat")
        style.configure("TCombobox", padding=4)

    # --------------------------------------------------------------- settings
    def _load_settings(self) -> dict[str, Any]:
        data: dict[str, Any] = {}
        try:
            data = json.loads(settings_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        mode = str(data.get("mode") or TUN)
        if mode not in MODE_TITLES:
            mode = TUN
        antidpi = str(data.get("antidpi") or "")
        if antidpi not in ANTIDPI_LABEL:
            antidpi = ""
        return {
            "mode": mode,
            "ads": bool(data.get("ads", True)),
            "ru": bool(data.get("ru", True)),
            "antidpi": antidpi,
            "wap_proxy": str(data.get("wap_proxy") or WAP_PROXY),
            "wap_user": str(data.get("wap_user") or WAP_USER),
            "wap_pass": str(data.get("wap_pass") or WAP_PASS),
            "wap_ru_profile": str(data.get("wap_ru_profile") or ""),
            "profile_id": str(data.get("profile_id") or ""),
            "rotate_min": _clamp_rotate(data.get("rotate_min")),
        }

    def _save_settings(self) -> None:
        try:
            settings_path().parent.mkdir(parents=True, exist_ok=True)
            settings_path().write_text(
                json.dumps(self.settings, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError:
            pass

    def engine_settings(self) -> EngineSettings:
        """One place for the rules the connection and the scanner both use."""
        mode = str(self.settings["mode"])
        wap_proxy = str(self.settings["wap_proxy"]).strip() if mode == WAP else ""
        if wap_proxy and ":" not in wap_proxy:
            # A bare host gets the default operator proxy port.
            wap_proxy = wap_proxy + ":9201"
        kwargs: dict[str, Any] = {
            "block_ads": bool(self.ads_var.get()) if hasattr(self, "ads_var") else bool(self.settings["ads"]),
            "ru_direct": bool(self.ru_var.get()) if hasattr(self, "ru_var") else bool(self.settings["ru"]),
            "antidpi": str(self.settings["antidpi"]),
        }
        if wap_proxy:
            kwargs["wap_proxy"] = wap_proxy
            kwargs["wap_user"] = str(self.settings["wap_user"]).strip() or WAP_USER
            kwargs["wap_pass"] = str(self.settings["wap_pass"]) or WAP_PASS
        if mode == WAP:
            # The wap APN reaches the internet only through the operator proxy:
            # no destination can go direct there. RU sites use their own server
            # when one is chosen, otherwise the world server carries them too.
            kwargs["ru_direct"] = False
        return EngineSettings(**kwargs)

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=18, pady=(16, 0))
        tk.Label(header, text="Tunnel", bg=BG, fg=INK, font=("Segoe UI", 18, "bold")).pack(anchor="w")
        tk.Label(header, text="VPN для Windows", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w")

        modes = tk.Frame(self, bg=SOFT)
        modes.pack(fill="x", padx=18, pady=(12, 0))
        self.mode_buttons: dict[str, tk.Button] = {}
        for mode in (TUN, PROXY, WAP):
            button = tk.Button(
                modes,
                text=MODE_TITLES[mode],
                bd=0,
                relief="flat",
                font=("Segoe UI", 10, "bold"),
                command=lambda m=mode: self.set_mode(m),
                cursor="hand2",
                padx=6,
                pady=8,
            )
            button.pack(side="left", fill="x", expand=True)
            self.mode_buttons[mode] = button
        self.mode_hint = tk.Label(
            self, text="", bg=BG, fg=MUTED, font=("Segoe UI", 8), wraplength=440, justify="left"
        )
        self.mode_hint.pack(fill="x", padx=18, pady=(6, 0))

        self._build_guide()
        self._build_tunnel_panel()
        self._build_picker_panel()

        self.wap_panel = tk.Frame(self, bg=BG)
        self.wap_row = tk.Frame(
            self.wap_panel, bg=CARD, highlightthickness=1, highlightbackground=LINE
        )
        self.wap_row.pack(fill="x")
        tk.Label(
            self.wap_row, text="Прокси", bg=CARD, fg=MUTED, font=("Segoe UI", 8)
        ).pack(side="left", padx=(12, 4))
        self.wap_proxy_var = tk.StringVar(value=str(self.settings["wap_proxy"]))
        self.wap_user_var = tk.StringVar(value=str(self.settings["wap_user"]))
        self.wap_pass_var = tk.StringVar(value=str(self.settings["wap_pass"]))
        for variable, width in ((self.wap_proxy_var, 18), (self.wap_user_var, 6), (self.wap_pass_var, 6)):
            tk.Entry(
                self.wap_row,
                textvariable=variable,
                bd=0,
                relief="flat",
                bg=BG,
                fg=INK,
                font=("Segoe UI", 8),
                width=width,
            ).pack(side="left", padx=2, pady=6)
        tk.Label(
            self.wap_row, text="host:port логин пароль", bg=CARD, fg=MUTED, font=("Segoe UI", 7)
        ).pack(side="left", padx=(4, 10))
        for variable, key in (
            (self.wap_proxy_var, "wap_proxy"),
            (self.wap_user_var, "wap_user"),
            (self.wap_pass_var, "wap_pass"),
        ):
            variable.trace_add("write", lambda *_a, v=variable, k=key: self._wap_changed(v, k))

        route = card(self.wap_panel)
        route.pack(fill="x", pady=(8, 0))
        self.wap_ru_label = self._wap_server_row(
            route, "Сайты РФ — через", self.choose_wap_ru
        )
        self.wap_world_label = self._wap_server_row(
            route, "Остальные сайты — через", self.choose_wap_world
        )
        tk.Label(
            route,
            text="Два VLESS работают одновременно. Выбор применится при следующем подключении.",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
            wraplength=420,
            justify="left",
        ).pack(fill="x", padx=14, pady=(4, 10))

        status_card = card(self)
        status_card.pack(fill="x", padx=18, pady=(12, 0))
        self.status_card = status_card
        self.dot = tk.Canvas(status_card, width=18, height=18, bg=CARD, highlightthickness=0)
        self.dot.pack(anchor="w", padx=16, pady=(14, 0))
        self.dot_id = self.dot.create_oval(2, 2, 16, 16, fill=MUTED, outline="")
        self.state_label = tk.Label(
            status_card, text="Отключено", bg=CARD, fg=INK, font=("Segoe UI", 20, "bold")
        )
        self.state_label.pack(anchor="w", padx=16)
        self.detail_label = tk.Label(
            status_card,
            text=self.detail,
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=410,
            justify="left",
        )
        self.detail_label.pack(anchor="w", padx=16, pady=(2, 14))

        self.action = tk.Button(
            self,
            text="Подключить",
            bg=GREEN,
            fg="white",
            activebackground="#0c7350",
            activeforeground="white",
            bd=0,
            relief="flat",
            font=("Segoe UI", 15, "bold"),
            pady=14,
            cursor="hand2",
            command=self.on_action,
        )
        self.action.pack(fill="x", padx=18, pady=(14, 0))

        # Everything below is the "Все настройки" view: hidden in the guided
        # view, restored in the original order when the user asks for it.
        self.details = tk.Frame(self, bg=BG)
        self.details.pack(fill="x")

        self.elevate_row = tk.Frame(self, bg=BG)
        self.elevate_label = tk.Label(
            self.elevate_row,
            text="Все режимы меняют сетевые маршруты. Нужны права администратора.",
            bg=BG,
            fg=RED,
            font=("Segoe UI", 8),
            wraplength=300,
            justify="left",
        )
        self.elevate_label.pack(side="left")
        flat_button(
            self.elevate_row, "Перезапустить", self.relaunch_elevated, bg=BLUE, fg="white", pady=4
        ).pack(side="right")

        info = card(self.details)
        info.pack(fill="x", padx=18, pady=(14, 0))
        self.info_frame = info
        self.info_values: dict[str, tk.Label] = {}
        rows = (("Сервер", "server"), ("Адрес", "address"), ("Режим", "mode"), ("Сеть", "proxy"))
        for index, (title, key) in enumerate(rows):
            tk.Label(info, text=title, bg=CARD, fg=MUTED, font=("Segoe UI", 9)).grid(
                row=index, column=0, sticky="w", padx=16, pady=4
            )
            value = tk.Label(info, text="—", bg=CARD, fg=INK, font=("Segoe UI", 9, "bold"))
            value.grid(row=index, column=1, sticky="e", padx=16, pady=4)
            info.columnconfigure(1, weight=1)
            self.info_values[key] = value

        ip_row = tk.Frame(self.details, bg=BG)
        ip_row.pack(fill="x", padx=18, pady=(10, 0))
        self.ip_row = ip_row
        flat_button(ip_row, "Проверить IP", self.check_ip, bg=CARD, pady=4).pack(side="left")
        self.ip_label = tk.Label(
            ip_row,
            text=self._ip_text,
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 8),
        )
        self.ip_label.pack(side="left", padx=8)

        self.quick_row = tk.Frame(self, bg=BG)
        self.quick_row.pack(fill="x", padx=18, pady=(12, 0))
        self.quick_row.columnconfigure(0, weight=1)
        self.quick_row.columnconfigure(1, weight=1)
        self.quick_row.columnconfigure(2, weight=1)
        ttk.Button(self.quick_row, text="Серверы", command=self.open_servers).grid(
            row=0, column=0, sticky="ew"
        )
        ttk.Button(self.quick_row, text="Дополнительно", command=self.open_advanced).grid(
            row=0, column=1, sticky="ew", padx=(8, 0)
        )
        self.all_button = ttk.Button(
            self.quick_row, text="Все настройки", command=self.toggle_all
        )
        self.all_button.grid(row=0, column=2, sticky="ew", padx=(8, 0))

        rules = card(self.details)
        rules.pack(fill="x", padx=18, pady=(12, 0))
        self.rules_card = rules
        self.ads_var = tk.BooleanVar(value=bool(self.settings["ads"]))
        self.ru_var = tk.BooleanVar(value=bool(self.settings["ru"]))
        tk.Checkbutton(
            rules,
            text="Блокировать рекламу и трекеры",
            variable=self.ads_var,
            command=self._on_toggle,
            bg=CARD,
            fg=INK,
            activebackground=CARD,
            anchor="w",
            font=("Segoe UI", 9),
        ).pack(fill="x", padx=10, pady=(6, 0))
        self.ru_check = tk.Checkbutton(
            rules,
            text="Сайты РФ — напрямую, мимо сервера",
            variable=self.ru_var,
            command=self._on_toggle,
            bg=CARD,
            fg=INK,
            activebackground=CARD,
            anchor="w",
            font=("Segoe UI", 9),
        )
        self.ru_check.pack(fill="x", padx=10)

        dpi = tk.Frame(rules, bg=CARD)
        dpi.pack(fill="x", padx=12, pady=(4, 10))
        self.dpi_frame = dpi
        tk.Label(dpi, text="Обход DPI", bg=CARD, fg=INK, font=("Segoe UI", 9)).pack(side="left")
        self.antidpi_var = tk.StringVar(
            value=ANTIDPI_LABEL.get(str(self.settings["antidpi"]), "Выкл")
        )
        chooser = ttk.Combobox(
            dpi,
            textvariable=self.antidpi_var,
            values=[label for _key, label in ANTIDPI_LABELS],
            state="readonly",
            width=12,
            font=("Segoe UI", 8),
        )
        chooser.pack(side="right")
        chooser.bind("<<ComboboxSelected>>", lambda _e: self._on_antidpi())
        tk.Label(
            dpi, text="дробление TLS", bg=CARD, fg=MUTED, font=("Segoe UI", 7)
        ).pack(side="right", padx=6)

        rotate = tk.Frame(rules, bg=CARD)
        rotate.pack(fill="x", padx=12, pady=(0, 10))
        tk.Label(
            rotate, text="Авторотация адреса", bg=CARD, fg=INK, font=("Segoe UI", 9)
        ).pack(side="left")
        self.rotate_var = tk.StringVar(
            value=next(
                (
                    label
                    for label, minutes in ROTATE_CHOICES
                    if minutes == int(self.settings["rotate_min"])
                ),
                "Выкл",
            )
        )
        rotate_box = ttk.Combobox(
            rotate,
            textvariable=self.rotate_var,
            values=[label for label, _minutes in ROTATE_CHOICES],
            state="readonly",
            width=9,
            font=("Segoe UI", 8),
        )
        rotate_box.pack(side="right")
        rotate_box.bind("<<ComboboxSelected>>", lambda _e: self._on_rotate())
        tk.Label(
            rotate, text="только Picker", bg=CARD, fg=MUTED, font=("Segoe UI", 7)
        ).pack(side="right", padx=6)

        self.log_label = tk.Label(
            self, text="", bg=BG, fg=MUTED, font=("Segoe UI", 8), wraplength=440, justify="left"
        )
        self.log_label.pack(fill="x", padx=18, pady=(10, 14), side="bottom")

        self.set_mode(str(self.settings["mode"]))
        self._update_controls()

    # ------------------------------------------------------------------ guide
    def _build_guide(self) -> None:
        """Step-by-step card for a first-time user: one clear next action."""
        guide = card(self)
        guide.pack(fill="x", padx=18, pady=(12, 0))
        self.guide_card = guide
        self.guide_progress = tk.Label(
            guide, text="ШАГ 1", bg=CARD, fg=BLUE, font=("Segoe UI", 8, "bold")
        )
        self.guide_progress.pack(anchor="w", padx=14, pady=(12, 0))
        self.guide_title = tk.Label(
            guide,
            text="",
            bg=CARD,
            fg=INK,
            font=("Segoe UI", 12, "bold"),
            wraplength=400,
            justify="left",
        )
        self.guide_title.pack(anchor="w", padx=14, pady=(2, 0))
        self.guide_text = tk.Label(
            guide,
            text="",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=400,
            justify="left",
        )
        self.guide_text.pack(anchor="w", padx=14, pady=(2, 8))
        self.guide_button = tk.Button(
            guide,
            text="Далее",
            command=self._guide_click,
            bg=BLUE,
            fg="white",
            activebackground="#1d4ed8",
            activeforeground="white",
            bd=0,
            relief="flat",
            font=("Segoe UI", 11, "bold"),
            pady=9,
            cursor="hand2",
        )
        self.guide_button.pack(fill="x", padx=14, pady=(0, 10))

    def _guide_click(self) -> None:
        action = self._guide_action
        if action is None:
            return
        try:
            action()
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self.log_line(f"Не получилось: {exc}")

    def _apply_view(self) -> None:
        """Show the guide only, or the guide plus every detailed control."""
        mode = str(self.settings["mode"])
        for panel in (self.tunnel_panel, self.picker_panel, self.wap_panel):
            panel.pack_forget()
        if self.show_all:
            if not self.details.winfo_manager():
                self.details.pack(fill="x", before=self.quick_row)
            if mode == TUN:
                self.tunnel_list.configure(height=5)
                self.tunnel_panel.pack(
                    fill="x", padx=18, pady=(10, 0), before=self.status_card
                )
                self.refresh_tunnel_list()
            elif mode == PROXY:
                self.picker_panel.pack(
                    fill="x", padx=18, pady=(10, 0), before=self.status_card
                )
            elif mode == WAP:
                self.wap_panel.pack(
                    fill="x", padx=18, pady=(8, 0), before=self.status_card
                )
            self.all_button.configure(text="Скрыть настройки")
        else:
            self.details.pack_forget()
            self.all_button.configure(text="Все настройки")
        self._refresh_guide()

    def toggle_all(self) -> None:
        self.show_all = not self.show_all
        self._apply_view()

    def _current_profile_name(self) -> str:
        try:
            if self.profile_id:
                return str(self.store.get(self.profile_id).name or "без имени")
        except Exception:  # noqa: BLE001 - the label is not worth an error
            pass
        return "не выбран"

    def _guide_steps(self) -> list[dict[str, Any]]:
        """The steps of the current mode, in order, with what is already done."""
        mode = str(self.settings["mode"])
        elevated = is_elevated() if sys.platform.startswith("win") else True
        steps: list[dict[str, Any]] = [
            {
                "title": "Запустите программу от имени администратора",
                "text": "Режимы меняют сетевые маршруты Windows. Нажмите «Перезапустить» "
                "и подтвердите запрос Windows.",
                "done": elevated,
                "action": "Перезапустить",
                "command": self.relaunch_elevated,
            }
        ]
        try:
            rows = self.store.list()
        except Exception:  # noqa: BLE001 - an empty list is shown, not raised
            rows = []
        if mode == WAP:
            steps.append(
                {
                    "title": "Включите точку доступа wap на телефоне",
                    "text": "На телефоне МТС создайте и включите точку доступа с именем wap "
                    "(APN wap.mts.ru, прокси 192.168.193.192:9201, логин и пароль mts). "
                    "Подключите к ней компьютер по Wi-Fi. Другой VPN на компьютере выключите.",
                    "done": bool(self._wap_proxy_ok),
                    "action": "Проверить связь с прокси"
                    if not self._wap_proxy_ok
                    else "Проверить ещё раз",
                    "command": self.check_wap_proxy,
                    "note": self._wap_proxy_error,
                }
            )
        steps.append(
            {
                "title": "Добавьте сервер" if not rows else "Выберите сервер",
                "text": "Кнопка откроет список. Вставьте ссылку vless://, vmess://, "
                "trojan://, ss:// или ссылку подписки — список сохранится сам."
                if not rows
                else f"Сейчас выбран: {self._current_profile_name()}. Другой сервер "
                "можно выбрать в списке.",
                "done": bool(self.profile_id),
                "action": "Добавить сервер" if not rows else "Выбрать сервер",
                "command": self.open_servers if not rows else self.open_server_picker,
            }
        )
        if mode == TUN:
            result = self.server_pings.get(self.profile_id) if self.profile_id else None
            if result is None:
                check = (
                    "Проверьте сервер",
                    "Программа проверит, что сервер отвечает. Если он не отвечает, "
                    "выберите другой.",
                    False,
                    "Проверить сервер",
                    self.check_current_server,
                )
            elif result.get("ok"):
                check = (
                    "Сервер отвечает",
                    f"Задержка {self.ping_text(self.profile_id)}. Можно подключаться.",
                    True,
                    "Проверить ещё раз",
                    self.check_current_server,
                )
            else:
                check = (
                    "Сервер не отвечает. Выберите другой",
                    "Проверка не прошла. Откройте список и выберите рабочий сервер "
                    "или добавьте новый.",
                    False,
                    "Выбрать сервер",
                    self.open_server_picker,
                )
            steps.append(
                {
                    "title": check[0],
                    "text": check[1],
                    "done": check[2],
                    "action": check[3],
                    "command": check[4],
                }
            )
        elif mode == PROXY:
            pool = self.pool_nodes()
            steps.append(
                {
                    "title": "Подберите рабочие адреса"
                    if not pool
                    else f"Готово адресов в пуле: {len(pool)}",
                    "text": "Сканер проверит адреса Cloudflare для выбранного сервера. "
                    "Каждый рабочий адрес сам попадёт в пул и применится при подключении."
                    if not pool
                    else "Можно подобрать ещё или перейти к подключению. Адрес из пула "
                    "меняется на лету кнопкой «Сменить IP».",
                    "done": bool(pool),
                    "action": "Подобрать IP" if not pool else "Открыть пул",
                    "command": self.open_scanner if not pool else self.open_pool,
                }
            )
        connected = self.state == "connected"
        steps.append(
            {
                "title": "Подключитесь" if not connected else "Подключено",
                "text": "Нажмите большую кнопку «Подключить» ниже. Если она красная — "
                "туннель уже работает, нажмите её, чтобы отключить."
                if not connected
                else "Туннель работает и сам переподключится при обрыве. Можно проверить "
                "адрес выхода или открыть другие разделы.",
                "done": connected,
                "action": "Подключить" if not connected else "Проверить IP",
                "command": self.on_action if not connected else self.check_ip,
            }
        )
        if connected:
            steps.append(
                {
                    "title": "Проверьте, что трафик идёт через VPN",
                    "text": self._ip_text
                    if self._ip_checked
                    else "Кнопка покажет, какой адрес видят сайты РФ и зарубежные сайты. "
                    "Если адреса разные — разделение работает.",
                    "done": self._ip_checked,
                    "action": "Проверить IP",
                    "command": self.check_ip,
                }
            )
        return steps

    def _refresh_guide(self) -> None:
        if not hasattr(self, "guide_title"):
            return
        try:
            steps = self._guide_steps()
        except Exception as exc:  # noqa: BLE001 - the guide must not stop the window
            self.guide_title.configure(text="Подсказка")
            self.guide_text.configure(text=f"Не удалось построить шаги: {exc}")
            return
        total = len(steps)
        done_count = sum(1 for step in steps if step.get("done"))
        current = next((step for step in steps if not step.get("done")), None)
        if current is None:
            current = steps[-1]
            self._guide_action = current.get("command")
            self.guide_progress.configure(
                text=f"ВСЕ ШАГИ ГОТОВЫ · {done_count} ИЗ {total}", fg=GREEN
            )
            self.guide_title.configure(text="Всё готово")
            self.guide_text.configure(text=str(current.get("text") or ""))
            self.guide_button.configure(
                text=str(current.get("action") or "Проверить IP"),
                bg=GREEN,
                activebackground="#0c7350",
            )
            return
        index = steps.index(current) + 1
        self._guide_action = current.get("command")
        self.guide_progress.configure(
            text=f"ШАГ {index} ИЗ {total} · ГОТОВО {done_count}", fg=BLUE
        )
        self.guide_title.configure(text=str(current.get("title") or ""))
        text = str(current.get("text") or "")
        note = str(current.get("note") or "").strip()
        self.guide_text.configure(text=text + (f"\n{note}" if note else ""))
        self.guide_button.configure(
            text=str(current.get("action") or "Далее"),
            bg=BLUE,
            activebackground="#1d4ed8",
        )

    def _after_check_update(self) -> None:
        self.refresh_tunnel_list()
        self._refresh_guide()

    def check_current_server(self) -> None:
        if not self.profile_id:
            self.open_servers()
            return
        self.log_line("Проверяю сервер…")

        def done() -> None:
            self.refresh_tunnel_list()
            self._refresh_guide()
            result = self.server_pings.get(self.profile_id) or {}
            self.log_line(
                "Сервер отвечает: " + self.ping_text(self.profile_id)
                if result.get("ok")
                else "Сервер не ответил. Выберите другой."
            )

        self.check_servers(
            [self.profile_id], on_update=self._after_check_update, on_done=done
        )

    def check_wap_proxy(self) -> None:
        """Check the operator proxy through itself: CONNECT must answer 200."""
        if getattr(self, "_wap_check_busy", False):
            return
        self._wap_check_busy = True
        self._wap_proxy_ok = False
        self._wap_proxy_error = "Проверяю прокси…"
        self._refresh_guide()
        proxy = str(
            self.wap_proxy_var.get()
            if hasattr(self, "wap_proxy_var")
            else self.settings["wap_proxy"]
        ).strip()
        if proxy and ":" not in proxy:
            proxy = proxy + ":9201"
        user = str(
            self.wap_user_var.get() if hasattr(self, "wap_user_var") else self.settings["wap_user"]
        ).strip() or WAP_USER
        password = str(
            self.wap_pass_var.get() if hasattr(self, "wap_pass_var") else self.settings["wap_pass"]
        ) or WAP_PASS
        host, _, port_text = proxy.rpartition(":")
        try:
            port_number = int(port_text)
        except ValueError:
            port_number = 0

        def work() -> tuple[bool, str]:
            if not host or not port_number:
                return (
                    False,
                    "Неверный адрес прокси: нужен вид host:port, например 192.168.193.192:9201.",
                )
            token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
            request = (
                "CONNECT api.ipify.org:443 HTTP/1.1\r\n"
                "Host: api.ipify.org:443\r\n"
                f"Proxy-Authorization: Basic {token}\r\n\r\n"
            )
            try:
                with socket.create_connection((host, port_number), timeout=6.0) as sock:
                    sock.sendall(request.encode("ascii"))
                    sock.settimeout(6.0)
                    head = sock.recv(128)
            except OSError as exc:
                return (
                    False,
                    f"Прокси {proxy} не отвечает ({type(exc).__name__}). Проверьте точку "
                    "доступа wap на телефоне и Wi-Fi компьютера.",
                )
            status_line = head.split(b"\r\n", 1)[0]
            if status_line.startswith(b"HTTP/") and b" 200" in status_line:
                return True, ""
            return (
                False,
                f"Прокси ответил не так: {status_line[:40].decode('ascii', 'replace')}. "
                "Проверьте точку доступа wap на телефоне.",
            )

        def finish(result: tuple[bool, str]) -> None:
            self._wap_check_busy = False
            self._wap_proxy_ok, self._wap_proxy_error = result
            self._refresh_guide()
            self.log_line("Прокси WAP отвечает." if result[0] else result[1])

        def runner() -> None:
            result = work()
            self._ui_calls.put(lambda: finish(result))

        threading.Thread(target=runner, name="cfpicker-wap-check", daemon=True).start()

    # ----------------------------------------------------------- mode panels
    def _build_tunnel_panel(self) -> None:
        """Tunnel mode: a server list with a real check, no CF pool or scanner."""
        self.tunnel_panel = tk.Frame(self, bg=BG)
        head = tk.Frame(self.tunnel_panel, bg=BG)
        head.pack(fill="x")
        tk.Label(
            head, text="Серверы", bg=BG, fg=INK, font=("Segoe UI", 10, "bold")
        ).pack(side="left")
        self.group_var = tk.StringVar(value="Все")
        self.group_box = ttk.Combobox(
            head, textvariable=self.group_var, state="readonly", width=22, font=("Segoe UI", 8)
        )
        self.group_box.pack(side="right")
        self.group_box.bind("<<ComboboxSelected>>", lambda _e: self.refresh_tunnel_list())

        body = card(self.tunnel_panel)
        body.pack(fill="x", pady=(4, 0))
        self.tunnel_list = tk.Listbox(
            body,
            height=5,
            exportselection=False,
            relief="flat",
            bd=0,
            bg=CARD,
            fg=INK,
            selectbackground="#d8e8ff",
            selectforeground=INK,
            font=("Segoe UI", 9),
            activestyle="none",
        )
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tunnel_list.yview)
        self.tunnel_list.configure(yscrollcommand=scroll.set)
        self.tunnel_list.pack(side="left", fill="x", expand=True, padx=(8, 0), pady=6)
        scroll.pack(side="right", fill="y", pady=6)
        self.tunnel_list.bind("<Double-Button-1>", lambda _e: self.use_tunnel_server())

        row = tk.Frame(self.tunnel_panel, bg=BG)
        row.pack(fill="x", pady=(6, 0))
        flat_button(row, "Выбрать сервер", self.open_server_picker, bg=BLUE, fg="white").pack(
            side="left"
        )
        self.check_group_button = flat_button(row, "Проверить", self.check_tunnel_group)
        self.check_group_button.pack(side="left", padx=8)

    def _build_picker_panel(self) -> None:
        """Picker mode: Cloudflare IP scanner and the address pool."""
        self.picker_panel = tk.Frame(self, bg=BG)
        box = card(self.picker_panel)
        box.pack(fill="x")
        tk.Label(
            box,
            text="Адрес сервера подбирает сканер Cloudflare IP",
            bg=CARD,
            fg=INK,
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", padx=14, pady=(10, 0))
        tk.Label(
            box,
            text="Сначала TLS с проверкой сертификата, потом строгая E2E-проверка через ядро.",
            bg=CARD,
            fg=MUTED,
            font=("Segoe UI", 8),
            wraplength=400,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 8))
        row = tk.Frame(box, bg=CARD)
        row.pack(fill="x", padx=14, pady=(0, 12))
        flat_button(row, "Сканер CF IP", self.open_scanner, bg=GREEN, fg="white").pack(
            side="left"
        )
        flat_button(row, "Пул IP", self.open_pool).pack(side="left", padx=8)

        self.switch_row = tk.Frame(self.picker_panel, bg=BG)
        self.switch_row.pack(fill="x", pady=(8, 0))
        self.switch_button = flat_button(
            self.switch_row,
            "Сменить IP",
            self.switch_ip,
            bg=BLUE,
            fg="white",
            font=("Segoe UI", 10, "bold"),
            pady=7,
        )
        self.switch_button.pack(side="left")
        self.switch_button.configure(state="disabled")
        tk.Label(
            self.switch_row,
            text="из пула, без переподключения",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 8),
        ).pack(side="left", padx=8)

    # --------------------------------------------------------------- servers
    def group_values(self) -> list[str]:
        groups = {
            str(group)
            for row in self.store.list()
            for group in (row.get("groups") or [])
            if str(group).startswith(SUB_GROUP_PREFIX)
        }
        return ["Все", "Мои"] + sorted(groups)

    def group_rows(self, group: str) -> list[dict[str, Any]]:
        rows = self.store.list()
        if group == "Все":
            return rows
        if group == "Мои":
            return [
                row
                for row in rows
                if not any(
                    str(item).startswith(SUB_GROUP_PREFIX)
                    for item in (row.get("groups") or [])
                )
            ]
        return [row for row in rows if group in (row.get("groups") or [])]

    def ping_text(self, profile_id: str) -> str:
        result = self.server_pings.get(profile_id)
        if not result:
            return "—"
        if not result.get("ok"):
            return "нет"
        ms = result.get("ms")
        return f"{float(ms):.0f} мс" if ms else "ок"

    def server_line(self, row: dict[str, Any]) -> str:
        name = str(row.get("name") or "без имени")
        address = f"{row.get('address') or '?'}:{row.get('port') or '?'}"
        protocol = str((row.get("connection") or {}).get("protocol") or "").upper()
        ping = self.ping_text(str(row.get("profile_id") or ""))
        mark = "→ " if str(row.get("profile_id") or "") == self.profile_id else ""
        return f"{mark}{name} · {address} · {protocol} · {ping}"

    def refresh_tunnel_list(self) -> None:
        if not hasattr(self, "tunnel_list"):
            return
        values = self.group_values()
        if list(self.group_box["values"]) != values:
            self.group_box.configure(values=values)
        if self.group_var.get() not in values:
            self.group_var.set("Все")
        selection = self.tunnel_list.curselection()
        self.tunnel_rows = self.group_rows(self.group_var.get())
        self.tunnel_list.delete(0, "end")
        for row in self.tunnel_rows:
            self.tunnel_list.insert("end", self.server_line(row))
        active_index = next(
            (
                index
                for index, row in enumerate(self.tunnel_rows)
                if row.get("profile_id") == self.profile_id
            ),
            None,
        )
        if active_index is not None:
            self.tunnel_list.selection_set(active_index)
        elif selection and selection[0] < len(self.tunnel_rows):
            self.tunnel_list.selection_set(selection[0])

    def use_tunnel_server(self) -> None:
        selection = self.tunnel_list.curselection()
        if not selection:
            self.log_line("Выберите сервер в списке.")
            return
        self.select_profile(str(self.tunnel_rows[int(selection[0])].get("profile_id") or ""))

    def open_server_picker(self) -> None:
        ServerPickerDialog(self)

    def check_tunnel_group(self) -> None:
        ids = [str(row.get("profile_id") or "") for row in self.tunnel_rows]
        if not ids:
            self.log_line("Список пуст: добавьте сервер.")
            return
        self.check_group_button.configure(state="disabled", text="Проверяю…")
        self.log_line(f"Проверяю {len(ids)} серверов через TLS…")

        def done() -> None:
            self.check_group_button.configure(state="normal", text="Проверить")
            working = sum(
                1 for pid in ids if (self.server_pings.get(pid) or {}).get("ok")
            )
            self.log_line(f"Проверка: рабочих {working} из {len(ids)}")

        self.check_servers(ids, on_update=self._after_check_update, on_done=done)

    # ------------------------------------------------------------ check logic
    def check_servers(self, profile_ids, on_update=None, on_done=None) -> None:
        """Check servers on a worker thread; results land in ``server_pings``."""
        ids = [pid for pid in profile_ids if pid and pid not in self._checking]
        if not ids:
            if on_done is not None:
                self._ui_calls.put(on_done)
            return
        self._checking.update(ids)

        def work() -> None:
            try:
                for pid in ids:
                    self.server_pings[pid] = self.probe_server(pid)
                    if on_update is not None:
                        self._ui_calls.put(on_update)
            finally:
                self._checking.difference_update(ids)
                if on_done is not None:
                    self._ui_calls.put(on_done)

        threading.Thread(target=work, name="cfpicker-server-check", daemon=True).start()

    def probe_server(self, profile_id: str) -> dict[str, Any]:
        """One real check: verified TLS with the server name, else a TCP dial."""
        try:
            profile = self.store.get(profile_id)
            params = params_from_profile(profile)
            address = str(profile.address or "").strip()
            if not address:
                return {"ok": False, "ms": None, "error": "нет адреса"}
            port = int(profile.port or 443)
            sni = str(params.get("sni") or "")
            if str(profile.connection.security or "") == "tls" and sni:
                probe = asyncio.run(tls_probe(address, port, sni=sni, timeout=5.0))
                return {
                    "ok": bool(probe.get("ok")),
                    "ms": probe.get("latency_ms"),
                    "error": str(probe.get("error") or ""),
                }
            started = time.perf_counter()
            with socket.create_connection((address, port), timeout=5.0):
                pass
            return {"ok": True, "ms": (time.perf_counter() - started) * 1000, "error": ""}
        except Exception as exc:  # noqa: BLE001 - shown in the list
            return {"ok": False, "ms": None, "error": type(exc).__name__}

    # ------------------------------------------------------------------- modes
    def set_mode(self, mode: str) -> None:
        if self.is_connected() and mode != self.settings["mode"]:
            messagebox.showinfo("Режим", "Сначала отключитесь, потом смените режим.")
            return
        self.settings["mode"] = mode
        self._save_settings()
        for key, button in self.mode_buttons.items():
            active = key == mode
            button.configure(bg=CARD if active else SOFT, fg=INK if active else MUTED)
        hints = {
            TUN: "Tunnel: весь трафик компьютера идёт через выбранный сервер. "
            "Нужны права администратора.",
            PROXY: "Picker: весь трафик компьютера идёт через сервер, адрес подбирает "
            "сканер CF IP. Нужны права администратора.",
            WAP: "WAP: компьютер выходит в сеть через телефон с точкой доступа wap МТС. "
            "Ниже выберите сервер для зарубежных сайтов. Сайты РФ идут по "
            "переключателю ниже. Нужны права администратора. Другой VPN "
            "(v2RayTun и т.п.) должен быть выключен.",
        }
        self.mode_hint.configure(text=hints.get(mode, ""))
        # The detailed panels belong to the «Все настройки» view; the guide
        # stays on top and carries the user through the steps.
        self._apply_view()
        self._update_controls()

    def _wap_server_row(self, parent: tk.Frame, title: str, command) -> tk.Label:
        """One WAP server line: title, the chosen name and a "Выбрать" button."""
        row = tk.Frame(parent, bg=CARD)
        row.pack(fill="x", padx=14, pady=(10, 0))
        tk.Label(row, text=title, bg=CARD, fg=MUTED, font=("Segoe UI", 8)).pack(side="left")
        flat_button(row, "Выбрать", command, bg=SOFT, padx=8, pady=2).pack(side="right")
        label = tk.Label(
            row,
            text="не выбран",
            bg=CARD,
            fg=INK,
            font=("Segoe UI", 9, "bold"),
            anchor="e",
        )
        label.pack(side="right", padx=8)
        return label

    def _wap_changed(self, variable: tk.StringVar, key: str) -> None:
        self.settings[key] = variable.get()
        self._save_settings()

    def choose_wap_ru(self) -> None:
        ServerPickerDialog(self, on_pick=self._set_wap_ru, title="Сервер для сайтов РФ")

    def choose_wap_world(self) -> None:
        ServerPickerDialog(
            self, on_pick=self._set_wap_world, title="Сервер для остальных сайтов"
        )

    def _set_wap_ru(self, profile_id: str) -> None:
        self.settings["wap_ru_profile"] = profile_id
        self._save_settings()
        self._update_controls()
        self.log_line("Сервер для РФ выбран. Применится при следующем подключении.")

    def _set_wap_world(self, profile_id: str) -> None:
        """The world server of the wap chain: stored, applied on next connect."""
        self.settings["profile_id"] = profile_id
        self._save_settings()
        self.profile_id = profile_id
        self.refresh_servers(select=profile_id)
        if self.is_connected():
            self.log_line("Сервер выбран. Применится при следующем подключении.")
        else:
            self.log_line("Сервер выбран.")

    def _update_controls(self) -> None:
        mode = str(self.settings["mode"])
        self.info_values["mode"].configure(text=MODE_TITLES.get(mode, mode))
        elevated = is_elevated() if sys.platform.startswith("win") else True
        if not elevated:
            if not self.elevate_row.winfo_manager():
                self.elevate_row.pack(fill="x", padx=18, pady=(6, 0), after=self.action)
        else:
            self.elevate_row.pack_forget()
        self.info_values["proxy"].configure(text="весь ПК")
        if hasattr(self, "wap_ru_label"):
            world = self._current_profile_name() if self.profile_id else ""
            ru_id = str(self.settings.get("wap_ru_profile") or "")
            ru_name = ""
            if ru_id:
                try:
                    ru_name = str(self.store.get(ru_id).name)
                except Exception:  # noqa: BLE001 - the label must still render
                    ru_name = ""
            self.wap_ru_label.configure(text=f"«{ru_name}»" if ru_name else "не выбран")
            self.wap_world_label.configure(
                text=f"«{world}»" if world else "не выбран"
            )
        if hasattr(self, "ru_check"):
            # The wap APN reaches the internet only through the operator proxy,
            # so «Сайты РФ — напрямую» makes no sense in WAP mode.
            if mode == WAP:
                self.ru_check.pack_forget()
            elif not self.ru_check.winfo_manager():
                self.ru_check.pack(fill="x", padx=10, before=self.dpi_frame)
        self._refresh_guide()

    # ----------------------------------------------------------------- servers
    def refresh_servers(self, select: str = "") -> None:
        rows = self.store.list()
        wanted = select or self.profile_id
        chosen = next((row for row in rows if row.get("profile_id") == wanted), None)
        if chosen is None and rows:
            chosen = rows[0]
        self.profile_id = str(chosen.get("profile_id") or "") if chosen else ""
        if chosen:
            name = str(chosen.get("name") or "без имени")
            address = f"{chosen.get('address') or '?'}:{chosen.get('port') or '?'}"
        else:
            name, address = "не выбран", "—"
            self.log_line("Добавьте сервер: кнопка «Серверы» — ссылка, файл или буфер.")
        self.info_values["server"].configure(text=name)
        self.info_values["address"].configure(text=address)
        self.settings["profile_id"] = self.profile_id
        self._save_settings()
        self._update_controls()
        self.refresh_tunnel_list()

    def select_profile(self, profile_id: str) -> None:
        if not profile_id:
            return
        if self.is_connected():
            if str(self.settings["mode"]) == WAP and profile_id != self.profile_id:
                # A wap chain is two profiles and an operator hop: one profile
                # cannot replace it live, so the choice waits for the next connect.
                self._set_wap_world(profile_id)
                return
            if self.engine is not None and profile_id != self.profile_id:
                self.switch_server(profile_id)
            return
        self.profile_id = profile_id
        self.refresh_servers(select=profile_id)

    def switch_server(self, profile_id: str) -> None:
        """Change the server under a live tunnel: TUN, routes and port stay."""
        if self.busy or getattr(self, "_switch_busy", False):
            return
        engine = self.engine
        if engine is None:
            return
        previous = self.profile_id
        try:
            row = self.store.get(profile_id)
            name = str(row.name or row.address or profile_id)
        except Exception:  # noqa: BLE001 - the name is only for the screen
            name = profile_id
        self._switch_busy = True
        self._set_busy(True, "Смена сервера…")
        self.detail_label.configure(text=f"Переключаю на «{name}» без отключения…")

        def work() -> dict[str, Any]:
            return engine.switch_profile(profile_id)

        def done(result: dict[str, Any]) -> None:
            self._switch_busy = False
            status = result.get("status") or {}
            if not result.get("ok"):
                error = result.get("error") or {}
                self.profile_id = previous
                self.refresh_servers(select=previous)
                alive = str(status.get("state") or "").upper() == "CONNECTED"
                self.state = "connected" if alive else "failed"
                if not alive:
                    self.engine = None
                self.detail = f"Сервер не сменён: {error.get('message') or 'ошибка'}"
                self.log_line(self.detail)
                self._set_busy(False)
                return
            self.profile_id = profile_id
            self.refresh_servers(select=profile_id)
            self.state = "connected"
            self._last_switch = time.monotonic()
            self.detail = (
                f"Весь трафик идёт через {status.get('profile_name') or name}. "
                "Сервер сменён без отключения."
            )
            self._set_busy(False)
            self.log_line(f"Сервер сменён на «{name}»: туннель не отключался")

        def failed(exc: Exception) -> None:
            self._switch_busy = False
            self.profile_id = previous
            self.refresh_servers(select=previous)
            self.state = "connected"
            self.detail = f"Смена сервера не удалась: {exc}"
            self._set_busy(False)
            self.log_line(self.detail)

        self._run(work, done, failed)

    def open_servers(self) -> None:
        ServersDialog(self)

    def open_scanner(self) -> None:
        E2EScannerDialog(self)

    def open_pool(self) -> None:
        PoolDialog(self)

    def open_advanced(self) -> None:
        # In a packaged build sys.executable is Tunnel.exe itself; from source it
        # is python.exe, so the script path has to be passed explicitly.
        if getattr(sys, "frozen", False):
            args = [sys.executable, "--advanced"]
        else:
            entry = Path(__file__).resolve().with_name("main.py")
            args = [sys.executable, str(entry), "--advanced"]
        try:
            subprocess.Popen(args, close_fds=True)
        except OSError as exc:
            messagebox.showerror("Расширенный режим", str(exc))

    # --------------------------------------------------------------- connect
    def on_action(self) -> None:
        if self.busy:
            return
        if self.is_connected() or self._want_connected:
            self.disconnect()
        else:
            self.connect()

    def is_connected(self) -> bool:
        return self.state == "connected"

    def connect(self, *, auto: bool = False) -> None:
        if self.busy:
            return
        if not self.profile_id:
            if auto:
                self._want_connected = False
                self._auto_pending = False
                return
            messagebox.showinfo("Подключение", "Добавьте сервер: кнопка «Серверы».")
            return
        mode = str(self.settings["mode"])
        if sys.platform.startswith("win") and not is_elevated():
            if not self.elevate_row.winfo_manager():
                self.elevate_row.pack(fill="x", padx=18, pady=(6, 0), after=self.action)
            if auto:
                self._want_connected = False
                self._auto_pending = False
            self.log_line("Нужны права администратора: режим поднимает туннель.")
            self._refresh_guide()
            return
        try:
            settings = self.engine_settings()
        except ValueError as exc:
            if auto:
                self._want_connected = False
                self._auto_pending = False
                self.log_line(f"Прокси WAP: {exc}")
                return
            messagebox.showerror("Прокси WAP", str(exc))
            return
        profile_id = self.profile_id
        engine_mode = TUN
        ru_profile_id = ""
        if mode == WAP:
            ru_profile_id = str(self.settings.get("wap_ru_profile") or "").strip()
        self._want_connected = True
        self._auto_retry_at = 0.0
        self._set_busy(True, "Подключение…")
        self.detail_label.configure(text="Проверяю сервер и поднимаю туннель")

        def work() -> dict[str, Any]:
            if mode == WAP:
                # Another VPN takes every packet, so even the operator proxy
                # cannot be reached: name it instead of blaming the phone.
                others = [item for item in vpn_foreign_tunnels() if item.active]
                if others:
                    names = ", ".join(
                        item.name or item.description or "VPN" for item in others[:2]
                    )
                    raise RuntimeError(
                        f"Включён другой VPN: {names}. Выключите его и повторите: "
                        "он забирает весь трафик, и WAP не может подключиться."
                    )
                wap_host, _, wap_port = str(settings.wap_proxy or "").rpartition(":")
                try:
                    with socket.create_connection((wap_host, int(wap_port)), timeout=6.0):
                        pass
                except (OSError, ValueError) as exc:
                    raise RuntimeError(
                        f"Прокси WAP {settings.wap_proxy} не отвечает ({type(exc).__name__}). "
                        "Проверьте, что компьютер подключён к интернету с телефона "
                        "(точка доступа wap МТС, APN wap.mts.ru) и другой VPN выключен."
                    ) from exc
            old = self.engine
            if old is not None:
                try:
                    old.shutdown()
                except Exception:  # noqa: BLE001 - the new connect rebuilds the tunnel
                    pass
                self.engine = None
            engine = VPNEngine(ClientProfileStore(self.store.root), settings=settings)
            status = engine.connect(
                profile_id,
                ru_profile_id=ru_profile_id or None,
                mode=engine_mode,
                allow_system_changes=True,
                timeout=60.0,
            )
            self.engine = engine
            return status

        self._run(work, self._on_connected, self._on_failed)

    def disconnect(self, *, keep_wanted: bool = False) -> None:
        if keep_wanted:
            self._keep_wanted = True
        else:
            self._want_connected = False
            self._auto_pending = False
            self._auto_retry_at = 0.0
        self._close_watch()
        self._log_event(
            "мягкое переподключение" if keep_wanted else "отключение вручную"
        )
        engine = self.engine
        if engine is None:
            if keep_wanted:
                self._keep_wanted = False
            self.state = "disconnected"
            self.detail = "Кнопка проверяет адрес и поднимает туннель"
            self._update_state()
            return
        self._set_busy(True, "Отключение…")

        def work() -> None:
            try:
                engine.disconnect()
            finally:
                try:
                    engine.shutdown()
                except Exception:  # noqa: BLE001
                    pass

        self._run(work, lambda _r: self._on_disconnected(), self._on_failed)

    def _run(self, work, on_ok, on_error) -> None:
        def worker() -> None:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001 - shown to the user
                self._ui_calls.put(lambda: on_error(exc))
            else:
                self._ui_calls.put(lambda: on_ok(result))

        self.worker = threading.Thread(target=worker, name="cfpicker-connect", daemon=True)
        self.worker.start()

    def _on_connected(self, status: dict[str, Any]) -> None:
        self._set_busy(False)
        self.state = "connected"
        self._auto_pending = False
        self._auto_retry_at = 0.0
        self._auto_delay = 2.0
        self._keep_wanted = False
        self._ip_checked = False
        self._last_switch = time.monotonic()
        self._log_event(
            f"подключено: {status.get('profile_name') or ''} "
            f"{status.get('server') or ''} mode={status.get('mode') or ''}"
        )
        mode = str(self.settings["mode"])
        self.detail = f"Весь трафик идёт через {status.get('profile_name') or 'сервер'}"
        if mode == WAP:
            self.detail = "Трафик идёт через телефон и прокси оператора"
        self.socks = ""
        if str(status.get("mode") or "") not in {"", TUN}:
            self.detail = "Туннель не поднялся: работает только прокси, весь ПК не захвачен"
            self.log_line("Туннель не поднялся: браузер выйдет напрямую, не через сервер")
        else:
            self.log_line("Подключено: весь трафик идёт через сервер")
        reason = self._platform_reason(status)
        if reason and str(status.get("mode") or "") in {"", TUN}:
            self.detail += f". {reason}"
        self._update_state()
        self._start_watch()
        self._refresh_guide()

    @staticmethod
    def _platform_reason(status: dict[str, Any]) -> str:
        for check in status.get("checks") or []:
            if not isinstance(check, dict) or check.get("check") != "platform":
                continue
            if "tun=False" in str(check.get("detail") or "") or not check.get("ok"):
                return str(check.get("reason") or "туннель недоступен")
        return ""

    def _on_disconnected(self) -> None:
        self.engine = None
        self.socks = ""
        self.state = "disconnected"
        self._close_watch()
        if self._keep_wanted:
            # Soft apply: the auto loop brings the tunnel back with new settings.
            self._keep_wanted = False
            self.detail = "Применяю новые настройки…"
        else:
            self._want_connected = False
            self._auto_pending = False
            self._auto_retry_at = 0.0
            self.detail = "Кнопка проверяет адрес и поднимает туннель"
        self._set_busy(False)
        self._refresh_guide()

    def _on_failed(self, exc: Exception) -> None:
        self.engine = None
        self._close_watch()
        self._set_busy(False)
        kind = str(getattr(exc, "kind", "") or type(exc).__name__)
        self._log_event(f"ошибка: {kind} {str(exc)[:200]}")
        if kind in {"elevation_required", "confirmation_required"}:
            # A retry cannot fix missing rights: wait for the user.
            self._want_connected = False
            self._auto_pending = False
        elif self._want_connected:
            # Keep trying by itself: the network or the phone hotspot may come
            # back a little later, and a dead window must not need a restart.
            self._auto_pending = True
            self._auto_retry_at = time.monotonic() + self._auto_delay
        self.state = "failed"
        self.detail = str(exc)
        self._update_state()
        self.log_line(
            f"Ошибка: {self.detail}"
            + (
                f" Повторю сам через {int(self._auto_delay)} с."
                if self._want_connected and self._auto_pending
                else ""
            )
        )
        if kind == "elevation_required" and not self.elevate_row.winfo_manager():
            self.elevate_row.pack(fill="x", padx=18, pady=(6, 0), after=self.action)
        self._refresh_guide()

    def _set_busy(self, busy: bool, title: str = "") -> None:
        self.busy = busy
        self.action.configure(state="disabled" if busy else "normal")
        if busy:
            self.state_label.configure(text=title or "Подождите…")
            self.action.configure(text="Остановить", bg=MUTED)
            self.switch_button.configure(state="disabled")
        else:
            self._update_state()

    def _update_state(self) -> None:
        title = STATE_TITLES.get(self.state, self.state)
        color = GREEN if self.state == "connected" else (RED if self.state == "failed" else MUTED)
        self.state_label.configure(text=title, fg=INK)
        self.detail_label.configure(text=self.detail)
        self.dot.itemconfigure(self.dot_id, fill=color)
        if self.state == "connected":
            self.action.configure(text="Отключить", bg=RED, activebackground="#a93226")
        elif self.state == "failed":
            if self._want_connected:
                self.action.configure(text="Отключить", bg=RED, activebackground="#a93226")
            else:
                self.action.configure(text="Повторить", bg=GREEN, activebackground="#0c7350")
        elif self._want_connected and self.state in {
            "reconnecting",
            "connecting",
            "starting",
            "initializing",
        }:
            self.action.configure(text="Отключить", bg=RED, activebackground="#a93226")
        else:
            self.action.configure(text="Подключить", bg=GREEN, activebackground="#0c7350")
        self.switch_button.configure(
            state="normal" if self.state == "connected" and not self.busy else "disabled"
        )
        self._update_controls()

    def _status_loop(self) -> None:
        """Read the engine status off the window thread."""
        while not self._status_stop.is_set():
            engine = self.engine
            if engine is not None:
                try:
                    status = engine.get_status()
                except Exception:  # noqa: BLE001 - status must never stop the poller
                    status = {}
                with self._status_lock:
                    self._status_snapshot = status if isinstance(status, dict) else {}
            if self._status_stop.wait(0.25):
                return

    def _status_copy(self) -> dict[str, Any]:
        with self._status_lock:
            return dict(self._status_snapshot)

    def _tick(self) -> None:
        # The poller must never die: a dead poller froze the window while the
        # tunnel kept working.  Every step is guarded and the next tick is
        # always scheduled.
        try:
            self._drain_ui_calls()
            self._poll_auto_reconnect()
            self._check_rotation()
        except Exception:  # noqa: BLE001 - one bad tick must not stop the poller
            pass
        finally:
            if not self._closing:
                try:
                    self.after(250, self._tick)
                except tk.TclError:
                    pass

    def _drain_ui_calls(self) -> None:
        processed = 0
        while processed < 60:
            try:
                call = self._ui_calls.get_nowait()
            except queue.Empty:
                break
            processed += 1
            try:
                call()
            except Exception:  # noqa: BLE001 - a UI callback must not stop the poller
                pass

    def _poll_auto_reconnect(self) -> None:
        if self._closing:
            return
        if not self._want_connected or self.busy or self._switch_busy:
            return
        if self.worker is not None and self.worker.is_alive():
            return
        engine = self.engine
        if engine is None:
            # A previous connect failed: the retry does not depend on an engine
            # object still existing, so the window recovers without a restart.
            self._auto_reconnect(None)
            return
        status = self._status_copy()
        raw = str(status.get("state") or "").upper()
        state = raw.lower()
        if raw and raw != self._seen_state:
            self._seen_state = raw
            self._log_event(f"состояние: {raw}")
        if state == "connected":
            # The engine can restore the tunnel on its own: the screen must
            # come back to "connected" instead of staying on "reconnecting".
            if self.state != "connected":
                self.state = "connected"
                self.detail = self._connected_detail(status)
                self._auto_pending = False
                self._auto_retry_at = 0.0
                self._auto_delay = 2.0
                self._ip_checked = False
                self._update_state()
                self._start_watch()
                self._log_event("туннель восстановлен")
        elif state in {"reconnecting", "connecting", "starting", "initializing"}:
            if self.state != "reconnecting":
                self.state = "reconnecting"
                self.detail = "Туннель переподключается сам…"
                self._update_state()
        elif state in {"failed", "disconnected", "stopped"}:
            self._auto_reconnect(status)

    def _connected_detail(self, status: dict[str, Any]) -> str:
        if str(self.settings["mode"]) == WAP:
            text = "Трафик идёт через телефон и прокси оператора"
        else:
            text = f"Весь трафик идёт через {status.get('profile_name') or 'сервер'}"
        reason = self._platform_reason(status)
        if reason and str(status.get("mode") or "") in {"", TUN}:
            text += f". {reason}"
        return text

    def _auto_reconnect(self, status: dict[str, Any] | None) -> None:
        """Restore a dropped tunnel by itself, as the phone app does.

        The engine already retries a few times; when it gives up, the screen
        opens a fresh tunnel on the same server.  In Picker mode the head of
        the switch queue or the next pool address is used first, because the
        old Cloudflare address may be the reason the tunnel died.  Retries go
        on with a growing pause even when no engine object is left.
        """
        now = time.monotonic()
        soft = bool(getattr(self, "_soft_pending", False))
        if soft:
            # A settings change keeps the same server and address: only the
            # engine is rebuilt with the new rules.
            if now < self._auto_retry_at:
                return
            self._soft_pending = False
            self._auto_pending = False
            self._auto_retry_at = 0.0
            self._auto_delay = 2.0
            try:
                self.connect(auto=True)
            except Exception as exc:  # noqa: BLE001 - the next tick retries again
                self.log_line(f"Повтор не удался: {exc}")
            return
        if not self._auto_pending:
            self._auto_pending = True
            self._auto_retry_at = now + self._auto_delay
            self.state = "failed"
            error = (status or {}).get("last_error") or {}
            message = str(error.get("message") or "")[:160]
            self.detail = "Связь пропала. Переподключаюсь сам…"
            if message:
                self.detail += f" {message}"
            self._update_state()
            self._log_event(f"обрыв: {error.get('kind') or 'unknown'} {message}")
            self.log_line(
                f"Связь пропала. Переподключусь сам через {int(self._auto_delay)} с…"
            )
            return
        if now < self._auto_retry_at:
            return
        self._auto_pending = False
        self._auto_retry_at = 0.0
        self._auto_delay = min(30.0, self._auto_delay * 1.7)
        engine = self.engine
        if engine is not None:
            # Let the old engine go before a fresh connect builds a new one.
            try:
                engine.shutdown()
            except Exception:  # noqa: BLE001 - the new connect rebuilds the tunnel
                pass
            self.engine = None
        if str(self.settings["mode"]) == PROXY and self.profile_id:
            target = self._next_pool_address()
            if target:
                try:
                    self.store.update(self.profile_id, address=target)
                    self.refresh_servers(select=self.profile_id)
                    self._log_event(f"новый адрес из пула: {target}")
                except Exception as exc:  # noqa: BLE001 - only the line is lost
                    self.log_line(f"Адрес в пуле не сменён: {exc}")
        self.log_line(
            f"Переподключаю туннель сам (пауза выросла до {int(self._auto_delay)} с)…"
        )
        try:
            self.connect(auto=True)
        except Exception as exc:  # noqa: BLE001 - the next tick retries again
            self.log_line(f"Повтор не удался: {exc}")

    def _soft_apply(self, reason: str) -> None:
        """Apply changed settings to a live tunnel: reconnect by itself."""
        if self.busy or not self.is_connected() or not self._want_connected:
            return
        self.log_line(f"{reason}: переподключаю туннель с новыми настройками…")
        self._log_event(f"{reason}: мягкое переподключение")
        self._auto_delay = 2.0
        self._soft_pending = True
        self._auto_pending = False
        self._auto_retry_at = 0.0
        try:
            self.disconnect(keep_wanted=True)
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self.log_line(f"Не удалось применить настройки: {exc}")

    def _check_rotation(self) -> None:
        """Picker mode: move to the next pool address on the chosen timer."""
        if self._closing or self.busy or self._switch_busy:
            return
        if not self.is_connected() or str(self.settings["mode"]) != PROXY:
            return
        minutes = int(self.settings.get("rotate_min") or 0)
        if minutes <= 0:
            return
        if time.monotonic() - self._last_switch < minutes * 60.0:
            return
        self._last_switch = time.monotonic()
        target = self._next_pool_address()
        if not target:
            self.log_line("Авторотация: в пуле нет другого адреса.")
            return
        self._log_event(f"авторотация: {target}")
        self.switch_ip(target)

    def _start_watch(self) -> None:
        """Picker mode: keep the pool fresh in the background, like the phone."""
        if str(self.settings["mode"]) != PROXY or not self.profile_id:
            self._close_watch()
            return
        self._close_watch()
        profile_id = self.profile_id
        app = self

        def provider() -> dict[str, Any] | None:
            if not app.is_connected() or str(app.settings["mode"]) != PROXY:
                return None
            try:
                profile = app.store.get(profile_id)
            except Exception:  # noqa: BLE001 - no profile, no watch
                return None
            params = params_from_profile(profile)
            if not params.get("supported") or not params.get("sni"):
                return None
            return {
                "profile": profile,
                "sni": str(params.get("sni") or ""),
                "port": int(params.get("port") or profile.port or 443),
                "live_ip": str(profile.address or ""),
            }

        self._watch = AddressWatch(
            provider,
            on_note=lambda text: self._ui_calls.put(lambda: self.log_line(text)),
        )
        self._watch.start()

    def _close_watch(self) -> None:
        watch = self._watch
        self._watch = None
        if watch is not None:
            try:
                # Never join on the window thread: a probe can take seconds.
                watch.stop(timeout=0.0)
            except Exception:  # noqa: BLE001 - closing must not raise
                pass

    def _log_event(self, message: str) -> None:
        """Short log of tunnel events: a drop can be explained later."""
        try:
            path = app_data_dir() / "logs" / "tunnel.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.is_file() and path.stat().st_size > 512_000:
                path.write_text("", encoding="utf-8")
            with path.open("a", encoding="utf-8") as handle:
                handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}\n")
        except OSError:
            pass

    # ------------------------------------------------------------- pool and IP
    def pool_nodes(self) -> list[Any]:
        """Usable addresses of the local pool for the selected server."""
        if not self.profile_id:
            return []
        try:
            profile = self.store.get(self.profile_id)
            pool = LocalPickerStore().pool(profile)
            return [node for node in pool.nodes(state="active") if node.usable()]
        except Exception:  # noqa: BLE001 - the pool is optional data
            return []

    def _next_pool_address(self) -> str:
        """Next address: the fresh switch queue head first, then the pool order."""
        if not self.profile_id:
            return ""
        current = ""
        try:
            profile = self.store.get(self.profile_id)
            current = str(profile.address or "")
        except Exception:  # noqa: BLE001 - the pool is optional data
            return ""
        try:
            pool = LocalPickerStore().pool(profile)
            queued = SwitchQueue().candidates(pool.key, pool, except_ip=current)
            if queued:
                return str(queued[0].ip)
        except Exception:  # noqa: BLE001 - a missing queue falls back to the pool
            pass
        for node in self.pool_nodes():
            if node.ip != current:
                return str(node.ip)
        return ""

    def switch_ip(self, address: str = "") -> None:
        """Move the running tunnel to another pool address; no reconnect."""
        if self.busy or getattr(self, "_switch_busy", False):
            return
        if not self.is_connected() or self.engine is None:
            self.log_line("Сначала подключитесь, потом меняйте IP.")
            return
        target = str(address or self._next_pool_address())
        if not target:
            self.log_line("В пуле нет другого адреса: откройте «Пул IP» или «Сканер».")
            return
        engine = self.engine
        profile_id = self.profile_id
        self._switch_busy = True
        self._last_switch = time.monotonic()
        self.switch_button.configure(state="disabled", text="Меняю IP…")
        self.detail_label.configure(text=f"Переключаю на {target} без отключения…")

        def work() -> dict[str, Any]:
            return engine.switch_address(target)

        def done(status: dict[str, Any]) -> None:
            self._switch_busy = False
            self.switch_button.configure(text="Сменить IP")
            try:
                self.store.update(profile_id, address=target)
            except Exception as exc:  # noqa: BLE001 - shown on the screen
                self.log_line(f"Адрес сменён, но не сохранён в профиле: {exc}")
            try:
                # The address was just used: it leaves the queue until proven again.
                profile = self.store.get(profile_id)
                pool = LocalPickerStore().pool(profile)
                SwitchQueue().remove(pool.key, target)
            except Exception:  # noqa: BLE001 - the queue is only a hint
                pass
            self.refresh_servers(select=profile_id)
            self.state = "connected"
            self.detail = f"Весь трафик идёт через {target}. Адрес сменён без отключения."
            self._update_state()
            self.log_line(f"IP сменён на {target}: туннель не отключался")

        def failed(exc: Exception) -> None:
            self._switch_busy = False
            self.switch_button.configure(text="Сменить IP")
            self.detail = f"Смена IP не удалась: {exc}"
            if self.engine is None:
                self.state = "failed"
            self._update_state()
            self.log_line(str(exc))

        self._run(work, done, failed)

    # ----------------------------------------------------------------- helpers
    def check_ip(self) -> None:
        """Show the address a Russian site sees and the address a foreign one sees."""
        if getattr(self, "_ip_busy", False):
            return
        self._ip_busy = True
        self.ip_label.configure(text="Проверяю…", fg=MUTED)

        def work() -> dict[str, str]:
            result: dict[str, str] = {"ru": "—", "world": "—"}
            try:
                result["ru"] = _fetch_ip("https://ip.mail.ru/")
            except Exception as exc:  # noqa: BLE001 - shown on the screen
                result["ru"] = f"нет ({type(exc).__name__})"
            try:
                result["world"] = _fetch_ip("https://api.ipify.org")
            except Exception as exc:  # noqa: BLE001 - shown on the screen
                result["world"] = f"нет ({type(exc).__name__})"
            return result

        def done(result: dict[str, str]) -> None:
            self._ip_busy = False
            self._ip_checked = True
            self._ip_text = f"РФ-сайт: {result['ru']} · зарубежный: {result['world']}"
            self.ip_label.configure(text=self._ip_text, fg=INK)
            self.log_line(
                "Одинаковые адреса: всё идёт напрямую. Разные: РФ — напрямую, мир — через сервер."
            )
            self._refresh_guide()

        def failed(exc: Exception) -> None:
            self._ip_busy = False
            self.ip_label.configure(text=f"Проверка не удалась: {exc}", fg=RED)
            self._refresh_guide()

        self._run(work, done, failed)

    def log_line(self, message: str) -> None:
        self.log_label.configure(text=message)

    def _on_toggle(self) -> None:
        self.settings["ads"] = bool(self.ads_var.get())
        self.settings["ru"] = bool(self.ru_var.get())
        self._save_settings()
        self._update_controls()
        if self.is_connected() and not self.busy:
            # Like the phone's LiveApply: a changed rule is applied at once.
            self._soft_apply("Правила изменены")
        else:
            self.log_line("Новые правила применятся при следующем подключении.")

    def _on_rotate(self) -> None:
        by_label = {label: minutes for label, minutes in ROTATE_CHOICES}
        self.settings["rotate_min"] = by_label.get(self.rotate_var.get(), 0)
        self._save_settings()
        self._last_switch = time.monotonic()
        if self.settings["rotate_min"]:
            self.log_line(
                f"Авторотация адреса: каждые {int(self.settings['rotate_min'])} мин "
                "в режиме Picker."
            )
        else:
            self.log_line("Авторотация адреса выключена.")

    def _on_antidpi(self) -> None:
        self.settings["antidpi"] = ANTIDPI_BY_LABEL.get(self.antidpi_var.get(), "")
        self._save_settings()
        if self.is_connected() and not self.busy:
            self._soft_apply("Обход DPI изменён")
        else:
            self.log_line("Обход DPI применится при следующем подключении.")

    def relaunch_elevated(self) -> None:
        exe = str(Path(sys.executable)).replace("'", "''")
        if getattr(sys, "frozen", False):
            script = f"Start-Process -FilePath '{exe}' -Verb RunAs"
        else:
            entry = str(Path(__file__).resolve().with_name("main.py")).replace("'", "''")
            script = (
                f"Start-Process -FilePath '{exe}' -ArgumentList '{entry}' -Verb RunAs"
            )
        try:
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", script],
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as exc:
            messagebox.showerror("Права администратора", str(exc))
            return
        self.destroy()

    def on_close(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._want_connected = False
        self._auto_pending = False
        self._close_watch()
        self._status_stop.set()
        engine = self.engine
        self.engine = None
        if engine is None:
            self.destroy()
            return
        # Closing used to freeze the window for the whole teardown: the engine
        # may wait seconds inside a route change.  The window keeps breathing
        # and closes when the tunnel is really down, so no route is left behind.
        done = threading.Event()

        def work() -> None:
            try:
                engine.disconnect()
            except Exception:  # noqa: BLE001 - closing must not raise
                pass
            try:
                engine.shutdown()
            except Exception:  # noqa: BLE001
                pass
            done.set()

        threading.Thread(target=work, name="cfpicker-close", daemon=True).start()
        try:
            self.state_label.configure(text="Отключение…", fg=INK)
            self.action.configure(state="disabled", text="Отключение…", bg=MUTED)
            self.detail_label.configure(text="Закрываю туннель и возвращаю маршруты…")
        except tk.TclError:
            pass
        deadline = time.monotonic() + 20.0

        def wait() -> None:
            try:
                if not self.winfo_exists():
                    return
            except tk.TclError:
                return
            if done.is_set() or time.monotonic() >= deadline:
                try:
                    self.destroy()
                except tk.TclError:
                    pass
                return
            self.after(150, wait)

        wait()


def launch() -> None:
    SimpleWindow().mainloop()
