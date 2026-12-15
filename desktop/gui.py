"""Windows desktop GUI (Tkinter, standard library only).

The GUI is a thin shell over :class:`cfpicker.runner.Scanner`; it contains no
scanning logic of its own.  Tkinter is used instead of PySide6 because it ships
with CPython, keeps the PyInstaller bundle small (~15 MB) and works on every
Windows install without an extra runtime.  PySide6 remains an option if a
richer UI is required later; the engine API would not change.
"""

from __future__ import annotations

import os
import queue
import threading
import traceback
from pathlib import Path
from typing import Any

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from cfpicker import __version__
from cfpicker.config import E2eConfig, Profile, Stage1Config
from cfpicker.events import (
    SOURCE_EVENTS,
    SOURCE_STATUS_LABELS,
    describe_source_event,
)
from cfpicker.paths import artifacts_dir, default_reference_source
from cfpicker.profile_library import ProfileLibrary, ProfileLibraryError
from cfpicker.profiles import ProfileStore
from cfpicker.register import RegistrationError, register_account
from cfpicker.runner import Scanner
from cfpicker.servers.events import SERVER_EVENTS
from cfpicker.servers.service import ServerService
from cfpicker.source_history import history_for_profile
from desktop.profiles_panel import ProfilesPanel
from desktop.servers_panel import ServersPanel
from desktop.sources_panel import SourcePanel

#: One contract for the source pipeline: status text and log lines come from
#: ``cfpicker.events`` and are shared with the Android UI.
STATUS_LABELS = {
    **SOURCE_STATUS_LABELS,
    "stage1_start": "Stage 1: поиск кандидатов",
    "stage1_done": "Stage 1 завершён",
    "tls_start": "Stage 1.5: TCP/TLS",
    "tls_done": "Stage 1.5 завершён",
    "e2e_start": "Stage 2: VLESS E2E",
    "e2e_done": "Stage 2 завершён",
    "upload_start": "Отправка результатов",
    "upload_done": "Результаты отправлены",
    "upload_failed": "Ошибка отправки",
    "scan_done": "Сканирование завершено",
    "cancelled": "Остановлено пользователем",
}


class PickerWindow(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"Cloudflare Picker {__version__}")
        self.geometry("1080x720")
        self.minsize(900, 600)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self.library = ProfileLibrary()
        self._using_library = False
        self._init_warnings: list[str] = []
        self.store, self.profile = self._load_initial_profile()
        self.events: queue.Queue[dict[str, Any]] = queue.Queue()
        self.server_service = ServerService(emit=self._on_server_event)
        self.scanner: Scanner | None = None
        self.worker: threading.Thread | None = None
        self.last_report: dict[str, Any] = {}
        self.last_scan_profile_id = ""
        self.sources_panel: SourcePanel | None = None
        self.profiles_panel: ProfilesPanel | None = None
        self.servers_panel: ServersPanel | None = None

        self._build()
        self._load_into_form()
        self._update_active_label()
        self.update_active_server_label()
        self.after(120, self._drain_events)
        for warning in self._init_warnings:
            self._log("Профиль: " + warning)
        if self.store.warnings:
            self._log("Предупреждения профиля: " + "; ".join(self.store.warnings))

    def _load_initial_profile(self) -> tuple[ProfileStore, Profile]:
        """Prefer the active library profile; fall back to legacy profile.json."""
        try:
            profile_id = self.library.active_id()
            if profile_id:
                problems = self.library.validate(profile_id)
                if problems:
                    raise ProfileLibraryError("; ".join(problems))
                profile = self.library.load(profile_id)
                store = ProfileStore(
                    self.library.root / f"{profile_id}.json",
                    self.library.root / f"{profile_id}.secrets.enc",
                )
                self._using_library = True
                return store, profile
        except Exception as exc:  # noqa: BLE001 - never lock the user out
            self._init_warnings.append(
                f"активный профиль не загружен, используется legacy: {exc}"
            )
        store = ProfileStore()
        return store, store.load()

    # ------------------------------------------------------------------- layout
    def _build(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        # Same palette as the phone-like main screen, so every window looks
        # like one program.
        self.configure(bg="#f3f5f9")
        style.configure(".", font=("Segoe UI", 9), background="#f3f5f9", foreground="#111827")
        style.configure("TFrame", background="#f3f5f9")
        style.configure("TLabelframe", background="#f3f5f9", bordercolor="#e5e7eb")
        style.configure(
            "TLabelframe.Label",
            background="#f3f5f9",
            foreground="#111827",
            font=("Segoe UI", 9, "bold"),
        )
        style.configure("TNotebook", background="#f3f5f9", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 8), font=("Segoe UI", 9))
        style.configure("TButton", padding=(10, 6))
        style.configure("Treeview", font=("Segoe UI", 9), rowheight=22)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

        outer = ttk.Frame(self, padding=12)
        outer.pack(fill="both", expand=True)

        notebook = ttk.Notebook(outer)
        notebook.pack(fill="both")
        self.notebook = notebook
        self._build_profile_tab(notebook)
        self._build_scan_tab(notebook)
        panel = SourcePanel(notebook, self)
        notebook.add(panel, text="Источники")
        self.sources_panel = panel
        profiles = ProfilesPanel(notebook, self)
        notebook.add(profiles, text="Профили")
        self.profiles_panel = profiles
        servers = ServersPanel(notebook, self)
        notebook.add(servers, text="Серверы")
        self.servers_panel = servers
        notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        wanted_tab = os.environ.get("CFPICKER_TAB") or ""
        if wanted_tab:
            for tab_id in notebook.tabs():
                if notebook.tab(tab_id, "text") == wanted_tab:
                    notebook.select(tab_id)
                    break

        body = ttk.PanedWindow(outer, orient="vertical")
        body.pack(fill="both", expand=True, pady=(8, 0))

        results_frame = ttk.Labelframe(body, text="Результаты", padding=6)
        columns = ("stage", "ip", "transport", "latency", "status", "detail")
        self.tree = ttk.Treeview(results_frame, columns=columns, show="headings", height=14)
        widths = {"stage": 90, "ip": 140, "transport": 90, "latency": 90, "status": 90, "detail": 420}
        for column in columns:
            self.tree.heading(column, text=column.capitalize())
            self.tree.column(column, width=widths[column], anchor="w")
        scroll = ttk.Scrollbar(results_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        body.add(results_frame, weight=3)

        log_frame = ttk.Labelframe(body, text="Журнал", padding=6)
        self.log_text = tk.Text(log_frame, height=10, wrap="word", state="disabled")
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")
        body.add(log_frame, weight=2)

        self.status_var = tk.StringVar(value="Готово")
        self.active_profile_var = tk.StringVar(value="Профиль: legacy")
        self.active_server_var = tk.StringVar(value="Сервер: не выбран")
        status = ttk.Frame(outer)
        status.pack(fill="x", pady=(8, 0))
        ttk.Label(status, textvariable=self.status_var).pack(side="left")
        ttk.Label(
            status, textvariable=self.active_profile_var, foreground="#0a6"
        ).pack(side="left", padx=(16, 0))
        ttk.Label(
            status, textvariable=self.active_server_var, foreground="#06a"
        ).pack(side="left", padx=(16, 0))
        ttk.Label(
            status,
            text=f"Артефакты: {artifacts_dir()}",
            foreground="#666",
        ).pack(side="right")

    def _build_profile_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook, padding=10)
        notebook.add(tab, text="Профиль")

        self.var_api = tk.StringVar()
        self.var_token = tk.StringVar()
        self.var_uuid = tk.StringVar()
        self.var_exit = tk.StringVar()
        self.var_xray = tk.StringVar()
        self.var_source = tk.StringVar()
        self.var_max_ips = tk.StringVar(value="50")
        self.var_strict = tk.BooleanVar(value=True)

        rows = [
            ("API endpoint", self.var_api, 42),
            ("API token", self.var_token, 42),
            ("VLESS UUID", self.var_uuid, 42),
            ("Ожидаемый exit IP (необязательно)", self.var_exit, 42),
            ("Путь к Xray", self.var_xray, 42),
            ("Список CIDR (пусто = встроенный снимок)", self.var_source, 42),
        ]
        for index, (label, variable, width) in enumerate(rows):
            ttk.Label(tab, text=label).grid(row=index, column=0, sticky="w", pady=3)
            entry = ttk.Entry(tab, textvariable=variable, width=width)
            entry.grid(row=index, column=1, sticky="we", padx=(8, 8), pady=3)
        ttk.Label(tab, text="Максимум узлов Stage 1").grid(row=6, column=0, sticky="w", pady=3)
        ttk.Spinbox(tab, from_=1, to=500, textvariable=self.var_max_ips, width=8).grid(
            row=6, column=1, sticky="w", padx=(8, 8)
        )
        ttk.Checkbutton(
            tab,
            text="Строгий режим (рекомендуется; выключение включает legacy-скоринг DrunkLeen)",
            variable=self.var_strict,
        ).grid(row=7, column=1, sticky="w", padx=(8, 8), pady=4)

        self.token_entry = tab.grid_slaves(row=1, column=1)[0]
        self.token_entry.configure(show="•")

        buttons = ttk.Frame(tab)
        buttons.grid(row=8, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Button(buttons, text="Сохранить профиль", command=self.save_profile).pack(side="left")
        ttk.Button(buttons, text="Регистрация по инвайту", command=self.open_register).pack(
            side="left", padx=8
        )
        ttk.Button(buttons, text="Показать/скрыть токен", command=self.toggle_token).pack(side="left")
        tab.columnconfigure(1, weight=1)

    def _on_tab_changed(self, _event: Any = None) -> None:
        if self.sources_panel is None:
            return
        try:
            selected = self.notebook.select()
        except tk.TclError:  # pragma: no cover - window destroyed
            return
        if selected == str(self.sources_panel):
            self.sources_panel.activate()
        elif self.profiles_panel is not None and selected == str(self.profiles_panel):
            self.profiles_panel.refresh()
        elif self.servers_panel is not None and selected == str(self.servers_panel):
            self.servers_panel.refresh()

    def _build_scan_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook, padding=10)
        notebook.add(tab, text="Сканирование")

        self.btn_stage1 = ttk.Button(tab, text="Stage 1", command=lambda: self.start("1"))
        self.btn_tls = ttk.Button(tab, text="Stage 1.5", command=lambda: self.start("tls"))
        self.btn_e2e = ttk.Button(tab, text="Stage 2", command=lambda: self.start("e2e"))
        self.btn_full = ttk.Button(tab, text="Полный цикл", command=lambda: self.start("all"))
        self.btn_upload = ttk.Button(tab, text="Отправить результаты", command=self.upload_last)
        self.btn_stop = ttk.Button(tab, text="Остановить", command=self.stop, state="disabled")

        for button in (self.btn_stage1, self.btn_tls, self.btn_e2e, self.btn_full, self.btn_upload):
            button.pack(side="left", padx=(0, 6))
        self.btn_stop.pack(side="left", padx=(12, 0))

        self.progress = ttk.Progressbar(tab, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(10, 4))
        self.progress_label = ttk.Label(tab, text="Ожидание запуска")
        self.progress_label.pack(anchor="w")

        stats = ttk.Frame(tab)
        stats.pack(fill="x", pady=(8, 0))
        self.stats_var = tk.StringVar(value="Stage 1: 0 · TLS: 0 · E2E PASS: 0")
        ttk.Label(stats, textvariable=self.stats_var).pack(side="left")
        ttk.Button(stats, text="Экспорт диагностики", command=self.export_diagnostics).pack(side="right")

    # ------------------------------------------------------------------ profile
    def _load_into_form(self) -> None:
        profile = self.profile
        self.var_api.set(profile.api_base)
        self.var_token.set(profile.api_token)
        self.var_uuid.set(profile.vless_uuid)
        self.var_exit.set(profile.e2e.expected_exit_ip or "")
        self.var_xray.set(profile.xray_path)
        self.var_source.set(profile.stage1.source)
        self.var_max_ips.set(str(profile.stage1.max_ips))
        self.var_strict.set(profile.stage1.strict)
        self.toggle_token()

    def _apply_form(self) -> None:
        profile = self.profile
        profile.api_base = self.var_api.get().strip() or profile.api_base
        profile.api_token = self.var_token.get().strip()
        profile.vless_uuid = self.var_uuid.get().strip()
        profile.xray_path = self.var_xray.get().strip() or "xray"
        profile.stage1.source = self.var_source.get().strip()
        profile.stage1.strict = bool(self.var_strict.get())
        try:
            profile.stage1.max_ips = max(1, min(500, int(self.var_max_ips.get())))
        except ValueError:
            profile.stage1.max_ips = 50
        exit_ip = self.var_exit.get().strip()
        try:
            profile.e2e.expected_exit_ip = E2eConfig(expected_exit_ip=exit_ip or None).expected_exit_ip
        except ValueError:
            messagebox.showerror("Ошибка", "Ожидаемый exit IP должен быть корректным IPv4")
            raise

    def persist_profile(self) -> None:
        """Save through the library when this is a library profile."""
        if self._using_library and self.profile.profile_id:
            self.library.save(self.profile.profile_id, self.profile)
        else:
            self.store.save(self.profile)

    def save_profile(self) -> None:
        try:
            self._apply_form()
            self.persist_profile()
        except ValueError:
            return
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Ошибка", f"Не удалось сохранить профиль: {exc}")
            return
        self._log(f"Профиль сохранён: {self.store.config_path}")

    def _update_active_label(self) -> None:
        name = ""
        if self._using_library and self.profile.profile_id:
            name = next(
                (
                    item["name"]
                    for item in self.library.list()
                    if item["id"] == self.profile.profile_id
                ),
                self.profile.profile_id,
            )
            shown = name if len(name) <= 48 else name[:45] + "…"
            self.active_profile_var.set(f"Активный профиль: {shown}")
            self.title(f"Cloudflare Picker {__version__} — {shown}")
        else:
            self.active_profile_var.set("Профиль: legacy (profile.json)")
            self.title(f"Cloudflare Picker {__version__}")

    def update_active_server_label(self) -> None:
        try:
            active = self.server_service.active()
        except Exception:  # noqa: BLE001 - a corrupt registry must not hide the GUI
            active = None
        if active is None:
            self.active_server_var.set("Сервер: не выбран")
        else:
            shown = active.name if len(active.name) <= 32 else active.name[:29] + "…"
            self.active_server_var.set(
                f"Сервер: {shown} ({active.status})"
            )

    def _on_server_event(self, event: dict[str, Any]) -> None:
        """Server events are queued, never rendered from a worker thread."""
        payload = dict(event)
        payload["_server_event"] = True
        self.events.put(payload)

    def on_close(self) -> None:
        """Cancel server work and close SSH before destroying the window."""
        try:
            self.server_service.close()
        except Exception:  # noqa: BLE001 - closing the window must still work
            pass
        self.destroy()

    def switch_profile(self, profile_id: str, *, confirm: bool = True) -> None:
        """Switch the whole window, refusing while a background op is running."""
        if profile_id == self.profile.profile_id and self._using_library:
            return
        if self.worker is not None and self.worker.is_alive():
            raise RuntimeError("нельзя переключать профиль во время сканирования")
        if self.sources_panel is not None and self.sources_panel.busy:
            raise RuntimeError("нельзя переключать профиль во время операции с источниками")
        target = next(
            (item for item in self.library.list() if item["id"] == profile_id), None
        )
        if target is None:
            raise ProfileLibraryError(f"profile {profile_id!r} not found")
        if confirm and not messagebox.askyesno(
            "Переключение профиля",
            f"Активным станет профиль «{target['name']}».",
        ):
            return
        # Persist any form edits into the profile that is being left first.
        self._apply_form()
        self.persist_profile()
        profile = self.library.switch(profile_id)
        self.profile = profile
        self.store = ProfileStore(
            self.library.root / f"{profile_id}.json",
            self.library.root / f"{profile_id}.secrets.enc",
        )
        self._using_library = True
        self.scanner = None
        self.last_report = {}
        self.last_scan_profile_id = ""
        self._stats = {"stage1": 0, "tls": 0, "e2e": 0}
        self.tree.delete(*self.tree.get_children())
        self.progress.configure(value=0)
        self.progress_label.configure(text="Ожидание запуска")
        self._update_stats(stage1=0, tls=0, e2e=0)
        self._load_into_form()
        if self.sources_panel is not None:
            self.sources_panel.rebind()
        if self.profiles_panel is not None:
            self.profiles_panel.refresh()
        self._update_active_label()
        self.status_var.set("Профиль переключён")
        self._log(f"Профиль: активным стал «{target['name']}»")

    def toggle_token(self) -> None:
        self._token_visible = not getattr(self, "_token_visible", False)
        self.token_entry.configure(show="" if self._token_visible else "•")

    def open_register(self) -> None:
        dialog = tk.Toplevel(self)
        dialog.title("Регистрация по инвайту")
        dialog.transient(self)
        dialog.grab_set()
        ttk.Label(dialog, text="Инвайт-код").grid(row=0, column=0, padx=10, pady=8, sticky="w")
        code = ttk.Entry(dialog, width=32, show="•")
        code.grid(row=0, column=1, padx=10, pady=8)
        ttk.Label(dialog, text="Имя устройства").grid(row=1, column=0, padx=10, pady=8, sticky="w")
        name = ttk.Entry(dialog, width=32)
        name.insert(0, "windows")
        name.grid(row=1, column=1, padx=10, pady=8)

        def submit() -> None:
            try:
                result = register_account(
                    self.var_api.get().strip(), code.get(), name.get().strip() or "windows"
                )
            except RegistrationError as exc:
                messagebox.showerror("Регистрация", str(exc), parent=dialog)
                return
            self.var_token.set(result["api_token"])
            self.var_uuid.set(result["vless_uuid"])
            self.var_exit.set("")
            self.profile.api_token = result["api_token"]
            self.profile.vless_uuid = result["vless_uuid"]
            self.profile.subscription_token = result["subscription_token"]
            self.profile.device_name = name.get().strip()
            self.persist_profile()
            messagebox.showinfo(
                "Регистрация",
                "Аккаунт создан.\n\nСсылка подписки сохранена в профиле.\n"
                "Токены записаны в защищённое хранилище ОС.",
                parent=dialog,
            )
            dialog.destroy()

        ttk.Button(dialog, text="Зарегистрироваться", command=submit).grid(
            row=2, column=0, columnspan=2, pady=10
        )

    # --------------------------------------------------------------------- scan
    def start(self, stage: str) -> None:
        if self.worker and self.worker.is_alive():
            messagebox.showinfo("Сканирование", "Сканирование уже выполняется")
            return
        try:
            self._apply_form()
        except ValueError:
            return
        if stage in {"e2e", "all"} and not self.profile.vless_uuid:
            messagebox.showerror("Нет UUID", "Для E2E-проверки нужен VLESS UUID в профиле")
            return
        self.tree.delete(*self.tree.get_children())
        self.progress.configure(value=0)
        self._set_running(True)
        self.status_var.set("Работа…")
        self.last_scan_profile_id = self.profile.profile_id
        scan_profile_id = self.profile.profile_id

        def on_scan_event(event: dict[str, Any]) -> None:
            event["_profile_id"] = scan_profile_id
            self.events.put(event)

        self.scanner = Scanner(
            self.profile,
            on_event=on_scan_event,
            source_history=history_for_profile(self.profile.profile_id),
        )

        def work() -> None:
            try:
                if stage == "1":
                    self.scanner.scan_stage1()
                elif stage == "tls":
                    candidates = self._load("stage1.json")
                    self.scanner.screen_tls(candidates)
                elif stage == "e2e":
                    self.scanner.verify_e2e(self._load("stage1_5.json"))
                else:
                    self.last_report = self.scanner.full_scan(do_upload=False)
                    self.events.put({"event": "done_full"})
            except Exception as exc:  # noqa: BLE001
                self.events.put(
                    {"event": "error", "reason": f"{type(exc).__name__}: {exc}",
                     "trace": traceback.format_exc(limit=3)}
                )
            finally:
                self.events.put({"event": "__worker_done"})

        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def _load(self, name: str) -> list[dict]:
        import json

        path = artifacts_dir() / name
        if not path.exists():
            raise RuntimeError(f"нет файла предыдущего этапа: {path.name}")
        return json.loads(path.read_text(encoding="utf-8"))

    def stop(self) -> None:
        if self.scanner:
            self.scanner.cancel()
        self.status_var.set("Останавливаю…")

    def upload_last(self) -> None:
        if self.last_scan_profile_id != self.profile.profile_id:
            messagebox.showerror(
                "Отправка",
                "Результаты получены в другом профиле; сначала выполните сканирование в текущем.",
            )
            return
        try:
            e2e = self._load("stage2.json")
        except RuntimeError as exc:
            messagebox.showerror("Отправка", str(exc))
            return
        verified = [item for item in e2e if item.get("e2e_ok")]
        if not verified:
            messagebox.showinfo("Отправка", "Нет E2E-подтверждённых узлов")
            return
        if not self.profile.api_token:
            messagebox.showerror("Отправка", "Не задан API token")
            return
        try:
            from cfpicker.uploader import upload_results

            result = upload_results(
                self.profile.api_base,
                self.profile.api_token,
                verified,
                self.profile.device_name,
            )
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Отправка", str(exc))
            return
        messagebox.showinfo(
            "Отправка",
            f"Принято: {result.accepted}\nДубликаты: {result.duplicates}\n"
            f"Всего узлов: {result.body.get('node_count', '—')}",
        )

    def export_diagnostics(self) -> None:
        if not self.scanner:
            messagebox.showinfo("Диагностика", "Сначала выполните сканирование")
            return
        target = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON", "*.json")], initialfile="diagnostics.json"
        )
        if not target:
            return
        import json

        Path(target).write_text(
            json.dumps(self.scanner.diagnostics(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self._log(f"Диагностика сохранена: {target}")

    # ------------------------------------------------------------------- events
    def _set_running(self, running: bool) -> None:
        state = "disabled" if running else "normal"
        for button in (self.btn_stage1, self.btn_tls, self.btn_e2e, self.btn_full, self.btn_upload):
            button.configure(state=state)
        self.btn_stop.configure(state="normal" if running else "disabled")

    def _drain_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        self.after(120, self._drain_events)

    def _handle_event(self, event: dict[str, Any]) -> None:
        kind = event.get("event")
        if event.get("_server_event"):
            self.update_active_server_label()
            if self.servers_panel is not None:
                self.servers_panel.on_operation_event(event)
            if kind in SERVER_EVENTS:
                self._log(
                    f"Сервер: {kind}"
                    + (f" — {event.get('detail')}" if event.get("detail") else "")
                )
            return
        if kind == "__worker_done":
            self._set_running(False)
            return
        if (
            event.get("_profile_id")
            and event.get("_profile_id") != self.profile.profile_id
        ):
            # A late event from a scan started in another profile must never
            # touch the newly active profile's stats/log.
            return
        if kind == "error":
            self.status_var.set("Ошибка")
            self._log(f"Ошибка: {event.get('reason')}")
            self._log(event.get("trace", ""))
            return
        if kind in STATUS_LABELS:
            self.status_var.set(STATUS_LABELS[kind])
        if kind in SOURCE_EVENTS:
            # One shared description per event: nothing the Runner reports about
            # the source can be silently dropped here.
            self._log(describe_source_event(event) or str(kind))
        if kind == "stage1_progress":
            self.progress_label.configure(
                text=f"Проверено {event['tested']}, найдено {event['found']}, "
                f"{event['elapsed_s']} c"
            )
            self._update_stats(stage1=event["found"])
        elif kind == "stage1_done":
            self._update_stats(stage1=event["found"])
            self._log(
                f"Stage 1: найдено {event['found']} из {event['tested']} проверенных, "
                f"пропущено по лимиту /16: {event['skipped_prefix16']}, "
                f"{event['elapsed_s']} c"
            )
        elif kind == "tls_progress":
            percent = 100.0 * event["done"] / max(1, event["total"])
            self.progress.configure(value=percent)
            self.progress_label.configure(text=f"TLS: {event['done']}/{event['total']}")
        elif kind == "tls_done":
            self._update_stats(tls=event["tls_ok"])
            self.progress.configure(value=100)
            self._log(f"TLS: успешно {event['tls_ok']} из {event['tested']}")
            self._fill_tls()
        elif kind == "e2e_progress":
            self.progress_label.configure(
                text=f"E2E: {event['done']}/{event['total']} · {event['ip']} {event['transport']}"
            )
            self._add_row(
                "E2E",
                event["ip"],
                event["transport"],
                "",
                "PASS" if event["ok"] else "FAIL",
                event.get("error") or "",
            )
        elif kind == "e2e_done":
            self._update_stats(e2e=event["passed"])
            self._log(f"E2E: PASS {event['passed']} из {event['tested']}")
        elif kind == "upload_done":
            self._log(f"Загрузка: принято {event['accepted']}, дубликатов {event['duplicates']}")
        elif kind == "upload_failed":
            self._log(f"Загрузка не выполнена: {event.get('reason')}")
        elif kind == "scan_done":
            self._log("Итог: " + str(event))
            self.status_var.set("Сканирование завершено")

    def _update_stats(self, stage1=None, tls=None, e2e=None) -> None:
        state = getattr(self, "_stats", {"stage1": 0, "tls": 0, "e2e": 0})
        if stage1 is not None:
            state["stage1"] = stage1
        if tls is not None:
            state["tls"] = tls
        if e2e is not None:
            state["e2e"] = e2e
        self._stats = state
        self.stats_var.set(
            f"Stage 1: {state['stage1']} · TLS: {state['tls']} · E2E PASS: {state['e2e']}"
        )

    def _fill_tls(self) -> None:
        try:
            for item in self._load("stage1_5.json"):
                if item.get("tls_ok"):
                    self._add_row(
                        "TLS",
                        item["ip"],
                        item["transport"],
                        f"{int(item.get('latency_ms') or 0)} ms",
                        "OK",
                        f"ALPN {item.get('alpn')}",
                    )
        except RuntimeError:
            pass

    def _add_row(self, stage, ip, transport, latency, status, detail) -> None:
        self.tree.insert("", "end", values=(stage, ip, transport, latency, status, detail))
        self.tree.yview_moveto(1.0)

    def _log(self, message: str) -> None:
        if not message:
            return
        self.log_text.configure(state="normal")
        self.log_text.insert("end", message + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")


def main() -> None:
    app = PickerWindow()
    app.mainloop()


if __name__ == "__main__":
    main()
