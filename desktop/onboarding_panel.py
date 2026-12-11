"""Desktop wizard for the full VPS onboarding sequence.

The wizard only collects input and renders state.  Every SSH, install,
discovery and persistence action goes through ``ServerService`` and the shared
``OnboardingOrchestrator``; blocking calls run in worker threads and the wizard
polls the persisted state, so the window never freezes during an install.
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from cfpicker.servers.connection import SSHCredentials
from cfpicker.servers.errors import (
    DuplicateServerEndpoint,
    HostKeyChanged,
    HostKeyUnknown,
    ServerRegistryError,
)
from cfpicker.servers.onboarding_profiles import PROFILE_FULL
from cfpicker.servers.service import ServerService

AUTH_LABELS = {
    "password": "Пароль",
    "private_key": "Приватный ключ",
    "agent": "SSH agent",
}

STATUS_LABELS = {
    "pending": "ожидает",
    "running": "выполняется",
    "success": "готово",
    "warning": "предупреждение",
    "failed": "ошибка",
    "cancelled": "отменено",
    "skipped": "пропущено",
}

FINAL_STATES = {"success", "warning", "failed", "cancelled"}


class OnboardingWizard(tk.Toplevel):
    def __init__(self, panel: Any) -> None:
        super().__init__(panel)
        self.panel = panel
        self.service: ServerService = panel.service
        self.server_id: str = ""
        self.busy = False
        self.finished = False
        self._queue: queue.Queue = queue.Queue()
        self.title("Мастер подключения VPS")
        self.geometry("980x680")
        self.transient(panel)
        self._build()
        # Closing the wizard must not leave an install running unattended; the
        # operation is cancelled and stays resumable from the same checkpoint.
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll()

    def _on_close(self) -> None:
        if self.server_id:
            try:
                self.service.cancel_onboarding(self.server_id)
            except Exception:  # noqa: BLE001 - closing must never raise
                pass
        self.destroy()

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        ttk.Label(
            self,
            text=(
                "Добавить VPS → проверить SSH → диагностика → профиль → установка "
                "компонентов → Agent → 3x-ui / Auto-Picker → карточка VPS."
            ),
            wraplength=940,
            foreground="#555",
        ).pack(anchor="w", padx=10, pady=(8, 4))

        form = ttk.Labelframe(self, text="1. Параметры сервера", padding=6)
        form.pack(fill="x", padx=10)
        self.inputs: dict[str, tk.StringVar] = {}
        for index, (label, key, default, width) in enumerate(
            (
                ("Название", "name", "", 24),
                ("Host / IP", "host", "", 22),
                ("Порт", "port", "22", 8),
                ("Username", "username", "root", 14),
            )
        ):
            ttk.Label(form, text=label).grid(row=0, column=index * 2, sticky="w", padx=(4, 2))
            variable = tk.StringVar(value=default)
            self.inputs[key] = variable
            ttk.Entry(form, textvariable=variable, width=width).grid(
                row=0, column=index * 2 + 1, sticky="we", padx=(0, 8)
            )
            form.columnconfigure(index * 2 + 1, weight=1)

        ttk.Label(form, text="Аутентификация").grid(row=1, column=0, sticky="w", padx=4, pady=4)
        self.auth = ttk.Combobox(
            form, values=list(AUTH_LABELS), state="readonly", width=16
        )
        self.auth.set("password")
        self.auth.grid(row=1, column=1, sticky="we", padx=(0, 8))
        ttk.Label(form, text="Пароль").grid(row=1, column=2, sticky="w")
        self.password = ttk.Entry(form, show="•", width=22)
        self.password.grid(row=1, column=3, sticky="we", padx=(0, 8))
        ttk.Label(form, text="Passphrase").grid(row=1, column=4, sticky="w")
        self.passphrase = ttk.Entry(form, show="•", width=16)
        self.passphrase.grid(row=1, column=5, sticky="we", padx=(0, 8))
        ttk.Label(form, text="Ключ (вставить)").grid(row=2, column=0, sticky="nw", padx=4)
        self.private_key = tk.Text(form, height=3, width=70)
        self.private_key.grid(row=2, column=1, columnspan=5, sticky="we", padx=(0, 8), pady=4)
        ttk.Label(
            form,
            text="Секреты хранятся только в защищённом хранилище и не попадают в JSON/отчёты.",
            foreground="#555",
        ).grid(row=3, column=0, columnspan=6, sticky="w", padx=4)

        controls = ttk.Frame(self)
        controls.pack(fill="x", padx=10, pady=(6, 2))
        self.preflight_button = ttk.Button(
            controls, text="2. Проверить (Preflight)", command=self.run_preflight
        )
        self.preflight_button.pack(side="left")
        ttk.Label(controls, text="Профиль:").pack(side="left", padx=(12, 4))
        self.profile_var = tk.StringVar(value=PROFILE_FULL)
        labels = {item["profile_id"]: item["label"] for item in self.service.onboarding_profiles()}
        self.profile_labels = labels
        self.profile_box = ttk.Combobox(
            controls,
            values=list(labels.values()),
            state="readonly",
            width=42,
        )
        self.profile_box.set(labels.get(PROFILE_FULL, PROFILE_FULL))
        self.profile_box.pack(side="left")
        self.start_button = ttk.Button(controls, text="3. Начать подключение", command=self.start)
        self.start_button.pack(side="left", padx=(12, 0))
        self.retry_button = ttk.Button(controls, text="Повторить этап", command=self.retry)
        self.retry_button.pack(side="left", padx=(8, 0))
        self.cancel_button = ttk.Button(controls, text="Отменить", command=self.cancel)
        self.cancel_button.pack(side="left", padx=(8, 0))
        self.finish_button = ttk.Button(controls, text="Готово → Dashboard", command=self.finish)
        self.finish_button.pack(side="right")
        self.finish_button.state(["disabled"])

        retry_row = ttk.Frame(self)
        retry_row.pack(fill="x", padx=10)
        ttk.Label(retry_row, text="Этап для повтора:").pack(side="left")
        self.retry_step = ttk.Combobox(retry_row, values=[], state="readonly", width=32)
        self.retry_step.pack(side="left", padx=(4, 0))

        body = ttk.Panedwindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=10, pady=(6, 4))
        steps_frame = ttk.Labelframe(body, text="Этапы", padding=2)
        self.tree = ttk.Treeview(
            steps_frame,
            columns=("title", "status", "message"),
            show="headings",
            height=14,
        )
        for key, label, width in (
            ("title", "Этап", 210),
            ("status", "Статус", 110),
            ("message", "Результат", 320),
        ):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w", stretch=key == "message")
        self.tree.pack(fill="both", expand=True)
        body.add(steps_frame, weight=3)
        log_frame = ttk.Labelframe(body, text="Диагностика", padding=2)
        self.log = tk.Text(log_frame, wrap="word", height=14, state="disabled")
        self.log.pack(fill="both", expand=True)
        body.add(log_frame, weight=2)

        self.status_var = tk.StringVar(value="Заполните параметры и нажмите «Проверить».")
        ttk.Label(self, textvariable=self.status_var).pack(anchor="w", padx=10, pady=(0, 8))

    # ------------------------------------------------------------------ helpers
    def _append(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text.rstrip() + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _async(self, label: str, work, done) -> None:  # noqa: ANN001
        if self.busy:
            messagebox.showinfo("VPS", "Дождитесь завершения текущей операции", parent=self)
            return
        self.busy = True
        self.status_var.set(label)

        def runner() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001 - shown in the wizard
                self._queue.put(("error", exc, done))
            else:
                self._queue.put(("ok", result, done))

        threading.Thread(target=runner, daemon=True).start()

    def _poll(self) -> None:
        try:
            while True:
                kind, payload, done = self._queue.get_nowait()
                self.busy = False
                if kind == "error":
                    self.status_var.set(f"Ошибка: {payload}")
                    self._append(f"Ошибка: {payload}")
                    if isinstance(payload, HostKeyUnknown):
                        if messagebox.askyesno(
                            "Новый SSH host key",
                            f"Ключ сервера ещё не доверен:\n{payload.fingerprint}\n\n"
                            "Доверять этому ключу и повторить проверку?",
                            parent=self,
                        ):
                            self._preflight(self.server_id, trust_new=True)
                    elif isinstance(payload, HostKeyChanged):
                        if messagebox.askyesno(
                            "SSH host key изменился",
                            "Ключ сервера изменился. Это может быть атака.\n"
                            f"Было: {payload.expected}\nСтало: {payload.actual}\n\n"
                            "Заменить ключ и продолжить?",
                            parent=self,
                        ):
                            self._preflight(self.server_id, trust_new=True, replace=True)
                else:
                    if done is not None:
                        done(payload)
        except queue.Empty:
            pass
        if self.server_id:
            self._render_state()
        self.after(300, self._poll)

    def _credentials(self) -> SSHCredentials | None:
        method = self.auth.get()
        if method == "password" and self.password.get():
            return SSHCredentials(password=self.password.get())
        if method == "private_key" and self.private_key.get("1.0", "end").strip():
            return SSHCredentials(
                private_key=self.private_key.get("1.0", "end").strip(),
                passphrase=self.passphrase.get(),
            )
        return None

    def _ensure_server(self) -> str:
        if self.server_id:
            return self.server_id
        values = {key: value.get().strip() for key, value in self.inputs.items()}
        try:
            port = int(values.get("port") or "22")
        except ValueError:
            raise ServerRegistryError("Порт должен быть числом") from None
        host = values.get("host") or ""
        name = values.get("name") or host or "VPS"
        username = values.get("username") or "root"
        allow_duplicate = False
        try:
            record = self.service.add(
                name, host, port, username, self.auth.get(), self._credentials()
            )
        except DuplicateServerEndpoint as exc:
            existing = exc.existing
            if messagebox.askyesno(
                "Сервер уже добавлен",
                f"Карточка «{existing.name}» уже использует {existing.endpoint_label}.\n\n"
                "Продолжить с существующей карточкой? (Иначе будет создан "
                "отдельный профиль с собственными credentials.)",
                parent=self,
            ):
                self.server_id = existing.server_id
                self.password.delete(0, "end")
                self.passphrase.delete(0, "end")
                self.private_key.delete("1.0", "end")
                return existing.server_id
            if not messagebox.askyesno(
                "Отдельный профиль",
                "Создать отдельную карточку для того же endpoint? Существующая "
                "карточка, её токен и данные не изменятся.",
                parent=self,
            ):
                raise ServerRegistryError("Добавление отменено: сервер уже есть") from None
            allow_duplicate = True
            record = self.service.add(
                name,
                host,
                port,
                username,
                self.auth.get(),
                self._credentials(),
                allow_duplicate=True,
            )
        self.server_id = record.server_id
        # Typed secrets never stay in the widget after they reach secure storage.
        self.password.delete(0, "end")
        self.passphrase.delete(0, "end")
        self.private_key.delete("1.0", "end")
        return record.server_id

    def _profile_id(self) -> str:
        label = self.profile_box.get()
        for profile_id, title in self.profile_labels.items():
            if title == label:
                return profile_id
        return PROFILE_FULL

    # ------------------------------------------------------------------ actions
    def run_preflight(self) -> None:
        try:
            server_id = self._ensure_server()
        except (ServerRegistryError, ValueError) as exc:
            messagebox.showerror("VPS", str(exc), parent=self)
            return
        self._preflight(server_id)

    def _preflight(self, server_id: str, *, trust_new: bool = False, replace: bool = False) -> None:
        def work():
            if replace:
                self.service.connect(server_id, replace_host_key=True, trust_new=True)
            return self.service.preflight(server_id, trust_new=trust_new or replace)

        def done(result: dict[str, Any]) -> None:
            self._append("Preflight:")
            for check in result.get("checks") or []:
                self._append(
                    f"  [{STATUS_LABELS.get(check.get('status'), check.get('status'))}] "
                    f"{check.get('title')}: {check.get('message') or ''}"
                )
            if result.get("blocking"):
                self.status_var.set("Preflight: есть блокирующие проблемы")
            else:
                self.status_var.set("Preflight пройден — выберите профиль и начинайте установку")
            suggestion = result.get("profile_suggestion") or ""
            if suggestion in self.profile_labels:
                self.profile_box.set(self.profile_labels[suggestion])
            issues = result.get("profile_issues") or {}
            current = self._profile_id()
            if issues.get(current):
                self._append(
                    f"Профиль {current} сейчас неприменим: " + "; ".join(issues[current])
                )
            self._render_state()

        self._async("Проверка SSH и диагностика…", work, done)

    def start(self) -> None:
        try:
            server_id = self._ensure_server()
        except (ServerRegistryError, ValueError) as exc:
            messagebox.showerror("VPS", str(exc), parent=self)
            return
        profile = self._profile_id()
        self.finished = False

        def work():
            operation = self.service.start_onboarding(server_id, profile)
            return operation

        def done(operation) -> None:  # noqa: ANN001
            self._append(f"Onboarding запущен (операция {operation.operation_id[:8]}…).")

        self._async("Подключение VPS…", work, done)

    def retry(self) -> None:
        step_id = self.retry_step.get()
        if not self.server_id or not step_id:
            return

        def work():
            return self.service.retry_onboarding_step(self.server_id, step_id)

        self._async(
            f"Повтор этапа {step_id}…",
            work,
            lambda _op: self._append(f"Повтор этапа {step_id} завершён"),
        )

    def cancel(self) -> None:
        if not self.server_id:
            return
        self.service.cancel_onboarding(self.server_id)
        self.status_var.set("Отмена запрошена; этапы останутся возобновляемыми")

    def finish(self) -> None:
        if not self.server_id:
            return
        try:
            self.service.set_active(self.server_id)
        except ServerRegistryError as exc:
            messagebox.showerror("VPS", str(exc), parent=self)
            return
        if hasattr(self.panel, "selected_id"):
            self.panel.selected_id = self.server_id
        self.panel.refresh()
        if hasattr(self.panel.host, "update_active_server_label"):
            self.panel.host.update_active_server_label()
        if hasattr(self.panel, "refresh_dashboard"):
            self.panel.refresh_dashboard()
        self.destroy()

    # ------------------------------------------------------------------ render
    def _render_state(self) -> None:
        try:
            state = self.service.onboarding_state(self.server_id)
        except ServerRegistryError:
            return
        steps = state.get("steps") or []
        self.tree.delete(*self.tree.get_children())
        retry_candidates: list[str] = []
        for step in steps:
            status = str(step.get("status") or "pending")
            self.tree.insert(
                "",
                "end",
                iid=step.get("step_id"),
                values=(
                    step.get("title") or step.get("step_id"),
                    STATUS_LABELS.get(status, status),
                    step.get("message") or "",
                ),
            )
            if status in {"failed", "pending"} and step.get("step_id"):
                retry_candidates.append(str(step["step_id"]))
        self.retry_step.configure(values=retry_candidates)
        if retry_candidates and self.retry_step.get() not in retry_candidates:
            self.retry_step.set(retry_candidates[0])
        status = str(state.get("status") or "pending")
        completion = state.get("completion") or 0
        self.status_var.set(
            f"Профиль {state.get('profile_id') or '—'} · статус {STATUS_LABELS.get(status, status)} "
            f"· {completion}%"
        )
        if status in FINAL_STATES and state.get("finished_at"):
            self.finish_button.state(["!disabled"])
            if not self.finished:
                self.finished = True
                try:
                    self._append(self._format_report(self.service.onboarding_report(self.server_id)))
                except ServerRegistryError:
                    pass
        else:
            self.finish_button.state(["disabled"])

    @staticmethod
    def _format_report(report: dict[str, Any]) -> str:
        lines = ["Отчёт подключения:"]
        server = report.get("server") or {}
        lines.append(
            f"  {server.get('name')} · {server.get('host')}:{server.get('port')} · "
            f"{server.get('auth_method')}"
        )
        environment = report.get("environment") or {}
        lines.append(
            f"  ОС: {environment.get('os_name') or '—'} {environment.get('os_version') or ''} · "
            f"{environment.get('architecture') or '—'}"
        )
        components = report.get("components") or {}
        lines.append(
            "  Компоненты: agent={agent} xui={xui} autopicker={auto} ({contract})".format(
                agent=components.get("agent"),
                xui=components.get("xui"),
                auto=components.get("autopicker"),
                contract=components.get("autopicker_contract") or "—",
            )
        )
        for warning in report.get("warnings") or []:
            lines.append(f"  предупреждение [{warning.get('step')}]: {warning.get('message')}")
        for error in report.get("errors") or []:
            lines.append(f"  ошибка [{error.get('step')}]: {error.get('message')}")
        recovery = report.get("recovery") or {}
        if recovery.get("resumable"):
            lines.append(f"  продолжить с этапа: {recovery.get('next_step') or '—'}")
        return "\n".join(lines)


__all__ = ["AUTH_LABELS", "OnboardingWizard", "STATUS_LABELS"]
