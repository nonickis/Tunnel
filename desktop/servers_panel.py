"""Desktop VPS manager: server table, connection actions and scoped data.

All SSH, discovery, agent and persistence work stays in
``cfpicker.servers.service.ServerService``.  This panel only renders state and
offloads blocking calls to a worker thread.
"""

from __future__ import annotations

import json
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk
from typing import Any

from cfpicker.servers.agent import AgentPackage
from cfpicker.servers.connection import SSHCredentials
from cfpicker.servers.errors import (
    DuplicateServerEndpoint,
    HostKeyChanged,
    HostKeyUnknown,
    ServerBusy,
    ServerRegistryError,
)
from cfpicker.servers.events import SERVER_EVENTS
from cfpicker.servers.service import ServerService
from desktop.onboarding_panel import OnboardingWizard

COLUMNS = (
    ("name", "Name", 180),
    ("host", "Host", 145),
    ("port", "Port", 55),
    ("status", "Status", 95),
    ("os", "OS", 150),
    ("agent", "Agent", 100),
    ("connected", "Last connected", 135),
    ("inspected", "Last inspection", 135),
)

DASHBOARD_LABELS = {
    "agent": "Agent",
    "system": "System",
    "services": "Services",
    "xui": "3x-ui",
    "autopicker": "Auto-Picker",
    "pools": "Pools",
    "history": "History",
}


def dashboard_component_lines(dashboard: dict[str, Any]) -> list[str]:
    components = dashboard.get("components")
    if not isinstance(components, dict) or not components:
        return []
    lines = []
    ssh = dashboard.get("ssh")
    if isinstance(ssh, dict):
        line = f"SSH — {ssh.get('status') or 'ERROR'}"
        if ssh.get("fingerprint"):
            line += f" · {ssh['fingerprint']}"
        lines.append(line)
    for name in ("agent", "system", "services", "xui", "autopicker", "pools", "history"):
        state = components.get(name)
        if not isinstance(state, dict):
            continue
        status = str(state.get("status") or "ERROR")
        line = f"{DASHBOARD_LABELS.get(name, name)} — {status}"
        if status == "STALE" and state.get("last_success_at"):
            line += f" · последнее успешное {state['last_success_at']}"
        elif status in {"ERROR", "NOT_CONFIGURED"} and state.get("safe_error_message"):
            line += f" · {state['safe_error_message']}"
        lines.append(line)
    return lines


class ServersPanel(ttk.Frame):
    def __init__(self, master: Any, host: Any) -> None:
        super().__init__(master, padding=8)
        self.host = host
        self.service: ServerService = host.server_service
        self.selected_id = ""
        self.items: list[dict[str, Any]] = []
        self.busy = False
        self._queue: queue.Queue = queue.Queue()
        self._build()
        self.refresh()
        self.after(150, self._drain)

    # ------------------------------------------------------------------- layout
    def _build(self) -> None:
        intro = ttk.Label(
            self,
            text=(
                "Каждый VPS изолирован: клиенты, UUID, подписки, пулы, история и "
                "credentials хранятся в app-data/servers/<id>. Удаление записи "
                "не удаляет ПО и файлы на самом сервере."
            ),
            wraplength=980,
            foreground="#555",
        )
        intro.pack(anchor="w", pady=(0, 5))

        table = ttk.Frame(self)
        table.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            table,
            columns=[column[0] for column in COLUMNS],
            show="headings",
            height=9,
            selectmode="browse",
        )
        for key, label, width in COLUMNS:
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w", stretch=key in {"os", "name"})
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        hscroll = ttk.Scrollbar(table, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scroll.set, xscrollcommand=hscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        hscroll.pack(side="bottom", fill="x")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda *_: self.show_details())

        buttons = ttk.Frame(self)
        buttons.pack(fill="x", pady=(6, 0))
        actions = (
            ("Добавить", self.add_dialog),
            ("Мастер подключения", self.open_onboarding_wizard),
            ("Изменить", self.edit_dialog),
            ("Удалить", self.remove_selected),
            ("Подключить", self.connect_selected),
            ("Отключить", self.disconnect_selected),
            ("Тест", self.test_selected),
            ("Inspect", self.inspect_selected),
            ("Агент: install mock", self.install_agent_mock),
            ("Агент: install real", self.install_agent_real),
            ("Агент: upgrade real", self.upgrade_real_agent),
            ("Агент: rollback real", self.rollback_real_agent),
            ("Агент: update", self.update_agent_mock),
            ("Агент: rollback", self.rollback_agent),
            ("Агент: restart", self.restart_agent),
            ("Детали", self.show_details),
            ("Активный", self.switch_selected),
            ("Обновить", self.refresh),
            ("Dashboard", self.refresh_dashboard),
            ("Backup agent", self.backup_agent),
            ("Restore agent", self.restore_agent),
            ("Агент: uninstall real", self.uninstall_real_agent),
        )
        for index, (label, callback) in enumerate(actions):
            ttk.Button(buttons, text=label, command=callback).grid(
                row=index // 6, column=index % 6, sticky="ew", padx=(0, 4), pady=2
            )
        for column in range(6):
            buttons.columnconfigure(column, weight=1)

        self.active_var = tk.StringVar(value="Активный VPS: не выбран")
        ttk.Label(self, textvariable=self.active_var, foreground="#0a6").pack(
            anchor="w", pady=(5, 0)
        )
        self.detail_var = tk.StringVar(value="Данные активного VPS не загружены")
        ttk.Label(self, textvariable=self.detail_var, foreground="#555").pack(
            anchor="w"
        )
        self.status = tk.StringVar(value="Готово")
        ttk.Label(self, textvariable=self.status).pack(anchor="w", pady=(3, 0))
        self.auto_refresh = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self,
            text="Автообновление Dashboard (30 с)",
            variable=self.auto_refresh,
            command=self._schedule_poll,
        ).pack(anchor="w")

        details = ttk.Labelframe(self, text="Данные выбранного VPS", padding=4)
        details.pack(fill="both", expand=True, pady=(5, 0))
        self.data_tabs = ttk.Notebook(details)
        self.data_tabs.pack(fill="both", expand=True)
        self._tab_texts: dict[str, tk.Text] = {}
        for key, label in (
            ("overview", "Обзор"),
            ("dashboard", "Dashboard"),
            ("clients", "Клиенты"),
            ("subscriptions", "Подписки"),
            ("inbounds", "Inbounds"),
            ("devices", "Устройства"),
            ("sources", "Источники"),
            ("history", "История"),
            ("statistics", "Статистика"),
        ):
            text = tk.Text(self.data_tabs, height=5, wrap="word", state="disabled")
            self.data_tabs.add(text, text=label)
            self._tab_texts[key] = text
        # The overview tab is the stable public widget used by tests/callers.
        self.data_text = self._tab_texts["overview"]

    def _on_select(self, _event: Any = None) -> None:
        selection = self.tree.selection()
        self.selected_id = str(selection[0]) if selection else ""

    # ------------------------------------------------------------------- table
    def refresh(self) -> None:
        try:
            self.items = self.service.list()
        except ServerRegistryError as exc:
            self.status.set(f"Реестр недоступен: {exc}")
            self.items = []
        self.tree.delete(*self.tree.get_children())
        for item in self.items:
            os_label = item.get("os") or "—"
            self.tree.insert(
                "",
                "end",
                iid=item["server_id"],
                values=(
                    item.get("name", ""),
                    item.get("host", ""),
                    item.get("port", 22),
                    item.get("error") or item.get("status", ""),
                    os_label,
                    item.get("agent_status", ""),
                    str(item.get("last_connected_at") or "")[:19].replace("T", " "),
                    str(item.get("last_health_check") or "")[:19].replace("T", " "),
                ),
                tags=("error",) if item.get("error") else (),
            )
        self.tree.tag_configure("error", foreground="#b00020")
        if self.selected_id and self.tree.exists(self.selected_id):
            self.tree.selection_set(self.selected_id)
        elif self.items:
            self.selected_id = self.items[0]["server_id"]
            self.tree.selection_set(self.selected_id)
        else:
            self.selected_id = ""
        active = next((item for item in self.items if item.get("active")), None)
        self.active_var.set(
            f"Активный VPS: {active['name']}" if active else "Активный VPS: не выбран"
        )
        if active:
            self.refresh_data(active["server_id"])

    def _selected(self) -> dict[str, Any] | None:
        return next(
            (item for item in self.items if item["server_id"] == self.selected_id), None
        )

    def refresh_data(self, server_id: str | None = None) -> None:
        target = server_id or (
            next((item["server_id"] for item in self.items if item.get("active")), "")
        )
        if not target:
            self._set_details("Активный VPS не выбран.")
            return
        try:
            data = self.service.history(target)
            inspection = self.service.last_inspection(target) or {}
        except (ServerRegistryError, OSError) as exc:
            self._set_details(f"Данные VPS недоступны: {exc}")
            return
        if target != self._active_id():
            # A late load from the previously active VPS must not replace B.
            return
        lines = [
            f"Clients: {len(data['clients'])} · Subscriptions: {len(data['subscriptions'])}",
            f"Scans: {len(data['scans'])} · Operations: {len(data['operations'])}",
        ]
        dashboard = data.get("dashboard") or {}
        if dashboard:
            lines.extend(dashboard_component_lines(dashboard))
            health = dashboard.get("health") or {}
            system_payload = dashboard.get("system") or {}
            services_payload = dashboard.get("services") or {}
            lines.append(
                f"Agent: {health.get('agent_version') or '—'} · "
                f"{health.get('status') or 'unknown'} · "
                f"обновлено {dashboard.get('updated_at') or '—'}"
            )
            if isinstance(system_payload.get("system"), dict):
                sysinfo = system_payload["system"]
                lines.append(
                    f"{sysinfo.get('os')} {sysinfo.get('hostname')} · CPU {sysinfo.get('cpu_count')} · "
                    f"uptime {sysinfo.get('uptime_seconds')}s"
                )
            if isinstance(services_payload.get("services"), list):
                lines.append(
                    "Services: "
                    + ", ".join(str(item.get("name")) for item in services_payload["services"])
                )
            if dashboard.get("errors"):
                lines.append("Ошибки: " + "; ".join(str(x) for x in dashboard["errors"][:4]))
        if inspection:
            system = inspection.get("system") or {}
            lines.append(
                f"{system.get('os_name', '')} {system.get('os_version', '')} · "
                f"CPU {system.get('cpu_count') or '—'} · RAM {system.get('memory_total') or '—'}"
            )
            lines.append(
                "Components: "
                + ", ".join(
                    item["component_id"]
                    for item in inspection.get("installed_components", [])
                    if item.get("installed")
                )
            )
        if data["clients"]:
            lines.append(
                "Клиенты: "
                + ", ".join(
                    f"{item.get('label', '')} ({item.get('uuid', '')[:8]})"
                    for item in data["clients"][:8]
                )
            )
        self.detail_var.set(f"Данные VPS: {target[:12]}…")
        self._set_details("\n".join(lines))
        self._set_tab("overview", "\n".join(lines))
        self._set_tab(
            "dashboard",
            "\n".join(dashboard_component_lines(dashboard))
            + "\n"
            + "\n".join(
                str(item)
                for item in (
                    dashboard.get("health") or {},
                    dashboard.get("system") or {},
                    dashboard.get("services") or {},
                    dashboard.get("errors") or [],
                )
            ),
        )
        self._set_tab(
            "clients",
            "\n".join(
                f"{item.get('label', '')} · {item.get('uuid', '')} · "
                f"{'on' if item.get('enabled', True) else 'off'}"
                for item in data["clients"]
            )
            or "Клиентов нет",
        )
        self._set_tab(
            "subscriptions",
            "\n".join(
                f"{item.get('label', '')} · {item.get('status', '')} · "
                f"{item.get('url', '')}"
                for item in data["subscriptions"]
            )
            or "Подписок нет",
        )
        inbounds = data.get("inbounds") or []
        self._set_tab(
            "inbounds",
            "\n".join(
                f"{item.get('inbound_id')} · {item.get('remark')} · {item.get('protocol')} · "
                f"clients {item.get('client_count')}"
                for item in inbounds
                if isinstance(item, dict)
            )
            or "Inbounds не загружены",
        )
        devices = data.get("devices") or []
        self._set_tab(
            "devices",
            "\n".join(
                f"{item.get('label')} · xhttp {item.get('xhttp_nodes')} · ws {item.get('ws_nodes')}"
                for item in devices
                if isinstance(item, dict)
            )
            or "Устройства не загружены",
        )
        self._set_tab(
            "history",
            "\n".join(
                f"{item.get('operation_type', '')} · {item.get('status', '')} "
                f"· {item.get('current_step', '')}"
                for item in data["operations"]
            )
            or "История операций пуста",
        )
        sources = data.get("settings", {}).get("sources", []) if isinstance(data.get("settings"), dict) else []
        self._set_tab(
            "sources",
            "\n".join(
                str(item.get("name") or item.get("source_id") or item.get("id") or "источник")
                for item in sources
                if isinstance(item, dict)
            )
            or "Источники для этого VPS не заданы",
        )
        enabled = sum(1 for item in data["clients"] if item.get("enabled", True))
        self._set_tab(
            "statistics",
            "\n".join(
                (
                    f"Клиенты: {len(data['clients'])} (включено {enabled})",
                    f"Подписки: {len(data['subscriptions'])}",
                    f"Сканирования: {len(data['scans'])}",
                    f"Операции: {len(data['operations'])}",
                    f"Agent: {data.get('health', {}).get('status', 'unknown')}",
                )
            ),
        )

    def _set_details(self, text: str) -> None:
        self.data_text.configure(state="normal")
        self.data_text.delete("1.0", "end")
        self.data_text.insert("1.0", text)
        self.data_text.configure(state="disabled")

    def _set_tab(self, key: str, text: str) -> None:
        widget = getattr(self, "_tab_texts", {}).get(key)
        if widget is None:
            return
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _active_id(self) -> str:
        return self.service.registry.active_id()

    # ------------------------------------------------------------------ actions
    def _run(self, label: str, work, done=None) -> None:  # noqa: ANN001
        if self.busy:
            messagebox.showinfo("VPS", "Операция уже выполняется", parent=self)
            return
        self.busy = True
        self.status.set(label + "…")

        def runner() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001 - shown on UI
                self._queue.put(("error", exc, done))
            else:
                self._queue.put(("ok", result, done))

        threading.Thread(target=runner, daemon=True).start()

    def _drain(self) -> None:
        handled = False
        try:
            while True:
                kind, payload, done = self._queue.get_nowait()
                handled = True
                self.busy = False
                if kind == "error":
                    self.status.set(f"Ошибка: {payload}")
                    if isinstance(payload, DuplicateServerEndpoint):
                        self.selected_id = payload.existing.server_id
                        messagebox.showinfo(
                            "Сервер уже добавлен",
                            f"Открыта существующая карточка «{payload.existing.name}»; "
                            "новая не создана.",
                            parent=self,
                        )
                    elif isinstance(payload, HostKeyUnknown):
                        if messagebox.askyesno(
                            "Новый SSH host key",
                            f"Ключ сервера ещё не доверен:\n{payload.fingerprint}\n\n"
                            "Доверять этому ключу?",
                            parent=self,
                        ):
                            self._run("Подключение…", lambda: self.service.connect(
                                self.selected_id, trust_new=True
                            ), self._connected)
                    elif isinstance(payload, HostKeyChanged):
                        if messagebox.askyesno(
                            "SSH host key изменился",
                            "Ключ сервера изменился. Это может быть атака.\n"
                            f"Было: {payload.expected}\nСтало: {payload.actual}\n\n"
                            "Заменить доверенный ключ и подключиться?",
                            parent=self,
                        ):
                            self._run("Подключение…", lambda: self.service.connect(
                                self.selected_id, replace_host_key=True, trust_new=True
                            ), self._connected)
                else:
                    self.status.set("Готово")
                    if done is not None:
                        done(payload)
        except queue.Empty:
            pass
        if handled:
            self.refresh()
        self.after(150, self._drain)

    def _connected(self, _payload: Any) -> None:
        self.status.set("SSH подключён")
        self.refresh()

    def add_dialog(self) -> None:
        ServerDialog(self, mode="add")

    def open_onboarding_wizard(self) -> None:
        """Add a VPS and drive preflight → profile → install → dashboard."""
        OnboardingWizard(self)

    def edit_dialog(self) -> None:
        if not self.selected_id:
            return
        ServerDialog(self, mode="edit", server_id=self.selected_id)

    def save_server(
        self,
        *,
        name: str,
        host: str,
        port: str,
        username: str,
        auth_method: str,
        password: str,
        private_key: str,
        passphrase: str,
        server_id: str | None = None,
    ) -> None:
        try:
            port_number = int(port)
        except ValueError:
            messagebox.showerror("VPS", "Порт должен быть числом", parent=self)
            return
        credentials = None
        if auth_method == "password" and password:
            credentials = SSHCredentials(password=password)
        elif auth_method == "private_key" and private_key:
            credentials = SSHCredentials(
                private_key=private_key, passphrase=passphrase
            )

        allow_duplicate = False
        if not server_id:
            try:
                existing = self.service.find_endpoint(host, port_number)
            except ServerRegistryError as exc:
                messagebox.showerror("VPS", str(exc), parent=self)
                return
            if existing:
                card = existing[0]
                if messagebox.askyesno(
                    "Сервер уже добавлен",
                    f"Карточка «{card.name}» уже использует {card.endpoint_label}.\n\n"
                    "Новая карточка и новый токен агента не создаются.\n"
                    "Открыть существующую карточку?",
                    parent=self,
                ):
                    self.selected_id = card.server_id
                    self.refresh()
                    self.status.set(f"Открыта существующая карточка «{card.name}»")
                    return
                allow_duplicate = messagebox.askyesno(
                    "Отдельный профиль",
                    "Создать ДЕЙСТВИТЕЛЬНО отдельную карточку для того же "
                    "endpoint?\n\nУ неё будут собственные credentials, токен агента "
                    "и история; данные существующей карточки не копируются и не "
                    "меняются.",
                    parent=self,
                )
                if not allow_duplicate:
                    self.status.set("Добавление отменено: сервер уже есть")
                    return

        def work():
            if server_id:
                return self.service.update(
                    server_id,
                    {
                        "name": name,
                        "host": host,
                        "port": port_number,
                        "username": username,
                        "auth_method": auth_method,
                    },
                    credentials,
                )
            return self.service.add(
                name,
                host,
                port_number,
                username,
                auth_method,
                credentials,
                allow_duplicate=allow_duplicate,
            )

        def done(_record):
            self.status.set("Сервер сохранён; секреты очищены из формы")
            self.refresh()

        self._run("Сохранение VPS…", work, done)

    def remove_selected(self) -> None:
        if not self.selected_id:
            return
        item = self._selected() or {}
        if not messagebox.askyesno(
            "Удаление VPS",
            f"Удалить запись «{item.get('name', '')}»?\n\n"
            "ПО, агент и файлы на сервере НЕ удаляются. Локальная запись "
            "перемещается в корзину.",
            parent=self,
        ):
            return
        try:
            self.service.remove(self.selected_id)
        except (ServerRegistryError, ServerBusy) as exc:
            messagebox.showerror("VPS", str(exc), parent=self)
            return
        self.selected_id = ""
        self.refresh()

    def connect_selected(self) -> None:
        if not self.selected_id:
            return
        self._run(
            "Подключение по SSH…",
            lambda: self.service.connect(self.selected_id),
            self._connected,
        )

    def disconnect_selected(self) -> None:
        if not self.selected_id:
            return
        self.service.disconnect(self.selected_id)
        self.status.set("SSH отключён")
        self.refresh()

    def test_selected(self) -> None:
        if not self.selected_id:
            return

        def test():
            service = self.service
            service.connect(self.selected_id)
            info = service.connection_info(self.selected_id)
            service.disconnect(self.selected_id)
            return info

        self._run("Проверка SSH…", test, lambda info: self.status.set(
            f"SSH OK: {info.get('host')}:{info.get('port')} · {info.get('fingerprint')}"
        ))

    def inspect_selected(self) -> None:
        if not self.selected_id:
            return
        self._run(
            "Inspect Server…",
            lambda: self.service.inspect(self.selected_id),
            lambda data: self.status.set(
                f"Inspect OK: {data.get('system', {}).get('os_name', '')}"
            ),
        )

    def install_agent_mock(self) -> None:
        if not self.selected_id:
            return
        if not messagebox.askyesno(
            "Mock install",
            "Установить тестовый agent package через mock transport?\n"
            "Это НЕ remote shell и НЕ production-установка. Используется только "
            "для проверки lifecycle в текущем SSH-соединении.",
            parent=self,
        ):
            return
        package = AgentPackage.from_bytes(
            b"#!/usr/bin/env python3\n# cloudflare-picker-agent mock package\n",
            version="1.0.0",
        )
        self._run(
            "Установка агента…",
            lambda: self.service.install_agent(self.selected_id, package),
            lambda state: self.status.set(f"Agent: {state.get('status')}"),
        )

    def restart_agent(self) -> None:
        if not self.selected_id:
            return
        self._run(
            "Перезапуск агента…",
            lambda: self.service.restart_agent(self.selected_id),
            lambda state: self.status.set(f"Agent: {state.get('status')}"),
        )

    def update_agent_mock(self) -> None:
        if not self.selected_id:
            return
        package = AgentPackage.from_bytes(
            b"#!/usr/bin/env python3\n# cloudflare-picker-agent mock update\n",
            version="1.1.0",
        )
        self._run(
            "Обновление агента…",
            lambda: self.service.upgrade_agent(self.selected_id, package),
            lambda state: self.status.set(f"Agent: {state.get('version')}"),
        )

    def install_agent_real(self) -> None:
        if not self.selected_id:
            return
        if not messagebox.askyesno(
            "Install Agent",
            "Установить настоящий agent на выбранный VPS через SSH?",
            parent=self,
        ):
            return
        self._run(
            "Установка агента…",
            lambda: self.service.install_real_agent(self.selected_id),
            lambda state: self.status.set(f"Agent: {state.get('status')}"),
        )

    def refresh_dashboard(self) -> None:
        target = self._active_id() or self.selected_id
        if not target:
            return
        self._run(
            "Загрузка Dashboard…",
            lambda: self.service.refresh_dashboard(target),
            lambda _data: self.status.set("Dashboard загружен"),
        )

    def upgrade_real_agent(self) -> None:
        if not self.selected_id:
            return
        self._run(
            "Обновление настоящего агента…",
            lambda: self.service.upgrade_real_agent(self.selected_id),
            lambda state: self.status.set(f"Agent: {state.get('version', 'upgraded')}"),
        )

    def rollback_real_agent(self) -> None:
        if not self.selected_id:
            return
        self._run(
            "Откат настоящего агента…",
            lambda: self.service.rollback_real_agent(self.selected_id),
            lambda _state: self.status.set("Agent: rollback выполнен"),
        )

    def uninstall_real_agent(self) -> None:
        if not self.selected_id:
            return
        if not messagebox.askyesno(
            "Uninstall Agent",
            "Удалить только agent и его systemd unit? 3x-ui, Xray, Auto-Picker и клиентские данные останутся.",
            parent=self,
        ):
            return
        remove_data = messagebox.askyesno(
            "Uninstall Agent", "Удалить также данные агента в /var/lib/cloudflare-picker-agent?",
            parent=self,
        )
        self._run(
            "Удаление агента…",
            lambda: self.service.uninstall_real_agent(self.selected_id, remove_data=remove_data),
            lambda _state: self.status.set("Agent: удалён"),
        )

    def _schedule_poll(self) -> None:
        if not self.auto_refresh.get() or self.busy:
            return

        def tick() -> None:
            if not self.auto_refresh.get():
                return
            self.refresh_dashboard()
            self.after(30_000, self._schedule_poll)

        self.after(30_000, tick)

    def backup_agent(self) -> None:
        target = self._active_id() or self.selected_id
        if not target:
            return
        self._run(
            "Backup агента…",
            lambda: self.service.agent_backup(target),
            lambda data: self.status.set(f"Backup: {data.get('backup_id')}"),
        )

    def restore_agent(self) -> None:
        target = self._active_id() or self.selected_id
        if not target:
            return
        backup_id = simpledialog.askstring("Restore agent", "Backup ID:", parent=self)
        if not backup_id:
            return
        if not messagebox.askyesno(
            "Restore agent",
            "Восстановить данные агента? Будет создан pre-restore backup.",
            parent=self,
        ):
            return
        self._run(
            "Restore агента…",
            lambda: self.service.agent_restore(target, backup_id.strip()),
            lambda _data: self.status.set("Agent восстановлен (нужен restart)"),
        )

    def rollback_agent(self) -> None:
        if not self.selected_id:
            return
        self._run(
            "Откат агента…",
            lambda: self.service.rollback_agent(self.selected_id),
            lambda state: self.status.set(f"Agent: {state.get('status')}"),
        )

    def switch_selected(self) -> None:
        if not self.selected_id:
            return
        if self.busy:
            self.status.set("Дождитесь завершения операции с VPS")
            return
        try:
            self.service.set_active(self.selected_id)
        except ServerRegistryError as exc:
            messagebox.showerror("VPS", str(exc), parent=self)
            return
        self.detail_var.set("Загрузка данных активного VPS…")
        self._set_details("")
        self.refresh()
        if hasattr(self.host, "update_active_server_label"):
            self.host.update_active_server_label()
        self.status.set("Активный VPS переключён")

    def show_details(self) -> None:
        if not self.selected_id:
            return
        record = self.service.get(self.selected_id).to_public()
        inspection = self.service.last_inspection(self.selected_id) or {}
        text = json.dumps(
            {"server": record, "inspection": inspection},
            ensure_ascii=False,
            indent=2,
        )
        window = tk.Toplevel(self)
        window.title(f"VPS {record.get('name', '')}")
        window.geometry("850x560")
        widget = tk.Text(window, wrap="word")
        widget.pack(fill="both", expand=True)
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def on_operation_event(self, event: dict[str, Any]) -> None:
        if event.get("event") not in SERVER_EVENTS:
            return
        if event.get("event") == "server_onboarding_step":
            self.status.set(
                f"{event.get('step_title') or event.get('step')}: "
                f"{event.get('status')}" + (f" — {event.get('message')}" if event.get("message") else "")
            )
            return
        if event.get("event") == "server_onboarding_done":
            self.status.set(f"Onboarding: {event.get('status')}")
            self.refresh()
            return
        if event.get("event") == "server_operation_progress":
            self.status.set(
                f"{event.get('current_step') or 'Операция'}: "
                f"{event.get('progress', 0)}%"
            )
        elif event.get("event") in {
            "server_operation_done",
            "server_operation_failed",
            "server_operation_cancelled",
        }:
            self.status.set(str(event.get("detail") or event.get("event")))
            self.refresh()


class ServerDialog(tk.Toplevel):
    def __init__(self, panel: ServersPanel, *, mode: str, server_id: str | None = None) -> None:
        super().__init__(panel)
        self.panel = panel
        self.server_id = server_id
        self.title("Добавить VPS" if mode == "add" else "Изменить VPS")
        self.transient(panel)
        self.grab_set()
        record = panel.service.get(server_id) if server_id else None
        fields = [
            ("Название", "name", record.name if record else ""),
            ("Host / IP", "host", record.host if record else ""),
            ("Порт", "port", str(record.port) if record else "22"),
            ("Username", "username", record.username if record else "root"),
        ]
        self.inputs: dict[str, tk.StringVar] = {}
        for row, (label, key, value) in enumerate(fields):
            ttk.Label(self, text=label).grid(row=row, column=0, sticky="w", padx=10, pady=4)
            variable = tk.StringVar(value=value)
            self.inputs[key] = variable
            ttk.Entry(self, textvariable=variable, width=42).grid(
                row=row, column=1, padx=10, pady=4, sticky="we"
            )
        ttk.Label(self, text="Authentication").grid(
            row=4, column=0, sticky="w", padx=10, pady=4
        )
        self.auth = ttk.Combobox(
            self,
            values=("password", "private_key", "agent"),
            state="readonly",
            width=39,
        )
        self.auth.set(record.auth_method if record else "password")
        self.auth.grid(row=4, column=1, padx=10, pady=4, sticky="we")
        ttk.Label(self, text="Password").grid(row=5, column=0, sticky="w", padx=10, pady=4)
        self.password = ttk.Entry(self, show="•", width=42)
        self.password.grid(row=5, column=1, padx=10, pady=4, sticky="we")
        ttk.Label(self, text="Private key (paste)").grid(
            row=6, column=0, sticky="nw", padx=10, pady=4
        )
        self.private_key = tk.Text(self, width=42, height=5)
        self.private_key.grid(row=6, column=1, padx=10, pady=4, sticky="we")
        ttk.Label(self, text="Passphrase").grid(row=7, column=0, sticky="w", padx=10, pady=4)
        self.passphrase = ttk.Entry(self, show="•", width=42)
        self.passphrase.grid(row=7, column=1, padx=10, pady=4, sticky="we")
        ttk.Label(
            self,
            text="Секреты сохраняются только в защищённом хранилище и не попадают в JSON.",
            foreground="#555",
            wraplength=430,
        ).grid(row=8, column=0, columnspan=2, sticky="w", padx=10, pady=4)
        buttons = ttk.Frame(self)
        buttons.grid(row=9, column=0, columnspan=2, sticky="e", padx=10, pady=10)
        ttk.Button(buttons, text="Сохранить", command=self.save).pack(side="left")
        ttk.Button(buttons, text="Отмена", command=self.destroy).pack(side="left", padx=8)
        self.columnconfigure(1, weight=1)

    def save(self) -> None:
        values = {key: value.get().strip() for key, value in self.inputs.items()}
        self.panel.save_server(
            name=values["name"],
            host=values["host"],
            port=values["port"],
            username=values["username"],
            auth_method=self.auth.get(),
            password=self.password.get(),
            private_key=self.private_key.get("1.0", "end").strip(),
            passphrase=self.passphrase.get(),
            server_id=self.server_id,
        )
        # Do not leave typed secrets on screen after submitting.
        self.password.delete(0, "end")
        self.passphrase.delete(0, "end")
        self.private_key.delete("1.0", "end")
        self.destroy()


__all__ = ["ServerDialog", "ServersPanel"]
