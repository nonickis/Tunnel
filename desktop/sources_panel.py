"""Desktop Source Manager panel.

All provider logic lives in :class:`cfpicker.source_manager.SourceManager`;
this module is a thin Tk shell: a sortable/filterable provider table, a
validated add/edit form, diagnostics, strategy, generations, history and
import/export.  Long operations run in worker threads and report through a
queue drained on the Tk thread; the panel never blocks on the network.
"""

from __future__ import annotations

import json
import queue
import threading
from pathlib import Path
from typing import Any, Callable

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from cfpicker.generation_manager import GenerationError, GenerationManager
from cfpicker.paths import app_data_dir
from cfpicker.source_history import (
    ACTIONS,
    GENERATION_RESTORED,
    GENERATION_VERIFICATION_FAILED,
    UPDATE_FAILED,
    UPDATE_STARTED,
    UPDATE_SUCCEEDED,
    history_for_profile,
)
from cfpicker.source_manager import (
    FileSourceRepository,
    ProfileSourceRepository,
    ProviderView,
    SourceManager,
    SourceManagerError,
    SourceValidationError,
    source_root_for_profile,
)
from cfpicker.source_transfer import (
    TransferError,
    read_import,
    write_export,
)
from cfpicker.sources.registry import SourceConfigError

HEALTH_LABELS = {
    "ok": "OK",
    "stale": "Устарел",
    "missing": "Нет данных",
    "invalid": "Повреждён",
    "below_minimum": "Мало CIDR",
    "disabled": "Отключён",
    "error": "Ошибка",
}
STORAGE_LABELS = {
    "active": "active",
    "backup": "backup",
    "bundled": "bundled",
    "file": "локальный файл",
    "missing": "—",
}
COLUMNS = (
    ("name", "Название", 190),
    ("status", "Статус", 80),
    ("priority", "Приоритет", 75),
    ("prefixes", "CIDR", 70),
    ("last_success", "Успех", 140),
    ("ttl", "TTL, ч", 60),
    ("version", "Версия", 130),
    ("health", "Health", 95),
)


class ProviderDialog(tk.Toplevel):
    """Add/edit form with validation errors next to the fields."""

    def __init__(self, panel: "SourcePanel", provider_id: str | None = None) -> None:
        super().__init__(panel)
        self.panel = panel
        self.provider_id = provider_id
        self.title("Изменить источник" if provider_id else "Добавить источник")
        self.transient(panel.winfo_toplevel())
        self.resizable(False, False)
        existing = panel.manager.get_view(provider_id) if provider_id else None
        spec = existing.spec if existing else None

        self.vars: dict[str, tk.StringVar] = {
            "name": tk.StringVar(value=spec.title or "" if spec else ""),
            "id": tk.StringVar(value=spec.id if spec else ""),
            "type": tk.StringVar(value=spec.type if spec else "url"),
            "url": tk.StringVar(value=(spec.url or "") if spec else ""),
            "path": tk.StringVar(value=(spec.path or "") if spec else ""),
            "bundled": tk.StringVar(value=(spec.bundled or "") if spec else ""),
            "ttl_hours": tk.StringVar(value=str(spec.ttl_hours) if spec else "24"),
            "min_prefixes": tk.StringVar(value=str(spec.min_prefixes) if spec else "100"),
            "timeout": tk.StringVar(
                value=str(spec.timeout) if spec and spec.timeout is not None else ""
            ),
            "priority": tk.StringVar(value=str(spec.priority) if spec else "100"),
        }
        self.enabled = tk.BooleanVar(value=spec.enabled if spec else True)
        self.error_labels: dict[str, ttk.Label] = {}
        self.root_error = tk.StringVar()

        frame = ttk.Frame(self, padding=12)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)

        rows: list[tuple[str, str, str]] = [
            ("name", "Название", "name"),
            ("id", "ID (пусто = авто)", "id"),
            ("type", "Тип", "type"),
            ("url", "URL (https)", "url"),
            ("path", "Локальный файл", "path"),
            ("bundled", "Bundled файл", "bundled"),
            ("ttl_hours", "TTL, часов", "ttl_hours"),
            ("min_prefixes", "Минимум CIDR", "min_prefixes"),
            ("timeout", "Timeout, сек (пусто = общий)", "timeout"),
            ("priority", "Приоритет", "priority"),
        ]
        for row, (field, label, _key) in enumerate(rows):
            ttk.Label(frame, text=label).grid(row=row * 2, column=0, sticky="w", pady=(4, 0))
            if field == "type":
                widget = ttk.Combobox(
                    frame,
                    textvariable=self.vars["type"],
                    values=("url", "file", "bundled"),
                    state="readonly",
                    width=12,
                )
            else:
                widget = ttk.Entry(frame, textvariable=self.vars[field], width=48)
                if field == "id" and provider_id:
                    widget.configure(state="disabled")
            widget.grid(row=row * 2, column=1, sticky="we", padx=(10, 0), pady=(4, 0))
            error = ttk.Label(frame, text="", foreground="#b00020")
            error.grid(row=row * 2 + 1, column=0, columnspan=2, sticky="w", padx=(0, 0))
            self.error_labels[field] = error

        ttk.Checkbutton(frame, text="Включён", variable=self.enabled).grid(
            row=len(rows) * 2, column=1, sticky="w", pady=(6, 0)
        )
        ttk.Label(frame, textvariable=self.root_error, foreground="#b00020").grid(
            row=len(rows) * 2 + 1, column=0, columnspan=2, sticky="w"
        )
        buttons = ttk.Frame(frame)
        buttons.grid(row=len(rows) * 2 + 2, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Сохранить", command=self.save).pack(side="left")
        ttk.Button(buttons, text="Отмена", command=self.destroy).pack(side="left", padx=8)
        self.grab_set()

    def values(self) -> dict[str, Any]:
        values: dict[str, Any] = {
            "enabled": bool(self.enabled.get()),
            "type": self.vars["type"].get().strip() or "url",
            "title": self.vars["name"].get().strip(),
            "id": self.vars["id"].get().strip(),
            "ttl_hours": self.vars["ttl_hours"].get().strip(),
            "min_prefixes": self.vars["min_prefixes"].get().strip(),
            "timeout": self.vars["timeout"].get().strip() or None,
            "priority": self.vars["priority"].get().strip(),
        }
        kind = values["type"]
        if kind == "url":
            values["url"] = self.vars["url"].get().strip()
        elif kind == "file":
            values["path"] = self.vars["path"].get().strip()
        else:
            values["bundled"] = self.vars["bundled"].get().strip()
        if not values["id"]:
            values.pop("id")
        return values

    def save(self) -> None:
        issues = self.panel.save_provider(self.values(), self.provider_id)
        for label in self.error_labels.values():
            label.configure(text="")
        self.root_error.set("")
        if issues is None:
            self.destroy()
            return
        for issue in issues:
            field = issue.get("field", "")
            if field in self.error_labels:
                self.error_labels[field].configure(text=issue["message"][:200])
            else:
                self.root_error.set(
                    (self.root_error.get() + "; " if self.root_error.get() else "")
                    + issue["message"][:200]
                )


class SourcePanel(ttk.Frame):
    def __init__(self, master: Any, host: Any) -> None:
        super().__init__(master, padding=8)
        self.host = host
        self.store = host.store
        self.manager: SourceManager | None = None
        self.generations: GenerationManager | None = None
        self.busy = False
        self.queue: queue.Queue[tuple[str, Any, BaseException | None]] = queue.Queue()
        self.views: dict[str, ProviderView] = {}
        self.selected_id = ""
        self.sort_column = "priority"
        self.sort_reverse = False
        self.last_diagnostic: dict[str, Any] | None = None
        self._buttons: list[ttk.Button] = []
        self._build()
        self.after(200, self._drain)

    @property
    def profile(self) -> Any:
        return self.host.profile

    # ------------------------------------------------------------------- layout
    def _build(self) -> None:
        toolbar = ttk.Frame(self)
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="Поиск:").pack(side="left")
        self.search = tk.StringVar()
        search_entry = ttk.Entry(toolbar, textvariable=self.search, width=28)
        search_entry.pack(side="left", padx=(4, 10))
        self.search.trace_add("write", lambda *_: self.refresh())
        ttk.Label(toolbar, text="Статус:").pack(side="left")
        self.status_filter = tk.StringVar(value="Все")
        filter_box = ttk.Combobox(
            toolbar,
            textvariable=self.status_filter,
            values=("Все", "Включённые", "Отключённые"),
            state="readonly",
            width=14,
        )
        filter_box.pack(side="left", padx=(4, 10))
        filter_box.bind("<<ComboboxSelected>>", lambda *_: self.refresh())
        ttk.Button(toolbar, text="Обновить таблицу", command=self.activate).pack(side="right")

        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True, pady=(6, 4))
        self.tree = ttk.Treeview(
            table_frame,
            columns=[column[0] for column in COLUMNS],
            show="headings",
            height=7,
            selectmode="extended",
        )
        for key, label, width in COLUMNS:
            self.tree.heading(key, text=label, command=lambda name=key: self.sort_by(name))
            self.tree.column(key, width=width, anchor="w")
        self.tree.tag_configure("disabled", foreground="#777")
        self.tree.tag_configure("error", foreground="#b00020")
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        hscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.configure(xscrollcommand=hscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        hscroll.pack(side="bottom", fill="x")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        actions = ttk.Frame(self)
        actions.pack(fill="x")
        specs = (
            ("Добавить", self.open_add_provider),
            ("Изменить", self.open_edit_provider),
            ("Удалить", self.remove_selected),
            ("Вкл/Выкл", self.toggle_selected),
            ("Выше", lambda: self.move_selected(-1)),
            ("Ниже", lambda: self.move_selected(1)),
            ("Проверить", self.test_selected),
            ("Обновить сейчас", self.refresh_selected),
            ("Детали", lambda: self.show_details(self.selected_id)),
            ("История", self.show_history),
        )
        for index, (label, command) in enumerate(specs):
            button = ttk.Button(actions, text=label, command=command)
            button.pack(side="left", padx=(0, 4)) if index < 7 else None
            if index >= 7:
                button.pack(side="left", padx=(0, 4))
            self._buttons.append(button)

        settings = ttk.Labelframe(self, text="Стратегия", padding=6)
        settings.pack(fill="x", pady=(6, 0))
        ttk.Label(settings, text="Режим").grid(row=0, column=0, sticky="w")
        self.mode = tk.StringVar(value="single")
        self.mode_box = ttk.Combobox(
            settings, textvariable=self.mode, values=("single", "merge"), state="readonly", width=10
        )
        self.mode_box.grid(row=0, column=1, sticky="w", padx=(4, 12))
        ttk.Label(settings, text="Single").grid(row=0, column=2, sticky="w")
        self.single = tk.StringVar()
        self.single_box = ttk.Combobox(
            settings, textvariable=self.single, state="readonly", width=20
        )
        self.single_box.grid(row=0, column=3, sticky="w", padx=(4, 12))
        self.offline = tk.BooleanVar()
        ttk.Checkbutton(settings, text="Offline (только сохранённые копии)", variable=self.offline).grid(
            row=0, column=4, sticky="w", padx=(4, 12)
        )
        ttk.Label(settings, text="Fallback").grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.fallback = tk.StringVar(value="auto")
        ttk.Combobox(
            settings,
            textvariable=self.fallback,
            values=("auto", "strict"),
            state="readonly",
            width=10,
        ).grid(row=1, column=1, sticky="w", padx=(4, 12), pady=(4, 0))
        ttk.Label(settings, text="Partial").grid(row=1, column=2, sticky="w", pady=(4, 0))
        self.partial = tk.StringVar(value="allow")
        ttk.Combobox(
            settings,
            textvariable=self.partial,
            values=("allow", "require_complete"),
            state="readonly",
            width=18,
        ).grid(row=1, column=3, sticky="w", padx=(4, 12), pady=(4, 0))
        ttk.Button(settings, text="Применить", command=self.apply_strategy).grid(
            row=1, column=4, sticky="e"
        )

        generations = ttk.Labelframe(self, text="Поколения", padding=6)
        generations.pack(fill="x", pady=(6, 0))
        for label, kind in (("Active", "active"), ("Backup", "backup"), ("Bundled", "bundled")):
            ttk.Button(
                generations, text=f"Проверить {label}", command=lambda k=kind: self.verify_generation(k)
            ).pack(side="left", padx=(0, 4))
        ttk.Button(generations, text="Восстановить Backup", command=lambda: self.restore_generation("backup")).pack(side="left", padx=(10, 4))
        ttk.Button(generations, text="Восстановить Bundled", command=lambda: self.restore_generation("bundled")).pack(side="left", padx=(0, 4))
        ttk.Button(generations, text="Manifest", command=self.show_manifest).pack(side="left", padx=(10, 4))
        ttk.Button(generations, text="Экспорт поколения", command=self.export_generation).pack(side="left", padx=(0, 4))
        ttk.Button(generations, text="Экспорт всех источников", command=self.export_config).pack(side="left", padx=(10, 4))
        ttk.Button(generations, text="Экспорт выбранных", command=self.export_selected_config).pack(side="left", padx=(0, 4))
        ttk.Button(generations, text="Импорт (Merge)", command=lambda: self.import_config("merge")).pack(side="left", padx=(0, 4))
        ttk.Button(generations, text="Импорт (Replace)", command=lambda: self.import_config("replace")).pack(side="left")

        self.generation_var = tk.StringVar(value="Поколения не проверены")
        ttk.Label(self, textvariable=self.generation_var, foreground="#555").pack(
            anchor="w", pady=(4, 0)
        )

        details = ttk.Labelframe(self, text="Детали", padding=4)
        details.pack(fill="both", expand=True, pady=(6, 0))
        self.detail_text = tk.Text(details, height=5, wrap="word", state="disabled")
        detail_scroll = ttk.Scrollbar(details, orient="vertical", command=self.detail_text.yview)
        self.detail_text.configure(yscrollcommand=detail_scroll.set)
        self.detail_text.pack(side="left", fill="both", expand=True)
        detail_scroll.pack(side="right", fill="y")

        progress_frame = ttk.Frame(self)
        progress_frame.pack(fill="x", pady=(4, 0))
        self.progress = ttk.Progressbar(progress_frame, mode="indeterminate", length=180)
        self.progress.pack(side="left")
        self.status = tk.StringVar(value="Готово")
        ttk.Label(progress_frame, textvariable=self.status).pack(side="left", padx=(8, 0))

    # --------------------------------------------------------------- managers
    def ensure_managers(self) -> None:
        if self.manager is not None:
            return
        root = source_root_for_profile(self.profile)
        fallback = FileSourceRepository(app_data_dir() / "sources" / "sources.json")
        repository = ProfileSourceRepository(
            self.profile, self._save_profile, fallback=fallback
        )
        history = history_for_profile(self.profile.profile_id)
        self.manager = SourceManager(
            repository,
            root=root,
            history=history,
            profile_name=self.profile.profile_id,
        )
        self.generations = GenerationManager(
            root=root, history=history, profile_name=self.profile.profile_id
        )

    def _save_profile(self) -> None:
        before = source_root_for_profile(self.profile)
        self.store = self.host.store
        persist = getattr(self.host, "persist_profile", None)
        if persist is not None:
            persist()
        else:
            self.store.save(self.profile)
        after = source_root_for_profile(self.profile)
        if before != after and self.manager is not None:
            # The first save assigned this profile's own store id: new writes
            # and reads must use that isolated directory from now on.
            self.manager = None
            self.generations = None
            self.ensure_managers()

    def activate(self) -> None:
        self.ensure_managers()
        self.refresh()
        self.refresh_generation_status(quiet=True)

    def rebind(self) -> None:
        """Drop every cached object after the host switched profiles."""
        if self.busy:
            raise RuntimeError("a source operation is still running")
        for child in list(self.winfo_children()):
            if isinstance(child, tk.Toplevel):
                # History/manifest/detail windows show the old profile.
                child.destroy()
        self.store = self.host.store
        self.manager = None
        self.generations = None
        self.views = {}
        self.selected_id = ""
        self.last_diagnostic = None
        self.search.set("")
        self.status_filter.set("Все")
        self.tree.delete(*self.tree.get_children())
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.configure(state="disabled")
        self.generation_var.set("Поколения не проверены")
        self.activate()

    # ------------------------------------------------------------------- table
    def _filtered_views(self) -> list[ProviderView]:
        if self.manager is None:
            return []
        query = self.search.get().strip().lower()
        status = self.status_filter.get()
        views = self.manager.list_views()
        if status == "Включённые":
            views = [view for view in views if view.spec.enabled]
        elif status == "Отключённые":
            views = [view for view in views if not view.spec.enabled]
        if query:
            views = [
                view
                for view in views
                if query in view.name.lower()
                or query in view.id.lower()
                or query in (view.spec.url or "").lower()
            ]
        return views

    def _sort_value(self, view: ProviderView) -> Any:
        column = self.sort_column
        if column == "name":
            return view.name.lower()
        if column == "status":
            return 0 if view.spec.enabled else 1
        if column == "priority":
            return view.spec.priority
        if column == "prefixes":
            return view.prefixes or 0
        if column == "last_success":
            return view.last_success_at or ""
        if column == "ttl":
            return view.spec.ttl_hours
        if column == "version":
            return view.version or ""
        return view.health

    def sort_by(self, column: str) -> None:
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = False
        self.refresh()

    def refresh(self) -> None:
        if self.manager is None:
            return
        try:
            views = self._filtered_views()
        except SourceConfigError as exc:
            self.status.set("Конфигурация источников неверна")
            self._log(f"Источники: конфигурация неверна: {exc}")
            return
        views.sort(key=self._sort_value, reverse=self.sort_reverse)
        self.views = {view.id: view for view in views}
        selected = self.selected_id
        self.tree.delete(*self.tree.get_children())
        for view in views:
            tags: tuple[str, ...] = ()
            if not view.spec.enabled:
                tags = ("disabled",)
            elif view.health in {"invalid", "missing", "error"}:
                tags = ("error",)
            self.tree.insert(
                "",
                "end",
                iid=view.id,
                values=(
                    view.name,
                    "Включён" if view.spec.enabled else "Отключён",
                    view.spec.priority,
                    view.prefixes if view.prefixes is not None else "—",
                    self._short_time(view.last_success_at),
                    view.spec.ttl_hours,
                    (view.version or "—")[:24],
                    HEALTH_LABELS.get(view.health, view.health),
                ),
                tags=tags,
            )
        if selected and selected in self.views:
            self.tree.selection_set(selected)
            self.tree.see(selected)
        elif views:
            first = views[0].id
            self.tree.selection_set(first)
            self.selected_id = first
        else:
            self.selected_id = ""
        self._fill_strategy()
        self.show_details(self.selected_id)

    @staticmethod
    def _short_time(value: str | None) -> str:
        if not value:
            return "—"
        return value.replace("T", " ")[:16]

    def _fill_strategy(self) -> None:
        if self.manager is None:
            return
        config = self.manager.config()
        self.mode.set(config.mode)
        enabled = [spec.id for spec in config.sources if spec.enabled]
        self.single_box.configure(values=enabled)
        current = config.active_ids[0] if config.active_ids else ""
        self.single.set(current)
        self.offline.set(bool(self.profile.sources.offline))
        self.fallback.set(self.profile.sources.fallback_policy)
        self.partial.set(self.profile.sources.partial_policy)
        self.single_box.configure(state="readonly" if config.mode == "single" else "disabled")

    def _on_select(self, _event: Any = None) -> None:
        selection = self.tree.selection()
        if selection:
            self.selected_id = selection[0]
            self.show_details(self.selected_id)

    # ----------------------------------------------------------------- details
    def _detail_text(self, provider_id: str) -> str:
        if self.manager is None:
            return ""
        try:
            view = self.manager.get_view(provider_id)
        except SourceManagerError:
            return ""
        lines = [
            f"ID: {view.id}",
            f"Название: {view.name}",
            f"URL: {view.spec.url or '—'}",
            f"Тип: {view.spec.type}",
            f"Состояние: {'включён' if view.spec.enabled else 'отключён'}",
            f"Health: {HEALTH_LABELS.get(view.health, view.health)}",
            f"Последняя проверка: {self._short_time(view.last_checked_at)}",
            f"Последний успех: {self._short_time(view.last_success_at)}",
            f"CIDR: {view.prefixes if view.prefixes is not None else '—'} (минимум {view.spec.min_prefixes})",
            f"SHA-256: {view.sha256 or '—'}",
            f"Версия: {view.version or '—'}",
            f"TTL: {view.spec.ttl_hours} ч · timeout: {view.spec.timeout or 'общий'}",
            f"Копия: {STORAGE_LABELS.get(view.storage, view.storage)}"
            + (" (fallback)" if view.fallback else ""),
        ]
        if view.last_error:
            lines.append(f"Последняя ошибка: {view.last_error}")
        if self.last_diagnostic and self.last_diagnostic.get("provider_id") == provider_id:
            report = self.last_diagnostic
            lines.append("")
            lines.append(
                "Диагностика: "
                f"{'OK' if report.get('success') else 'ошибка'} · "
                f"{report.get('status')} · HTTP {report.get('http_status') or '—'} · "
                f"{report.get('response_time_ms') or '—'} мс · "
                f"{report.get('bytes_received')} байт"
            )
            lines.append(
                f"Строк: {report.get('total_lines')}, валидных: {report.get('valid_prefixes')}, "
                f"невалидных: {report.get('invalid_lines')}, дубликатов: {report.get('duplicate_prefixes')}"
            )
            if report.get("error_message"):
                lines.append(f"Причина: {report['error_message']}")
            failed = [check["name"] for check in report.get("checks", []) if check.get("ok") is False]
            if failed:
                lines.append("Проваленные проверки: " + ", ".join(failed))
        return "\n".join(lines)

    def show_details(self, provider_id: str | None) -> None:
        text = self._detail_text(provider_id or "")
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", text or "Выберите провайдера")
        self.detail_text.configure(state="disabled")

    # --------------------------------------------------------------------- CRUD
    def open_add_provider(self) -> ProviderDialog | None:
        self.ensure_managers()
        return ProviderDialog(self)

    def open_edit_provider(self) -> ProviderDialog | None:
        if not self.selected_id:
            return None
        self.ensure_managers()
        return ProviderDialog(self, self.selected_id)

    def save_provider(
        self, values: dict[str, Any], provider_id: str | None = None
    ) -> list[dict[str, str]] | None:
        """Return field errors, or ``None`` after a successful save."""
        self.ensure_managers()
        assert self.manager is not None
        try:
            if provider_id:
                saved = self.manager.update_provider(provider_id, values)
            else:
                saved = self.manager.add_provider(values)
        except SourceValidationError as exc:
            return exc.issues
        except (SourceManagerError, SourceConfigError, OSError) as exc:
            self._log(f"Источники: не сохранено: {exc}")
            return [{"field": "__root__", "message": str(exc)}]
        self.selected_id = saved.id
        self.refresh()
        self._log(f"Источники: сохранён {saved.title or saved.id}")
        return None

    def _confirm(self, title: str, message: str) -> bool:
        return bool(messagebox.askyesno(title, message, parent=self))

    def remove_selected(self) -> None:
        if not self.selected_id or self.manager is None:
            return
        view = self.manager.get_view(self.selected_id)
        if not self._confirm(
            "Удалить источник",
            f"Удалить {view.name}?\n\nИстория и сохранённые копии останутся на диске.",
        ):
            return
        try:
            self.manager.delete_provider(self.selected_id)
        except (SourceManagerError, SourceConfigError, OSError) as exc:
            self._log(f"Источники: удаление не выполнено: {exc}")
            self.status.set("Удаление не выполнено")
            return
        self.selected_id = ""
        self.last_diagnostic = None
        self.refresh()
        self._log("Источники: провайдер удалён (копии сохранены)")

    def toggle_selected(self) -> None:
        if not self.selected_id or self.manager is None:
            return
        view = self.manager.get_view(self.selected_id)
        try:
            self.manager.set_enabled(self.selected_id, not view.spec.enabled)
        except (SourceManagerError, SourceConfigError, OSError) as exc:
            self._log(f"Источники: переключение не выполнено: {exc}")
            return
        self.refresh()

    def move_selected(self, delta: int) -> None:
        if not self.selected_id or self.manager is None:
            return
        ids = [spec.id for spec in self.manager.config().sources]
        if self.selected_id not in ids:
            return
        index = ids.index(self.selected_id)
        target = index + delta
        if not 0 <= target < len(ids):
            return
        ids[index], ids[target] = ids[target], ids[index]
        try:
            self.manager.reorder(ids)
        except (SourceManagerError, SourceConfigError, OSError) as exc:
            self._log(f"Источники: порядок не изменён: {exc}")
            return
        self.refresh()

    # ------------------------------------------------------------------ workers
    def _run(self, action: str, work: Callable[[], Any]) -> bool:
        if self.busy:
            self.status.set("Операция уже выполняется")
            return False
        self.busy = True
        self._set_busy(True)
        self.status.set("Выполняется…")
        self.progress.start(12)

        def runner() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001 - shown to the user
                self.queue.put((action, None, exc))
            else:
                self.queue.put((action, result, None))

        threading.Thread(target=runner, daemon=True).start()
        return True

    def _set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        for button in self._buttons:
            button.configure(state=state)
        if not busy:
            self.progress.stop()

    def _drain(self) -> None:
        try:
            while True:
                action, result, error = self.queue.get_nowait()
                self._handle_result(action, result, error)
        except queue.Empty:
            pass
        try:
            self.after(200, self._drain)
        except tk.TclError:  # pragma: no cover - window destroyed
            pass

    def _handle_result(self, action: str, result: Any, error: BaseException | None) -> None:
        self.busy = False
        self._set_busy(False)
        if error is not None:
            self.status.set("Ошибка")
            self._log(f"Источники: {type(error).__name__}: {error}")
            if action == "refresh" and self.manager is not None and self.selected_id:
                self.manager.history and self.manager.history.record(
                    UPDATE_FAILED,
                    profile=self.profile.profile_id,
                    provider_id=self.selected_id,
                    detail=f"{type(error).__name__}: {error}",
                )
            return
        if action == "diagnostic":
            self.last_diagnostic = result.to_dict()
            ok = bool(result.success)
            self.status.set("Проверка: OK" if ok else "Проверка: ошибка")
            self._log(
                f"Источники: проверка {result.provider_id} — {result.status}, "
                f"CIDR {result.valid_prefixes}, ошибок {result.invalid_lines}"
            )
            self.refresh()
        elif action == "refresh":
            history = self.manager.history if self.manager else None
            if history is not None:
                if getattr(result, "stale", False) or getattr(result, "fallback", False):
                    history.record(
                        UPDATE_FAILED,
                        profile=self.profile.profile_id,
                        provider_id=getattr(result, "provider_id", ""),
                        detail=f"используется {getattr(result, 'storage', 'unknown')}",
                    )
                else:
                    history.record(
                        UPDATE_SUCCEEDED,
                        profile=self.profile.profile_id,
                        provider_id=getattr(result, "provider_id", ""),
                        detail=f"{getattr(result, 'prefixes', 0)} CIDR",
                    )
            self.status.set("Обновлено")
            self.refresh()
        elif action in {"generation_verify", "generation_restore"}:
            self.status.set("Поколение проверено" if action == "generation_verify" else "Поколение восстановлено")
            self._log("Поколения: " + json.dumps(result, ensure_ascii=False))
            self.refresh_generation_status()
        elif action in {"export", "import"}:
            self.status.set("Готово")
            self._log("Источники: " + json.dumps(result, ensure_ascii=False))
            self.refresh()

    # --------------------------------------------------------------- operations
    def test_selected(self) -> None:
        if not self.selected_id or self.manager is None:
            return
        provider_id = self.selected_id
        offline = bool(self.profile.sources.offline)
        self._run(
            "diagnostic",
            lambda: self.manager.test_provider(provider_id, offline=offline),
        )

    def refresh_selected(self) -> None:
        if not self.selected_id or self.manager is None:
            return
        provider_id = self.selected_id
        history = self.manager.history
        if history is not None:
            history.record(
                UPDATE_STARTED,
                profile=self.profile.profile_id,
                provider_id=provider_id,
            )
        offline = bool(self.profile.sources.offline)
        self._run(
            "refresh",
            lambda: self.manager.refresh_provider(provider_id, offline=offline),
        )

    def apply_strategy(self) -> None:
        self.ensure_managers()
        assert self.manager is not None
        try:
            self.profile.sources.fallback_policy = self.fallback.get()
            self.profile.sources.partial_policy = self.partial.get()
            self.profile.sources.offline = bool(self.offline.get())
            self.profile.sources.validate_settings()
            self.manager.set_mode(self.mode.get(), self.single.get() or None)
            persist = getattr(self.host, "persist_profile", None)
            if persist is not None:
                persist()
            else:
                self.store.save(self.profile)
        except (SourceManagerError, SourceConfigError, ValueError, OSError) as exc:
            self.status.set("Стратегия не применена")
            self._log(f"Источники: стратегия не применена: {exc}")
            return
        self.refresh()
        self._log(
            f"Источники: стратегия {self.mode.get()}, "
            f"{'offline' if self.offline.get() else 'online'}"
        )

    # -------------------------------------------------------------- generations
    def _generation_manager(self) -> GenerationManager:
        self.ensure_managers()
        assert self.generations is not None
        return self.generations

    def refresh_generation_status(self, quiet: bool = False) -> None:
        if self.manager is None:
            return
        try:
            statuses = self._generation_manager().status()
        except Exception as exc:  # noqa: BLE001 - status must never break the UI
            self.generation_var.set(f"Поколения недоступны: {exc}")
            return
        parts = []
        for kind in ("active", "backup", "bundled"):
            item = statuses[kind]
            state = "OK" if item.ok else "нет"
            parts.append(f"{kind}: {state}, {item.prefixes or 0} CIDR")
        self.generation_var.set(" · ".join(parts))
        if not quiet:
            self._log("Поколения: " + "; ".join(parts))

    def verify_generation(self, kind: str) -> None:
        manager = self._generation_manager()
        self._run("generation_verify", lambda: manager.verify(kind))

    def restore_generation(self, kind: str) -> None:
        label = "Backup" if kind == "backup" else "Bundled"
        if not self._confirm(
            "Восстановление поколения",
            f"Восстановить {label}? Текущая active-копия будет сохранена как backup.",
        ):
            return
        manager = self._generation_manager()
        self._run("generation_restore", lambda: manager.restore(kind))

    def show_manifest(self) -> None:
        manager = self._generation_manager()
        manifest = manager.manifest()
        text = json.dumps(manifest, ensure_ascii=False, indent=2) if manifest else "Manifest отсутствует"
        window = tk.Toplevel(self)
        window.title("Manifest поколения")
        window.geometry("720x420")
        widget = tk.Text(window, wrap="none")
        widget.pack(fill="both", expand=True)
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def export_generation(self) -> None:
        target = filedialog.askdirectory(parent=self, title="Куда экспортировать поколение")
        if target:
            self.export_generation_to(target)

    def export_generation_to(self, target: str | Path, kind: str = "active") -> None:
        manager = self._generation_manager()
        self._run("export", lambda: manager.export(kind, target))

    def export_config(self) -> None:
        target = filedialog.asksaveasfilename(
            parent=self,
            title="Экспорт конфигурации источников",
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile="sources-config.json",
        )
        if target:
            self.export_config_to(target)

    def export_config_to(
        self, target: str | Path, selected: list[str] | None = None
    ) -> None:
        self.ensure_managers()
        assert self.manager is not None
        document = self.manager.export_document(
            selected=selected, profile_name=self.profile.profile_id
        )
        path = write_export(target, document)
        self._log(f"Источники: конфигурация экспортирована в {path}")
        self.status.set("Конфигурация экспортирована")

    def export_selected_config(self) -> None:
        selected = [str(item) for item in self.tree.selection()]
        if not selected:
            self.status.set("Выберите хотя бы один источник")
            return
        target = filedialog.asksaveasfilename(
            parent=self,
            title="Экспорт выбранных источников",
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile="sources-selected.json",
        )
        if target:
            self.export_config_to(target, selected=selected)

    def import_config(self, mode: str = "merge") -> None:
        source = filedialog.askopenfilename(
            parent=self,
            title=f"Импорт конфигурации источников ({mode})",
            filetypes=[("JSON", "*.json")],
        )
        if source:
            self.import_config_from(source, mode=mode)

    def import_config_from(
        self, source: str | Path, mode: str = "merge", confirm: bool = True
    ) -> dict[str, Any] | None:
        self.ensure_managers()
        assert self.manager is not None
        try:
            document = read_import(source)
            preview = self.manager.preview_import(document, mode=mode)
        except (TransferError, SourceManagerError, OSError) as exc:
            self._log(f"Источники: импорт отклонён: {exc}")
            self.status.set("Импорт отклонён")
            return None
        summary = (
            f"Добавить: {', '.join(preview.added) or '—'}\n"
            f"Изменить: {', '.join(preview.updated) or '—'}\n"
            f"Удалить: {', '.join(preview.removed) or '—'}\n"
            f"Без изменений: {', '.join(preview.unchanged) or '—'}"
        )
        if confirm and not self._confirm("Импорт конфигурации", summary):
            return None
        try:
            self.manager.apply_import(document, mode=mode)
        except (TransferError, SourceManagerError, OSError) as exc:
            self._log(f"Источники: импорт не выполнен: {exc}")
            self.status.set("Импорт не выполнен")
            return None
        self.selected_id = ""
        self.refresh()
        self._log("Источники: импорт выполнен\n" + summary)
        return {"added": list(preview.added), "updated": list(preview.updated), "removed": list(preview.removed)}

    # ------------------------------------------------------------------ history
    def history_entries(self, limit: int = 100, **filters: Any) -> list[dict[str, Any]]:
        self.ensure_managers()
        assert self.manager is not None
        history = self.manager.history
        return history.recent(limit, **filters) if history is not None else []

    def show_history(self) -> None:
        window = tk.Toplevel(self)
        window.title("История источников")
        window.geometry("820x480")
        filters = ttk.Frame(window)
        filters.pack(fill="x", padx=6, pady=(6, 0))
        ttk.Label(filters, text="Операция").pack(side="left")
        action = tk.StringVar(value="Все")
        actions = ["Все"] + list(ACTIONS)
        action_box = ttk.Combobox(
            filters, textvariable=action, values=actions, state="readonly", width=20
        )
        action_box.pack(side="left", padx=(4, 10))
        ttk.Label(filters, text="Статус").pack(side="left")
        status = tk.StringVar(value="Все")
        ttk.Combobox(
            filters,
            textvariable=status,
            values=("Все", "ok", "failed"),
            state="readonly",
            width=10,
        ).pack(side="left", padx=(4, 10))
        ttk.Label(filters, text="Провайдер").pack(side="left")
        provider = tk.StringVar()
        ttk.Entry(filters, textvariable=provider, width=18).pack(
            side="left", padx=(4, 10)
        )
        widget = tk.Text(window, wrap="word")
        widget.pack(fill="both", expand=True, padx=6, pady=6)

        def refresh() -> None:
            query = {
                "action": None if action.get() == "Все" else action.get(),
                "status": None if status.get() == "Все" else status.get(),
                "provider_id": provider.get().strip() or None,
            }
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            entries = self.history_entries(
                300, **{key: value for key, value in query.items() if value}
            )
            for entry in entries:
                widget.insert(
                    "end",
                    f"{entry.get('ts', '')}  {entry.get('status', '')}  "
                    f"{entry.get('action', '')}  {entry.get('provider_id', '')}  "
                    f"{entry.get('detail', '')}\n",
                )
            if not entries:
                widget.insert("end", "Нет записей по выбранным фильтрам\n")
            widget.configure(state="disabled")

        ttk.Button(filters, text="Показать", command=refresh).pack(side="left")
        refresh()

    # --------------------------------------------------------------------- misc
    def _log(self, message: str) -> None:
        self.host._log(message)
