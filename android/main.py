"""Android front-end prototype (Kivy) over the shared Python engine.

Packaging requires Buildozer on Linux/WSL with the Android SDK/NDK; this file is
deliberately thin so every provider rule, validation and file write stays in
``cfpicker.source_manager`` and the existing pipeline modules.
See android/README.md for the build and background-execution plan.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
from pathlib import Path
from typing import Any

# Desktop prototype: allow running from the repository without installing.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "engine"))

from kivy.app import App  # type: ignore
from kivy.clock import Clock  # type: ignore
from kivy.properties import BooleanProperty, StringProperty  # type: ignore
from kivy.uix.behaviors import ButtonBehavior  # type: ignore
from kivy.uix.boxlayout import BoxLayout  # type: ignore
from kivy.uix.button import Button  # type: ignore
from kivy.uix.checkbox import CheckBox  # type: ignore
from kivy.uix.filechooser import FileChooserListView  # type: ignore
from kivy.uix.gridlayout import GridLayout  # type: ignore
from kivy.uix.label import Label  # type: ignore
from kivy.uix.popup import Popup  # type: ignore
from kivy.uix.scrollview import ScrollView  # type: ignore
from kivy.uix.spinner import Spinner  # type: ignore
from kivy.uix.textinput import TextInput  # type: ignore

from cfpicker.events import (
    SOURCE_EVENTS,
    SOURCE_STATUS_LABELS,
    describe_source_event,
)
from cfpicker.generation_manager import GenerationManager
from cfpicker.paths import app_data_dir, artifacts_dir
from cfpicker.profile_library import ProfileLibrary, ProfileLibraryError
from cfpicker.profiles import ProfileStore
from cfpicker.runner import Scanner
from cfpicker.servers.agent import AgentPackage
from cfpicker.servers.connection import SSHCredentials
from cfpicker.servers.errors import HostKeyChanged, HostKeyUnknown, ServerBusy, ServerRegistryError
from cfpicker.servers.events import SERVER_EVENTS, describe_server_event
from cfpicker.servers.service import ServerService
from cfpicker.source_history import history_for_profile
from cfpicker.source_manager import (
    FileSourceRepository,
    ProfileSourceRepository,
    SourceManager,
    SourceConfigError,
    SourceManagerError,
    SourceValidationError,
    source_root_for_profile,
)
from cfpicker.source_transfer import read_import, write_export

HEALTH = {
    "ok": "OK",
    "stale": "Устарел",
    "missing": "Нет данных",
    "invalid": "Повреждён",
    "below_minimum": "Мало CIDR",
    "disabled": "Отключён",
    "error": "Ошибка",
}


class ProviderCard(ButtonBehavior, BoxLayout):
    """One phone-sized provider card (no horizontal table)."""

    def __init__(self, view: Any, on_select, **kwargs) -> None:  # noqa: ANN001
        super().__init__(orientation="vertical", size_hint_y=None, height=116,
                         padding=8, spacing=2, **kwargs)
        self.view = view
        self._on_select = on_select
        title = view.name if len(view.name) <= 34 else view.name[:33] + "…"
        self.add_widget(Label(text=title, bold=True, halign="left", size_hint_y=None,
                              height=24, shorten=True, shorten_from="right"))
        state = "включён" if view.spec.enabled else "отключён"
        subtitle = (
            f"{state} · {HEALTH.get(view.health, view.health)} · "
            f"CIDR {view.prefixes if view.prefixes is not None else '—'}"
        )
        self.add_widget(Label(text=subtitle, halign="left", size_hint_y=None, height=20,
                              font_size=13))
        self.add_widget(Label(
            text=f"Приоритет {view.spec.priority} · TTL {view.spec.ttl_hours:g} ч",
            halign="left", size_hint_y=None, height=20, font_size=13,
        ))
        success = (view.last_success_at or "—").replace("T", " ")[:16]
        self.add_widget(Label(text=f"Успех: {success}", halign="left",
                              size_hint_y=None, height=20, font_size=13))

    def on_release(self) -> None:
        self._on_select(self.view.id)


class ProviderForm(Popup):
    """Add/edit form with the same validation as the desktop dialog."""

    def __init__(self, screen: "SourceManagerScreen", provider_id: str | None = None) -> None:
        super().__init__(title="Изменить источник" if provider_id else "Добавить источник",
                         size_hint=(0.96, 0.96))
        self.screen = screen
        self.provider_id = provider_id
        view = screen.manager.get_view(provider_id) if provider_id else None
        spec = view.spec if view else None

        box = BoxLayout(orientation="vertical", padding=8, spacing=4)
        scroll = ScrollView()
        fields = GridLayout(cols=1, spacing=4, size_hint_y=None, padding=4)
        fields.bind(minimum_height=fields.setter("height"))
        self.inputs: dict[str, Any] = {}

        def add(label: str, widget) -> None:  # noqa: ANN001
            fields.add_widget(Label(text=label, size_hint_y=None, height=22, halign="left"))
            fields.add_widget(widget)

        self.inputs["name"] = TextInput(text=spec.title if spec else "", multiline=False,
                                        size_hint_y=None, height=42)
        add("Название", self.inputs["name"])
        self.inputs["type"] = Spinner(text=spec.type if spec else "url",
                                      values=("url", "file", "bundled"),
                                      size_hint_y=None, height=42)
        add("Тип", self.inputs["type"])
        self.inputs["url"] = TextInput(text=(spec.url or "") if spec else "", multiline=False,
                                       size_hint_y=None, height=42)
        add("URL (https)", self.inputs["url"])
        self.inputs["path"] = TextInput(text=(spec.path or "") if spec else "", multiline=False,
                                        size_hint_y=None, height=42)
        add("Локальный файл", self.inputs["path"])
        self.inputs["bundled"] = TextInput(text=(spec.bundled or "") if spec else "",
                                           multiline=False, size_hint_y=None, height=42)
        add("Bundled файл", self.inputs["bundled"])
        for key, label, default in (
            ("ttl_hours", "TTL, часов", str(spec.ttl_hours) if spec else "24"),
            ("min_prefixes", "Минимум CIDR", str(spec.min_prefixes) if spec else "100"),
            ("timeout", "Timeout, сек (пусто = общий)",
             str(spec.timeout) if spec and spec.timeout is not None else ""),
            ("priority", "Приоритет", str(spec.priority) if spec else "100"),
        ):
            self.inputs[key] = TextInput(text=default, multiline=False,
                                         size_hint_y=None, height=42)
            add(label, self.inputs[key])
        self.enabled = CheckBox(active=spec.enabled if spec else True, size_hint_y=None, height=36)
        add("Включён", self.enabled)
        scroll.add_widget(fields)
        box.add_widget(scroll)
        self.error = Label(text="", color=(0.8, 0, 0.1, 1), size_hint_y=None,
                           height=44, font_size=13)
        box.add_widget(self.error)
        buttons = BoxLayout(size_hint_y=None, height=46, spacing=8)
        buttons.add_widget(Button(text="Сохранить", on_release=lambda *_: self.save()))
        buttons.add_widget(Button(text="Отмена", on_release=lambda *_: self.dismiss()))
        box.add_widget(buttons)
        self.content = box

    def save(self) -> None:
        values: dict[str, Any] = {
            "title": self.inputs["name"].text.strip(),
            "type": self.inputs["type"].text,
            "ttl_hours": self.inputs["ttl_hours"].text.strip(),
            "min_prefixes": self.inputs["min_prefixes"].text.strip(),
            "timeout": self.inputs["timeout"].text.strip() or None,
            "priority": self.inputs["priority"].text.strip(),
            "enabled": bool(self.enabled.active),
        }
        if values["type"] == "url":
            values["url"] = self.inputs["url"].text.strip()
        elif values["type"] == "file":
            values["path"] = self.inputs["path"].text.strip()
        else:
            values["bundled"] = self.inputs["bundled"].text.strip()
        issues = self.screen.save_provider(values, self.provider_id)
        if issues is None:
            self.dismiss()
            return
        self.error.text = "; ".join(issue["message"] for issue in issues)[:400]


class SourceManagerScreen(BoxLayout):
    """Full-screen provider manager: cards, forms, diagnostics, generations."""

    def __init__(self, app_root: "PickerRoot", **kwargs) -> None:
        super().__init__(orientation="vertical", padding=8, spacing=4, **kwargs)
        self.host = app_root
        self.store = app_root.store
        self.profile = app_root.profile
        self.manager: SourceManager | None = None
        self.generations: GenerationManager | None = None
        self.busy = False
        self.selected: str | None = None
        self.views: dict[str, Any] = {}
        self.queue: queue.Queue = queue.Queue()
        self._build()
        self._clock = Clock.schedule_interval(self._drain, 0.25)
        self.activate()

    @property
    def app_root(self):  # noqa: ANN201
        return self.host

    def _build(self) -> None:
        top = BoxLayout(size_hint_y=None, height=40, spacing=6)
        top.add_widget(Label(text="Источники", bold=True, font_size=18))
        top.add_widget(Button(text="Закрыть", size_hint_x=None, width=96,
                              on_release=lambda *_: self.close()))
        self.add_widget(top)

        strategy = BoxLayout(size_hint_y=None, height=40, spacing=4)
        self.mode = Spinner(text="single", values=("single", "merge"), size_hint_x=None, width=100)
        self.single = Spinner(text="", size_hint_x=None, width=130)
        self.offline = CheckBox(active=bool(self.profile.sources.offline), size_hint_x=None, width=36)
        self.fallback = Spinner(text="auto", values=("auto", "strict"), size_hint_x=None, width=100)
        self.partial = Spinner(text="allow", values=("allow", "require_complete"),
                               size_hint_x=None, width=150)
        apply_button = Button(text="OK", size_hint_x=None, width=44,
                              on_release=lambda *_: self.apply_strategy())
        for widget in (self.mode, self.single, self.offline, self.fallback, self.partial, apply_button):
            strategy.add_widget(widget)
        self.add_widget(strategy)

        tools = BoxLayout(size_hint_y=None, height=42, spacing=4)
        for label, callback in (
            ("+", self.open_add),
            ("Изм.", self.open_edit),
            ("Вкл/Выкл", self.toggle),
            ("Тест", self.test_selected),
            ("Обн.", self.refresh_selected),
            ("Удал.", self.delete_selected),
            ("История", self.show_history),
        ):
            tools.add_widget(Button(text=label, on_release=lambda *_a, cb=callback: cb()))
        self.add_widget(tools)

        self.status = Label(text="Готово", size_hint_y=None, height=24, font_size=13)
        self.add_widget(self.status)

        scroll = ScrollView()
        self.cards = GridLayout(cols=1, spacing=4, size_hint_y=None, padding=2)
        self.cards.bind(minimum_height=self.cards.setter("height"))
        scroll.add_widget(self.cards)
        self.add_widget(scroll)

        generations = BoxLayout(size_hint_y=None, height=42, spacing=4)
        for label, callback in (
            ("A", lambda: self.verify("active")),
            ("B", lambda: self.verify("backup")),
            ("Bundle", lambda: self.verify("bundled")),
            ("Restore B", lambda: self.restore("backup")),
            ("Restore Bundle", lambda: self.restore("bundled")),
            ("Manifest", self.show_manifest),
        ):
            generations.add_widget(Button(text=label, font_size=12,
                                          on_release=lambda *_a, cb=callback: cb()))
        self.add_widget(generations)

        io_row = BoxLayout(size_hint_y=None, height=82, orientation="vertical", spacing=4)
        self.io_path = TextInput(hint_text="Путь к JSON (экспорт/импорт)", multiline=False,
                                 size_hint_y=None, height=38)
        io_row.add_widget(self.io_path)
        io_buttons = BoxLayout(size_hint_y=None, height=40, spacing=4)
        io_buttons.add_widget(Button(text="Экспорт", on_release=lambda *_: self.export_config()))
        io_buttons.add_widget(Button(text="Куда", on_release=lambda *_: self.browse_export()))
        io_buttons.add_widget(Button(text="Импорт", on_release=lambda *_: self.import_config()))
        io_buttons.add_widget(Button(text="Файл", on_release=lambda *_: self.browse_import()))
        io_buttons.add_widget(Button(text="Поколение", on_release=lambda *_: self.export_generation()))
        io_row.add_widget(io_buttons)
        self.add_widget(io_row)

    # ---------------------------------------------------------------- managers
    def browse_export(self) -> None:
        choose_file(
            lambda path: setattr(self.io_path, "text", path),
            save_directory=True,
            suggested="sources-config.json",
        )

    def browse_import(self) -> None:
        choose_file(lambda path: setattr(self.io_path, "text", path))

    def ensure_managers(self) -> None:
        if self.manager is not None:
            return
        root = source_root_for_profile(self.profile)
        repository = ProfileSourceRepository(
            self.profile,
            self._save_profile,
            fallback=FileSourceRepository(app_data_dir() / "sources" / "sources.json"),
        )
        history = history_for_profile(self.profile.profile_id)
        self.manager = SourceManager(repository, root=root, history=history,
                                     profile_name=self.profile.profile_id)
        self.generations = GenerationManager(root=root, history=history,
                                             profile_name=self.profile.profile_id)

    def _save_profile(self) -> None:
        before = source_root_for_profile(self.profile)
        self.host.persist_profile()
        if before != source_root_for_profile(self.profile):
            self.manager = None
            self.generations = None
            self.ensure_managers()

    def activate(self) -> None:
        self.ensure_managers()
        self.refresh()

    def refresh(self) -> None:
        if self.manager is None:
            return
        try:
            views = self.manager.list_views()
            config = self.manager.config()
        except SourceConfigError as exc:
            self.status.text = f"Конфигурация неверна: {exc}"
            return
        self.cards.clear_widgets()
        self.views = {view.id: view for view in views}
        for view in views:
            self.cards.add_widget(ProviderCard(view, self.select))
        enabled = [spec.id for spec in config.sources if spec.enabled]
        self.single.values = enabled
        self.mode.text = config.mode
        self.single.text = config.active_ids[0] if config.active_ids else (enabled[0] if enabled else "")
        self.fallback.text = self.profile.sources.fallback_policy
        self.partial.text = self.profile.sources.partial_policy
        self.offline.active = bool(self.profile.sources.offline)
        if self.selected in self.views:
            self.status.text = f"Выбран: {self.views[self.selected].name}"
        elif views:
            self.selected = views[0].id
            self.status.text = f"Выбран: {views[0].name}"
        else:
            self.selected = None

    def select(self, provider_id: str) -> None:
        self.selected = provider_id
        view = self.views.get(provider_id)
        if view is None:
            return
        text = (
            f"{view.name}: {HEALTH.get(view.health, view.health)}, "
            f"CIDR {view.prefixes if view.prefixes is not None else '—'}, "
            f"sha {((view.sha256 or '—')[:12])}"
        )
        if view.last_error:
            text += f", ошибка: {view.last_error}"
        self.status.text = text[:300]
        self._notify(text)

    # --------------------------------------------------------------------- CRUD
    def save_provider(self, values: dict[str, Any], provider_id: str | None = None):
        self.ensure_managers()
        try:
            saved = (
                self.manager.update_provider(provider_id, values)
                if provider_id
                else self.manager.add_provider(values)
            )
        except SourceValidationError as exc:
            return exc.issues
        except (SourceManagerError, SourceConfigError, OSError) as exc:
            self._notify(f"Не сохранено: {exc}")
            return [{"field": "__root__", "message": str(exc)}]
        self.selected = saved.id
        self.refresh()
        self._notify(f"Сохранено: {saved.title or saved.id}")
        return None

    def open_add(self) -> None:
        ProviderForm(self).open()

    def open_edit(self) -> None:
        if self.selected:
            ProviderForm(self, self.selected).open()

    def toggle(self) -> None:
        if not self.selected or self.manager is None:
            return
        view = self.manager.get_view(self.selected)
        try:
            self.manager.set_enabled(self.selected, not view.spec.enabled)
        except (SourceManagerError, SourceConfigError, OSError) as exc:
            self._notify(str(exc))
            return
        self.refresh()

    def delete_selected(self) -> None:
        if not self.selected or self.manager is None:
            return
        provider_id = self.selected

        def perform(*_args) -> None:
            try:
                self.manager.delete_provider(provider_id)
            except (SourceManagerError, SourceConfigError, OSError) as exc:
                self._notify(str(exc))
                return
            self.selected = None
            self.refresh()

        self._confirm("Удалить источник? История и копии останутся.", perform)

    # ------------------------------------------------------------------ workers
    def _run(self, action: str, work) -> bool:  # noqa: ANN001
        if self.busy:
            self.status.text = "Операция уже выполняется"
            return False
        self.busy = True
        self.status.text = "Выполняется…"

        def runner() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001
                self.queue.put((action, None, exc))
            else:
                self.queue.put((action, result, None))

        threading.Thread(target=runner, daemon=True).start()
        return True

    def _drain(self, _dt=None) -> None:
        try:
            while True:
                action, result, error = self.queue.get_nowait()
                self.busy = False
                if error is not None:
                    self.status.text = f"Ошибка: {error}"
                    self._notify(f"{type(error).__name__}: {error}")
                elif action == "diagnostic":
                    report = result.to_dict()
                    self.status.text = (
                        f"Тест {report['provider_id']}: {report['status']}, "
                        f"CIDR {report['valid_prefixes']}, ошибок {report['invalid_lines']}"
                    )
                    self._notify(
                        f"Тест {report['provider_id']}: {'OK' if report['success'] else 'ошибка'}, "
                        f"HTTP {report.get('http_status')}, {report.get('bytes_received')} байт"
                    )
                    self.refresh()
                elif action == "refresh":
                    self.refresh()
                    self._notify(f"Обновлено: {getattr(result, 'provider_id', '')}")
                elif action in {"verify", "restore"}:
                    self._notify(json.dumps(result, ensure_ascii=False)[:400])
                elif action in {"export", "import"}:
                    self.refresh()
                    self._notify(str(result)[:400])
                    if action == "import":
                        self._notify("Импорт выполнен")
                elif action == "import_preview":
                    document, preview = result
                    summary = (
                        f"Добавить: {', '.join(preview.added) or '—'}\n"
                        f"Изменить: {', '.join(preview.updated) or '—'}\n"
                        f"Удалить: {', '.join(preview.removed) or '—'}"
                    )

                    def apply(document=document) -> None:
                        self._run(
                            "import",
                            lambda: self.manager.apply_import(document, mode="merge"),
                        )

                    self._confirm(summary, apply)
        except queue.Empty:
            pass

    def test_selected(self) -> None:
        if not self.selected or self.manager is None:
            return
        provider_id = self.selected
        offline = bool(self.profile.sources.offline)
        self._run("diagnostic", lambda: self.manager.test_provider(provider_id, offline=offline))

    def refresh_selected(self) -> None:
        if not self.selected or self.manager is None:
            return
        provider_id = self.selected
        offline = bool(self.profile.sources.offline)
        self._run("refresh", lambda: self.manager.refresh_provider(provider_id, offline=offline))

    def apply_strategy(self) -> None:
        self.ensure_managers()
        try:
            self.profile.sources.offline = bool(self.offline.active)
            self.profile.sources.fallback_policy = self.fallback.text
            self.profile.sources.partial_policy = self.partial.text
            self.profile.sources.validate_settings()
            self.manager.set_mode(self.mode.text, self.single.text or None)
            self.host.persist_profile()
        except (SourceManagerError, SourceConfigError, ValueError, OSError) as exc:
            self._notify(f"Стратегия не применена: {exc}")
            return
        self.refresh()
        self._notify(f"Стратегия: {self.mode.text}, offline={self.offline.active}")

    # -------------------------------------------------------------- generations
    def _generation_manager(self) -> GenerationManager:
        self.ensure_managers()
        return self.generations

    def verify(self, kind: str) -> None:
        manager = self._generation_manager()
        self._run("verify", lambda: manager.verify(kind))

    def restore(self, kind: str) -> None:
        manager = self._generation_manager()

        def perform(*_args) -> None:
            self._run("restore", lambda: manager.restore(kind))

        self._confirm(f"Восстановить {kind}? Текущая active будет сохранена.", perform)

    def show_manifest(self) -> None:
        manifest = self._generation_manager().manifest()
        text = json.dumps(manifest, ensure_ascii=False, indent=2) if manifest else "Manifest отсутствует"
        content = BoxLayout(orientation="vertical", padding=6)
        content.add_widget(TextInput(text=text, multiline=True, readonly=True))
        content.add_widget(Button(text="Закрыть", size_hint_y=None, height=44,
                                  on_release=lambda *_: popup.dismiss()))
        popup = Popup(title="Manifest", content=content, size_hint=(0.96, 0.9))
        popup.open()

    # ------------------------------------------------------------- import/export
    def export_config(self) -> None:
        path = self.io_path.text.strip()
        if not path:
            self._notify("Укажите путь для экспорта")
            return
        self.ensure_managers()
        def work() -> str:
            document = self.manager.export_document(profile_name=self.profile.profile_id)
            return str(write_export(path, document))

        self._run("export", work)

    def export_generation(self) -> None:
        path = self.io_path.text.strip()
        if not path:
            self._notify("Укажите каталог для экспорта поколения")
            return
        manager = self._generation_manager()
        self._run("export", lambda: manager.export("active", path))

    def import_config(self) -> None:
        path = self.io_path.text.strip()
        if not path:
            self._notify("Укажите путь к JSON")
            return
        self.ensure_managers()
        def work():
            document = read_import(path)
            preview = self.manager.preview_import(document, mode="merge")
            return document, preview

        self._run("import_preview", work)

    def show_history(self) -> None:
        self.ensure_managers()
        history = self.manager.history
        entries = history.recent(100) if history is not None else []
        text = "\n".join(
            f"{entry.get('ts', '')}  {entry.get('action', '')}  "
            f"{entry.get('provider_id', '')}  {entry.get('detail', '')}"
            for entry in entries
        ) or "История пуста"
        content = BoxLayout(orientation="vertical", padding=6)
        content.add_widget(TextInput(text=text, multiline=True, readonly=True))
        content.add_widget(Button(text="Закрыть", size_hint_y=None, height=44,
                                  on_release=lambda *_: popup.dismiss()))
        popup = Popup(title="История источников", content=content, size_hint=(0.96, 0.9))
        popup.open()

    # --------------------------------------------------------------------- misc
    def _confirm(self, message: str, callback) -> None:  # noqa: ANN001
        content = BoxLayout(orientation="vertical", padding=8, spacing=8)
        content.add_widget(Label(text=message, halign="left"))
        buttons = BoxLayout(size_hint_y=None, height=44, spacing=8)
        popup = Popup(title="Подтверждение", content=content, size_hint=(0.9, 0.5))

        def yes(*_args) -> None:
            popup.dismiss()
            callback()

        buttons.add_widget(Button(text="Да", on_release=yes))
        buttons.add_widget(Button(text="Нет", on_release=lambda *_: popup.dismiss()))
        content.add_widget(buttons)
        popup.open()

    def _notify(self, text: str) -> None:
        self.app_root._append(text)

    def close(self) -> None:
        Clock.unschedule(self._clock)
        popup = self.parent
        while popup is not None and not isinstance(popup, Popup):
            popup = popup.parent
        if popup is not None:
            popup.dismiss()


def choose_file(
    callback, *, save_directory: bool = False, suggested: str = "profile.json"
) -> None:
    """Kivy's built-in browser over the app-visible storage.

    Import picks one JSON file; export picks a directory and writes the
    suggested name there.  No absolute path has to be typed, and the selected
    path is still validated by the shared library before any write.
    """
    content = BoxLayout(orientation="vertical", padding=6, spacing=4)
    chooser = FileChooserListView(
        path=str(Path.home()),
        filters=["*.json"] if not save_directory else [],
        dirselect=save_directory,
    )
    content.add_widget(chooser)
    popup = Popup(title="Выбор каталога" if save_directory else "Выбор файла",
                  content=content, size_hint=(0.98, 0.92))

    def use_selection(*_args) -> None:
        selection = chooser.selection
        if not selection:
            return
        target = Path(selection[0])
        if save_directory:
            callback(str(target / suggested))
        elif target.is_file():
            callback(str(target))
        popup.dismiss()

    buttons = BoxLayout(size_hint_y=None, height=44, spacing=6)
    buttons.add_widget(Button(text="Выбрать", on_release=use_selection))
    buttons.add_widget(Button(text="Отмена", on_release=lambda *_: popup.dismiss()))
    content.add_widget(buttons)
    popup.open()


class ProfileManagerScreen(BoxLayout):
    """Cards for library profiles; all persistence stays in ProfileLibrary."""

    def __init__(self, app_root: "PickerRoot", **kwargs) -> None:
        super().__init__(orientation="vertical", padding=8, spacing=4, **kwargs)
        self.host = app_root
        self.library: ProfileLibrary = app_root.library
        self.selected: str | None = None
        self.summaries: list[dict[str, Any]] = []
        self.queue: queue.Queue = queue.Queue()
        self._build()
        self._clock = Clock.schedule_interval(self._drain, 0.25)
        self.refresh()

    def _build(self) -> None:
        top = BoxLayout(size_hint_y=None, height=42, spacing=6)
        top.add_widget(Label(text="Профили", bold=True, font_size=18))
        top.add_widget(Button(text="Закрыть", size_hint_x=None, width=96,
                              on_release=lambda *_: self.close()))
        self.add_widget(top)
        self.active = Label(text="", size_hint_y=None, height=24, font_size=13)
        self.add_widget(self.active)

        scroll = ScrollView()
        self.cards = GridLayout(cols=1, spacing=4, size_hint_y=None, padding=2)
        self.cards.bind(minimum_height=self.cards.setter("height"))
        scroll.add_widget(self.cards)
        self.add_widget(scroll)

        row1 = BoxLayout(size_hint_y=None, height=42, spacing=4)
        for label, callback in (
            ("+", self.create_dialog),
            ("Копия", self.duplicate_selected),
            ("Имя", self.rename_selected),
            ("Вкл.", self.switch_selected),
            ("Удал.", self.delete_selected),
            ("Корзина", self.restore_dialog),
            ("Детали", self.show_details),
        ):
            row1.add_widget(Button(text=label, font_size=12,
                                   on_release=lambda *_a, cb=callback: cb()))
        self.add_widget(row1)

        self.io_path = TextInput(hint_text="Путь к JSON профиля", multiline=False,
                                 size_hint_y=None, height=38)
        io_line = BoxLayout(size_hint_y=None, height=38, spacing=4)
        io_line.add_widget(self.io_path)
        io_line.add_widget(Button(text="Обзор", size_hint_x=None, width=80,
                                  on_release=lambda *_: self.browse(False)))
        self.add_widget(io_line)
        row2 = BoxLayout(size_hint_y=None, height=42, spacing=4)
        row2.add_widget(Button(text="Экспорт", on_release=lambda *_: self.export_selected()))
        row2.add_widget(Button(text="Куда", on_release=lambda *_: self.browse(True)))
        row2.add_widget(Button(text="Импорт", on_release=lambda *_: self.import_file()))
        row2.add_widget(Button(text="Legacy", on_release=lambda *_: self.migrate_legacy()))
        self.add_widget(row2)

        self.status = Label(text="Готово", size_hint_y=None, height=26, font_size=13)
        self.add_widget(self.status)

    def refresh(self) -> None:
        try:
            self.summaries = self.library.list()
        except ProfileLibraryError as exc:
            self.status.text = f"Профили недоступны: {exc}"
            self.summaries = []
        self.cards.clear_widgets()
        for item in self.summaries:
            marker = "● " if item.get("active") else ""
            label = item["name"]
            if len(label) > 48:
                label = label[:45] + "…"
            detail = item.get("error") or (
                f"{item.get('sources_count', 0)} источн. · {item.get('mode') or '—'} · "
                f"{'Offline' if item.get('offline') else 'Online'}"
            )
            button = Button(
                text=f"{marker}{label}\n{detail}",
                size_hint_y=None,
                height=62,
                halign="left",
                valign="middle",
            )
            button.bind(on_release=lambda *_a, pid=item["id"]: self.select(pid))
            self.cards.add_widget(button)
        active = next((item for item in self.summaries if item.get("active")), None)
        self.active.text = (
            f"Активный: {active['name']}" if active
            else "Активен легаси-профиль profile.json"
        )
        if self.selected not in {item["id"] for item in self.summaries}:
            self.selected = active["id"] if active else (
                self.summaries[0]["id"] if self.summaries else None
            )
        if self.selected:
            chosen = next((i["name"] for i in self.summaries if i["id"] == self.selected), "")
            self.status.text = f"Выбран: {chosen}"

    def select(self, profile_id: str) -> None:
        self.selected = profile_id
        chosen = next((i["name"] for i in self.summaries if i["id"] == profile_id), "")
        self.status.text = f"Выбран: {chosen}"

    def _run(self, label: str, work) -> None:  # noqa: ANN001
        self.status.text = label

        def runner() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001 - shown on screen
                self.queue.put((None, exc))
            else:
                self.queue.put((result, None))

        threading.Thread(target=runner, daemon=True).start()

    def _drain(self, _dt) -> None:
        try:
            while True:
                result, error = self.queue.get_nowait()
                if error is not None:
                    self.status.text = f"Ошибка: {error}"
                else:
                    self.status.text = "Готово"
                self.refresh()
        except queue.Empty:
            pass

    def _name_dialog(self, title: str, callback) -> None:  # noqa: ANN001
        content = BoxLayout(orientation="vertical", padding=8, spacing=6)
        field = TextInput(multiline=False, size_hint_y=None, height=44)
        content.add_widget(Label(text=title, size_hint_y=None, height=26))
        content.add_widget(field)
        buttons = BoxLayout(size_hint_y=None, height=44, spacing=6)
        popup = Popup(title=title, content=content, size_hint=(0.9, 0.4))
        buttons.add_widget(Button(text="OK", on_release=lambda *_: (
            callback(field.text.strip()), popup.dismiss())))
        buttons.add_widget(Button(text="Отмена", on_release=lambda *_: popup.dismiss()))
        content.add_widget(buttons)
        popup.open()

    def create_dialog(self) -> None:
        def create(name: str) -> None:
            if name:
                self._run("Создание профиля…", lambda: self.library.create(name))
        self._name_dialog("Название нового профиля", create)

    def duplicate_selected(self) -> None:
        if not self.selected:
            return

        def duplicate(name: str) -> None:
            if name:
                self._run(
                    "Копирование профиля…",
                    lambda: self.library.duplicate(self.selected, name),
                )
        self._name_dialog("Название копии", duplicate)

    def rename_selected(self) -> None:
        if not self.selected:
            return

        def rename(name: str) -> None:
            if name:
                self._run(
                    "Переименование…",
                    lambda: self.library.rename(self.selected, name),
                )
        self._name_dialog("Новое название", rename)

    def switch_selected(self) -> None:
        if not self.selected:
            return
        try:
            self.host.switch_profile(self.selected)
        except (ProfileLibraryError, RuntimeError) as exc:
            self.status.text = f"Не переключено: {exc}"
            return
        self.refresh()

    def delete_selected(self) -> None:
        if not self.selected:
            return
        self.confirm("Удалить профиль в корзину?", self._delete_selected)

    def _delete_selected(self) -> None:
        try:
            self.library.delete(self.selected)
        except ProfileLibraryError as exc:
            self.status.text = f"Не удалено: {exc}"
            return
        self.selected = None
        self.refresh()

    def restore_dialog(self) -> None:
        entries = self.library.list_trash()
        content = BoxLayout(orientation="vertical", padding=8, spacing=4)
        popup = Popup(title="Корзина профилей", content=content, size_hint=(0.95, 0.8))
        scroll = ScrollView()
        listing = GridLayout(cols=1, spacing=4, size_hint_y=None)
        listing.bind(minimum_height=listing.setter("height"))
        for entry in entries:
            def restore(_button=None, trash_id=entry["trash_id"]) -> None:
                try:
                    self.library.restore(trash_id)
                except ProfileLibraryError as exc:
                    self.status.text = f"Не восстановлено: {exc}"
                else:
                    self.status.text = "Профиль восстановлен"
                    self.refresh()
                popup.dismiss()
            listing.add_widget(Button(text=f"{entry['name']}  ({entry.get('deleted_at') or '—'})",
                                      size_hint_y=None, height=44, on_release=restore))
        if not entries:
            listing.add_widget(Label(text="Корзина пуста", size_hint_y=None, height=40))
        scroll.add_widget(listing)
        content.add_widget(scroll)
        content.add_widget(Button(text="Закрыть", size_hint_y=None, height=44,
                                  on_release=lambda *_: popup.dismiss()))
        popup.open()

    def show_details(self) -> None:
        if not self.selected:
            return
        summary = next((i for i in self.summaries if i["id"] == self.selected), {})
        problems = self.library.validate(self.selected)
        text = json.dumps(summary, ensure_ascii=False, indent=2)
        if problems:
            text += "\n\nПроблемы:\n- " + "\n- ".join(problems)
        content = BoxLayout(orientation="vertical", padding=8, spacing=4)
        content.add_widget(TextInput(text=text, multiline=True, readonly=True))
        popup = Popup(title="Профиль", content=content, size_hint=(0.95, 0.8))
        content.add_widget(Button(text="Закрыть", size_hint_y=None, height=44,
                                  on_release=lambda *_: popup.dismiss()))
        popup.open()

    def export_selected(self) -> None:
        if not self.selected:
            return
        target = self.io_path.text.strip()
        if not target:
            self.status.text = "Укажите путь для экспорта"
            return
        self._run(
            "Экспорт профиля…",
            lambda: self.library.export_file(self.selected, target),
        )

    def browse(self, save_directory: bool = False) -> None:
        choose_file(
            lambda path: setattr(self.io_path, "text", path),
            save_directory=save_directory,
        )

    def import_file(self) -> None:
        source = self.io_path.text.strip()
        if not source:
            self.status.text = "Укажите путь к JSON профиля"
            return
        self._name_dialog(
            "Название импортируемого профиля",
            lambda name: self._run(
                "Импорт профиля…",
                lambda: self.library.import_file(source, name),
            ) if name else None,
        )

    def migrate_legacy(self) -> None:
        self.confirm(
            "Создать профиль из legacy profile.json? Старый файл не изменится.",
            lambda: self._run(
                "Миграция…",
                lambda: self.library.migrate_legacy(ProfileStore()),
            ),
        )

    def confirm(self, message: str, action) -> None:  # noqa: ANN001
        content = BoxLayout(orientation="vertical", padding=8, spacing=6)
        content.add_widget(Label(text=message))
        buttons = BoxLayout(size_hint_y=None, height=44, spacing=6)
        popup = Popup(title="Подтверждение", content=content, size_hint=(0.9, 0.35))
        buttons.add_widget(Button(text="Да", on_release=lambda *_: (action(), popup.dismiss())))
        buttons.add_widget(Button(text="Нет", on_release=lambda *_: popup.dismiss()))
        content.add_widget(buttons)
        popup.open()

    def close(self) -> None:
        Clock.unschedule(self._clock)
        popup = self.parent
        while popup is not None and not isinstance(popup, Popup):
            popup = popup.parent
        if popup is not None:
            popup.dismiss()


class ServerForm(Popup):
    """Phone-sized server form; secret fields are cleared on submit."""

    def __init__(self, screen: "ServerManagerScreen", server_id: str | None = None) -> None:
        super().__init__(
            title="Изменить VPS" if server_id else "Добавить VPS",
            size_hint=(0.97, 0.95),
        )
        self.screen = screen
        self.server_id = server_id
        record = screen.host.server_service.get(server_id) if server_id else None
        box = BoxLayout(orientation="vertical", padding=8, spacing=4)
        scroll = ScrollView()
        fields = GridLayout(cols=1, spacing=4, size_hint_y=None, padding=4)
        fields.bind(minimum_height=fields.setter("height"))
        self.inputs: dict[str, TextInput] = {}

        def add(label: str, widget) -> None:  # noqa: ANN001
            fields.add_widget(Label(text=label, size_hint_y=None, height=22,
                                   halign="left"))
            fields.add_widget(widget)

        for key, label, value in (
            ("name", "Название", record.name if record else ""),
            ("host", "Host / IP", record.host if record else ""),
            ("port", "Порт", str(record.port) if record else "22"),
            ("username", "Username", record.username if record else "root"),
        ):
            self.inputs[key] = TextInput(text=value, multiline=False,
                                        size_hint_y=None, height=40)
            add(label, self.inputs[key])
        self.auth = Spinner(
            text=record.auth_method if record else "password",
            values=("password", "private_key", "agent"),
            size_hint_y=None,
            height=40,
        )
        add("Authentication", self.auth)
        self.password = TextInput(password=True, multiline=False,
                                  size_hint_y=None, height=40)
        add("Password (пусто = не менять)", self.password)
        self.key = TextInput(password=True, multiline=True,
                             size_hint_y=None, height=90)
        add("Private key (paste)", self.key)
        self.passphrase = TextInput(password=True, multiline=False,
                                    size_hint_y=None, height=40)
        add("Passphrase", self.passphrase)
        scroll.add_widget(fields)
        box.add_widget(scroll)
        self.error = Label(text="", color=(0.8, 0, 0.1, 1), size_hint_y=None,
                           height=38, font_size=13)
        box.add_widget(self.error)
        buttons = BoxLayout(size_hint_y=None, height=44, spacing=6)
        buttons.add_widget(Button(text="Сохранить", on_release=lambda *_: self.save()))
        buttons.add_widget(Button(text="Отмена", on_release=lambda *_: self.dismiss()))
        box.add_widget(buttons)
        self.content = box

    def save(self) -> None:
        try:
            port = int(self.inputs["port"].text.strip())
        except ValueError:
            self.error.text = "Порт должен быть числом"
            return
        auth = self.auth.text
        password = self.password.text
        key = self.key.text.strip()
        credentials = None
        if auth == "password" and password:
            credentials = SSHCredentials(password=password)
        elif auth == "private_key" and key:
            credentials = SSHCredentials(private_key=key, passphrase=self.passphrase.text)
        values = {name: field.text.strip() for name, field in self.inputs.items()}
        values["port"] = str(port)

        def work():
            service = self.screen.host.server_service
            if self.server_id:
                return service.update(
                    self.server_id,
                    {
                        "name": values["name"],
                        "host": values["host"],
                        "port": port,
                        "username": values["username"],
                        "auth_method": auth,
                    },
                    credentials,
                )
            return service.add(
                values["name"], values["host"], port, values["username"], auth, credentials
            )

        self.password.text = ""
        self.key.text = ""
        self.passphrase.text = ""
        self.screen.run("Сохранение VPS…", work, lambda _result: self.dismiss())


class ServerManagerScreen(BoxLayout):
    """VPS cards and scoped data, using the same ServerService as Desktop."""

    def __init__(self, app_root: "PickerRoot", **kwargs) -> None:
        super().__init__(orientation="vertical", padding=8, spacing=4, **kwargs)
        self.host = app_root
        self.service: ServerService = app_root.server_service
        self.selected: str | None = None
        self.items: list[dict[str, Any]] = []
        self.busy = False
        self.queue: queue.Queue = queue.Queue()
        self._build()
        self._clock = Clock.schedule_interval(self._drain, 0.25)
        self.refresh()

    def _build(self) -> None:
        top = BoxLayout(size_hint_y=None, height=40, spacing=6)
        top.add_widget(Label(text="VPS", bold=True, font_size=18))
        top.add_widget(Button(text="Закрыть", size_hint_x=None, width=96,
                              on_release=lambda *_: self.close()))
        self.add_widget(top)
        self.active = Label(text="", size_hint_y=None, height=24, font_size=13)
        self.add_widget(self.active)
        scroll = ScrollView()
        self.cards = GridLayout(cols=1, spacing=4, size_hint_y=None, padding=2)
        self.cards.bind(minimum_height=self.cards.setter("height"))
        scroll.add_widget(self.cards)
        self.add_widget(scroll)

        row1 = BoxLayout(size_hint_y=None, height=42, spacing=4)
        for label, callback in (
            ("+", self.add_dialog),
            ("Изм.", self.edit_dialog),
            ("Удал.", self.remove_selected),
            ("SSH", self.connect_selected),
            ("Стоп SSH", self.disconnect_selected),
            ("Тест", self.test_selected),
            ("Inspect", self.inspect_selected),
        ):
            row1.add_widget(Button(text=label, font_size=12,
                                   on_release=lambda *_a, cb=callback: cb()))
        self.add_widget(row1)
        row2 = BoxLayout(size_hint_y=None, height=42, spacing=4)
        for label, callback in (
            ("Активный", self.switch_selected),
            ("Агент mock", self.install_agent),
            ("Restart", self.restart_agent),
            ("Детали", self.details),
            ("История", self.show_history),
            ("Отмена", self.cancel_operation),
        ):
            row2.add_widget(Button(text=label, font_size=12,
                                   on_release=lambda *_a, cb=callback: cb()))
        self.add_widget(row2)
        row3 = BoxLayout(size_hint_y=None, height=42, spacing=4)
        for label, callback in (
            ("Install real", self.install_agent_real),
            ("Мастер VPS", self.onboarding),
            ("Отчёт VPS", self.onboarding_report),
            ("Dashboard", self.refresh_dashboard),
            ("Backup", self.backup_agent),
        ):
            row3.add_widget(Button(text=label, font_size=12,
                                   on_release=lambda *_a, cb=callback: cb()))
        self.add_widget(row3)
        self.status = Label(text="Готово", size_hint_y=None, height=26, font_size=13)
        self.add_widget(self.status)
        self.details_text = TextInput(text="", multiline=True, readonly=True,
                                      size_hint_y=None, height=130)
        self.add_widget(self.details_text)
        self.last_operation = ""

    def refresh(self) -> None:
        try:
            self.items = self.service.list()
        except ServerRegistryError as exc:
            self.status.text = f"Реестр VPS недоступен: {exc}"
            self.items = []
        self.cards.clear_widgets()
        for item in self.items:
            marker = "● " if item.get("active") else ""
            label = item["name"] if len(item["name"]) <= 40 else item["name"][:37] + "…"
            detail = item.get("error") or (
                f"{item.get('host')}:{item.get('port')} · {item.get('status')} · "
                f"agent {item.get('agent_status')}"
            )
            button = Button(text=f"{marker}{label}\n{detail}", size_hint_y=None,
                            height=62, halign="left", valign="middle")
            button.bind(on_release=lambda *_a, sid=item["server_id"]: self.select(sid))
            self.cards.add_widget(button)
        active = next((item for item in self.items if item.get("active")), None)
        self.active.text = (
            f"Активный VPS: {active['name']}" if active else "Активный VPS: не выбран"
        )
        if self.selected not in {item["server_id"] for item in self.items}:
            self.selected = active["server_id"] if active else (
                self.items[0]["server_id"] if self.items else None
            )
        if self.selected:
            self._load_details(self.selected)
        else:
            self.details_text.text = "Нет VPS. Добавьте сервер."

    def select(self, server_id: str) -> None:
        self.selected = server_id
        self.status.text = next(
            (item["name"] for item in self.items if item["server_id"] == server_id),
            server_id,
        )
        self._load_details(server_id)

    def _load_details(self, server_id: str) -> None:
        if self.service.registry.active_id() != server_id:
            self.details_text.text = "Выбран неактивный VPS; данные не смешиваются."
            return
        try:
            data = self.service.history(server_id)
            inspection = self.service.last_inspection(server_id) or {}
        except (ServerRegistryError, OSError) as exc:
            self.details_text.text = f"Ошибка данных: {exc}"
            return
        system = inspection.get("system") or {}
        self.details_text.text = (
            f"clients={len(data['clients'])} subs={len(data['subscriptions'])} "
            f"scans={len(data['scans'])} ops={len(data['operations'])}\n"
            f"{system.get('os_name', '')} {system.get('os_version', '')}\n"
            + self._dashboard_line(data.get("dashboard") or {})
            + "\n".join(
                f"{item.get('label', '')} {str(item.get('uuid', ''))[:8]}"
                for item in data["clients"][:6]
            )
        )

    @staticmethod
    def _dashboard_line(dashboard: dict[str, Any]) -> str:
        if not dashboard:
            return "Dashboard не загружен\n"
        components = dashboard.get("components") or {}
        if not isinstance(components, dict) or not components:
            health = dashboard.get("health") or {}
            return f"Agent {health.get('agent_version') or '—'} {health.get('status') or ''}\n"
        labels = {
            "agent": "Agent",
            "system": "System",
            "services": "Services",
            "xui": "3x-ui",
            "autopicker": "Auto-Picker",
            "pools": "Pools",
            "history": "History",
        }
        lines = []
        ssh = dashboard.get("ssh")
        if isinstance(ssh, dict):
            lines.append(f"SSH {ssh.get('status') or 'ERROR'}")
        for name, label in labels.items():
            state = components.get(name) or {}
            status = str(state.get("status") or "ERROR")
            line = f"{label} {status}"
            if status == "STALE" and state.get("last_success_at"):
                line += f" ({state['last_success_at']})"
            elif status in {"ERROR", "NOT_CONFIGURED"} and state.get("safe_error_message"):
                line += f" — {state['safe_error_message']}"
            lines.append(line)
        return "\n".join(lines) + "\n"

    def run(self, label: str, work, done=None) -> None:  # noqa: ANN001
        if self.busy:
            self.status.text = "Операция уже выполняется"
            return
        self.busy = True
        self.status.text = label

        def runner() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001
                self.queue.put(("error", exc, done))
            else:
                self.queue.put(("ok", result, done))

        threading.Thread(target=runner, daemon=True).start()

    def _drain(self, _dt) -> None:
        try:
            while True:
                kind, payload, done = self.queue.get_nowait()
                self.busy = False
                if kind == "error":
                    self.status.text = f"Ошибка: {payload}"
                    if not isinstance(payload, (HostKeyUnknown, HostKeyChanged)):
                        self._onboarding_after_trust = False
                    if isinstance(payload, HostKeyUnknown):
                        target = self.selected
                        self.confirm(
                            f"Новый host key: {payload.fingerprint}. Доверять?",
                            lambda: self.run(
                                "Подключение…",
                                lambda: self.service.connect(target, trust_new=True),
                                self._after_trust,
                            ),
                        )
                    elif isinstance(payload, HostKeyChanged):
                        self.confirm(
                            "Host key изменился! Заменить доверенный ключ?",
                            lambda: self.run(
                                "Подключение…",
                                lambda: self.service.connect(
                                    self.selected, trust_new=True, replace_host_key=True
                                ),
                                self._after_trust,
                            ),
                        )
                else:
                    self.status.text = "Готово"
                    if done is not None:
                        done(payload)
                self.refresh()
        except queue.Empty:
            pass

    def _after_trust(self, _result) -> None:
        if getattr(self, "_onboarding_after_trust", False):
            self._onboarding_after_trust = False
            self.onboarding()
            return
        self._connected(_result)

    def _connected(self, _result) -> None:
        self.status.text = "SSH подключён"
        self.host.update_active_server_label()

    def _selected(self) -> dict[str, Any] | None:
        return next(
            (item for item in self.items if item["server_id"] == self.selected), None
        )

    def add_dialog(self) -> None:
        ServerForm(self).open()

    def edit_dialog(self) -> None:
        if self.selected:
            ServerForm(self, self.selected).open()

    def remove_selected(self) -> None:
        if not self.selected:
            return
        item = self._selected() or {}

        def remove() -> None:
            try:
                self.service.remove(self.selected)
            except (ServerBusy, ServerRegistryError) as exc:
                self.status.text = f"Не удалено: {exc}"
                return
            self.selected = None
            self.refresh()

        self.confirm(
            f"Удалить запись «{item.get('name', '')}»? ПО на сервере останется.",
            remove,
        )

    def connect_selected(self) -> None:
        if self.selected:
            self.run("Подключение…", lambda: self.service.connect(self.selected),
                     self._connected)

    def disconnect_selected(self) -> None:
        if self.selected:
            self.service.disconnect(self.selected)
            self.status.text = "SSH отключён"

    def test_selected(self) -> None:
        if not self.selected:
            return

        def test():
            self.service.connect(self.selected)
            info = self.service.connection_info(self.selected)
            self.service.disconnect(self.selected)
            return info

        self.run("Проверка SSH…", test,
                 lambda info: setattr(self.status, "text", f"SSH OK {info.get('fingerprint')}"))

    def inspect_selected(self) -> None:
        if self.selected:
            self.run("Inspect Server…", lambda: self.service.inspect(self.selected),
                     lambda data: setattr(self.status, "text", "Inspect готов"))

    def switch_selected(self) -> None:
        if not self.selected or self.busy:
            return
        try:
            self.service.set_active(self.selected)
        except ServerRegistryError as exc:
            self.status.text = f"Не переключено: {exc}"
            return
        self.details_text.text = "Загрузка данных VPS…"
        self.refresh()
        self.host.update_active_server_label()

    def install_agent(self) -> None:
        if not self.selected:
            return
        if self.busy:
            return
        package = AgentPackage.from_bytes(
            b"#!/usr/bin/env python3\n# mock agent\n", version="1.0.0"
        )

        def work():
            operation = self.service.start_operation(
                self.selected,
                "agent_install",
                lambda op, cancel: self.service.install_agent(
                    self.selected, package, cancel=cancel.is_set
                ),
            )
            self.last_operation = operation.operation_id
            return self.service.wait_operation(operation.operation_id).status

        self.run("Установка агента…", work,
                 lambda state: setattr(self.status, "text", f"Agent: {state}"))

    def restart_agent(self) -> None:
        if self.selected:
            self.run("Перезапуск агента…", lambda: self.service.restart_agent(self.selected),
                     lambda state: setattr(self.status, "text", "Агент перезапущен"))

    def install_agent_real(self) -> None:
        if not self.selected:
            return
        self.confirm(
            "Установить настоящий agent на VPS по SSH?",
            lambda: self.run(
                "Установка agent…",
                lambda: self.service.install_real_agent(self.selected),
                lambda _state: setattr(self.status, "text", "Agent установлен"),
            ),
        )

    def onboarding(self) -> None:
        """Same orchestration as Desktop: preflight → profile → install → report.

        Android never reimplements SSH or installer logic: it calls the shared
        ``ServerService`` and reads the same persisted onboarding state.
        """
        if not self.selected:
            self.status.text = "Выберите VPS"
            return
        target = self.selected

        def work():
            try:
                preflight = self.service.preflight(target)
            except (HostKeyUnknown, HostKeyChanged):
                # The trust prompt below must resume this wizard, not just the
                # raw connection, otherwise onboarding silently stops.
                self._onboarding_after_trust = True
                raise
            profile = preflight.get("profile_suggestion") or ""
            operation = self.service.start_onboarding(target, profile)
            self.last_operation = operation.operation_id
            self.service.wait_operation(operation.operation_id, 600)
            return self.service.onboarding_report(target)

        self.run("Подключение VPS…", work, self._onboarding_done)

    def _onboarding_done(self, report) -> None:  # noqa: ANN001
        self.status.text = f"Onboarding: {(report or {}).get('status') or '—'}"
        self.refresh()

    def onboarding_report(self) -> None:
        if not self.selected:
            return
        report = self.service.onboarding_report(self.selected)
        content = BoxLayout(orientation="vertical", padding=8)
        content.add_widget(TextInput(
            text=json.dumps(report, ensure_ascii=False, indent=2),
            multiline=True,
            readonly=True,
        ))
        popup = Popup(title="Отчёт подключения", content=content, size_hint=(0.96, 0.9))
        content.add_widget(Button(text="Закрыть", size_hint_y=None, height=44,
                                  on_release=lambda *_: popup.dismiss()))
        popup.open()

    def refresh_dashboard(self) -> None:
        target = self.service.registry.active_id() or self.selected
        if not target:
            return
        self.run(
            "Загрузка Dashboard…",
            lambda: self.service.refresh_dashboard(target),
            lambda _data: setattr(self.status, "text", "Dashboard загружен"),
        )

    def backup_agent(self) -> None:
        target = self.service.registry.active_id() or self.selected
        if not target:
            return
        self.run(
            "Backup agent…",
            lambda: self.service.agent_backup(target),
            lambda data: setattr(self.status, "text", f"Backup {data.get('backup_id')}"),
        )

    def cancel_operation(self) -> None:
        if self.last_operation:
            self.service.cancel_operation(self.last_operation)
            self.status.text = "Отмена запрошена"

    def details(self) -> None:
        if not self.selected:
            return
        record = self.service.get(self.selected).to_public()
        inspection = self.service.last_inspection(self.selected) or {}
        content = BoxLayout(orientation="vertical", padding=8)
        content.add_widget(TextInput(
            text=json.dumps({"server": record, "inspection": inspection},
                            ensure_ascii=False, indent=2),
            multiline=True,
            readonly=True,
        ))
        popup = Popup(title="VPS", content=content, size_hint=(0.96, 0.9))
        content.add_widget(Button(text="Закрыть", size_hint_y=None, height=44,
                                  on_release=lambda *_: popup.dismiss()))
        popup.open()

    def show_history(self) -> None:
        if not self.selected:
            return
        data = self.service.operations(self.selected, limit=30)
        content = BoxLayout(orientation="vertical", padding=8)
        content.add_widget(TextInput(
            text="\n".join(
                f"{item.get('operation_type')} {item.get('status')} "
                f"{item.get('current_step')}"
                for item in data
            ) or "История операций пуста",
            multiline=True,
            readonly=True,
        ))
        popup = Popup(title="Операции VPS", content=content, size_hint=(0.96, 0.8))
        content.add_widget(Button(text="Закрыть", size_hint_y=None, height=44,
                                  on_release=lambda *_: popup.dismiss()))
        popup.open()

    def confirm(self, message: str, action) -> None:  # noqa: ANN001
        content = BoxLayout(orientation="vertical", padding=8, spacing=6)
        content.add_widget(Label(text=message))
        buttons = BoxLayout(size_hint_y=None, height=44, spacing=6)
        popup = Popup(title="Подтверждение", content=content, size_hint=(0.9, 0.4))
        buttons.add_widget(Button(text="Да", on_release=lambda *_: (action(), popup.dismiss())))
        buttons.add_widget(Button(text="Нет", on_release=lambda *_: popup.dismiss()))
        content.add_widget(buttons)
        popup.open()

    def close(self) -> None:
        Clock.unschedule(self._clock)
        popup = self.parent
        while popup is not None and not isinstance(popup, Popup):
            popup = popup.parent
        if popup is not None:
            popup.dismiss()


class PickerRoot(BoxLayout):
    status = StringProperty("Готово")
    running = BooleanProperty(False)

    def __init__(self, **kwargs):
        super().__init__(orientation="vertical", padding=12, spacing=8, **kwargs)
        self.library = ProfileLibrary()
        self._using_library = False
        self._initial_warning = ""
        self.store, self.profile = self._initial_profile()
        self.events: queue.Queue = queue.Queue()
        self.server_service = ServerService(emit=self._on_server_event)
        self.scanner: Scanner | None = None
        self._build()
        Clock.schedule_interval(self._drain, 0.25)

    def _initial_profile(self):  # noqa: ANN201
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
            self._initial_warning = f"активный профиль не загружен: {exc}"
        store = ProfileStore()
        return store, store.load()

    def _build(self) -> None:
        self.add_widget(Label(text="Cloudflare Picker", size_hint_y=None, height=40, font_size=22))
        self.api = TextInput(text=self.profile.api_base, multiline=False, size_hint_y=None, height=44)
        self.token = TextInput(text=self.profile.api_token, password=True, multiline=False,
                               size_hint_y=None, height=44)
        self.uuid = TextInput(text=self.profile.vless_uuid, password=True, multiline=False,
                              size_hint_y=None, height=44)
        self.xray = TextInput(text=self.profile.xray_path, multiline=False, size_hint_y=None, height=44)
        for label, widget in (
            ("API", self.api), ("API token", self.token),
            ("VLESS UUID", self.uuid), ("Xray binary", self.xray),
        ):
            self.add_widget(Label(text=label, size_hint_y=None, height=22))
            self.add_widget(widget)

        buttons = BoxLayout(size_hint_y=None, height=52, spacing=8)
        self.btn_scan = Button(text="Сканировать")
        self.btn_scan.bind(on_release=lambda *_: self.start())
        self.btn_stop = Button(text="Стоп", disabled=True)
        self.btn_stop.bind(on_release=lambda *_: self.stop())
        self.btn_sources = Button(text="Источники")
        self.btn_sources.bind(on_release=lambda *_: self.open_sources())
        self.btn_profiles = Button(text="Профили")
        self.btn_profiles.bind(on_release=lambda *_: self.open_profiles())
        self.btn_servers = Button(text="VPS")
        self.btn_servers.bind(on_release=lambda *_: self.open_servers())
        buttons.add_widget(self.btn_scan)
        buttons.add_widget(self.btn_stop)
        buttons.add_widget(self.btn_sources)
        buttons.add_widget(self.btn_profiles)
        buttons.add_widget(self.btn_servers)
        self.add_widget(buttons)

        self.profile_label = Label(text="", size_hint_y=None, height=24, font_size=13)
        self.add_widget(self.profile_label)
        self.server_label = Label(text="", size_hint_y=None, height=24, font_size=13)
        self.add_widget(self.server_label)
        self.add_widget(Label(text=self.status, size_hint_y=None, height=30))
        scroll = ScrollView()
        self.log = Label(text="", size_hint_y=None, halign="left", valign="top")
        self.log.bind(width=lambda *_: setattr(self.log, "text_size", (self.log.width, None)))
        self.log.bind(texture_size=lambda *_: setattr(self.log, "height", self.log.texture_size[1]))
        scroll.add_widget(self.log)
        self.add_widget(scroll)
        self._update_profile_label()
        self.update_active_server_label()
        if self._initial_warning:
            self._append("Профиль: " + self._initial_warning)

    def open_sources(self) -> None:
        screen = SourceManagerScreen(self)
        popup = Popup(title="", content=screen, size_hint=(0.98, 0.98),
                      title_size=0, separator_height=0)
        popup.open()

    def open_profiles(self) -> None:
        screen = ProfileManagerScreen(self)
        popup = Popup(title="", content=screen, size_hint=(0.98, 0.98),
                      title_size=0, separator_height=0)
        popup.open()

    def open_servers(self) -> None:
        screen = ServerManagerScreen(self)
        popup = Popup(title="", content=screen, size_hint=(0.98, 0.98),
                      title_size=0, separator_height=0)
        popup.open()

    def _on_server_event(self, event: dict[str, Any]) -> None:
        payload = dict(event)
        payload["_server_event"] = True
        self.events.put(payload)

    def update_active_server_label(self) -> None:
        if not hasattr(self, "server_label"):
            return
        try:
            active = self.server_service.active()
        except Exception:  # noqa: BLE001
            active = None
        self.server_label.text = (
            f"Активный VPS: {active.name}" if active else "Активный VPS: не выбран"
        )

    def _update_profile_label(self) -> None:
        if not hasattr(self, "profile_label"):
            return
        if self._using_library and self.profile.profile_id:
            name = next(
                (item["name"] for item in self.library.list()
                 if item["id"] == self.profile.profile_id),
                self.profile.profile_id,
            )
            self.profile_label.text = f"Активный профиль: {name}"
        else:
            self.profile_label.text = "Профиль: legacy (profile.json)"

    def persist_profile(self) -> None:
        if self._using_library and self.profile.profile_id:
            self.library.save(self.profile.profile_id, self.profile)
        else:
            self.store.save(self.profile)

    def switch_profile(self, profile_id: str) -> None:
        if self.running:
            raise RuntimeError("нельзя переключать профиль во время сканирования")
        self.profile.api_base = self.api.text.strip() or self.profile.api_base
        self.profile.api_token = self.token.text.strip()
        self.profile.vless_uuid = self.uuid.text.strip()
        self.profile.xray_path = self.xray.text.strip() or "xray"
        self.persist_profile()
        profile = self.library.switch(profile_id)
        self.profile = profile
        self.store = ProfileStore(
            self.library.root / f"{profile_id}.json",
            self.library.root / f"{profile_id}.secrets.enc",
        )
        self._using_library = True
        self.scanner = None
        self.api.text = profile.api_base
        self.token.text = profile.api_token
        self.uuid.text = profile.vless_uuid
        self.xray.text = profile.xray_path
        self._update_profile_label()
        self.status = "Профиль переключён"
        self._append(f"Профиль: активным стал {profile_id}")

    def _append(self, line: str) -> None:
        self.log.text = (self.log.text + "\n" + line).strip()

    def start(self) -> None:
        if self.running:
            return
        self.profile.api_base = self.api.text.strip() or self.profile.api_base
        self.profile.api_token = self.token.text.strip()
        self.profile.vless_uuid = self.uuid.text.strip()
        self.profile.xray_path = self.xray.text.strip() or "xray"
        self.persist_profile()
        self.running = True
        self.btn_scan.disabled = True
        self.btn_stop.disabled = False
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
                on_scan_event({"event": "android_info", "text": "Stage 1"})
                stage1 = self.scanner.scan_stage1()
                on_scan_event({"event": "android_info", "text": f"Stage 1: {len(stage1)}"})
                tls = self.scanner.screen_tls(stage1)
                on_scan_event({"event": "android_info", "text": f"TLS: {len(tls)}"})
                e2e = self.scanner.verify_e2e(tls)
                passed = sum(1 for item in e2e if item.get("e2e_ok"))
                on_scan_event({"event": "android_info", "text": f"E2E PASS: {passed}"})
                (artifacts_dir() / "android-report.json").write_text(
                    json.dumps(self.scanner.report, ensure_ascii=False, indent=2)
                )
            except Exception as exc:  # noqa: BLE001
                on_scan_event({"event": "android_info", "text": f"Ошибка: {exc}"})
            finally:
                self.events.put({"event": "__done"})

        threading.Thread(target=work, daemon=True).start()

    def stop(self) -> None:
        if self.scanner:
            self.scanner.cancel()

    def _drain(self, _dt) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                kind = event.get("event")
                if kind == "__done":
                    self.running = False
                    self.btn_scan.disabled = False
                    self.btn_stop.disabled = True
                    self.status = "Завершено"
                elif event.get("_server_event"):
                    self._append(
                        describe_server_event(event) or str(kind)
                    )
                    self.update_active_server_label()
                elif (
                    event.get("_profile_id")
                    and event.get("_profile_id") != self.profile.profile_id
                ):
                    continue
                elif kind == "android_info":
                    self._append(event["text"])
                elif kind in SOURCE_EVENTS:
                    # Same contract as the Desktop GUI: no source event is
                    # silently ignored, and both interfaces say the same thing.
                    self._append(describe_source_event(event) or str(kind))
                    self.status = SOURCE_STATUS_LABELS.get(kind, self.status)
                elif kind == "stage1_progress":
                    self.status = f"Stage 1: {event['found']}"
                elif kind == "tls_progress":
                    self.status = f"TLS {event['done']}/{event['total']}"
                elif kind == "e2e_progress":
                    self.status = f"E2E {event['done']}/{event['total']}"
        except queue.Empty:
            pass


class PickerApp(App):
    def build(self):
        self.root_widget = PickerRoot()
        return self.root_widget

    def on_resume(self):  # noqa: ANN201 - Android lifecycle
        if getattr(self, "root_widget", None) is not None:
            self.root_widget._update_profile_label()
            self.root_widget.update_active_server_label()

    def on_pause(self):  # noqa: ANN201 - keep the Python process alive
        return True

    def on_stop(self):  # noqa: ANN201 - close SSH on application exit
        if getattr(self, "root_widget", None) is not None:
            self.root_widget.server_service.close()


if __name__ == "__main__":
    PickerApp().run()
