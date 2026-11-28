"""Android front-end prototype (Kivy) over the shared Python engine.

Packaging requires Buildozer on Linux/WSL with the Android SDK/NDK; this file is
deliberately thin so the scanning logic stays in ``cfpicker`` (one codebase).
See android/README.md for the build and background-execution plan.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
from pathlib import Path

# Desktop prototype: allow running from the repository without installing.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "engine"))

from kivy.app import App  # type: ignore
from kivy.clock import Clock  # type: ignore
from kivy.properties import BooleanProperty, StringProperty  # type: ignore
from kivy.uix.boxlayout import BoxLayout  # type: ignore
from kivy.uix.button import Button  # type: ignore
from kivy.uix.label import Label  # type: ignore
from kivy.uix.scrollview import ScrollView  # type: ignore
from kivy.uix.textinput import TextInput  # type: ignore

from cfpicker.paths import artifacts_dir, default_reference_source
from cfpicker.profiles import ProfileStore
from cfpicker.runner import Scanner


class PickerRoot(BoxLayout):
    status = StringProperty("Готово")
    running = BooleanProperty(False)

    def __init__(self, **kwargs):
        super().__init__(orientation="vertical", padding=12, spacing=8, **kwargs)
        self.store = ProfileStore()
        self.profile = self.store.load()
        self.events: queue.Queue = queue.Queue()
        self.scanner: Scanner | None = None
        self._build()
        Clock.schedule_interval(self._drain, 0.25)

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
        buttons.add_widget(self.btn_scan)
        buttons.add_widget(self.btn_stop)
        self.add_widget(buttons)

        self.add_widget(Label(text=self.status, size_hint_y=None, height=30))
        scroll = ScrollView()
        self.log = Label(text="", size_hint_y=None, halign="left", valign="top")
        self.log.bind(width=lambda *_: setattr(self.log, "text_size", (self.log.width, None)))
        self.log.bind(texture_size=lambda *_: setattr(self.log, "height", self.log.texture_size[1]))
        scroll.add_widget(self.log)
        self.add_widget(scroll)

    def _append(self, line: str) -> None:
        self.log.text = (self.log.text + "\n" + line).strip()

    def start(self) -> None:
        if self.running:
            return
        self.profile.api_base = self.api.text.strip() or self.profile.api_base
        self.profile.api_token = self.token.text.strip()
        self.profile.vless_uuid = self.uuid.text.strip()
        self.profile.xray_path = self.xray.text.strip() or "xray"
        self.store.save(self.profile)
        self.running = True
        self.btn_scan.disabled = True
        self.btn_stop.disabled = False
        self.scanner = Scanner(self.profile, on_event=self.events.put)

        def work() -> None:
            try:
                self.events.put({"event": "android_info", "text": "Stage 1"})
                stage1 = self.scanner.scan_stage1()
                self.events.put({"event": "android_info", "text": f"Stage 1: {len(stage1)}"})
                tls = self.scanner.screen_tls(stage1)
                self.events.put({"event": "android_info", "text": f"TLS: {len(tls)}"})
                e2e = self.scanner.verify_e2e(tls)
                passed = sum(1 for item in e2e if item.get("e2e_ok"))
                self.events.put({"event": "android_info", "text": f"E2E PASS: {passed}"})
                (artifacts_dir() / "android-report.json").write_text(
                    json.dumps(self.scanner.report, ensure_ascii=False, indent=2)
                )
            except Exception as exc:  # noqa: BLE001
                self.events.put({"event": "android_info", "text": f"Ошибка: {exc}"})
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
                elif kind == "android_info":
                    self._append(event["text"])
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
        return PickerRoot()


if __name__ == "__main__":
    PickerApp().run()
