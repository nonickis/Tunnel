"""Static guarantees for the Android Source Manager screen.

Kivy is not available in this environment, so the screen cannot be run here.
These checks at least keep its wiring honest: it must use the shared core, the
same fields, and it must not write provider files or bypass the pipeline.
"""

from __future__ import annotations

import py_compile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "android" / "main.py"


def test_android_source_screen_uses_the_shared_core():
    text = ANDROID.read_text(encoding="utf-8")
    for required in (
        "SourceManager",
        "ProfileSourceRepository",
        "ProviderForm",
        "SourceManagerScreen",
        "source_root_for_profile",
        "manager.add_provider",
        "manager.update_provider",
        "manager.set_enabled",
        "manager.delete_provider",
        "manager.test_provider",
        "manager.refresh_provider",
        "GenerationManager",
        "read_import",
        "write_export",
        "history_for_profile",
    ):
        assert required in text, f"android/main.py is missing {required}"


def test_android_source_screen_does_not_bypass_the_core():
    text = ANDROID.read_text(encoding="utf-8")
    for forbidden in (
        "save_specs(",
        "SourcesConfig(",
        "source_update",
        "resolve_provider_source",
        "prepare_stage1_source",
        "sources.merge",
    ):
        assert forbidden not in text, f"android/main.py bypasses the core via {forbidden}"


def test_android_exposes_all_provider_fields_and_confirmation():
    text = ANDROID.read_text(encoding="utf-8")
    for field in (
        "Название",
        "URL (https)",
        "TTL, часов",
        "Минимум CIDR",
        "Timeout",
        "Приоритет",
        "Включён",
        "Локальный файл",
        "Bundled файл",
    ):
        assert field in text
    for action in ("Удалить источник?", "Восстановить", "Импорт выполнен", "История источников"):
        assert action in text


def test_android_profile_manager_uses_the_shared_library():
    text = ANDROID.read_text(encoding="utf-8")
    for required in (
        "ProfileLibrary",
        "ProfileManagerScreen",
        "library.create",
        "library.duplicate",
        "library.rename",
        "library.delete",
        "library.restore",
        "library.validate",
        "library.export_file",
        "library.import_file",
        "host.switch_profile",
        "persist_profile",
        "choose_file",
        "FileChooserListView",
    ):
        assert required in text, f"android/main.py is missing {required}"
    # Profile state must not be reimplemented in the screen.
    assert "class ProfileLibrary" not in text
    assert "index.json" not in text


def test_android_switch_is_refused_while_scanning():
    text = ANDROID.read_text(encoding="utf-8")
    switch = text.split("def switch_profile", 1)[1].split("def ", 1)[0]
    assert "self.running" in switch
    assert "raise RuntimeError" in switch


def test_android_lifecycle_hooks_exist():
    text = ANDROID.read_text(encoding="utf-8")
    assert "def on_resume" in text
    assert "def on_pause" in text
    assert "return True" in text.split("def on_pause", 1)[1].split("def ", 1)[0]


def test_android_main_compiles_without_kivy_installed(tmp_path):
    py_compile.compile(str(ANDROID), cfile=str(tmp_path / "main.pyc"), doraise=True)

