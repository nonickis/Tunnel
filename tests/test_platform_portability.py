"""Platform purity of the shared engine (Windows, Linux, Android/Termux).

Windows-specific APIs and paths must stay inside their platform branch, and the
source pipeline must work with POSIX-style directories, spaces and non-ASCII
names.  Android itself is not available here; these tests remove the
Windows-only assumptions that would otherwise break it.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from cfpicker.sources import SourceSpec, SourcesConfig, merged_paths, verify_merged
from cfpicker.stage1_sources import prepare_stage1_source

ENGINE = Path(__file__).resolve().parents[1] / "engine"


def run_python(code: str, *, env: dict[str, str] | None = None) -> str:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(ENGINE) + (
        os.pathsep + environment["PYTHONPATH"] if environment.get("PYTHONPATH") else ""
    )
    environment.update(env or {})
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=environment,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


# --------------------------------------------------------------- shared engine
def module_level_imports(path: Path) -> set[str]:
    """Every module imported while the module body runs (functions excluded)."""
    import ast

    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()

    def visit(node) -> None:  # noqa: ANN001 - ast nodes
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, ast.Import):
                found.update(alias.name for alias in child.names)
            elif isinstance(child, ast.ImportFrom):
                found.add(child.module or "")
            visit(child)

    visit(tree)
    return found


def test_no_platform_api_is_imported_at_module_level():
    """Windows APIs stay inside the Windows branch, not at import time."""
    merge = ENGINE / "cfpicker" / "sources" / "merge.py"
    imports = module_level_imports(merge)
    assert "msvcrt" not in imports
    assert "fcntl" not in imports
    # The Windows branch is still there, just lazily imported.
    assert "import msvcrt" in merge.read_text(encoding="utf-8")

    secure = module_level_imports(ENGINE / "cfpicker" / "secure_store.py")
    assert "ctypes.wintypes" not in secure


def test_secret_storage_has_a_posix_fallback():
    output = run_python(
        """
import sys
sys.platform = "linux"

from cfpicker.secure_store import backend_name, protect, unprotect

assert backend_name() == "file-permissions", backend_name()
blob = protect(b"secret-value")
assert blob.startswith(b"PLAIN1:"), blob
assert unprotect(blob) == b"secret-value"
print("OK")
"""
    )
    assert output == "OK"


def test_app_data_dir_follows_xdg_on_linux(tmp_path):
    xdg = tmp_path / "xdg home"
    output = run_python(
        """
import sys
sys.platform = "linux"
from cfpicker.paths import app_data_dir
print(app_data_dir())
""",
        env={"XDG_DATA_HOME": str(xdg), "HOME": str(tmp_path / "home")},
    )
    path = Path(output)
    assert path == xdg / "CloudflarePicker"
    assert str(xdg) in output


@pytest.mark.skipif(not sys.platform.startswith("win"), reason="DPAPI exists only on Windows")
def test_windows_secret_storage_still_round_trips():
    from cfpicker.secure_store import backend_name, protect, unprotect

    assert backend_name() == "dpapi"
    blob = protect(b"secret-value")
    assert blob.startswith(b"DPAPI1:")
    assert unprotect(blob) == b"secret-value"


# ------------------------------------------------------- Termux-like filesystem
def test_the_pipeline_works_in_unicode_paths_with_spaces(tmp_path):
    root = tmp_path / "Данные приложения" / "sources root"
    workdir = tmp_path / "run 1" / "артефакты"
    workdir.mkdir(parents=True)
    provider = tmp_path / "Данные приложения" / "провайдер 1.txt"
    provider.parent.mkdir(parents=True, exist_ok=True)
    payload = b"10.40.0.0/24\n10.40.1.0/24\n"
    provider.write_bytes(payload)
    spec = SourceSpec(
        id="file:local",
        type="file",
        title="local",
        path=str(provider),
        min_prefixes=1,
        priority=100,
    )
    config = SourcesConfig(mode="single", active_ids=(spec.id,), sources=(spec,))
    snapshot = workdir / "снимок источника.txt"

    prepared = prepare_stage1_source(config, root=root, snapshot=snapshot)

    assert prepared.path == snapshot
    assert snapshot.read_bytes() == payload
    assert prepared.sha256 == hashlib.sha256(payload).hexdigest()
    assert verify_merged(merged_paths(root)).ok is True
    assert (workdir / "отчёт.json").parent.is_dir()


def test_no_windows_only_import_is_used_at_module_level_in_the_source_path():
    """Only ``merge.py`` may mention ``msvcrt``, and only inside its branch."""
    offenders: list[str] = []
    for path in sorted((ENGINE / "cfpicker").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "import msvcrt" in text and path.name != "merge.py":
            offenders.append(str(path.relative_to(ENGINE)))
        if "windll" in text and path.name != "secure_store.py":
            offenders.append(str(path.relative_to(ENGINE)))
    assert offenders == []
