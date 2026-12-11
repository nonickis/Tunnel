from __future__ import annotations

import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from agent.backups import BackupError, BackupManager
from agent.config import AgentConfig
from agent.security import hash_token


def config(tmp_path: Path) -> AgentConfig:
    cfg = AgentConfig(
        server_id="b" * 32,
        data_dir=tmp_path / "data",
        backup_dir=tmp_path / "backups",
        config_path=tmp_path / "config" / "config.json",
        token=hash_token("token"),
    )
    cfg.data_dir.mkdir(parents=True)
    cfg.config_path.parent.mkdir(parents=True)
    cfg.config_path.write_text(json.dumps({"server_id": cfg.server_id, "token": cfg.token}))
    (cfg.data_dir / "state.json").write_text('{"value": 1}')
    return cfg


def test_backup_manifest_and_restore_are_verified(tmp_path):
    cfg = config(tmp_path)
    manager = BackupManager(cfg)
    manifest = manager.create()
    assert manifest["server_id"] == cfg.server_id
    assert manifest["files"]
    assert manager.verify(manifest["backup_id"])["backup_id"] == manifest["backup_id"]
    (cfg.data_dir / "state.json").write_text('{"value": 2}')
    result = manager.restore(manifest["backup_id"], confirm=True)
    assert result["status"] == "restored"
    assert json.loads((cfg.data_dir / "state.json").read_text())["value"] == 1
    # Restoring config must not roll back the current bearer token hash.
    restored = json.loads(cfg.config_path.read_text())
    assert restored["token"] == cfg.token


def test_restore_requires_confirmation(tmp_path):
    cfg = config(tmp_path)
    manager = BackupManager(cfg)
    manifest = manager.create()
    with pytest.raises(BackupError, match="confirmation"):
        manager.restore(manifest["backup_id"])


def test_checksum_mismatch_is_rejected(tmp_path):
    cfg = config(tmp_path)
    manager = BackupManager(cfg)
    manifest = manager.create()
    path = tmp_path / "backups" / f"{manifest['backup_id']}.tar.gz"
    path.write_bytes(path.read_bytes() + b"tamper")
    with pytest.raises(BackupError, match="checksum"):
        manager.verify(manifest["backup_id"])


def test_wrong_server_and_unsafe_archive_are_rejected(tmp_path):
    cfg = config(tmp_path)
    manager = BackupManager(cfg)
    manifest = manager.create()
    manifest_path = tmp_path / "backups" / f"{manifest['backup_id']}.json"
    changed = dict(manifest)
    changed["server_id"] = "c" * 32
    manifest_path.write_text(json.dumps(changed))
    with pytest.raises(BackupError, match="another server"):
        manager.verify(manifest["backup_id"])

    # Build a syntactically valid but traversal archive and its sidecar.
    archive = tmp_path / "backups" / "bkp_deadbeef.tar.gz"
    with tarfile.open(archive, "w:gz") as handle:
        info = tarfile.TarInfo("../escape")
        data = b"x"
        info.size = len(data)
        handle.addfile(info, __import__("io").BytesIO(data))
    bad = dict(manifest)
    bad["backup_id"] = "bkp_deadbeef"
    bad["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    (tmp_path / "backups" / "bkp_deadbeef.json").write_text(json.dumps(bad))
    with pytest.raises(BackupError, match="unsafe"):
        manager.verify("bkp_deadbeef")
