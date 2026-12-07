import base64
import hashlib
import io
import json
import os
import py_compile
import tarfile
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from syspulse import cleaner, dev_cleanup as dev

OLD = time.time() - 30 * 86400


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def stale_tree(root):
    for directory, dirs, files in os.walk(root, topdown=False):
        for name in files:
            os.utime(Path(directory) / name, (OLD, OLD))
        os.utime(directory, (OLD, OLD))


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setattr(dev, "_activity", lambda: (set(), False))
    project = tmp_path / "sample"
    package = project / "node_modules" / "demo"
    package.mkdir(parents=True)
    cache = tmp_path / "npm-cache"
    monkeypatch.setenv("npm_config_cache", str(cache))
    files = {"package.json": b'{"name":"demo","version":"1.0.0"}', "index.js": b"export default 1;"}
    compressed = io.BytesIO()
    with tarfile.open(fileobj=compressed, mode="w:gz") as tar:
        for name, data in files.items():
            member = tarfile.TarInfo("package/" + name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
            (package / name).write_bytes(data)
    digest = hashlib.sha512(compressed.getvalue()).digest()
    integrity = "sha512-" + base64.b64encode(digest).decode()
    archive = dev._npm_archive(integrity)
    archive.parent.mkdir(parents=True)
    archive.write_bytes(compressed.getvalue())
    root_manifest = {"name": "project", "dependencies": {"demo": "1.0.0"}}
    entry = {"version": "1.0.0", "integrity": integrity,
             "resolved": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"}
    write_json(project / "package.json", root_manifest)
    write_json(project / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": root_manifest, "node_modules/demo": entry}})
    write_json(project / "node_modules/.package-lock.json", {"lockfileVersion": 3, "packages": {
        "node_modules/demo": entry}})
    stale_tree(project)
    return project


def test_verified_install_is_one_recoverable_target(project, monkeypatch):
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    targets, notes = dev.discover_dev([project])
    assert not notes
    assert len(targets) == 1
    target = targets[0]
    assert target.recoverable and target.path == project / "node_modules"
    assert target.size_bytes == sum(p.stat().st_size for p in target.path.rglob("*") if p.is_file())
    trash.assert_not_called()
    dev.remove_dev(target)
    trash.assert_called_once_with(str(target.path))


@pytest.mark.parametrize("change", ["edited", "active", "unverified", "workspace", "missing", "stale-lock"])
def test_npm_rejects_changes_and_unsafe_projects(project, monkeypatch, change):
    package = project / "node_modules/demo"
    if change == "edited":
        (package / "index.js").write_bytes(b"export default 2;")
    elif change == "active":
        monkeypatch.setattr(dev, "_activity", lambda: ({project / "src"}, False))
    elif change == "unverified":
        (package / "personal.txt").write_text("keep")
    elif change == "workspace":
        write_json(project / "package.json", {"workspaces": ["packages/*"]})
    elif change == "missing":
        monkeypatch.setenv("npm_config_cache", str(project / "missing"))
    else:
        write_json(project / "package.json", {"dependencies": {"demo": "2"}})
    stale_tree(project)
    targets, notes = dev.discover_dev([project])
    assert not targets and len(notes) == 1


def test_process_started_after_plan_prevents_removal(project, monkeypatch):
    targets, _ = dev.discover_dev([project])
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    monkeypatch.setattr(dev, "_activity", lambda: ({project}, False))
    with pytest.raises(ValueError, match="in use"):
        dev.remove_dev(targets[0])
    trash.assert_not_called()


def test_source_backed_bytecode_releases_space(tmp_path, monkeypatch):
    source = tmp_path / "sample.py"
    source.write_text("value=3\n")
    bytecode = Path(py_compile.compile(str(source), doraise=True))
    stale_tree(bytecode.parent)
    monkeypatch.setattr(dev, "_activity", lambda: (set(), False))
    targets, _ = dev.discover_dev([tmp_path])
    assert len(targets) == 1 and not targets[0].recoverable
    delete = Mock()
    monkeypatch.setattr(cleaner.shutil, "rmtree", delete)
    dev.remove_dev(targets[0])
    delete.assert_called_once_with(bytecode.parent)


def test_old_cache_with_recent_files_is_skipped(tmp_path, monkeypatch):
    source = tmp_path / "sample.py"
    source.write_text("value=3\n")
    bytecode = Path(py_compile.compile(str(source), doraise=True))
    os.utime(bytecode.parent, (OLD, OLD))
    monkeypatch.setattr(dev, "_activity", lambda: (set(), False))
    targets, notes = dev.discover_dev([tmp_path])
    assert not targets and "recent" in notes[0]
