import os
import py_compile
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from syspulse import cleaner


def bytecode_cache(project):
    source = project / "sample.py"
    source.write_text("value = 12345\n", encoding="utf8")
    bytecode = Path(py_compile.compile(str(source), doraise=True))
    return bytecode.parent, bytecode


def test_dry_run_counts_bytes_and_deduplicates_overlapping_targets(tmp_path, monkeypatch):
    directory, bytecode = bytecode_cache(tmp_path)
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    result = cleaner.cleanup([bytecode, directory, directory], dry_run=True)
    assert result.items == (cleaner.CleanupItem(directory, bytecode.stat().st_size),)
    assert result.size_bytes == bytecode.stat().st_size
    trash.assert_not_called()


@pytest.mark.parametrize("permanent", [False, True])
def test_cleanup_requires_confirmation(tmp_path, monkeypatch, permanent):
    target = tmp_path / "log.txt"
    target.touch()
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    with pytest.raises(PermissionError, match="confirmation"):
        cleaner.cleanup([target], permanent=permanent)
    assert target.exists()
    trash.assert_not_called()


def test_confirmed_cleanup_defaults_to_trash_and_never_falls_back(tmp_path, monkeypatch):
    directory, bytecode = bytecode_cache(tmp_path)
    trash = Mock(side_effect=PermissionError("Trash unavailable"))
    monkeypatch.setattr(cleaner, "send2trash", trash)
    with pytest.raises(PermissionError, match="Trash unavailable"):
        cleaner.cleanup([directory], confirmed=True)
    trash.assert_called_once_with(str(directory))
    assert bytecode.exists()


def test_system_path_is_never_deletable(tmp_path, monkeypatch):
    from syspulse import filesystem
    from syspulse.scanners.disk_hog import scan_directory

    windows = tmp_path / "Windows"
    windows.mkdir()
    target = windows / "update.log"
    target.touch()
    monkeypatch.setattr(filesystem, "protected_roots", lambda anchor: (windows,))
    assert not scan_directory(tmp_path)[0].deletable
    assert not scan_directory(windows)[0].deletable
    with pytest.raises(ValueError, match="Protected cleanup path"):
        cleaner.cleanup([target], dry_run=True)


def test_changed_nested_file_same_size_is_rejected(tmp_path, monkeypatch):
    directory, bytecode = bytecode_cache(tmp_path)
    plan = cleaner.cleanup([directory], dry_run=True)
    original = bytecode.read_bytes()
    bytecode.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    info = bytecode.stat()
    os.utime(bytecode, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    with pytest.raises(ValueError, match="target changed"):
        cleaner.apply_cleanup(plan, confirmed=True)
    trash.assert_not_called()


@pytest.mark.parametrize("kind", ["build", "dist", "target", "notes", "__pycache__", "node_modules", ".venv"])
def test_personal_files_are_preserved_even_with_confirmation(tmp_path, kind, monkeypatch):
    directory = tmp_path / kind
    directory.mkdir()
    note = directory / "notes.txt"
    note.write_text("keep this")
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "package-lock.json").write_text("{}")
    if kind == ".venv":
        (directory / "pyvenv.cfg").write_text("home = python\n")
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    remove = Mock()
    monkeypatch.setattr(cleaner.shutil, "rmtree", remove)
    with pytest.raises(ValueError):
        cleaner.cleanup([directory], confirmed=True, permanent=True)
    remove.assert_not_called()
    assert note.read_text() == "keep this"
    trash.assert_not_called()


def test_lost_source_protects_bytecode(tmp_path, monkeypatch):
    directory, bytecode = bytecode_cache(tmp_path)
    plan = cleaner.cleanup([directory], dry_run=True)
    (tmp_path / "sample.py").rename(tmp_path / "renamed.py")
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    with pytest.raises(ValueError, match="Source missing"):
        cleaner.apply_cleanup(plan, confirmed=True)
    assert bytecode.exists()
    trash.assert_not_called()


def test_tracked_files_protected_even_with_overridden_index(tmp_path, monkeypatch):
    directory, bytecode = bytecode_cache(tmp_path)
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "--force", str(bytecode)], check=True)
    monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "other-index"))
    with pytest.raises(ValueError, match="Tracked files"):
        cleaner.cleanup([directory], dry_run=True)


def test_changed_targets_are_checked_between_trash_calls(tmp_path, monkeypatch):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    directory1, _ = bytecode_cache(first)
    directory2, _ = bytecode_cache(second)
    plan = cleaner.cleanup([directory1, directory2], dry_run=True)
    note = directory2 / "notes.txt"
    trash = Mock(side_effect=lambda path: note.write_text("keep"))
    monkeypatch.setattr(cleaner, "send2trash", trash)
    with pytest.raises(ValueError, match="Unexpected content"):
        cleaner.apply_cleanup(plan, confirmed=True)
    trash.assert_called_once_with(str(directory1))
    assert note.read_text() == "keep"


def test_legacy_windows_backend_fails_closed(tmp_path, monkeypatch):
    directory, bytecode = bytecode_cache(tmp_path)
    plan = cleaner.cleanup([directory], dry_run=True)
    trash = Mock()
    trash.__module__ = "send2trash.win.legacy"
    monkeypatch.setattr(cleaner, "send2trash", trash)
    with pytest.raises(OSError, match="Recycle Bin"):
        cleaner.apply_cleanup(plan, confirmed=True)
    assert bytecode.exists()
    trash.assert_not_called()


def test_complete_manual_environment_requires_inactive_env(tmp_path, monkeypatch):
    env = tmp_path / ".venv"
    env.mkdir()
    (env / "pyvenv.cfg").write_text("home = python\n")
    plan = cleaner.cleanup([env], dry_run=True)
    assert plan.size_bytes > 0
    with pytest.raises(ValueError, match="permanent removal"):
        cleaner.apply_cleanup(plan, confirmed=True, permanent=True)
    monkeypatch.setenv("VIRTUAL_ENV", str(env))
    with pytest.raises(ValueError, match="Active environment"):
        cleaner.cleanup([env], dry_run=True)


def test_nested_linux_bind_mount_blocks_cleanup(tmp_path, monkeypatch):
    cache, _ = bytecode_cache(tmp_path)
    monkeypatch.setattr(cleaner.sys, "platform", "linux")
    mounted = SimpleNamespace(mountpoint=str(cache / "mounted"))
    monkeypatch.setattr(cleaner.psutil, "disk_partitions", lambda all: [mounted])
    with pytest.raises(ValueError, match="Mount inside cleanup target"):
        cleaner.cleanup([cache], dry_run=True)


def test_git_timeout_stops_plan(tmp_path, monkeypatch):
    cache, _ = bytecode_cache(tmp_path)
    (tmp_path / ".git").mkdir()
    run = Mock(side_effect=subprocess.TimeoutExpired("git", 10))
    monkeypatch.setattr(cleaner.subprocess, "run", run)
    with pytest.raises(ValueError, match="verify the Git index"):
        cleaner.cleanup([cache], dry_run=True)
