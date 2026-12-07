from unittest.mock import Mock

import pytest

from syspulse import cleaner


def test_dry_run_counts_bytes_and_deduplicates_overlapping_targets(tmp_path, monkeypatch):
    directory = tmp_path / "node_modules"
    directory.mkdir()
    child = directory / "package.js"
    child.write_bytes(b"12345")
    other = tmp_path / "other.log"
    other.write_bytes(b"123")
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)

    result = cleaner.cleanup([child, directory, other, directory], dry_run=True)

    assert result.size_bytes == 8
    assert result.items == (cleaner.CleanupItem(directory, 5), cleaner.CleanupItem(other, 3))
    assert child.read_bytes() == b"12345"
    assert other.read_bytes() == b"123"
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
    target = tmp_path / "log.txt"
    target.write_bytes(b"keep")
    trash = Mock(side_effect=PermissionError("Trash unavailable"))
    monkeypatch.setattr(cleaner, "send2trash", trash)

    with pytest.raises(PermissionError, match="Trash unavailable"):
        cleaner.cleanup([target], confirmed=True)

    trash.assert_called_once_with(str(target))
    assert target.read_bytes() == b"keep"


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


def test_confirmed_plan_rejects_a_replaced_target(tmp_path, monkeypatch):
    target = tmp_path / "dev.log"
    target.write_bytes(b"old")
    plan = cleaner.cleanup([target], dry_run=True)
    target.rename(tmp_path / "original.log")
    target.write_bytes(b"new")
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)

    with pytest.raises(ValueError, match="target changed"):
        cleaner.apply_cleanup(plan, confirmed=True)

    trash.assert_not_called()
    assert target.read_bytes() == b"new"
