import os
import py_compile
import sys
import time
from pathlib import Path
from unittest.mock import Mock

import pytest

from syspulse import cleaner
from syspulse.__main__ import main


def _cache(project, *, stale):
    project.mkdir()
    source = project / "sample.py"
    source.write_text("value = 42\n")
    cache = Path(py_compile.compile(str(source), doraise=True)).parent
    if stale:
        old = time.time() - 15 * 86400
        os.utime(cache, (old, old))
    return cache


@pytest.mark.parametrize("dry_run", [True, False])
def test_automatic_cleanup_targets_only_verified_stale_caches(tmp_path, monkeypatch, capsys, dry_run):
    valid = _cache(tmp_path / "valid", stale=True)
    _cache(tmp_path / "fresh", stale=False)
    other = _cache(tmp_path / "personal", stale=False)
    note = other / "notes.txt"
    note.write_text("Keep me")
    old = time.time() - 15 * 86400
    os.utime(other, (old, old))
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "draft.txt").write_text("Keep me too")
    os.utime(dist, (old, old))
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    args = ["syspulse", "clean", "--python-only", "--path", str(tmp_path)]
    if dry_run:
        args.append("--dry-run")
    monkeypatch.setattr(sys, "argv", args)

    main()

    output = capsys.readouterr()
    assert "1 caches" in output.out
    assert "1 skipped" in output.out
    assert "Unexpected content" in output.err
    assert note.read_text() == "Keep me"
    assert (dist / "draft.txt").read_text() == "Keep me too"
    if dry_run:
        trash.assert_not_called()
    else:
        trash.assert_called_once_with(str(valid))


def test_automatic_cleanup_reports_trash_failure(tmp_path, monkeypatch, capsys):
    cache = _cache(tmp_path / "valid", stale=True)
    trash = Mock(side_effect=PermissionError("Recycle Bin unavailable"))
    monkeypatch.setattr(cleaner, "send2trash", trash)
    monkeypatch.setattr(sys, "argv", ["syspulse", "clean", "--python-only", "--path", str(tmp_path)])

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 1
    assert "Recycle Bin unavailable" in capsys.readouterr().err
    assert cache.exists()
