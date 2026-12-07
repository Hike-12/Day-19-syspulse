import os
import time

import pytest

from syspulse.scanners.dev_junk import scan_dev_junk
from syspulse.scanners.disk_hog import LOG_LIMIT, scan_directory, scan_quick_bloat


@pytest.mark.parametrize("excluded", [".git", ".hg", "$Recycle.Bin", ".Trash-1000"])
def test_dev_scan_skips_vcs_and_trash_even_as_explicit_roots(tmp_path, excluded):
    cache = tmp_path / excluded / "project" / "__pycache__"
    cache.mkdir(parents=True)
    assert scan_dev_junk([tmp_path, cache], include_global_caches=False) == []


def test_dev_scan_prunes_nested_matches_but_counts_their_bytes(tmp_path):
    project = tmp_path / "project"
    modules = project / "node_modules"
    nested = modules / "dependency" / "node_modules"
    nested.mkdir(parents=True)
    (nested / "package.js").write_bytes(b"12345")
    venv = project / ".venv"
    venv.mkdir()
    (venv / "pyvenv.cfg").write_bytes(b"123")

    results = scan_dev_junk([tmp_path], include_global_caches=False)

    assert [(item.path, item.size_bytes) for item in results] == [(modules, 5), (venv, 3)]


def test_stale_requires_more_than_fourteen_days(tmp_path, monkeypatch):
    now = 1_700_000_000
    monkeypatch.setattr("syspulse.scanners.dev_junk.time.time", lambda: now)
    for name, days in [(".venv", 14), ("node_modules", 15)]:
        path = tmp_path / name
        path.mkdir()
        timestamp = now - days * 86400
        os.utime(path, (timestamp, timestamp))

    results = {item.name: item for item in scan_dev_junk([tmp_path], include_global_caches=False)}

    assert results[".venv"].last_modified_days == 14
    assert not results[".venv"].is_stale
    assert results["node_modules"].last_modified_days == 15
    assert results["node_modules"].is_stale


def test_disk_drill_down_and_quick_bloat(tmp_path):
    downloads = tmp_path / "downloads"
    temporary = tmp_path / "temp"
    logs = tmp_path / "logs"
    for directory in (downloads, temporary, logs):
        directory.mkdir()
    old_installer = downloads / "old.ISO"
    old_temp = temporary / "stale.tmp"
    for entry in (old_installer, old_temp):
        entry.write_bytes(b"old")
        timestamp = time.time() - 31 * 86400
        os.utime(entry, (timestamp, timestamp))
    (downloads / "fresh.exe").touch()
    (temporary / "fresh.tmp").touch()
    large_log = logs / "large.log"
    for entry, size in [(large_log, LOG_LIMIT + 1), (logs / "threshold.log", LOG_LIMIT)]:
        with entry.open("wb") as file:
            file.truncate(size)

    disk = scan_directory(tmp_path)
    assert disk[0].size_bytes == 2 * LOG_LIMIT + 1
    assert not any(item.deletable for item in disk)
    results = scan_quick_bloat(downloads=downloads, temp_dir=temporary, logs_under=[logs])
    assert not any(item.deletable for item in results)
    assert {item.path: item.kind for item in results} == {
        large_log: "log", old_installer: "installer", old_temp: "temp",
    }



def test_unreadable_and_vanished_branches_keep_sibling_sizes(tmp_path, monkeypatch):
    modules = tmp_path / "node_modules"
    modules.mkdir()
    (modules / "kept").write_bytes(b"abc")
    for name in ("denied", "vanished"):
        (modules / name).mkdir()
    scandir = os.scandir

    def interrupted(path):
        if path == modules / "denied":
            raise PermissionError(path)
        if path == modules / "vanished":
            raise FileNotFoundError(path)
        return scandir(path)

    monkeypatch.setattr(os, "scandir", interrupted)
    assert scan_directory(tmp_path)[0].size_bytes == 3
    assert scan_dev_junk([tmp_path], include_global_caches=False)[0].size_bytes == 3


def test_disk_scan_uses_directory_entry_sizes_for_regular_files(tmp_path, monkeypatch):
    from syspulse.scanners import disk_hog

    (tmp_path / "notes.txt").write_bytes(b"important")

    def fail_remeasure(*args, **kwargs):
        raise AssertionError("Regular files already have a no-follow size")

    monkeypatch.setattr(disk_hog, "measure", fail_remeasure)
    [item] = scan_directory(tmp_path)
    assert (item.name, item.kind, item.size_bytes, item.deletable) == ("notes.txt", "file", 9, False)


def test_overlapping_dev_roots_are_reported_once(tmp_path):
    project = tmp_path / "project"
    artifact = project / ".venv"
    artifact.mkdir(parents=True)
    results = scan_dev_junk([project, tmp_path, artifact, project], include_global_caches=False)
    assert [item.path for item in results] == [artifact]

def test_download_review_preserves_a_copy_and_checks_content(tmp_path):
    from syspulse.scanners.disk_hog import download_candidates, trash_download
    import pytest

    a = tmp_path / "a.zip"
    b = tmp_path / "b.zip"
    c = tmp_path / "c.exe"
    for path, content in ((a, b"same"), (b, b"same"), (c, b"diff")):
        path.write_bytes(content)
        old = time.time() - 31 * 86400
        os.utime(path, (old, old))
    items = {item.path: item for item in download_candidates(tmp_path)}
    assert set(items) == {b, c}
    assert items[b].keeper == a and items[c].keeper is None
    a.write_bytes(b"else")
    with pytest.raises(ValueError, match="Retained copy changed"):
        trash_download(items[b], tmp_path)
