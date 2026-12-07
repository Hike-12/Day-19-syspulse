import os
import time

from syspulse.scanners.dev_junk import scan_dev_junk
from syspulse.scanners.disk_hog import LOG_LIMIT, scan_directory, scan_quick_bloat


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
        timestamp = time.time() - 15 * 86400
        os.utime(entry, (timestamp, timestamp))
    (downloads / "fresh.exe").touch()
    (temporary / "fresh.tmp").touch()
    large_log = logs / "large.log"
    for entry, size in [(large_log, LOG_LIMIT + 1), (logs / "threshold.log", LOG_LIMIT)]:
        with entry.open("wb") as file:
            file.truncate(size)

    assert scan_directory(tmp_path)[0].size_bytes == 2 * LOG_LIMIT + 1
    results = scan_quick_bloat(downloads=downloads, temp_dir=temporary, logs_under=[logs])
    assert {item.path: item.kind for item in results} == {
        large_log: "log", old_installer: "installer", old_temp: "temp",
    }
