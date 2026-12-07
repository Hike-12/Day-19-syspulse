import subprocess
import sys
from unittest.mock import Mock

import pytest

from syspulse import optimizer, windows_memory
from syspulse.__main__ import main


def _target(cls, kind, label, size, recoverable):
    item = Mock(spec=cls)
    item.kind, item.label, item.size_bytes, item.recoverable = kind, label, size, recoverable
    return item


@pytest.fixture
def providers(monkeypatch):
    monkeypatch.setattr(optimizer, "discover_sweep", lambda extended: ([], []))
    monkeypatch.setattr(optimizer, "download_candidates", lambda directory: [])
    dev = _target(optimizer.DevTarget, "node_modules", "project/node_modules", 2000, True)
    cache = _target(optimizer.CacheTarget, "pip", "pip-cache-file", 300, False)
    docker = _target(optimizer.DockerTarget, "Docker container", "inactive-container", None, False)
    build = _target(optimizer.DockerTarget, optimizer.BUILD_CACHE, "builder-cache", 1000, False)
    mocks = {}
    for name, result in {
        "discover_dev": ([dev], []),
        "discover_caches": ([cache], []),
        "discover_docker": ([docker, build], []),
        "memory_policy": "check as administrator",
        "configure_memory": "Memory compression enabled.",
        "remove_dev": None,
        "remove_cache": None,
        "remove_docker": None,
        "remove_docker_cache": [build],
    }.items():
        mocks[name] = Mock(return_value=result)
        monkeypatch.setattr(optimizer, name, mocks[name])
    return mocks


def test_preview_shows_scope_and_bytes_without_cleanup_or_elevation(providers, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["syspulse", "optimize", "--dry-run"])
    main()
    output = capsys.readouterr().out
    for label in ("project/node_modules", "inactive-container", "pip-cache-file", "builder-cache",
                  "size unknown", "3,300 known logical bytes", "administrator"):
        assert label in output
    for name in ("configure_memory", "remove_dev", "remove_cache", "remove_docker", "remove_docker_cache"):
        providers[name].assert_not_called()


def test_full_run_applies_independent_work_after_failure(providers, capsys):
    providers["remove_dev"].side_effect = ValueError("project now open")
    assert optimizer.optimize(None, dry_run=False) == 1
    for name in ("configure_memory", "remove_dev", "remove_cache", "remove_docker", "remove_docker_cache"):
        providers[name].assert_called_once()
    output = capsys.readouterr()
    assert "project now open" in output.err
    assert "Completed 3 of 4" in output.out


def test_scoped_run_skips_global_maintenance(providers, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["syspulse", "optimize", "--path", str(tmp_path)])
    main()
    providers["discover_dev"].assert_called_once_with([tmp_path])
    providers["remove_dev"].assert_called_once()
    for name in ("discover_caches", "discover_docker", "memory_policy", "configure_memory"):
        providers[name].assert_not_called()


@pytest.mark.parametrize("dry_run", [True, False])
def test_clean_uses_deep_disk_cleanup_without_memory_changes(providers, monkeypatch, capsys, dry_run):
    monkeypatch.setattr(optimizer, "_on_windows", lambda: True)
    args = ["syspulse", "clean"]
    if dry_run:
        args.append("--dry-run")
    monkeypatch.setattr(sys, "argv", args)

    main()

    for name in ("discover_dev", "discover_caches", "discover_docker"):
        providers[name].assert_called_once()
    for name in ("memory_policy", "configure_memory"):
        providers[name].assert_not_called()
    for name in ("remove_dev", "remove_cache", "remove_docker", "remove_docker_cache"):
        assert providers[name].call_count == (0 if dry_run else 1)
    output = capsys.readouterr().out
    assert ("Dry run complete." if dry_run else "Completed 4 of 4") in output


def test_scan_and_all_preview_use_same_roots_and_never_delete(providers, monkeypatch, capsys):
    discover = Mock(return_value=([], []))
    remove = Mock()
    monkeypatch.setattr(optimizer, "discover_sweep", discover)
    monkeypatch.setattr(optimizer, "evict_sweep", remove)
    for argv in (["scan"], ["clean", "--all", "--yes", "--dry-run"]):
        monkeypatch.setattr(sys, "argv", ["syspulse", *argv])
        main()
        output = capsys.readouterr().out
        assert "Browser & VS Code Caches" in output and "Duplicates" in output
        discover.assert_called_with(True)
    remove.assert_not_called()
    providers["remove_cache"].assert_not_called()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows memory policy")
def test_memory_setting_already_enabled(monkeypatch):
    run = Mock(return_value=subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(windows_memory.subprocess, "run", run)
    assert windows_memory.memory_policy() == "enabled"
    command = run.call_args.args[0]
    assert "Enable-MMAgent" not in command[-1]
    assert "Get-MMAgent" in command[-1]
