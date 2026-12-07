import asyncio
import os
import time
from unittest.mock import Mock

import psutil
from textual.widgets import DataTable, Static

from syspulse import cleaner
from syspulse.app import DecisionScreen, PreviewScreen, SysPulseApp
from syspulse.scanners import processes


def test_keyboard_tabs_disk_navigation_and_dry_run(tmp_path, monkeypatch):
    project = tmp_path / "project"
    modules = project / "node_modules"
    modules.mkdir(parents=True)
    payload = modules / "example.js"
    payload.write_bytes(b"123456")
    stale = time.time() - 15 * 86400
    os.utime(modules, (stale, stale))
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    quick_scan = Mock(return_value=[])
    monkeypatch.setattr("syspulse.app.scan_quick_bloat", quick_scan)
    monkeypatch.setattr(processes, "snapshot_processes", lambda: [])
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test() as pilot:
            await app.workers.wait_for_complete()
            table = app.query_one("#dev-table", DataTable)
            assert table.row_count == 1
            await pilot.press("space")
            assert table.get_cell(str(modules), "selected") == "[x]"
            await pilot.press("space", "a", "d")
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert isinstance(app.screen, DecisionScreen)
            assert "6 B" in app.screen.body
            await pilot.press("n")
            assert isinstance(app.screen, PreviewScreen)
            assert app.screen.plan.size_bytes == 6
            await pilot.press("escape", "2")
            await app.workers.wait_for_complete()
            assert app.active_tab == "disk"
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            assert app.disk_path == project
            await pilot.press("backspace")
            await app.workers.wait_for_complete()
            assert app.disk_path == tmp_path
            await pilot.press("t")
            await app.workers.wait_for_complete()
            assert app.quick_bloat
            quick_scan.assert_called_once_with(logs_under=[tmp_path])
            await pilot.press("3")
            assert app.active_tab == "ram"
            await pilot.press("1")
            assert app.active_tab == "dev"
            await pilot.press("d")
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert isinstance(app.screen, DecisionScreen)
            await pilot.press("escape")
            assert not isinstance(app.screen, DecisionScreen)

    asyncio.run(exercise())
    assert payload.read_bytes() == b"123456"
    trash.assert_not_called()


def test_live_ram_filters_confirmation_pause_and_whitelist(tmp_path, monkeypatch):
    zombie = processes.ProcessInfo(400, "node", (), 100, 0, "sleeping", (), 1, True, False)
    hog = processes.ProcessInfo(500, "renderer", (), 600, 15, "sleeping", (8080,), 2, False, True)
    snapshot = Mock(return_value=[zombie, hog])
    terminate = Mock()
    suspend = Mock()
    resume = Mock()
    monkeypatch.setattr(processes, "snapshot_processes", snapshot)
    monkeypatch.setattr(processes, "terminate", terminate)
    monkeypatch.setattr(processes, "suspend", suspend)
    monkeypatch.setattr(processes, "resume", resume)
    whitelist = tmp_path / "whitelist.json"
    app = SysPulseApp([tmp_path], include_global_caches=False, whitelist_path=whitelist)

    async def exercise():
        async with app.run_test() as pilot:
            await app.workers.wait_for_complete()
            await pilot.press("3")
            await app.workers.wait_for_complete()
            table = app.query_one("#ram-table", DataTable)
            assert table.row_count == 2
            assert "SSD FREE" in str(app.query_one("#system-status", Static).content)
            await pilot.press("f")
            assert table.row_count == 1
            assert app._current_key(table) == "400:1"
            await pilot.press("f", "x")
            assert isinstance(app.screen, DecisionScreen)
            assert "PID 500" in app.screen.body
            samples = snapshot.call_count
            await pilot.pause(1.6)
            assert snapshot.call_count == samples
            terminate.assert_not_called()
            await pilot.press("escape", "z")
            await app.workers.wait_for_complete()
            suspend.assert_called_once_with(hog, whitelist_path=whitelist)
            stopped = processes.ProcessInfo(500, "renderer", (), 600, 0, psutil.STATUS_STOPPED,
                                            (), 2, False, True)
            snapshot.return_value = [zombie, stopped]
            await pilot.pause(1.6)
            await app.workers.wait_for_complete()
            await pilot.press("z")
            await app.workers.wait_for_complete()
            resume.assert_called_once_with(stopped, whitelist_path=whitelist)
            await pilot.press("w")
            await app.workers.wait_for_complete()
            assert processes.load_whitelist(whitelist) == {"renderer"}
            await pilot.press("x", "enter")
            await app.workers.wait_for_complete()
            terminate.assert_called_once_with(stopped, whitelist_path=whitelist)

    asyncio.run(exercise())


def test_enter_in_cleanup_confirmation_uses_trash(tmp_path, monkeypatch):
    target = tmp_path / "__pycache__"
    target.mkdir()
    (target / "test.pyc").write_bytes(b"example")
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test() as pilot:
            await app.workers.wait_for_complete()
            await pilot.press("space", "d")
            await app.workers.wait_for_complete()
            await pilot.pause()
            trash.assert_not_called()
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            trash.assert_called_once_with(str(target))

    asyncio.run(exercise())
