import asyncio
import os
import py_compile
import time
from threading import Event
from unittest.mock import ANY, Mock

import psutil
from textual.widgets import DataTable, Static

from syspulse import cleaner
from syspulse.app import DecisionScreen, PreviewScreen, SysPulseApp
from syspulse.scanners import processes


def test_keyboard_tabs_disk_navigation_and_dry_run(tmp_path, monkeypatch):
    project = tmp_path / ("project" * 10)
    modules = project / "node_modules"
    modules.mkdir(parents=True)
    (project / "package.json").write_text("{}")
    (project / "package-lock.json").write_text("{}")
    package = modules / "demo"
    package.mkdir()
    payload = package / "package.json"
    payload.write_bytes(b"{   }\n")
    stale = time.time() - 15 * 86400
    os.utime(modules, (stale, stale))
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    quick_scan = Mock(return_value=[])
    monkeypatch.setattr("syspulse.app.scan_quick_bloat", quick_scan)
    monkeypatch.setattr(processes, "snapshot_processes", lambda **kwargs: [])
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test(size=(145, 40)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.resize_terminal(100, 30)
            await pilot.pause()
            table = app.query_one("#dev-table", DataTable)
            assert table.row_count == 1
            label = table.get_cell(str(modules), "path").plain
            assert "..." in label and label.endswith("node_modules")
            assert table.max_scroll_x == 0, (app.size, table.columns["path"].width, table.virtual_size, label)
            await pilot.press("a")
            assert not app.selection
            await pilot.press("space")
            assert "Selected: 1 item" in str(app.query_one("#selection-summary", Static).content)
            assert table.get_cell(str(modules), "selected") == "[x]"
            await pilot.press("d")
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert isinstance(app.screen, DecisionScreen)
            assert "6 B" in app.screen.body
            assert str(modules) in str(app.screen.query_one("#confirm-targets Static", Static).content)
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
            quick_scan.assert_called_once_with(logs_under=[tmp_path], cancelled=ANY)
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
    assert payload.read_bytes() == b"{   }\n"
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
        async with app.run_test(size=(100, 30)) as pilot:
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
    source = tmp_path / "test.py"
    source.write_text("value = 42\n")
    py_compile.compile(str(source), doraise=True)
    stale = time.time() - 15 * 86400
    os.utime(target, (stale, stale))
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test(size=(100, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.press("a", "d")
            await app.workers.wait_for_complete()
            await pilot.pause()
            trash.assert_not_called()
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            trash.assert_called_once_with(str(target))

    asyncio.run(exercise())


def test_live_ram_keeps_scrolled_cursor(tmp_path, monkeypatch):
    items = [processes.ProcessInfo(pid, "worker", (), pid, 0, "sleeping", (), 1, False, False)
             for pid in range(100, 200)]
    monkeypatch.setattr(processes, "snapshot_processes", lambda **kwargs: items)
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test(size=(100, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.press("3")
            await app.workers.wait_for_complete()
            table = app._table("ram")
            table.move_cursor(row=60, animate=False)
            await pilot.pause()
            key, offset = app._current_key(table), table.scroll_offset
            assert offset.y > 0
            items.pop(0)
            app._show_process_sample(items)
            await pilot.pause()
            assert app._current_key(table) == key
            assert table.scroll_offset == offset

    asyncio.run(exercise())


def test_rescan_cancels_inflight_worker(tmp_path, monkeypatch):
    started, stopped = Event(), Event()

    def scan(paths, *, include_global_caches, cancelled):
        if not started.is_set():
            started.set()
            deadline = time.monotonic() + 4
            while not cancelled() and time.monotonic() < deadline:
                time.sleep(0.01)
            if cancelled():
                stopped.set()
        return []

    monkeypatch.setattr("syspulse.app.scan_dev_junk", scan)
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test(size=(100, 30)) as pilot:
            assert await asyncio.to_thread(started.wait, 2)
            await pilot.press("r")
            assert await asyncio.to_thread(stopped.wait, 2)
            await app.workers.wait_for_complete()

    asyncio.run(exercise())


def test_read_only_artifact_cannot_be_selected(tmp_path, monkeypatch):
    dist = tmp_path / "dist"
    dist.mkdir()
    document = dist / "draft.txt"
    document.write_text("keep")
    stale = time.time() - 15 * 86400
    os.utime(dist, (stale, stale))
    trash = Mock()
    monkeypatch.setattr(cleaner, "send2trash", trash)
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test(size=(100, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.press("space", "a", "d", "enter")
            assert not app.selection and not app.cleaning
            assert app.screen is app.dashboard

    asyncio.run(exercise())
    trash.assert_not_called()
    assert document.read_text() == "keep"


def test_system_metrics_continue_during_slow_process_sample(tmp_path, monkeypatch):
    started, release = Event(), Event()

    def slow_sample(*, include_cmdline, cancelled):
        started.set()
        release.wait(5)
        return []

    cpu = Mock(return_value=17.0)
    monkeypatch.setattr(psutil, "cpu_percent", cpu)
    monkeypatch.setattr(processes, "snapshot_processes", slow_sample)
    app = SysPulseApp([tmp_path], include_global_caches=False)

    async def exercise():
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.press("3")
            assert await asyncio.to_thread(started.wait, 2)
            try:
                await pilot.pause()
                cpu.return_value = 49.5
                app._poll()
                await pilot.pause()
                status = app.query_one("#system-status", Static)
                assert "49.5%" in str(status.content)
                assert app.sampling_processes
            finally:
                release.set()
            await app.workers.wait_for_complete()

    asyncio.run(exercise())
