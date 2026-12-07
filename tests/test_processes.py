from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest

from syspulse.scanners import processes


@pytest.fixture
def process_target(monkeypatch):
    current = Mock(pid=200)
    current.parents.return_value = []
    current.username.return_value = "developer"
    target = Mock(pid=300)
    target.name.return_value = "node.exe"
    target.create_time.return_value = 42.0
    target.username.return_value = "developer"
    target.uids.return_value = SimpleNamespace(real=1000, effective=1000)
    if processes.os.name == "posix":
        monkeypatch.setattr(processes.os, "getuid", lambda: 1000)
    monkeypatch.setattr(processes.psutil, "Process", lambda pid=None: current if pid is None else target)
    info = processes.ProcessInfo(300, "node.exe", (), 10, 0, "sleeping", (), 42.0, True, False)
    return info, target


@pytest.mark.parametrize("action", [processes.terminate, processes.suspend, processes.resume])
def test_whitelisted_process_cannot_be_controlled(tmp_path, process_target, action):
    info, target = process_target
    whitelist = tmp_path / "whitelist.json"
    whitelist.write_text('{"names": ["NODE.EXE"]}', encoding="utf-8")

    with pytest.raises(PermissionError, match="Protected process"):
        action(info, whitelist_path=whitelist)

    getattr(target, action.__name__).assert_not_called()


def test_pid_reuse_prevents_action(tmp_path, process_target):
    info, target = process_target
    target.create_time.return_value = 43.0

    with pytest.raises(psutil.NoSuchProcess):
        processes.terminate(info, whitelist_path=tmp_path / "whitelist.json")

    target.terminate.assert_not_called()


def test_allowed_process_can_be_controlled(tmp_path, process_target):
    info, target = process_target
    processes.suspend(info, whitelist_path=tmp_path / "whitelist.json")
    target.suspend.assert_called_once_with()


@pytest.mark.parametrize(("action", "current_status"), [
    (processes.suspend, psutil.STATUS_STOPPED),
    (processes.resume, psutil.STATUS_RUNNING),
])
def test_changed_status_prevents_duplicate_signal(tmp_path, process_target, action, current_status):
    info, target = process_target
    target.status.return_value = current_status

    with pytest.raises(ValueError, match="stopped"):
        action(info, whitelist_path=tmp_path / "whitelist.json")

    getattr(target, action.__name__).assert_not_called()


@pytest.mark.parametrize("include_cmdline", [True, False])
def test_snapshot_only_requests_displayed_details(monkeypatch, include_cmdline):
    proc = Mock(pid=300)
    proc.oneshot.side_effect = nullcontext
    proc.name.return_value = "python"
    proc.create_time.return_value = 42.0
    proc.ppid.return_value = 299
    values = {"cmdline": ["python", "script.py"], "memory_info": SimpleNamespace(rss=700_000_000),
              "cpu_percent": 12.5, "status": "running"}
    proc.as_dict.side_effect = lambda fields: {field: values[field] for field in fields}
    denied = Mock(pid=301)
    denied.oneshot.side_effect = nullcontext
    denied.name.side_effect = psutil.AccessDenied(301)
    monkeypatch.setattr(psutil, "process_iter", lambda: [proc, denied])
    socket = SimpleNamespace(pid=300, status=psutil.CONN_LISTEN, laddr=SimpleNamespace(port=9000))
    connections = Mock(return_value=[socket, socket])
    monkeypatch.setattr(psutil, "net_connections", connections)

    rows = processes.snapshot_processes(include_cmdline=include_cmdline)

    connections.assert_called_once_with(kind="tcp")
    assert ("cmdline" in proc.as_dict.call_args.args[0]) == include_cmdline
    denied.as_dict.assert_not_called()
    args = ("python", "script.py") if include_cmdline else ()
    assert rows == [processes.ProcessInfo(300, "python", args, 700.0, 12.5, "running",
                                          (9000,), 42.0, True, True)]
