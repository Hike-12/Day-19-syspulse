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
