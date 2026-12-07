"""Process snapshots and guarded process controls."""

import json
import os
import re
import tempfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from threading import Lock

import psutil

DEV_NAMES = frozenset({"python", "pythonw", "node", "uvicorn", "vite", "pytest", "esbuild"})
PROTECTED_NAMES = frozenset({
    "system", "system idle process", "registry", "init", "systemd", "launchd",
    "explorer", "winlogon", "csrss", "lsass", "services", "svchost", "smss",
    "dwm", "wininit", "taskhostw", "gnome-shell", "plasmashell",
})
_WHITELIST_LOCK = Lock()


def _name(value: str) -> str:
    return PureWindowsPath(value).name.casefold().removesuffix(".exe")


def _is_dev(name: str) -> bool:
    name = _name(name)
    return name in DEV_NAMES or re.fullmatch(r"pythonw?\d+(?:\.\d+)*", name) is not None


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    cmdline: tuple[str, ...]
    rss_mb: float | None
    cpu_pct: float | None
    status: str
    listening_ports: tuple[int, ...] | None
    create_time: float
    is_orphaned_or_zombie_dev: bool
    is_memory_hog: bool


def _listening_ports() -> dict[int, set[int]] | None:
    listening: dict[int, set[int]] = defaultdict(set)
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.Error, OSError):
        return None
    for connection in connections:
        if connection.pid is not None and connection.status == psutil.CONN_LISTEN and connection.laddr:
            listening[connection.pid].add(connection.laddr.port)
    return listening


def _orphaned(process: psutil.Process, status: str, by_pid: dict[int, psutil.Process]) -> bool:
    if status == psutil.STATUS_ZOMBIE:
        return True
    parent_pid = process.ppid()
    parent = by_pid.get(parent_pid)
    if parent is None:
        return True
    if os.name == "posix":
        return parent_pid == 1
    return parent.create_time() > process.create_time()


def snapshot_processes(*, include_cmdline: bool = True, cancelled: Callable[[], bool] | None = None) -> list[ProcessInfo]:
    """Sample processes. Displays can skip collecting command-line arguments."""
    ports = _listening_ports()
    results = []
    fields = ["memory_info", "status", "cpu_percent"]
    if include_cmdline:
        fields.append("cmdline")
    by_pid = {}
    for process in psutil.process_iter():
        if cancelled is not None and cancelled():
            return []
        by_pid[process.pid] = process
    for process in by_pid.values():
        if cancelled is not None and cancelled():
            return []
        try:
            with process.oneshot():
                name = process.name()
                created = process.create_time()
                data = process.as_dict(fields)
                rss = data["memory_info"].rss if data["memory_info"] is not None else None
                status = data["status"] or "unknown"
                try:
                    orphaned = _is_dev(name) and _orphaned(process, status, by_pid)
                except psutil.AccessDenied:
                    orphaned = False
                results.append(ProcessInfo(
                    process.pid, name, tuple(data.get("cmdline") or ()),
                    rss / 1_000_000 if rss is not None else None, data["cpu_percent"], status,
                    tuple(sorted(ports.get(process.pid, ()))) if ports is not None else None,
                    created, orphaned, rss is not None and rss > 500_000_000,
                ))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return results


def whitelist_file() -> Path:
    return Path.home() / ".config" / "syspulse" / "whitelist.json"


def load_whitelist(path: Path | None = None) -> frozenset[str]:
    """Read a JSON array of process names, or an object with a 'names' array."""
    path = path if path is not None else whitelist_file()
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return frozenset()
    if isinstance(value, dict):
        value = value.get("names")
    if not isinstance(value, list) or any(not isinstance(entry, str) or not _name(entry) for entry in value):
        raise ValueError("The process whitelist must contain an array of process names")
    return frozenset(_name(entry) for entry in value)


def add_to_whitelist(name: str, path: Path | None = None) -> None:
    """Protect a process name across sessions, preserving existing entries."""
    path = path if path is not None else whitelist_file()
    name = _name(name)
    if not name:
        raise ValueError("A process name is required")
    with _WHITELIST_LOCK:
        names = load_whitelist(path)
        if name in names:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".whitelist-", delete=False) as file:
            temporary_path = Path(file.name)
        try:
            temporary_path.write_text(json.dumps({"names": sorted(names | {name})}, indent=2) + "\n",
                                      encoding="utf-8")
            temporary_path.replace(path)
        finally:
            temporary_path.unlink(missing_ok=True)


def _controlled_process(info: ProcessInfo, whitelist_path: Path | None) -> psutil.Process:
    current = psutil.Process()
    if info.pid <= 1 or info.pid == current.pid or any(info.pid == parent.pid for parent in current.parents()):
        raise PermissionError(f"Protected process: PID {info.pid}")
    process = psutil.Process(info.pid)
    if process.create_time() != info.create_time:
        raise psutil.NoSuchProcess(info.pid, msg="The PID now belongs to a different process")
    if os.name == "posix":
        owner = process.uids()
        same_user = os.getuid() != 0 and owner.real == owner.effective == os.getuid()
    else:
        same_user = process.username().casefold() == current.username().casefold()
    if not same_user or _name(process.name()) in PROTECTED_NAMES | load_whitelist(whitelist_path):
        raise PermissionError(f"Protected process: PID {info.pid}")
    return process


def terminate(info: ProcessInfo, *, whitelist_path: Path | None = None) -> None:
    _controlled_process(info, whitelist_path).terminate()


def suspend(info: ProcessInfo, *, whitelist_path: Path | None = None) -> None:
    process = _controlled_process(info, whitelist_path)
    if process.status() == psutil.STATUS_STOPPED:
        raise ValueError(f"PID {info.pid} is already stopped")
    process.suspend()


def resume(info: ProcessInfo, *, whitelist_path: Path | None = None) -> None:
    process = _controlled_process(info, whitelist_path)
    if process.status() != psutil.STATUS_STOPPED:
        raise ValueError(f"PID {info.pid} is no longer stopped")
    process.resume()
