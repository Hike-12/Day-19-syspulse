"""Plan Windows maintenance against known tool layouts in local OS folders."""

import hashlib
import os
import re
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import psutil
from send2trash import send2trash

from syspulse.cleaner import _check_version_control
from syspulse.filesystem import is_reparse, scan_entries
from syspulse.scanners.dev_junk import STALE_DAYS


PIP = "pip HTTP cache"
NPM = "npm package cache"
TEMP = "Temporary files"
_HEX = re.compile(r"[0-9a-f]+")
_PIP_TEMP = re.compile(r"pip-unpack-[a-z0-9_]{8}")
_TEMP_FILE = re.compile(
    r"tmp(?:[0-9a-f]{3,8}|[0-9a-f]{32})\.tmp|"
    r"dd_(?:setup|installer|bootstrapper)_\d{14}\.log|msi[0-9a-f]{3,8}\.log", re.I,
)


@dataclass(frozen=True)
class CacheTarget:
    kind: str
    root: Path
    path: Path
    size_bytes: int
    identity: tuple[int, int, int, int]

    @property
    def label(self) -> str:
        return str(self.path)

    @property
    def recoverable(self) -> bool:
        return self.kind == TEMP


@lru_cache(maxsize=1)
def _roots() -> list[tuple[str, Path]]:
    if os.name != "nt":
        return []
    import pywintypes
    import win32api
    from win32com.shell import shell, shellcon

    try:
        local = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_LOCAL_APPDATA, 0, 0))
        windows = Path(win32api.GetWindowsDirectory())
    except (pywintypes.error, pywintypes.com_error) as error:
        raise OSError("Could not locate Windows application and temporary folders") from error
    return [
        (PIP, local / "pip" / "Cache" / "http-v2"),
        (NPM, local / "npm-cache" / "_cacache" / "content-v2" / "sha512"),
        (TEMP, local / "Temp"),
        (TEMP, windows / "Temp"),
    ]


def _safe_root(root: Path) -> bool:
    import win32file

    return (root.is_absolute() and win32file.GetDriveType(root.anchor) == win32file.DRIVE_FIXED
            and root == root.resolve(strict=True)
            and all(not is_reparse(directory.lstat()) for directory in (root, *root.parents)))


def _directory_part(kind: str, name: str, depth: int) -> bool:
    if kind == TEMP:
        return depth == 0 and _PIP_TEMP.fullmatch(name) is not None
    width, levels = (1, 5) if kind == PIP else (2, 2)
    return depth < levels and len(name) == width and _HEX.fullmatch(name) is not None


def _recognized(kind: str, parts: tuple[str, ...]) -> bool:
    *parents, name = parts
    if not all(_directory_part(kind, part, depth) for depth, part in enumerate(parents)):
        return False
    if kind == TEMP:
        return (not parents and _TEMP_FILE.fullmatch(name) is not None
                or len(parents) == 1 and name.lower().endswith(".whl"))
    if kind == NPM:
        return len(parents) == 2 and len(name) == 124 and _HEX.fullmatch(name) is not None
    digest = name.removesuffix(".body")
    return (len(parents) == 5 and name.endswith(".body") and len(digest) == 56
            and _HEX.fullmatch(digest) is not None and digest.startswith("".join(parents)))


def _stale_regular(info: os.stat_result, cutoff: float) -> bool:
    return (stat.S_ISREG(info.st_mode) and not is_reparse(info) and info.st_mtime < cutoff
            and info.st_atime < cutoff and info.st_size > 0)


def _identity(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _active_managers() -> set[str]:
    active = set()
    for proc in psutil.process_iter(["name"]):
        name = (proc.info["name"] or "").lower().removesuffix(".exe")
        if re.fullmatch(r"pip(?:\d+(?:\.\d+)*)?", name):
            active.add(PIP)
        if name in {"npm", "pnpm", "yarn", "bun"}:
            active.add(NPM)
        if name not in {"python", "pythonw", "node"} or proc.pid == os.getpid():
            continue
        try:
            args = [arg.casefold().replace("\\", "/") for arg in proc.cmdline()]
        except psutil.NoSuchProcess:
            continue
        except (psutil.AccessDenied, OSError):
            # An unreadable candidate may be installing from the current user's cache.
            active.add(NPM if name == "node" else PIP)
            continue
        if name == "node" and any(arg.rsplit("/", 1)[-1] in
                                  {"npm-cli.js", "npx-cli.js", "yarn.js", "pnpm.cjs"} for arg in args):
            active.add(NPM)
        if name.startswith("python") and ("pip" in args or any(arg.endswith("/pip.exe") for arg in args)):
            active.add(PIP)
    return active


@lru_cache(maxsize=1)
def _busy_during_apply(second: int) -> set[str]:
    # One process census per second across a batch; each file is also opened
    # without sharing immediately before eviction.
    return _active_managers()


def _require_inactive(target: CacheTarget) -> None:
    manager = PIP if target.kind == TEMP and target.path.parent != target.root else target.kind
    if manager != TEMP and manager in _busy_during_apply(int(time.monotonic())):
        raise ValueError(f"{manager} is in use")


@contextmanager
def _exclusive_file(path: Path, *, deleting: bool = False):
    """Use the same open file for identity checks and cache eviction."""
    import msvcrt
    import pywintypes
    import win32con
    import win32file

    handle = None
    try:
        access = win32con.GENERIC_READ | (win32con.DELETE if deleting else 0)
        handle = win32file.CreateFile(str(path), access, 0, None, win32con.OPEN_EXISTING,
                                      win32file.FILE_FLAG_OPEN_REPARSE_POINT, None)
        resolved = win32file.GetFinalPathNameByHandle(handle, 0)
        if Path(resolved.removeprefix("\\\\?\\")) != path:
            raise ValueError(f"Indirect cache path: {path}")
        fd = msvcrt.open_osfhandle(handle.Detach(), os.O_RDONLY | os.O_BINARY)
        with os.fdopen(fd, "rb") as stream:
            yield stream
    except pywintypes.error as error:
        raise OSError(error.winerror, error.strerror, str(path)) from error
    finally:
        if handle:
            handle.Close()


def _owns_temp(stream) -> bool:
    import msvcrt
    import win32api
    import win32con
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
    finally:
        token.Close()
    security = win32security.GetSecurityInfo(msvcrt.get_osfhandle(stream.fileno()),
                                             win32security.SE_FILE_OBJECT,
                                             win32security.OWNER_SECURITY_INFORMATION)
    return security.GetSecurityDescriptorOwner() == sid


def _inspect(kind: str, root: Path, path: Path, cutoff: float) -> CacheTarget:
    parts = path.relative_to(root).parts
    if not parts or not _recognized(kind, parts):
        raise ValueError("Unknown cache layout")
    if kind == PIP:
        meta = path.with_suffix("")
        info = meta.lstat()
        if not stat.S_ISREG(info.st_mode) or is_reparse(info) or info.st_mtime >= cutoff:
            raise ValueError("Pip metadata changed")
        with _exclusive_file(meta) as metadata:
            if metadata.read(5) != b"cc=4,":
                raise ValueError("Unrecognized pip cache metadata")
    with _exclusive_file(path) as stream:
        info = os.fstat(stream.fileno())
        if not _stale_regular(info, cutoff) or info.st_nlink != 1:
            raise ValueError("Recent, shared or nonregular file")
        if kind == TEMP and not _owns_temp(stream):
            raise ValueError("Temporary file belongs to another account")
        if kind == TEMP and path.suffix.lower() == ".whl" and stream.read(4) != b"PK\x03\x04":
            raise ValueError("Unrecognized wheel archive")
    return CacheTarget(kind, root, path, info.st_size, _identity(info))


def discover_caches() -> tuple[list[CacheTarget], list[str]]:
    if os.name != "nt":
        return [], ["Windows application cache and Temp cleanup is available on Windows."]
    active = _active_managers()
    notes = [f"{kind} skipped while its package manager may be active." for kind in sorted(active)]
    results = []
    cutoff = time.time() - STALE_DAYS * 86400
    for kind, root in _roots():
        if kind in active:
            continue
        targets = []
        try:
            if not _safe_root(root):
                continue
            pending = [(root, 0)]
            while pending:
                folder, depth = pending.pop()
                for entry, info in scan_entries(folder):
                    if is_reparse(info):
                        continue
                    if stat.S_ISDIR(info.st_mode) and _directory_part(kind, entry.name, depth):
                        if kind != TEMP or PIP not in active:
                            pending.append((Path(entry.path), depth + 1))
                    elif _stale_regular(info, cutoff):
                        try:
                            target = _inspect(kind, root, Path(entry.path), cutoff)
                        except (OSError, ValueError):
                            continue
                        targets.append(target)
            _check_version_control(target.path for target in targets)
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as error:
            notes.append(f"{root}: {error}")
            continue
        results.extend(targets)
    return results, notes


def remove_cache(target: CacheTarget) -> None:
    if (target.kind, target.root) not in _roots() or not _safe_root(target.root):
        raise ValueError("Cache root changed")
    _require_inactive(target)
    cutoff = time.time() - STALE_DAYS * 86400
    for parent in target.path.relative_to(target.root).parents:
        if is_reparse((target.root / parent).lstat()):
            raise ValueError("Cache path crosses a reparse point")
    _check_version_control([target.path])
    if _inspect(target.kind, target.root, target.path, cutoff) != target:
        raise ValueError(f"Cache file changed: {target.path}")
    if target.recoverable:
        if getattr(send2trash, "__module__", "") == "send2trash.win.legacy":
            raise OSError("The native Windows Recycle Bin backend is required")
        send2trash(str(target.path))
        return

    import msvcrt
    import win32file

    with _exclusive_file(target.path, deleting=True) as stream:
        if _identity(os.fstat(stream.fileno())) != target.identity:
            raise ValueError(f"Cache file changed: {target.path}")
        if target.kind == NPM:
            expected = "".join(target.path.relative_to(target.root).parts)
            if hashlib.file_digest(stream, "sha512").hexdigest() != expected:
                raise ValueError(f"npm cache integrity mismatch: {target.path}")
        _require_inactive(target)
        handle = msvcrt.get_osfhandle(stream.fileno())
        win32file.SetFileInformationByHandle(handle, win32file.FileDispositionInfo, True)
