"""Shared filesystem traversal and cleanup boundaries."""

import os
import stat
from functools import lru_cache
from pathlib import Path


VCS_NAMES = frozenset({".git", ".hg", ".svn", ".bzr"})


def excluded_dev_directory(name: str) -> bool:
    name = name.casefold()
    return (name in VCS_NAMES or name in {".trash", ".trashes", "$recycle.bin", "system volume information"}
            or (name.startswith(".trash-") and name[7:].isdecimal()))


@lru_cache
def protected_roots(anchor: str) -> tuple[Path, ...]:
    if os.name == "nt":
        drive = Path(anchor)
        names = ("Windows", "Program Files", "Program Files (x86)", "ProgramData")
        roots = [drive / name for name in names]
        for key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
            if os.environ.get(key):
                roots.append(Path(os.environ[key]))
    else:
        roots = list(map(Path, ("/System", "/usr", "/bin", "/sbin", "/etc", "/lib",
                                "/lib64", "/boot", "/dev", "/proc", "/sys", "/var",
                                "/root", "/run", "/opt", "/Library")))
    if os.name == "posix":
        data_home = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        roots.append(data_home / "Trash")
    return tuple(root.resolve() for root in roots)


def inside_system(path: Path) -> bool:
    return any(path.is_relative_to(root) for root in protected_roots(path.anchor))


def check_cleanup_path(path: Path) -> Path:
    if ".." in path.parts:
        raise ValueError(f"Cleanup requires a direct path: {path}")
    path = Path(os.path.abspath(path.expanduser()))
    actual = path.resolve(strict=True)
    if path != actual or is_reparse(path.lstat()):
        raise ValueError(f"Cleanup requires a direct path: {path}")
    protected = (*protected_roots(path.anchor), Path.home().resolve(), Path.cwd().resolve())
    if (os.path.ismount(path) or inside_system(path) or any(excluded_dev_directory(part) for part in path.parts)
            or any(root.is_relative_to(path) for root in protected)):
        raise ValueError(f"Protected cleanup path: {path}")
    return path


def is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def never_cancelled() -> bool:
    return False


def scan_entries(directory, cancelled=never_cancelled, *, strict=False, directories_only=False):
    try:
        root = directory.lstat()
        if is_reparse(root) or not stat.S_ISDIR(root.st_mode):
            if strict:
                raise ValueError(f"Directory changed: {directory}")
            return
        with os.scandir(directory) as entries:
            for entry in entries:
                if cancelled():
                    return
                try:
                    if directories_only and not entry.is_dir(follow_symlinks=False):
                        continue
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    if strict:
                        raise
                    continue
                yield entry, info
    except OSError:
        if strict:
            raise


def measure(path: Path, *, cleanup: bool = False, cancelled=never_cancelled) -> int:
    """Count logical bytes in regular files, without following links or mounts."""
    root = path.lstat()
    if stat.S_ISREG(root.st_mode) and not is_reparse(root):
        return root.st_size
    if not stat.S_ISDIR(root.st_mode) or is_reparse(root):
        raise ValueError(f"Unsupported file type: {path}")
    total = 0
    pending = [path]
    while pending and not cancelled():
        for entry, info in scan_entries(pending.pop(), cancelled, strict=cleanup):
            if stat.S_ISLNK(info.st_mode):
                continue
            # Windows DirEntry.stat() reports zero for st_dev.
            if is_reparse(info) or (os.name != "nt" and info.st_dev != root.st_dev):
                if cleanup:
                    raise ValueError(f"Cleanup target crosses a filesystem boundary: {entry.path}")
                continue
            if stat.S_ISDIR(info.st_mode):
                if cleanup and os.path.ismount(entry.path):
                    raise ValueError(f"Cleanup target contains a mount: {entry.path}")
                pending.append(Path(entry.path))
            elif stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total
