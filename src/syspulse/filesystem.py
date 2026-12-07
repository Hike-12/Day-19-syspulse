"""Shared filesystem traversal and cleanup boundaries."""

import os
import stat
from functools import lru_cache
from pathlib import Path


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
    return tuple(root.resolve() for root in roots)


def inside_system(path: Path) -> bool:
    return any(path.is_relative_to(root) for root in protected_roots(path.anchor))


def check_cleanup_path(path: Path) -> Path:
    path = Path(os.path.abspath(path.expanduser()))
    actual = path.resolve(strict=True)
    if path != actual or is_reparse(path.lstat()):
        raise ValueError(f"Cleanup requires a direct path: {path}")
    protected = (*protected_roots(path.anchor), Path.home().resolve(), Path.cwd().resolve())
    if (os.path.ismount(path) or inside_system(path)
            or any(root.is_relative_to(path) for root in protected)):
        raise ValueError(f"Protected cleanup path: {path}")
    return path


def is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def measure(path: Path, *, cleanup: bool = False) -> int:
    """Count logical bytes in regular files, without following links or mounts."""
    root = path.lstat()
    if stat.S_ISREG(root.st_mode) and not is_reparse(root):
        return root.st_size
    if not stat.S_ISDIR(root.st_mode) or is_reparse(root):
        raise ValueError(f"Unsupported file type: {path}")
    total = 0
    pending = [path]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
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
