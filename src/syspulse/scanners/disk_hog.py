"""Drill into folder sizes or find common sources of disk bloat."""

import os
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from syspulse.filesystem import check_cleanup_path, inside_system, is_reparse, measure

INSTALLERS = frozenset({".iso", ".msi", ".msix", ".exe", ".dmg", ".pkg", ".deb", ".rpm", ".appimage"})
LOG_LIMIT = 50_000_000


@dataclass(frozen=True)
class DiskItem:
    name: str
    path: Path
    kind: str
    size_bytes: int
    deletable: bool


def _deletable(path: Path) -> bool:
    try:
        check_cleanup_path(path)
    except (OSError, ValueError, RuntimeError):
        return False
    return True


def _item(path: Path, kind: str) -> DiskItem | None:
    try:
        return DiskItem(path.name, path, kind, measure(path), _deletable(path))
    except (OSError, ValueError):
        return None


def _rank(items) -> list[DiskItem]:
    return sorted((item for item in items if item is not None),
                  key=lambda item: (-item.size_bytes, str(item.path)))


def scan_directory(path: Path, *, workers: int = 8) -> list[DiskItem]:
    """Return sizes for immediate children, ordered largest first."""
    path = path.expanduser().resolve(strict=True)
    with os.scandir(path) as entries:
        children = [(Path(entry.path), "directory" if entry.is_dir(follow_symlinks=False) else "file")
                    for entry in entries]
    if not children:
        return []
    paths, kinds = zip(*children)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        return _rank(executor.map(_item, paths, kinds))


def scan_quick_bloat(
    *, logs_under: list[Path] | None = None, downloads: Path | None = None,
    temp_dir: Path | None = None,
) -> list[DiskItem]:
    """Find old temp entries and installers, and logs over 50 MB."""
    downloads = (downloads if downloads is not None else Path.home() / "Downloads").expanduser().resolve()
    if temp_dir is None:
        if os.name == "nt":
            local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
            temp_dir = local / "Temp"
        else:
            temp_dir = Path("/tmp")
    temp_dir = temp_dir.expanduser().resolve()
    cutoff = time.time() - 14 * 86400
    candidates: dict[Path, str] = {}
    seen: set[tuple[Path, str]] = set()
    pending = [(temp_dir, "temp"), (downloads, "installer")]
    pending.extend((root.expanduser().resolve(), "log")
                   for root in (logs_under if logs_under is not None else [downloads]))
    while pending:
        directory, kind = pending.pop()
        if (directory, kind) in seen or inside_system(directory):
            continue
        seen.add((directory, kind))
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if is_reparse(info) or stat.S_ISLNK(info.st_mode):
                        continue
                    path = Path(entry.path)
                    is_dir = stat.S_ISDIR(info.st_mode)
                    is_file = stat.S_ISREG(info.st_mode)
                    if kind == "log" and is_dir and not os.path.ismount(path):
                        pending.append((path, kind))
                    elif kind == "log" and is_file and path.suffix.lower() == ".log" and info.st_size > LOG_LIMIT:
                        candidates[path] = kind
                    elif kind == "installer" and is_file and info.st_mtime < cutoff and path.suffix.lower() in INSTALLERS:
                        candidates[path] = kind
                    elif (kind == "temp" and (is_file or is_dir) and info.st_mtime < cutoff
                          and (os.name == "nt" or info.st_uid == os.getuid())):
                        candidates[path] = kind
        except OSError:
            continue
    return _rank(_item(path, kind) for path, kind in candidates.items() if _deletable(path))
