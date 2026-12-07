"""Plan cleanup without side effects, and require confirmation to execute it."""

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from send2trash import send2trash

from syspulse.filesystem import check_cleanup_path, measure


@dataclass(frozen=True)
class CleanupItem:
    path: Path
    size_bytes: int
    _identity: tuple[int, int, int] | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class CleanupResult:
    items: tuple[CleanupItem, ...]
    dry_run: bool

    @property
    def size_bytes(self) -> int:
        return sum(item.size_bytes for item in self.items)


def _identity(path: Path) -> tuple[int, int, int]:
    info = path.lstat()
    return info.st_dev, info.st_ino, info.st_mtime_ns


def _check_item(item: CleanupItem) -> Path:
    path = check_cleanup_path(item.path)
    if _identity(path) != item._identity:
        raise ValueError(f"Cleanup target changed: {path}")
    return path


def _remove(items: tuple[CleanupItem, ...], permanent: bool) -> CleanupResult:
    for item in items:
        path = _check_item(item)
        if not permanent:
            send2trash(str(path))
        elif path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    return CleanupResult(items, dry_run=False)


def apply_cleanup(plan: CleanupResult, *, confirmed: bool = False, permanent: bool = False) -> CleanupResult:
    """Apply a dry-run plan after checking for changed targets and byte totals."""
    if not confirmed:
        raise PermissionError("Cleanup requires explicit confirmation")
    if not plan.dry_run:
        raise ValueError("Cleanup requires a dry-run plan")
    for item in plan.items:
        path = _check_item(item)
        if measure(path, cleanup=True) != item.size_bytes:
            raise ValueError(f"Cleanup target size changed: {path}")
    return _remove(plan.items, permanent)


def cleanup(
    paths: Iterable[Path], *, dry_run: bool = False, permanent: bool = False,
    confirmed: bool = False,
) -> CleanupResult:
    """Count logical file bytes or remove the selected targets after confirmation.

    Filesystem errors propagate. A multi-target operation can partially succeed.
    """
    if not dry_run and not confirmed:
        raise PermissionError("Cleanup requires explicit confirmation")
    targets = dict.fromkeys(check_cleanup_path(path) for path in paths)
    items = []
    for path in targets:
        if not any(parent in targets for parent in path.parents):
            identity = _identity(path)
            items.append(CleanupItem(path, measure(path, cleanup=True), identity))
    if dry_run:
        return CleanupResult(tuple(items), dry_run=True)
    return _remove(tuple(items), permanent)
