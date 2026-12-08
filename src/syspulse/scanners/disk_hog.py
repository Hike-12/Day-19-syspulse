"""Drill into folder sizes or find common sources of disk bloat."""

import os
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

from syspulse.filesystem import inside_system, is_reparse, measure, never_cancelled, protected_roots, scan_entries

INSTALLERS = frozenset({".iso", ".msi", ".msix", ".exe", ".zip", ".dmg", ".pkg", ".deb", ".rpm", ".appimage"})
LOG_LIMIT = 50_000_000


@dataclass(frozen=True)
class DiskItem:
    name: str
    path: Path
    kind: str
    size_bytes: int
    # Disk Explorer results are informational, including old downloads and logs.
    deletable: bool = False


def _item(path: Path, kind: str, cancelled=never_cancelled) -> DiskItem | None:
    if cancelled():
        return None
    try:
        return DiskItem(path.name, path, kind, measure(path, cancelled=cancelled))
    except (OSError, ValueError):
        return None


def _rank(items) -> list[DiskItem]:
    return sorted((item for item in items if item is not None),
                  key=lambda item: (-item.size_bytes, str(item.path)))


def scan_directory(path: Path, *, workers: int = 8, cancelled=never_cancelled) -> list[DiskItem]:
    """Return sizes for immediate children, ordered largest first."""
    path = path.expanduser().absolute()
    try:
        if path.resolve(strict=True) != path:
            return []
    except (OSError, RuntimeError):
        return []
    results = []

    def directories():
        for entry, info in scan_entries(path, cancelled):
            if is_reparse(info):
                continue
            if stat.S_ISDIR(info.st_mode):
                yield Path(entry.path)
            elif stat.S_ISREG(info.st_mode):
                results.append(DiskItem(entry.name, Path(entry.path), "file", info.st_size))

    children = directories()
    with ThreadPoolExecutor(max_workers=workers) as executor:
        while batch := list(islice(children, workers * 4)):
            results.extend(executor.map(lambda child: _item(child, "directory", cancelled), batch))
    return _rank(results)


def scan_quick_bloat(
    *, logs_under: list[Path] | None = None, downloads: Path | None = None,
    temp_dir: Path | None = None, include_downloads: bool = False, cancelled=never_cancelled,
) -> list[DiskItem]:
    """Find old temp entries and installers, and logs over 50 MB."""
    include_downloads = include_downloads or downloads is not None
    downloads = (downloads if downloads is not None else Path.home() / "Downloads").expanduser().absolute()
    if temp_dir is None:
        if os.name == "nt":
            local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
            temp_dir = local / "Temp"
        else:
            temp_dir = Path("/tmp")
    temp_dir = temp_dir.expanduser().absolute()
    cutoff = time.time() - 14 * 86400
    candidates: dict[Path, DiskItem] = {}
    seen: set[tuple[Path, str]] = set()
    pending = [(temp_dir, "temp")]
    if include_downloads:
        pending.append((downloads, "installer"))
    pending.extend((root.expanduser().absolute(), "log")
                   for root in (logs_under if logs_under is not None else ([downloads] if include_downloads else [])))
    roots = set(pending)
    protected = {path for directory, _ in roots for path in protected_roots(directory.anchor)}
    while pending and not cancelled():
        directory, kind = pending.pop()
        if (directory, kind) in seen or directory in protected:
            continue
        if (directory, kind) in roots:
            try:
                if directory.resolve(strict=True) != directory or inside_system(directory):
                    continue
            except (OSError, RuntimeError):
                continue
        seen.add((directory, kind))
        for entry, info in scan_entries(directory, cancelled):
            if is_reparse(info) or stat.S_ISLNK(info.st_mode):
                continue
            is_dir = stat.S_ISDIR(info.st_mode)
            is_file = stat.S_ISREG(info.st_mode)
            if kind == "log":
                # Windows volume mount points were excluded as reparse points above.
                if is_dir and (os.name == "nt" or not os.path.ismount(entry.path)):
                    pending.append((Path(entry.path), kind))
                if not (is_file and info.st_size > LOG_LIMIT and entry.name.lower().endswith(".log")):
                    continue
            elif kind == "installer":
                if not (is_file and info.st_mtime < time.time() - 30 * 86400
                        and os.path.splitext(entry.name)[1].lower() in INSTALLERS):
                    continue
            elif not ((is_file or is_dir) and info.st_mtime < cutoff
                      and (os.name == "nt" or info.st_uid == os.getuid())):
                continue
            path = Path(entry.path)
            item = _item(path, kind, cancelled) if is_dir else DiskItem(entry.name, path, kind, info.st_size)
            if item is not None:
                candidates[path] = item
    return _rank(candidates.values())

@dataclass(frozen=True)
class DownloadCandidate:
    path: Path
    size: int
    modified: int
    keeper: Path | None = None


def _digest(path):
    import hashlib
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def download_candidates(directory, cancelled=never_cancelled):
    """Hash only size collisions and retain one named copy of each duplicate."""
    groups = {}
    pending = [directory]
    if directory.resolve() != directory:
        return []
    while pending and not cancelled():
        for entry, info in scan_entries(pending.pop(), cancelled):
            if is_reparse(info) or stat.S_ISLNK(info.st_mode):
                continue
            path = Path(entry.path)
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif stat.S_ISREG(info.st_mode) and info.st_size:
                groups.setdefault(info.st_size, []).append(DownloadCandidate(path, info.st_size, info.st_mtime_ns))
    results = []
    cutoff = (time.time() - 30 * 86400) * 1e9
    for group in groups.values():
        keepers = {}
        retained = set()
        singles = []
        for item in sorted(group, key=lambda item: str(item.path)):
            if cancelled():
                return []
            if len(group) > 1:
                try:
                    digest = _digest(item.path)
                except OSError:
                    continue
                if digest in keepers:
                    retained.add(keepers[digest])
                    results.append(DownloadCandidate(item.path, item.size, item.modified, keepers[digest]))
                    continue
                keepers[digest] = item.path
            singles.append(item)
        results.extend(item for item in singles if item.path not in retained and item.modified < cutoff
                       and item.path.suffix.lower() in {".exe", ".msi", ".iso", ".zip"})
    return results


def trash_download(item, directory):
    from send2trash import send2trash
    for path in (item.path, item.keeper):
        if path is not None and (not path.is_relative_to(directory) or path.resolve(strict=True) != path):
            raise ValueError("Download location changed")
    info = item.path.lstat()
    if (info.st_size, info.st_mtime_ns) != (item.size, item.modified):
        raise ValueError("Download changed")
    if item.keeper and _digest(item.keeper) != _digest(item.path):
        raise ValueError("Retained copy changed")
    send2trash(str(item.path))
