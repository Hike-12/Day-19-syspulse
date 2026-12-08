"""Preview and run independent maintenance operations in one pass."""

import os
import subprocess
import shutil
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil
from rich.console import Console
from rich.filesize import decimal
from rich.text import Text
from rich.table import Table
from syspulse.cache_cleanup import PACKAGE, BROWSER, SYSTEM, GPU, discover_sweep, evict_sweep
from syspulse.scanners.disk_hog import download_candidates, trash_download

from syspulse.cache_cleanup import CacheTarget, discover_caches, remove_cache
from syspulse.dev_cleanup import DevTarget, discover_dev, remove_dev
from syspulse.docker_cleanup import BUILD_CACHE, DockerTarget, discover_docker, remove_docker, desktop_disk
from syspulse.windows_memory import configure_memory, memory_policy

Target = CacheTarget | DevTarget | DockerTarget
_ERRORS = (OSError, ValueError, RuntimeError, subprocess.SubprocessError, psutil.Error)


def _destination(target: Target) -> str:
    if isinstance(target, DockerTarget):
        return "Remove from Docker storage"
    return "Move to Trash" if target.recoverable else "Delete from disk"


def _literal(value: object) -> str:
    value = str(value)
    return value if value.isprintable() else repr(value)


def _describe(targets: list[Target], console: Console, *, preview: bool) -> None:
    counts = Counter()
    sizes = Counter()
    unknown = Counter()
    for target in targets:
        group = (_destination(target), target.kind)
        counts[group] += 1
        if target.size_bytes is None:
            unknown[group] += 1
        else:
            sizes[group] += target.size_bytes
        if preview:
            size = "size unknown" if target.size_bytes is None else decimal(target.size_bytes)
            console.print(Text(f"{group[0]} · {group[1]} · {size} · {_literal(target.label)}"), soft_wrap=True)
    for group, count in sorted(counts.items()):
        extra = f" + {unknown[group]} of unknown size" if unknown[group] else ""
        verb = group[0] if preview else {
            "Move to Trash": "Moved to Trash", "Delete from disk": "Deleted from disk",
            "Remove from Docker storage": "Removed from Docker storage",
        }[group[0]]
        console.print(Text(f"{verb} · {group[1]} · {count:,} items · {decimal(sizes[group])}{extra}"))
    if counts:
        console.print(Text(f"Total {'selected' if preview else 'processed'} · {sum(counts.values()):,} items · "
                           f"{sum(sizes.values()):,} known logical bytes"))
        direct = sum(size for (destination, _), size in sizes.items() if destination == "Delete from disk")
        console.print(Text(f"Direct disk cleanup estimate · {decimal(direct)}"))
        if any(group[0] == "Move to Trash" for group in counts):
            console.print("Items in Trash continue to occupy disk space.")
    else:
        console.print("No eligible cleanup targets." if preview else "No cleanup targets removed.")


def _on_windows() -> bool:
    return os.name == "nt"


def optimize(
    paths: list[Path] | None, *, dry_run: bool, global_caches: bool = True,
    tune_memory: bool = True, extended: bool = True, empty_trash: bool = False,
    confirmed: bool = False, overview: bool = False, include_downloads: bool = False,
    stale_days: int = 3, all_images: bool = False,
) -> int:
    console = Console()
    errors = Console(stderr=True)
    targets: list[Target] = []
    notes: list[str] = []
    failures = 0
    roots, downloads = [], []
    directory = Path.home() / "Downloads"
    console.print("Scanning for eligible cleanup targets…")
    with ThreadPoolExecutor(max_workers=5) as pool:
        scans = {"Projects": pool.submit(discover_dev, paths)}
        if paths is None and global_caches:
            scans["Caches and Temp"] = pool.submit(discover_caches, stale_days)
        if paths is None:
            scans["Docker"] = pool.submit(discover_docker, all_images)
        sweep = pool.submit(discover_sweep, extended, stale_days=stale_days) if paths is None and global_caches else None
        review = pool.submit(download_candidates, directory) if include_downloads and paths is None else None
        for name, future in scans.items():
            try:
                items, messages = future.result()
                targets.extend(items)
                notes.extend(messages)
            except _ERRORS as error:
                failures += 1
                notes.append(f"{name} scan failed · {error}")
        if sweep:
            try:
                roots, messages = sweep.result()
                notes.extend(messages)
            except _ERRORS as error:
                failures += 1
                notes.append(f"Cache inspection incomplete · {error}")
        if review:
            try:
                downloads = review.result()
            except _ERRORS as error:
                failures += 1
                notes.append(f"Downloads inspection incomplete · {error}")
    totals = Counter(dict.fromkeys(("Dev Artifacts", PACKAGE, BROWSER, SYSTEM, GPU, "Docker Images & Build Cache", "Docker containers, volumes & networks"), 0))
    for item in targets:
        category = (("Docker Images & Build Cache" if item.kind in (BUILD_CACHE, "Docker images")
                     else "Docker containers, volumes & networks") if isinstance(item, DockerTarget) else "Dev Artifacts" if isinstance(item, DevTarget)
                    else SYSTEM if item.kind == "Temporary files" else PACKAGE)
        totals[category] += item.size_bytes or 0
    for root in roots:
        totals[root.category] += root.size_bytes
    for item in downloads:
        totals["Duplicates" if item.keeper else "Old installers / archives"] += item.size
    bin_count = 0
    if empty_trash and os.name == "nt":
        from win32com.shell import shell
        try:
            totals["Recycle Bin"], bin_count = shell.SHQueryRecycleBin(None)
        except OSError as error:
            failures += 1
            notes.append(f"Recycle Bin inspection failed · {error}")
    table = Table()
    table.add_column("Category")
    table.add_column("GB", justify="right")
    table.add_column("Logical bytes", justify="right")
    for category, size in totals.items():
        table.add_row(category, f"{size / 1e9:.3f}", f"{size:,}")
    table.add_row("Total including review items", f"{sum(totals.values()) / 1e9:.3f}", f"{sum(totals.values()):,}")
    console.print(table)
    for root in roots:
        console.print(Text(f"{root.path} · {len(root.files)} files · {decimal(root.size_bytes)}"))
    if targets and overview:
        unknown = sum(item.size_bytes is None for item in targets)
        if unknown:
            console.print(f"{unknown} targets with unknown size excluded from byte totals.")
    for item in downloads:
        reason = f"duplicate, keeping {item.keeper}" if item.keeper else "old installer / archive"
        console.print(Text(f"Review · {_literal(item.path)} · {_literal(reason)} · {decimal(item.size)}"))
    if paths is None and (disk := desktop_disk()):
        path, size = disk
        console.print(Text(f"Docker Desktop virtual disk: {path} · {size:,} bytes (file length)"))
        console.print(Text(f"Optional compaction: quit Docker Desktop and save work in WSL. In elevated PowerShell, run wsl --shutdown, then Optimize-VHD -Mode Full -Path '{path}' (Hyper-V module required)."))
    for target in targets:
        if isinstance(target, DockerTarget):
            console.print(Text(f"Docker prune scope: {target.label}"))
    if empty_trash:
        console.print("Requested: permanently empty the current user's Recycle Bin.")
    for note in dict.fromkeys(notes):
        console.print(Text(_literal(note)))
    if not dry_run and (roots or empty_trash or extended) and not confirmed:
        if not sys.stdin.isatty() or input("Apply this cache cleanup? [y/N] ").strip().lower() != "y":
            console.print("Cleanup cancelled. Use --yes to confirm.")
            return 1
    if paths is None and tune_memory:
        try:
            console.print(Text(f"RAM available · {decimal(psutil.virtual_memory().available)}"))
        except _ERRORS:
            console.print("RAM reading unavailable.")
        if _on_windows():
            try:
                if dry_run:
                    console.print(Text(f"Windows memory compression · {memory_policy()}"))
                else:
                    console.print(Text(configure_memory()))
            except _ERRORS as error:
                errors.print(Text(f"Windows memory compression skipped · {_literal(error)}"))
                failures += 1
        else:
            console.print("RAM · Managed by the operating system.")
    if dry_run:
        if not overview:
            _describe(targets, console, preview=True)
        console.print("Dry run complete.")
        return int(failures > 0)

    volume = Path(os.environ.get("SystemDrive", "C:") + "/") if os.name == "nt" else Path("/")
    free_before = shutil.disk_usage(volume).free
    completed: list[Target] = []
    swept_bytes = swept_skipped = 0
    for root in roots:
        try:
            removed, skipped = evict_sweep(root, stale_days)
            swept_bytes += removed
            swept_skipped += skipped
            console.print(Text(f"{root.path} · {decimal(removed)} deleted · {skipped} skipped"))
        except _ERRORS as error:
            failures += 1
            errors.print(Text(f"Skipped {root.path} · {error}"))
    # Empty existing trash before sending any newly approved Downloads there.
    if empty_trash and bin_count:
        import ctypes
        result = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
        if result < 0:
            errors.print(f"Recycle Bin status: 0x{result & 0xffffffff:08x}")
            failures += 1
    if downloads and not sys.stdin.isatty():
        console.print("Downloads skipped. Individual approval requires an interactive terminal.")
    for item in downloads:
        if sys.stdin.isatty() and input(f"Move {_literal(item.path)} to Trash? [y/N] ").strip().lower() == "y":
            try:
                trash_download(item, directory)
            except _ERRORS as error:
                failures += 1
                errors.print(Text(str(error)))
    for target in targets:
        try:
            if isinstance(target, DevTarget):
                if target.kind in {".venv", "venv"} and (
                    not sys.stdin.isatty() or input(f"Trash inactive environment {_literal(target.path)}? [y/N] ").strip().lower() != "y"
                ):
                    continue
                remove_dev(target)
            elif isinstance(target, CacheTarget):
                remove_cache(target, stale_days)
            else:
                result = remove_docker(target)
                if result:
                    console.print(Text(f"{target.kind} · {result}"))
            completed.append(target)
        except _ERRORS as error:
            failures += 1
            errors.print(Text(f"Skipped {_literal(target.label)} · {_literal(error)}"))
    console.print(Text(f"Completed {len(completed):,} of {len(targets):,} cleanup operations · "
                       f"{failures:,} errors"))
    if roots:
        console.print(f"Swept cache files · {swept_bytes:,} bytes deleted · {swept_skipped:,} files skipped")
    file_targets = [target for target in completed if not isinstance(target, DockerTarget)]
    if file_targets or not (roots or completed):
        _describe(file_targets, console, preview=False)
    free_after = shutil.disk_usage(volume).free
    console.print(Text(f"{volume} free before: {free_before:,} bytes · after: {free_after:,} bytes"))
    console.print(Text(f"Measured free-space change: {(free_after-free_before)/1e9:+.3f} GB ({free_after-free_before:+,} bytes)"))
    return int(failures > 0)
