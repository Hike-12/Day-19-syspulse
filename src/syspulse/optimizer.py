"""Preview and run independent maintenance operations in one pass."""

import os
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil
from rich.console import Console
from rich.filesize import decimal
from rich.text import Text

from syspulse.cache_cleanup import CacheTarget, discover_caches, remove_cache
from syspulse.dev_cleanup import DevTarget, discover_dev, remove_dev
from syspulse.docker_cleanup import BUILD_CACHE, DockerTarget, discover_docker, remove_docker, remove_docker_cache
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
    tune_memory: bool = True,
) -> int:
    console = Console()
    errors = Console(stderr=True)
    targets: list[Target] = []
    notes: list[str] = []
    failures = 0
    console.print("Scanning for eligible cleanup targets…")
    with ThreadPoolExecutor(max_workers=3) as pool:
        scans = {"Projects": pool.submit(discover_dev, paths)}
        if paths is None and global_caches:
            scans["Caches and Temp"] = pool.submit(discover_caches)
        if paths is None:
            scans["Docker"] = pool.submit(discover_docker)
        for name, future in scans.items():
            try:
                items, messages = future.result()
                targets.extend(items)
                notes.extend(messages)
            except _ERRORS as error:
                failures += 1
                notes.append(f"{name} scan failed · {error}")
    for note in dict.fromkeys(notes):
        console.print(Text(_literal(note)))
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
        _describe(targets, console, preview=True)
        console.print("Dry run complete.")
        return int(failures > 0)

    completed: list[Target] = []
    build_cache = []
    for target in targets:
        try:
            if isinstance(target, DevTarget):
                remove_dev(target)
            elif isinstance(target, CacheTarget):
                remove_cache(target)
            elif target.kind == BUILD_CACHE:
                build_cache.append(target)
                continue
            else:
                remove_docker(target)
            completed.append(target)
        except _ERRORS as error:
            failures += 1
            errors.print(Text(f"Skipped {_literal(target.label)} · {_literal(error)}"))
    for start in range(0, len(build_cache), 64):
        batch = build_cache[start:start + 64]
        try:
            removed = remove_docker_cache(batch)
            completed.extend(removed)
            if len(removed) != len(batch):
                errors.print("Docker retained cache entries whose eligibility changed.")
        except _ERRORS as error:
            failures += 1
            errors.print(Text(f"Docker build cache · {_literal(error)}"))
    console.print(Text(f"Completed {len(completed):,} of {len(targets):,} cleanup operations · "
                       f"{failures:,} errors"))
    _describe(completed, console, preview=False)
    return int(failures > 0)
