"""Find developer artifacts without searching inside matched directories."""

import os
import stat
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path

from syspulse.filesystem import (
    excluded_dev_directory, inside_system, is_reparse, measure, never_cancelled, protected_roots, scan_entries,
)

ARTIFACTS = frozenset({
    "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".next", "dist", "build", "target",
})
STALE_DAYS = 14


@dataclass(frozen=True)
class DevJunk:
    name: str
    path: Path
    kind: str
    size_bytes: int
    last_modified_days: float
    is_stale: bool


def _cache_paths(home: Path) -> dict[Path, str]:
    if os.name == "nt":
        cache_home = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        locations = (cache_home / "pip" / "Cache", cache_home / "npm-cache",
                     cache_home / "uv" / "cache")
    else:
        cache_home = Path(os.environ.get("XDG_CACHE_HOME", home / ".cache"))
        locations = (cache_home / "pip", home / ".npm" / "_cacache", cache_home / "uv")
    return dict(zip(locations, ("pip cache", "npm cache", "uv cache")))


def scan_dev_junk(
    paths: list[Path] | None = None, *, include_global_caches: bool = True, workers: int = 8, cancelled=never_cancelled,
    kinds: frozenset[str] | None = None,
    stale_only: bool = False,
) -> list[DevJunk]:
    home = Path.home()
    roots = paths if paths is not None else [home / name for name in ("Desktop", "Documents", "Projects")]
    caches = _cache_paths(home) if include_global_caches else {}
    now = time.time()

    def inspect(path: Path) -> tuple[list[Path], DevJunk | None]:
        try:
            if path in caches or path.name in ARTIFACTS:
                info = path.lstat()
                if not stat.S_ISDIR(info.st_mode) or is_reparse(info):
                    return [], None
                kind = caches.get(path, path.name)
                if kinds is not None and kind not in kinds:
                    return [], None
                days = max(0.0, (now - info.st_mtime) / 86400)
                if stale_only and days <= STALE_DAYS:
                    return [], None
                return [], DevJunk(path.name, path, kind, measure(path, cancelled=cancelled), days, days > STALE_DAYS)
            return [Path(entry.path) for entry, info in scan_entries(path, cancelled, directories_only=True)
                    if stat.S_ISDIR(info.st_mode) and not is_reparse(info) and not excluded_dev_directory(entry.name)], None
        except (OSError, ValueError):
            return [], None

    pending = deque()
    for root in [*roots, *caches]:
        path = Path(os.path.abspath(root.expanduser()))
        try:
            if (path == path.resolve() and not inside_system(path)
                    and not any(excluded_dev_directory(part) for part in path.parts)):
                pending.append(path)
        except (OSError, RuntimeError):
            continue
    # Roots have been checked for protected ancestors. Prune a descendant
    # as soon as it reaches a protected root, without walking every ancestor.
    protected = {root for path in pending for root in protected_roots(path.anchor)}
    pending = deque(dict.fromkeys(pending))
    seen = set(pending)
    results: list[DevJunk] = []

    def inspect_batch(batch):
        return [inspect(path) for path in batch if not cancelled()]

    with ThreadPoolExecutor(max_workers=workers) as executor:
        running = set()
        while (pending or running) and not cancelled():
            while pending and len(running) < workers:
                batch_size = min(16, max(1, len(pending) // workers))
                batch = [pending.popleft() for _ in range(batch_size)]
                running.add(executor.submit(inspect_batch, batch))
            if running:
                finished, running = wait(running, return_when=FIRST_COMPLETED)
                for future in finished:
                    for children, match in future.result():
                        for child in children:
                            if child not in seen and child not in protected:
                                seen.add(child)
                                pending.append(child)
                        if match is not None:
                            results.append(match)
    # Explicit overlapping roots can reach a match from outside the discovery walk.
    matches = {item.path for item in results}
    return sorted(
        (item for item in results if not matches.intersection(item.path.parents)),
        key=lambda item: (-item.size_bytes, str(item.path)),
    )
