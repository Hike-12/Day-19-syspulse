"""Find developer artifacts without searching inside matched directories."""

import os
import stat
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path

from syspulse.filesystem import inside_system, is_reparse, measure

ARTIFACTS = frozenset({
    "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".next", "dist", "build", "target",
})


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
    paths: list[Path] | None = None, *, include_global_caches: bool = True, workers: int = 8,
) -> list[DevJunk]:
    home = Path.home()
    roots = paths if paths is not None else [home / name for name in ("Desktop", "Documents", "Projects")]
    caches = _cache_paths(home) if include_global_caches else {}
    now = time.time()

    def inspect(path: Path) -> tuple[list[Path], DevJunk | None]:
        try:
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or is_reparse(info):
                return [], None
            kind = caches.get(path, path.name)
            if path in caches or path.name in ARTIFACTS:
                days = max(0.0, (now - info.st_mtime) / 86400)
                return [], DevJunk(path.name, path, kind, measure(path), days, days > 14)
            with os.scandir(path) as entries:
                return [
                    Path(entry.path) for entry in entries
                    if entry.is_dir(follow_symlinks=False)
                    and (os.name != "nt" or not is_reparse(entry.stat(follow_symlinks=False)))
                ], None
        except (OSError, ValueError):
            return [], None

    pending = deque()
    for root in [*roots, *caches]:
        path = Path(os.path.abspath(root.expanduser()))
        try:
            if path == path.resolve() and not inside_system(path):
                pending.append(path)
        except (OSError, RuntimeError):
            continue
    seen: set[Path] = set()
    results: list[DevJunk] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        running = set()
        while pending or running:
            while pending and len(running) < workers:
                path = pending.popleft()
                if path in seen or inside_system(path):
                    continue
                seen.add(path)
                running.add(executor.submit(inspect, path))
            if running:
                finished, running = wait(running, return_when=FIRST_COMPLETED)
                for future in finished:
                    children, match = future.result()
                    pending.extend(children)
                    if match is not None:
                        results.append(match)
    # Explicit overlapping roots can reach a match from outside the discovery walk.
    matches = {item.path for item in results}
    return sorted(
        (item for item in results if not matches.intersection(item.path.parents)),
        key=lambda item: (-item.size_bytes, str(item.path)),
    )
