"""Validate generated artifacts before planning or applying cleanup."""

import hashlib
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from importlib.util import MAGIC_NUMBER, source_from_cache, source_hash
from pathlib import Path
from typing import Iterable

import psutil
from send2trash import send2trash

from syspulse.filesystem import VCS_NAMES, check_cleanup_path, is_reparse, scan_entries


@dataclass(frozen=True)
class CleanupItem:
    path: Path
    size_bytes: int
    _fingerprint: bytes | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class CleanupResult:
    items: tuple[CleanupItem, ...]
    dry_run: bool

    @property
    def size_bytes(self) -> int:
        return sum(item.size_bytes for item in self.items)


def is_bulk_candidate(path: Path) -> bool:
    """Only source-backed Python caches qualify after inspection."""
    return path.name == "__pycache__"


def is_cleanup_candidate(path: Path) -> bool:
    """Cheap name filter. The cleanup worker checks provenance and contents."""
    if path.name in {"build", "dist", ".next", "target"}:
        return any(_regular_file(path.parent / name) for name in (
            "build.gradle", "build.gradle.kts", "package.json", "Cargo.toml", "pom.xml", "pyproject.toml",
        ))
    return path.name in {"__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}


def _regular_file(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISREG(info.st_mode) and not is_reparse(info)


def _check_provenance(path: Path) -> None:
    if not is_cleanup_candidate(path) or not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError(f"Inspection only: {path}")
    if path.name == "node_modules":
        locks = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
        if not _regular_file(path.parent / "package.json") or not any(_regular_file(path.parent / lock) for lock in locks):
            raise ValueError(f"Missing package manifest or lockfile: {path}")
    elif path.name in {".venv", "venv"}:
        environments = [Path(sys.prefix), Path(sys.base_prefix)]
        environments.extend(Path(os.environ[key]) for key in ("VIRTUAL_ENV", "CONDA_PREFIX") if os.environ.get(key))
        if any(env.resolve().is_relative_to(path) for env in environments):
            raise ValueError(f"Active environment: {path}")
        config = path / "pyvenv.cfg"
        if not _regular_file(config):
            raise ValueError(f"Missing virtual environment configuration: {path}")
        with config.open("rb") as handle:
            if not any(line.partition(b"=")[0].strip() == b"home" for line in handle.read(65536).splitlines()):
                raise ValueError(f"Unrecognized virtual environment: {path}")
    elif path.name == ".pytest_cache":
        marker = path / "CACHEDIR.TAG"
        if not _regular_file(marker):
            raise ValueError(f"Unrecognized pytest cache: {path}")
        signature = b"Signature: 8a477f597d28d172789f06886806bc55"
        with marker.open("rb") as handle:
            if handle.read(len(signature)) != signature:
                raise ValueError(f"Unrecognized pytest cache: {path}")


def _verify_git_paths(repo: Path, relative_paths: list[str]) -> None:
    # An inherited GIT_DIR or GIT_INDEX_FILE may describe an unrelated checkout.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", "--literal-pathspecs", "-c", "core.fsmonitor=false",
             "-C", str(repo), "ls-files", "--cached", "--", *relative_paths],
            capture_output=True, timeout=10, check=False, env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError(f"Could not verify the Git index: {repo}") from error
    if result.returncode or result.stdout:
        raise ValueError(f"Tracked files or unreadable Git index: {repo}")


def _check_version_control(paths: Iterable[Path]) -> None:
    groups: dict[Path, list[str]] = {}
    checked: dict[Path, Path | None] = {}
    for path in paths:
        if any(part.casefold() in VCS_NAMES for part in path.parts):
            raise ValueError(f"Protected version-control path: {path}")
        visited = []
        repo = None
        for parent in path.parents:
            if parent in checked:
                repo = checked[parent]
                break
            visited.append(parent)
            if any(os.path.lexists(parent / name) for name in (".svn", ".hg", ".bzr")):
                raise ValueError(f"Cannot verify untracked files: {path}")
            if os.path.lexists(parent / ".git"):
                repo = parent
                break
        checked.update(dict.fromkeys(visited, repo))
        if repo:
            groups.setdefault(repo, []).append(str(path.relative_to(repo)))

    for repo, relative_paths in groups.items():
        # Batch by argument length to stay under the Windows command-line limit.
        batch: list[str] = []
        length = 0
        for rel in relative_paths:
            cost = len(os.fsencode(rel)) + 4
            if batch and length + cost > 12000:
                _verify_git_paths(repo, batch)
                batch = []
                length = 0
            batch.append(rel)
            length += cost
        if batch:
            _verify_git_paths(repo, batch)


def _check_cache_content(root: Path, child: Path, info: os.stat_result) -> None:
    if root.name in {"build", "dist", ".next", "target"} and stat.S_ISREG(info.st_mode):
        # Ambiguous output folders may also hold source files or personal archives.
        signatures = {".class": b"\xca\xfe\xba\xbe", ".dex": b"dex\n", ".wasm": b"\x00asm"}
        magic = signatures.get(child.suffix.lower())
        if magic is None:
            raise ValueError(f"Unverified build output: {child}")
        with child.open("rb") as stream:
            if stream.read(len(magic)) != magic:
                raise ValueError(f"Unverified build output: {child}")
    if root.name == "node_modules":
        rel = child.relative_to(root).parts
        if len(rel) == 1:
            if stat.S_ISDIR(info.st_mode):
                known = (child.name.startswith("@") or child.name in {".bin", ".pnpm"}
                         or _regular_file(child / "package.json"))
            else:
                known = child.name in {".package-lock.json", ".modules.yaml", ".yarn-integrity", ".pnpm-workspace-state-v1.json"}
            if not known:
                raise ValueError(f"Unexpected dependency content: {child}")
        elif len(rel) == 2 and rel[0].startswith("@") and not _regular_file(child / "package.json"):
            raise ValueError(f"Unrecognized scoped dependency: {child}")
    elif root.name in {".venv", "venv"} and child.parent == root:
        expected = ({"bin", "Scripts", "lib", "Lib", "lib64", "include", "Include", "share", "etc"}
                    if stat.S_ISDIR(info.st_mode) else {"pyvenv.cfg", ".gitignore", "CACHEDIR.TAG"})
        if child.name not in expected:
            raise ValueError(f"Unexpected virtual environment content: {child}")
    elif root.name == "__pycache__":
        if not stat.S_ISREG(info.st_mode) or child.suffix != ".pyc":
            raise ValueError(f"Unexpected content in bytecode cache: {child}")
        try:
            source = Path(source_from_cache(str(child)))
        except ValueError:
            raise ValueError(f"Unrecognized bytecode: {child}") from None
        if not _regular_file(source):
            raise ValueError(f"Source missing for bytecode: {child}")
        with child.open("rb") as handle:
            header = handle.read(16)
        flags = int.from_bytes(header[4:8], "little")
        if len(header) != 16 or header[:4] != MAGIC_NUMBER or flags not in (0, 1, 3):
            raise ValueError(f"Unrecognized bytecode: {child}")
        if flags:
            matches = source_hash(source.read_bytes()) == header[8:16]
        else:
            source_info = source.stat()
            matches = (int(source_info.st_mtime) & 0xFFFFFFFF == int.from_bytes(header[8:12], "little")
                       and source_info.st_size & 0xFFFFFFFF == int.from_bytes(header[12:16], "little"))
        if not matches:
            raise ValueError(f"Bytecode source has changed: {child}")
    elif root.name == ".pytest_cache":
        allowed = {"README.md", ".gitignore", "CACHEDIR.TAG", "v", "v/cache", "v/cache/lastfailed",
                   "v/cache/nodeids", "v/cache/stepwise"}
        if child.relative_to(root).as_posix() not in allowed:
            raise ValueError(f"Unexpected content in pytest cache: {child}")


def _inspect(target: Path) -> CleanupItem:
    path = check_cleanup_path(target)
    _check_provenance(path)
    # A same-device Linux bind mount passes both st_dev and os.path.ismount checks.
    if sys.platform.startswith("linux") and any(
        Path(part.mountpoint).is_relative_to(path) for part in psutil.disk_partitions(all=True)
    ):
        raise ValueError(f"Mount inside cleanup target: {path}")
    root = path.lstat()
    digest = hashlib.blake2b(digest_size=32)
    total = 0
    pending = [path]
    while pending:
        directory = pending.pop()
        # Stable order makes identical trees compare equal across rescans.
        for entry, info in sorted(scan_entries(directory, strict=True), key=lambda pair: pair[0].name):
            child = Path(entry.path)
            if (entry.name.casefold() in VCS_NAMES or is_reparse(info)
                    or stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                    or (os.name != "nt" and info.st_dev != root.st_dev)):
                raise ValueError(f"Protected content: {child}")
            _check_cache_content(path, child, info)
            # Windows DirEntry.stat omits identity and link count; use lstat for final verification.
            if os.name == "nt":
                info = child.lstat()
                if is_reparse(info) or stat.S_ISLNK(info.st_mode):
                    raise ValueError(f"Protected content: {child}")
            digest.update(os.fsencode(child.relative_to(path)) + b"\0")
            digest.update(repr(_stamp(info)).encode("ascii"))
            if stat.S_ISDIR(info.st_mode):
                if os.name != "nt" and os.path.ismount(child):
                    raise ValueError(f"Mount inside cleanup target: {child}")
                pending.append(child)
            else:
                total += info.st_size
    if _stamp(root) != _stamp(path.lstat()):
        raise ValueError(f"Cleanup target changed: {path}")
    digest.update(repr(_stamp(root)).encode("ascii"))
    return CleanupItem(path, total, digest.digest())


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _check_item(item: CleanupItem) -> None:
    current = _inspect(item.path)
    if current._fingerprint != item._fingerprint or current.size_bytes != item.size_bytes:
        raise ValueError(f"Cleanup target changed: {item.path}")


def apply_cleanup(plan: CleanupResult, *, confirmed: bool = False, permanent: bool = False) -> CleanupResult:
    """Revalidate the plan and trash each target. Stop on the first failure."""
    if not confirmed:
        raise PermissionError("Cleanup requires explicit confirmation")
    if not plan.dry_run:
        raise ValueError("Cleanup requires a dry-run plan")
    if permanent and any(not is_bulk_candidate(item.path) for item in plan.items):
        raise ValueError("Only verified Python bytecode caches support permanent removal")
    if not permanent and getattr(send2trash, "__module__", "") == "send2trash.win.legacy":
        raise OSError("Recycle Bin requires the Send2Trash Windows native backend")
    _check_version_control(item.path for item in plan.items)
    # Validate the whole batch before moving anything. Inspect the first target last
    # so its snapshot is fresh at the first move; recheck later targets as we go.
    for item in reversed(plan.items):
        _check_item(item)
    for index, item in enumerate(plan.items):
        if index:
            _check_item(item)
        _check_version_control([item.path])
        if permanent:
            shutil.rmtree(item.path)
        else:
            send2trash(str(item.path))
    return CleanupResult(plan.items, dry_run=False)


def cleanup(
    paths: Iterable[Path], *, dry_run: bool = False, permanent: bool = False,
    confirmed: bool = False,
) -> CleanupResult:
    """Inspect selected artifacts. Confirmation is required to change the filesystem."""
    if not dry_run and not confirmed:
        raise PermissionError("Cleanup requires explicit confirmation")
    targets = dict.fromkeys(check_cleanup_path(path) for path in paths)
    outer = [path for path in targets if not any(parent in targets for parent in path.parents)]
    _check_version_control(outer)
    items = tuple(_inspect(path) for path in outer)
    plan = CleanupResult(items, dry_run=True)
    return plan if dry_run else apply_cleanup(plan, confirmed=confirmed, permanent=permanent)
