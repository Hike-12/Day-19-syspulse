"""Plan Windows maintenance against known tool layouts in local OS folders."""

import hashlib
import json
import os
import re
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from send2trash import send2trash

from syspulse.cleaner import _check_version_control
from syspulse.filesystem import is_reparse, never_cancelled, scan_entries
DEFAULT_CACHE_DAYS = 3


PIP = "pip HTTP cache"
NPM = "npm package cache"
TEMP = "Temporary files"
_HEX = re.compile(r"[0-9a-f]+")
_PIP_TEMP = re.compile(r"pip-unpack-[a-z0-9_]{8}")
_TEMP_FILE = re.compile(
    r"tmp(?:[0-9a-f]{3,8}|[0-9a-f]{32})\.tmp|"
    r"dd_(?:setup|installer|bootstrapper)_\d{14}\.log|msi[0-9a-f]{3,8}\.log", re.I,
)


@dataclass(frozen=True)
class CacheTarget:
    kind: str
    root: Path
    path: Path
    size_bytes: int
    identity: tuple[int, int, int, int]

    @property
    def label(self) -> str:
        return str(self.path)

    @property
    def recoverable(self) -> bool:
        return self.kind == TEMP


@lru_cache(maxsize=1)
def _roots() -> list[tuple[str, Path]]:
    if os.name != "nt":
        return []
    import pywintypes
    import win32api
    from win32com.shell import shell, shellcon

    try:
        local = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_LOCAL_APPDATA, 0, 0))
        windows = Path(win32api.GetWindowsDirectory())
    except (pywintypes.error, pywintypes.com_error) as error:
        raise OSError("Could not locate Windows application and temporary folders") from error
    roots = [
        (PIP, local / "pip" / "Cache" / "http-v2"),
        (NPM, local / "npm-cache" / "_cacache" / "content-v2" / "sha512"),
        (TEMP, local / "Temp"),
        (TEMP, windows / "Temp"),
    ]
    configured = os.environ.get("TEMP")
    if configured:
        path = Path(configured)
        if path.is_absolute() and path.name.casefold() in {"tmp", "temp"} and (TEMP, path) not in roots:
            roots.append((TEMP, path))
    return roots


def _safe_root(root: Path) -> bool:
    import win32file

    return (root.is_absolute() and win32file.GetDriveType(root.anchor) == win32file.DRIVE_FIXED
            and root == root.resolve(strict=True)
            and all(not is_reparse(directory.lstat()) for directory in (root, *root.parents)))


def _directory_part(kind: str, name: str, depth: int) -> bool:
    if kind == TEMP:
        return depth == 0 and _PIP_TEMP.fullmatch(name) is not None
    width, levels = (1, 5) if kind == PIP else (2, 2)
    return depth < levels and len(name) == width and _HEX.fullmatch(name) is not None


def _recognized(kind: str, parts: tuple[str, ...]) -> bool:
    *parents, name = parts
    if not all(_directory_part(kind, part, depth) for depth, part in enumerate(parents)):
        return False
    if kind == TEMP:
        return (not parents and _TEMP_FILE.fullmatch(name) is not None
                or len(parents) == 1 and name.lower().endswith(".whl"))
    if kind == NPM:
        return len(parents) == 2 and len(name) == 124 and _HEX.fullmatch(name) is not None
    digest = name.removesuffix(".body")
    return (len(parents) == 5 and name.endswith(".body") and len(digest) == 56
            and _HEX.fullmatch(digest) is not None and digest.startswith("".join(parents)))


def _stale_regular(info: os.stat_result, cutoff: float) -> bool:
    return (stat.S_ISREG(info.st_mode) and not is_reparse(info) and info.st_mtime < cutoff
            and info.st_size > 0)


def _identity(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


@contextmanager
def _exclusive_file(path: Path, *, deleting: bool = False):
    """Use the same open file for identity checks and cache eviction."""
    import msvcrt
    import pywintypes
    import win32con
    import win32file

    handle = None
    try:
        access = win32con.GENERIC_READ | (win32con.DELETE if deleting else 0)
        handle = win32file.CreateFile(str(path), access, 0, None, win32con.OPEN_EXISTING,
                                      win32file.FILE_FLAG_OPEN_REPARSE_POINT, None)
        resolved = win32file.GetFinalPathNameByHandle(handle, 0)
        if Path(resolved.removeprefix("\\\\?\\")) != path:
            raise ValueError(f"Indirect cache path: {path}")
        fd = msvcrt.open_osfhandle(handle.Detach(), os.O_RDONLY | os.O_BINARY)
        with os.fdopen(fd, "rb") as stream:
            yield stream
    except pywintypes.error as error:
        raise OSError(error.winerror, error.strerror, str(path)) from error
    finally:
        if handle:
            handle.Close()


def _owns_temp(stream) -> bool:
    import msvcrt
    import win32api
    import win32con
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
    finally:
        token.Close()
    security = win32security.GetSecurityInfo(msvcrt.get_osfhandle(stream.fileno()),
                                             win32security.SE_FILE_OBJECT,
                                             win32security.OWNER_SECURITY_INFORMATION)
    return security.GetSecurityDescriptorOwner() == sid


def _inspect(kind: str, root: Path, path: Path, cutoff: float) -> CacheTarget:
    parts = path.relative_to(root).parts
    if not parts or not _recognized(kind, parts):
        raise ValueError("Unknown cache layout")
    if kind == PIP:
        meta = path.with_suffix("")
        info = meta.lstat()
        if not stat.S_ISREG(info.st_mode) or is_reparse(info) or info.st_mtime >= cutoff:
            raise ValueError("Pip metadata changed")
        with _exclusive_file(meta) as metadata:
            if metadata.read(5) != b"cc=4,":
                raise ValueError("Unrecognized pip cache metadata")
    with _exclusive_file(path) as stream:
        info = os.fstat(stream.fileno())
        if not _stale_regular(info, cutoff) or info.st_nlink != 1:
            raise ValueError("Recent, shared or nonregular file")
        if kind == TEMP and not _owns_temp(stream):
            raise ValueError("Temporary file belongs to another account")
        if kind == TEMP and path.suffix.lower() == ".whl" and stream.read(4) != b"PK\x03\x04":
            raise ValueError("Unrecognized wheel archive")
    return CacheTarget(kind, root, path, info.st_size, _identity(info))


def discover_caches(stale_days=DEFAULT_CACHE_DAYS) -> tuple[list[CacheTarget], list[str]]:
    if os.name != "nt":
        return [], ["Windows application cache and Temp cleanup is available on Windows."]
    notes = []
    results = []
    cutoff = time.time() - stale_days * 86400
    for kind, root in _roots():
        targets = []
        try:
            if not _safe_root(root):
                continue
            pending = [(root, 0)]
            while pending:
                folder, depth = pending.pop()
                for entry, info in scan_entries(folder):
                    if is_reparse(info):
                        continue
                    if stat.S_ISDIR(info.st_mode) and _directory_part(kind, entry.name, depth):
                        pending.append((Path(entry.path), depth + 1))
                    elif _stale_regular(info, cutoff):
                        try:
                            target = _inspect(kind, root, Path(entry.path), cutoff)
                        except (OSError, ValueError):
                            continue
                        targets.append(target)
            _check_version_control(target.path for target in targets)
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as error:
            notes.append(f"{root}: {error}")
            continue
        results.extend(targets)
    return results, notes


def remove_cache(target: CacheTarget, stale_days=DEFAULT_CACHE_DAYS) -> None:
    if (target.kind, target.root) not in _roots() or not _safe_root(target.root):
        raise ValueError("Cache root changed")
    cutoff = time.time() - stale_days * 86400
    for parent in target.path.relative_to(target.root).parents:
        if is_reparse((target.root / parent).lstat()):
            raise ValueError("Cache path crosses a reparse point")
    _check_version_control([target.path])
    if _inspect(target.kind, target.root, target.path, cutoff) != target:
        raise ValueError(f"Cache file changed: {target.path}")
    if target.recoverable:
        if getattr(send2trash, "__module__", "") == "send2trash.win.legacy":
            raise OSError("The native Windows Recycle Bin backend is required")
        send2trash(str(target.path))
        return

    import msvcrt
    import win32file

    with _exclusive_file(target.path, deleting=True) as stream:
        if _identity(os.fstat(stream.fileno())) != target.identity:
            raise ValueError(f"Cache file changed: {target.path}")
        if target.kind == NPM:
            expected = "".join(target.path.relative_to(target.root).parts)
            if hashlib.file_digest(stream, "sha512").hexdigest() != expected:
                raise ValueError(f"npm cache integrity mismatch: {target.path}")
        handle = msvcrt.get_osfhandle(stream.fileno())
        win32file.SetFileInformationByHandle(handle, win32file.FileDispositionInfo, True)

# Sweep roots are derived from Windows known folders. Only children of these
# cache directories may be evicted; browser profile roots are never targets.
PACKAGE = "Package & Android Caches"
BROWSER = "Browser & App Caches"
SYSTEM = "Windows Temp & Updates"
GPU = "GPU Shader Caches"
_PRIVATE = {"cookies", "login data", "bookmarks", "history", "network", ".git"}


@dataclass
class SweepRoot:
    path: Path
    category: str
    owners: tuple[str, ...] = ()
    pattern: str = "*"
    files: list[tuple[Path, int, int]] = field(default_factory=list)

    @property
    def size_bytes(self) -> int:
        return sum(size for _, size, _ in self.files)

    def accepts(self, path: Path) -> bool:
        if not path.is_relative_to(self.path):
            return False
        parts = path.relative_to(self.path).parts
        if any(part.casefold() in _PRIVATE for part in parts) or not path.match(self.pattern):
            return False
        if self.path.parts[-2:] == (".nuget", "packages") and len(parts) < 3:
            return False
        if self.pattern in ("*.conda", "*.tar.bz2", "thumbcache_*.db") and len(parts) != 1:
            return False
        if self.path.parts[-2:] == ("huggingface", "hub"):
            return (len(parts) == 3 and parts[1] == "blobs"
                    and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", parts[2]) is not None)
        if self.path.parts[-2:] == ("hub", "checkpoints"):
            return re.search(r"-[a-f0-9]{8,64}\.(pth|pt|bin)$", path.name) is not None
        return True

    def install_marker(self, path: Path) -> Path | None:
        """Package managers must see an incomplete install if a file is locked."""
        parts = path.relative_to(self.path).parts
        if self.path.parts[-2:] == (".nuget", "packages") and len(parts) >= 3:
            return self.path / parts[0] / parts[1] / ".nupkg.metadata"
        if self.path.parent.parts[-2:] == ("wrapper", "dists"):
            return self.path / parts[0] / (self.path.name + ".zip.ok")
        if self.path.name == "ms-playwright":
            return self.path / parts[0] / "INSTALLATION_COMPLETE"
        return None


def _sweep_roots(local, roaming, home, windows, extended):
    for directory, owners in (
        (local / "pnpm/store", ("node", "pnpm")), (local / "Yarn/Cache", ("node", "yarn")),
        (home / ".bun/install/cache", ("bun",)), (local / "uv/cache", ("uv", "python")),
        (local / "pip/Cache/wheels", ("pip", "python")),
        (home / ".gradle/caches", ("java", "javaw", "gradle")),
        (home / ".android/build-cache", ("java", "studio64")),
        (home / ".android/cache", ("java", "studio64")),
        (home / ".cache/torch/hub/checkpoints", ("python",)),
        (home / ".cache/huggingface/hub", ("python",)),
        (home / ".cache/ms-playwright", ("node", "python", "chrome", "firefox")),
        (local / "ms-playwright", ("node", "python", "chrome", "firefox")),
    ):
        yield SweepRoot(directory, PACKAGE, owners)
    # Keep the newest installed Gradle release for each distribution type.
    wrappers = {}
    for entry, info in scan_entries(home / ".gradle/wrapper/dists", directories_only=True):
        match = re.fullmatch(r"gradle-(\d+(?:\.\d+)*)-(bin|all)", entry.name)
        if match and not is_reparse(info):
            version = tuple(map(int, match[1].split(".")))
            wrappers.setdefault(match[2], []).append((version, Path(entry.path)))
    for releases in wrappers.values():
        for _, directory in sorted(releases)[:-1]:
            yield SweepRoot(directory, PACKAGE)
    for directory, pattern in (
        (home / ".nuget/packages", "*"),
        (home / ".cargo/registry/cache", "*.crate"), (home / "go/pkg/mod/cache/download", "*.zip"),
    ):
        yield SweepRoot(directory, PACKAGE, pattern=pattern)
    for prefix in (home / "anaconda3/pkgs", home / "miniconda3/pkgs", local / "conda/conda/pkgs"):
        for pattern in ("*.conda", "*.tar.bz2"):
            yield SweepRoot(prefix, PACKAGE, pattern=pattern)
    if not extended:
        return
    for vendor, owner in (("Google/Chrome", "chrome"), ("Microsoft/Edge", "msedge"),
                          ("BraveSoftware/Brave-Browser", "brave")):
        profiles = local / vendor / "User Data"
        for entry, info in scan_entries(profiles, directories_only=True):
            profile = Path(entry.path)
            if is_reparse(info) or not (profile / "Preferences").is_file():
                continue
            for cache in ("Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage"):
                yield SweepRoot(profile / cache, BROWSER, (owner,))
    for app in ("Code", "discord"):
        for cache in ("Cache", "CachedData", "CachedExtensions", "Code Cache", "GPUCache"):
            yield SweepRoot(roaming / app / cache, BROWSER, (app.lower(),))
    for cache in ("NVIDIA/DXCache", "NVIDIA/GLCache", "AMD/DxCache", "D3DSCache"):
        yield SweepRoot(local / cache, GPU)
    yield SweepRoot(local / "Microsoft/Windows/Explorer", SYSTEM, pattern="thumbcache_*.db")
    yield SweepRoot(windows / "ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache", SYSTEM)
    yield SweepRoot(windows.parent / "ProgramData/Microsoft/Windows/DeliveryOptimization/Cache", SYSTEM)
    yield SweepRoot(local / "CrashDumps", SYSTEM, pattern="*.dmp")
    yield SweepRoot(windows / "Minidump", SYSTEM, pattern="*.dmp")
    yield SweepRoot(windows / "SoftwareDistribution/Download", SYSTEM, ("wuauserv", "bits", "dosvc"))


def _windows_roots(extended):
    import win32api
    from win32com.shell import shell, shellcon

    return _sweep_roots(Path(shell.SHGetFolderPath(0, shellcon.CSIDL_LOCAL_APPDATA, 0, 0)),
                         Path(shell.SHGetFolderPath(0, shellcon.CSIDL_APPDATA, 0, 0)),
                         Path.home(), Path(win32api.GetWindowsDirectory()), extended)


def _playwright_versions(root: Path, cutoff: float) -> list[Path]:
    """Keep installations registered by a live Playwright package."""
    registered = set()
    links = root / ".links"
    if links.exists():
        for entry, info in scan_entries(links, strict=True):
            if is_reparse(info) or not stat.S_ISREG(info.st_mode) or info.st_size > 32768:
                return []
            package = Path(Path(entry.path).read_text(encoding="utf-8").strip())
            if not package.is_absolute() or not package.is_dir():
                continue
            try:
                manifest = json.loads((package / "browsers.json").read_text(encoding="utf-8"))
                for browser in manifest["browsers"]:
                    registered.add(str(browser["revision"]))
                    registered.update(map(str, browser.get("revisionOverrides", {}).values()))
            except (ValueError, KeyError, OSError, TypeError):
                return []
    versions = []
    for entry, info in scan_entries(root):
        match = re.fullmatch(r"(?:chromium|chromium_headless_shell|firefox|webkit|ffmpeg|winldd)-(\d+)", entry.name)
        if (match and match[1] not in registered and stat.S_ISDIR(info.st_mode)
                and not is_reparse(info) and info.st_mtime < cutoff):
            versions.append(Path(entry.path))
    return versions


def discover_sweep(extended=False, cancelled=never_cancelled, stale_days=DEFAULT_CACHE_DAYS):
    if os.name != "nt":
        return [], []
    from win32com.shell import shell
    cutoff = time.time() - stale_days * 86400
    results, notes = [], []
    for root in _windows_roots(extended):
        if cancelled():
            break
        try:
            if not _safe_root(root.path):
                continue
        except PermissionError:
            notes.append(f"Run as Admin to inspect {root.path} (size unknown).")
            continue
        except (OSError, RuntimeError):
            continue
        pending = _playwright_versions(root.path, cutoff) if root.path.name == "ms-playwright" else [root.path]
        while pending and not cancelled():
            folder = pending.pop()
            try:
                for entry, info in scan_entries(folder, cancelled, strict=True):
                    path = Path(entry.path)
                    if is_reparse(info) or entry.name.casefold() in _PRIVATE:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(path)
                    elif (stat.S_ISREG(info.st_mode)
                          and info.st_mtime <= cutoff
                          and root.accepts(path)):
                        root.files.append((path, info.st_size, info.st_mtime_ns))
            except PermissionError:
                notes.append(f"Run as Admin to inspect {folder} (size unknown).")
            except OSError:
                continue
        if root.files:
            results.append(root)
            if root.category == SYSTEM and not shell.IsUserAnAdmin() and root.path.name != "CrashDumps":
                notes.append(f"Run as Admin for up to +{root.size_bytes / 1e9:.3f} GB at {root.path}.")
    return results, notes


def evict_sweep(root, stale_days=DEFAULT_CACHE_DAYS):
    """Return actual logical bytes evicted and files skipped."""
    import msvcrt
    import win32file

    if not any((item.path, item.category, item.owners, item.pattern) ==
               (root.path, root.category, root.owners, root.pattern) for item in _windows_roots(True)):
        raise ValueError("Unrecognized cache root")
    if not _safe_root(root.path):
        return 0, len(root.files)
    if "wuauserv" in root.owners:
        import psutil
        for service in root.owners:
            if psutil.win_service_get(service).status() != "stopped":
                return 0, len(root.files)
    removed = skipped = 0
    versions = (_playwright_versions(root.path, time.time() - stale_days * 86400)
                if root.path.name == "ms-playwright" else None)
    # Clear installation markers first. If one is locked or newer than the
    # plan, leave that package intact so its manager never trusts a partial install.
    files = sorted(root.files, key=lambda file: root.install_marker(file[0]) != file[0])
    open_packages = set()
    for path, size, modified in files:
        try:
            if (not root.accepts(path) or path.resolve(strict=True) != path
                    or (versions is not None and not any(path.is_relative_to(v) for v in versions))):
                skipped += 1
                continue
            marker = root.install_marker(path)
            if marker and marker != path and marker not in open_packages:
                if os.path.lexists(marker):
                    skipped += 1
                    continue
                open_packages.add(marker)
            with _exclusive_file(path, deleting=True) as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or is_reparse(info) or info.st_nlink != 1
                        or (info.st_size, info.st_mtime_ns) != (size, modified)):
                    skipped += 1
                    continue
                win32file.SetFileInformationByHandle(msvcrt.get_osfhandle(stream.fileno()),
                                                    win32file.FileDispositionInfo, True)
            removed += size
        except (OSError, ValueError):
            skipped += 1
    return removed, skipped
