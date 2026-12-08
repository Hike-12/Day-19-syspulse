import hashlib
import os
import subprocess
import time
from unittest.mock import Mock

import pytest

from syspulse import cache_cleanup as caches

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Uses the Windows cache layout and sharing rules")


def _old(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    old = time.time() - 30 * 86400
    os.utime(path, (old, old))
    return path


@pytest.fixture
def roots(tmp_path_factory, monkeypatch):
    tmp_path = tmp_path_factory.mktemp("c")
    mapping = {caches.PIP: tmp_path / "http-v2", caches.NPM: tmp_path / "sha512",
               caches.TEMP: tmp_path / "Temp"}
    monkeypatch.setattr(caches, "_roots", lambda: list(mapping.items()))
    yield mapping


def _npm(root, payload):
    digest = hashlib.sha512(payload).hexdigest()
    return _old(root / digest[:2] / digest[2:4] / digest[4:], payload)


def _pip(root):
    digest = hashlib.sha224(b"https://example.com/demo").hexdigest()
    meta = _old(root.joinpath(*digest[:5], digest), b"cc=4,stored metadata")
    return _old(meta.with_suffix(".body"), b"disposable download")


def test_two_plans_then_evict_real_disposable_downloads(roots, monkeypatch):
    npm = _npm(roots[caches.NPM], b"disposable npm cache content")
    pip = _pip(roots[caches.PIP])
    tmp = _old(roots[caches.TEMP] / "tmpb44e.tmp", b"disposable temporary file")
    note = _old(roots[caches.TEMP] / "draft.tmp", b"keep")
    unknown = _old(roots[caches.NPM] / "draft.txt", b"keep")
    recent = _old(roots[caches.TEMP] / "tmpaaab.tmp", b"recent")
    recent.touch()
    trash = Mock()
    monkeypatch.setattr(caches, "send2trash", trash)

    preview, notes = caches.discover_caches()
    actual, notes2 = caches.discover_caches()
    assert not notes and not notes2
    assert {target.path for target in preview} == {npm, pip, tmp}
    assert preview == actual
    assert all(target.path.exists() and target.size_bytes == target.path.stat().st_size for target in preview)
    for target in actual:
        caches.remove_cache(target)

    trash.assert_called_once_with(str(tmp))
    assert not npm.exists() and not pip.exists()
    assert note.read_bytes() == unknown.read_bytes() == b"keep"
    assert recent.exists()


def test_new_manager_and_in_use_file_protected(roots, monkeypatch):
    path = _npm(roots[caches.NPM], b"keep")
    targets, _ = caches.discover_caches()
    assert len(targets) == 1
    with path.open("rb"):
        assert not caches.discover_caches()[0]
        with pytest.raises(OSError):
            caches.remove_cache(targets[0])
    caches.remove_cache(targets[0])
    assert not path.exists()


def test_changed_and_git_tracked_files_are_protected(roots):
    path = _pip(roots[caches.PIP])
    target, = caches.discover_caches()[0]
    path.write_bytes(b"changed")
    with pytest.raises(ValueError):
        caches.remove_cache(target)
    npm = _npm(roots[caches.NPM], b"keep tracked package")
    subprocess.run(["git", "init", "-q", str(roots[caches.NPM])], check=True)
    subprocess.run(["git", "-C", str(roots[caches.NPM]), "add", "."], check=True)
    old = time.time() - 30 * 86400
    os.utime(npm, (old, old))
    targets, notes = caches.discover_caches()
    assert not targets and notes
    assert npm.exists()


def test_cache_roots_and_file_identity_are_bound_to_the_plan(roots, tmp_path):
    npm = _npm(roots[caches.NPM], b"fixture")
    target, = caches.discover_caches()[0]
    saved = tmp_path / "saved.bin"
    npm.rename(saved)
    link = tmp_path / "personal.bin"
    link.write_bytes(b"fixture")
    os.link(link, npm)
    old = time.time() - 30 * 86400
    os.utime(npm, (old, old))
    assert not caches.discover_caches()[0]
    with pytest.raises(ValueError):
        caches.remove_cache(target)
    assert link.exists() and saved.exists()

def test_browser_sweep_stays_inside_allowed_cache_folders(tmp_path, monkeypatch):
    profile = tmp_path / "Google/Chrome/User Data/Default"
    for name in ("Preferences", "Cookies", "Login Data", "Network/Cookies", "Bookmarks", "History",
                 "Cache/Cookies", "Cache/Login Data", "Cache/Cache_Data/data_1", "Code Cache/js/index"):
        _old(profile / name, b"fixture")
    monkeypatch.setattr(caches, "_windows_roots",
                        lambda extended: caches._sweep_roots(tmp_path, tmp_path, tmp_path, tmp_path, extended))
    results, _ = caches.discover_sweep(True)
    assert {p.relative_to(profile).as_posix() for r in results for p, _, _ in r.files} == {
        "Cache/Cache_Data/data_1", "Code Cache/js/index",
    }


def test_sweep_skips_a_locked_file_and_evicts_its_sibling(tmp_path, monkeypatch):
    root = caches.SweepRoot(tmp_path, caches.GPU)
    locked = _old(tmp_path / "busy.bin", b"busy")
    sibling = _old(tmp_path / "free.bin", b"free")
    for path in (locked, sibling):
        root.files.append((path, path.stat().st_size, path.stat().st_mtime_ns))
    monkeypatch.setattr(caches, "_windows_roots", lambda extended: [root])
    with locked.open("rb"):
        assert caches.evict_sweep(root) == (4, 1)
    assert locked.exists() and not sibling.exists()

def test_age_filter_uses_modification_time_and_force(roots):
    path = _npm(roots[caches.NPM], b"reproducible")
    now = time.time()
    os.utime(path, (now, now - 4 * 86400))
    assert [t.path for t in caches.discover_caches()[0]] == [path]
    os.utime(path, (now, now - 3600))
    assert not caches.discover_caches()[0]
    assert [t.path for t in caches.discover_caches(stale_days=0)[0]] == [path]


def test_wrapper_and_conda_scope(tmp_path):
    gradle = tmp_path / ".gradle/wrapper/dists"
    for version in ("8.9", "8.10", "9.0"):
        (gradle / f"gradle-{version}-bin").mkdir(parents=True)
    roots = list(caches._sweep_roots(tmp_path, tmp_path, tmp_path, tmp_path, True))
    assert gradle / "gradle-8.10-bin" in {root.path for root in roots}
    assert gradle / "gradle-9.0-bin" not in {root.path for root in roots}
    conda = [root for root in roots if root.path == tmp_path / "miniconda3/pkgs"]
    assert any(root.accepts(root.path / "python.conda") for root in conda)
    assert not any(root.accepts(root.path / "notes.txt") for root in conda)
