"""Inspect a local Docker engine and remove individually identified idle resources."""

import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from syspulse.scanners.dev_junk import STALE_DAYS

CONTAINER = "Docker container"
BUILD_CACHE = "Docker build cache"
_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
_CACHE_ID = re.compile(r"[a-z0-9]{20,64}")
_CACHE_ROW = re.compile(
    r"(\S+)\s+(true|false)\s+([\d.]+)([kMGTPE]?B)(\*?)\s+(.*?)\s*", re.IGNORECASE,
)
# Exclude shared layers, mutable cache mounts and internal BuildKit resources.
# The quoted empty string matches BuildKit's present-but-empty boolean fields.
_CACHE_FILTERS = ("--filter", "type=regular", "--filter", 'private=""', "--filter", 'immutable=""')


@dataclass(frozen=True)
class _Engine:
    cli: str
    host: str
    identity: str

    def run(self, *args: str) -> str:
        return _command(self.cli, "--host", self.host, *args)


@dataclass(frozen=True)
class DockerTarget:
    kind: str
    label: str
    size_bytes: int | None
    identifier: str
    engine: _Engine
    finished_at: str = ""


def _command(cli: str, *args: str) -> str:
    env = os.environ.copy()
    if "--host" in args:
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
                    "BUILDKIT_HOST", "BUILDX_BUILDER", "BUILDX_CONFIG"):
            env.pop(key, None)
    try:
        result = subprocess.run(
            [cli, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
            errors="replace", env=env, timeout=30, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("Docker command timed out") from error
    if result.returncode:
        detail = result.stderr.strip().splitlines()
        raise RuntimeError(detail[0][:250] if detail else "Docker command failed")
    return result.stdout.strip()


def _engine() -> _Engine:
    cli = shutil.which("docker")
    if not cli:
        raise RuntimeError("Docker CLI is unavailable")
    host = os.environ.get("DOCKER_HOST")
    if not host or os.environ.get("DOCKER_CONTEXT"):
        host = _command(cli, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    local_pipe = re.fullmatch(r"npipe:////\./pipe/[a-zA-Z0-9_.-]+", host)
    local_socket = os.name != "nt" and host.startswith("unix:///") and not host.startswith("unix:////")
    if not (local_socket or local_pipe):
        raise RuntimeError("selected Docker engine uses a remote endpoint")
    try:
        identity = _command(cli, "--host", host, "info", "--format", "{{.ID}}")
    except RuntimeError as error:
        message = str(error).casefold()
        if any(reason in message for reason in ("permission denied", "access is denied")):
            raise RuntimeError("permission required to inspect the local Docker engine") from error
        if any(reason in message for reason in ("cannot find the file", "cannot connect", "connection refused",
                                                 "no such file or directory")):
            raise RuntimeError("local Docker engine is unavailable") from error
        raise
    if not re.fullmatch(r"[a-zA-Z0-9:-]+", identity):
        raise RuntimeError("Docker engine identity is unavailable")
    return _Engine(cli, host, identity)


def _container(engine: _Engine, data: dict, cutoff: datetime) -> DockerTarget | None:
    identifier = data["Id"]
    state = data["State"]
    finished = state["FinishedAt"]
    if (not _CONTAINER_ID.fullmatch(identifier) or state["Status"] != "exited"
            or state["Running"] is not False or state["ExitCode"] != 0 or data["Mounts"] != []
            or data["HostConfig"]["RestartPolicy"]["Name"] not in ("", "no")):
        return None
    labels = data["Config"]["Labels"] or {}
    if any(key.startswith(("com.docker.compose.", "com.docker.swarm.", "io.kubernetes.")) for key in labels):
        return None
    stopped = datetime.fromisoformat(finished)
    if stopped.year == 1 or stopped.tzinfo is None or stopped >= cutoff:
        return None
    if engine.run("container", "diff", identifier):
        return None
    # SizeRootFs includes image layers and SizeRw excludes container logs.
    label = f"{data['Name'].lstrip('/')} ({identifier[:12]}, including its logs)"
    return DockerTarget(CONTAINER, label, None, identifier, engine, finished)


def _inspect(engine: _Engine, ids: list[str]) -> list[dict]:
    records = json.loads(engine.run("container", "inspect", *ids))
    if not isinstance(records, list) or {record["Id"] for record in records} != set(ids):
        raise ValueError("Docker inspect returned different container IDs")
    return records


def _builder(engine: _Engine) -> None:
    # 'default' is Docker's built-in context builder. Never bootstrap a builder.
    output = engine.run("buildx", "inspect", "default")
    drivers = re.findall(r"^Driver:\s*(\S+)\s*$", output, re.MULTILINE)
    endpoints = re.findall(r"^Endpoint:\s*(\S+)\s*$", output, re.MULTILINE)
    statuses = re.findall(r"^Status:\s*(\S+)\s*$", output, re.MULTILINE)
    if drivers != ["docker"] or endpoints not in (["default"], [engine.host]) or statuses != ["running"]:
        raise RuntimeError("local default Docker builder is unavailable")


def _old_cache(age: str) -> bool:
    # Buildx before v0.27 provides a rounded age and size in the table.
    match = re.fullmatch(r"(\d+|about a|a) (day|week|month|year)s? ago", age.lower())
    if not match:
        return False
    number, unit = match.groups()
    minimum_days = {"day": 1, "week": 7, "month": 28, "year": 365}[unit]
    return (int(number) if number.isdigit() else 1) * minimum_days > STALE_DAYS


def _cache_targets(engine: _Engine, exact: tuple[str, ...] = ()) -> list[DockerTarget]:
    output = engine.run("buildx", "du", "--builder", "default", *_CACHE_FILTERS, *exact)
    result = {}
    if output and output.split(maxsplit=1)[0] != "ID":
        raise ValueError("unrecognized Buildx cache listing")
    for line in output.splitlines()[1:]:
        row = _CACHE_ROW.fullmatch(line)
        if not row:
            continue
        identifier, reclaimable, amount, unit, shared, age = row.groups()
        if not (_CACHE_ID.fullmatch(identifier) and reclaimable == "true" and not shared and _old_cache(age)):
            continue
        power = ["b", "kb", "mb", "gb", "tb", "pb", "eb"].index(unit.lower())
        size = round(float(amount) * 1000 ** power)
        result[identifier] = DockerTarget(BUILD_CACHE, identifier, size, identifier, engine)
    return list(result.values())


def discover_docker() -> tuple[list[DockerTarget], list[str]]:
    targets, notes = [], []
    try:
        engine = _engine()
    except (RuntimeError, OSError) as error:
        return [], [f"Docker skipped: {error}"]
    cutoff = datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)
    try:
        ids = engine.run("container", "ls", "--all", "--quiet", "--no-trunc", "--filter", "status=exited").splitlines()
        ids = [identifier for identifier in ids if _CONTAINER_ID.fullmatch(identifier)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            for start in range(0, len(ids), 64):
                records = _inspect(engine, ids[start:start + 64])
                for target in pool.map(lambda row: _container(engine, row, cutoff), records):
                    if target is not None:
                        targets.append(target)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        notes.append(f"Docker container inspection incomplete: {error}")
    try:
        _builder(engine)
        targets.extend(_cache_targets(engine))
    except (OSError, RuntimeError, ValueError) as error:
        notes.append(f"Docker build cache skipped: {error}")
    return targets, notes


def remove_docker(target: DockerTarget) -> None:
    if target.kind == BUILD_CACHE:
        if not remove_docker_cache([target]):
            raise ValueError("Docker kept the cache record")
        return
    if target.kind != CONTAINER or not _CONTAINER_ID.fullmatch(target.identifier):
        raise ValueError("Unknown Docker target")
    engine = _engine()
    if engine != target.engine:
        raise ValueError("Selected Docker engine changed")
    [record] = _inspect(engine, [target.identifier])
    if _container(engine, record, datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)) != target:
        raise ValueError("Docker container changed or is in use")
    # No force or volume flags: the daemon refuses a racing restart.
    engine.run("container", "rm", target.identifier)


def remove_docker_cache(targets: list[DockerTarget]) -> list[DockerTarget]:
    if not targets:
        return []
    engine = _engine()
    if any(t.kind != BUILD_CACHE or t.engine != engine or not _CACHE_ID.fullmatch(t.identifier) for t in targets):
        raise ValueError("Docker build cache or engine changed")
    _builder(engine)
    removed = []
    for start in range(0, len(targets), 64):
        batch = targets[start:start + 64]
        exact = ("--filter", "id~=^(" + "|".join(t.identifier for t in batch) + ")$")
        current = {t.identifier: t for t in _cache_targets(engine, exact)}
        ready = [t for t in batch if t == current.get(t.identifier)]
        if not ready:
            continue
        exact = ("--filter", "id~=^(" + "|".join(t.identifier for t in ready) + ")$")
        output = engine.run("buildx", "prune", "--builder", "default", "--force", *_CACHE_FILTERS,
                            "--filter", f"until={STALE_DAYS * 24}h", *exact)
        # --force suppresses the interactive prompt. BuildKit still checks leases.
        actual = {line.split()[0] for line in output.splitlines() if line.strip()}
        removed.extend(t for t in ready if t.identifier in actual)
    return removed
