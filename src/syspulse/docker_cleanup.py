"""Inspect a local Docker engine and remove individually identified idle resources."""

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass


CONTAINER = "Stopped containers"
IMAGE = "Docker images"
VOLUME = "Unused anonymous volumes"
NETWORK = "Unused networks"
BUILD_CACHE = "Docker build cache"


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


def _command(cli: str, *args: str) -> str:
    env = os.environ.copy()
    if "--host" in args:
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
                    "BUILDKIT_HOST", "BUILDX_BUILDER", "BUILDX_CONFIG"):
            env.pop(key, None)
    try:
        result = subprocess.run(
            [cli, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
            errors="replace", env=env, timeout=1800 if "prune" in args else 60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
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


def _reported_bytes(value: str) -> int | None:
    """Docker CLI sizes are rounded; keep unknown measurements distinct from zero."""
    match = re.match(r"^([0-9.]+)\s*(B|kB|MB|GB|TB|PB)\b", value, re.I)
    if not match:
        return None
    exponent = ("b", "kb", "mb", "gb", "tb", "pb").index(match[2].lower())
    return round(float(match[1]) * 1000 ** exponent)


def _engine_usage(engine):
    """Read byte counters from the same system/df endpoint used by the CLI."""
    import docker
    from requests.exceptions import RequestException

    try:
        with docker.APIClient(base_url=engine.host, version="auto", timeout=60) as client:
            data = client.df()
    except (docker.errors.DockerException, RequestException, OSError):
        return {}
    keys = {"ImageUsage": "Images", "ContainerUsage": "Containers",
            "VolumeUsage": "Local Volumes", "BuildCacheUsage": "Build Cache"}
    return {name: data[key]["Reclaimable"] for key, name in keys.items()
            if isinstance(data.get(key), dict) and isinstance(data[key].get("Reclaimable"), int)
            and data[key]["Reclaimable"] >= 0}


def discover_docker(all_images=False) -> tuple[list[DockerTarget], list[str]]:
    try:
        engine = _engine()
        listing = engine.run("system", "df", "--format", "{{json .}}")
        usage = {}
        for line in listing.splitlines():
            row = json.loads(line)
            usage[row["Type"]] = _reported_bytes(row["Reclaimable"])
        exact = _engine_usage(engine)
        usage.update(exact)
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        return [], [f"Docker skipped: {error}"]
    # Run in dependency order. Removing stopped containers may release images,
    # networks and anonymous volumes that currently appear referenced.
    specs = (
        (CONTAINER, "Containers", "all stopped containers, including writable layers"),
        (IMAGE, "Images", "all unused images" if all_images else "dangling images"),
        (VOLUME, "Local Volumes", "unused anonymous volumes and their data"),
        (NETWORK, "", "unused networks"),
        (BUILD_CACHE, "Build Cache", "all unused builder cache on the local engine"),
    )
    notes = ["Docker totals cover all unused resources. Dangling-only pruning can reclaim less."]
    if len(exact) < 4:
        notes.append("This engine supplied rounded CLI sizes for some Docker categories.")
    return [DockerTarget(kind, label, usage.get(group), kind, engine) for kind, group, label in specs], notes


def remove_docker(target: DockerTarget) -> str:
    engine = _engine()
    if engine != target.engine:
        raise ValueError("Selected Docker engine changed")
    commands = {
        CONTAINER: ("container", "prune", "--force"),
        IMAGE: ("image", "prune", "--force"),
        VOLUME: ("volume", "prune", "--force"),
        NETWORK: ("network", "prune", "--force"),
        BUILD_CACHE: ("builder", "prune", "--all", "--force"),
    }
    command = commands[target.kind]
    if target.kind == IMAGE and target.label == "all unused images":
        command += ("--all",)
    output = engine.run(*command)
    return next((line for line in reversed(output.splitlines())
                 if line.casefold().startswith("total reclaimed space:")), "")


def desktop_disk():
    if os.name == "nt":
        from pathlib import Path
        from win32com.shell import shell, shellcon
        local = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_LOCAL_APPDATA, 0, 0))
        for rel in ("Docker/wsl/disk/docker_data.vhdx", "Docker/wsl/data/ext4.vhdx"):
            path = local / rel
            if path.is_file():
                return path, path.stat().st_size
    return None
