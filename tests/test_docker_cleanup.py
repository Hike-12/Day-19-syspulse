import json
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from syspulse import docker_cleanup as docker


CONTAINER_ID = "a" * 64
CACHE = "x" * 25
ENGINE = docker._Engine("docker", "npipe:////./pipe/docker_engine", "test-daemon")
BUILDER = "Name: default\nDriver: docker\nNodes:\nName: default\nEndpoint: default\nStatus: running"
HEADER = "ID                                       RECLAIMABLE SIZE    LAST ACCESSED\n"


@pytest.fixture
def record():
    return {
        "Id": CONTAINER_ID, "Name": "/old-run", "Mounts": [],
        "State": {"Status": "exited", "Running": False, "ExitCode": 0, "FinishedAt": "2020-01-01T00:00:00Z"},
        "HostConfig": {"RestartPolicy": {"Name": "no"}}, "Config": {"Labels": None},
    }


def test_remote_docker_host_never_contacted(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "ssh://server")
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setattr(docker.shutil, "which", lambda name: "docker")
    command = Mock()
    monkeypatch.setattr(docker, "_command", command)
    targets, notes = docker.discover_docker()
    assert not targets and "remote" in notes[0]
    command.assert_not_called()


@pytest.mark.parametrize("changes", [
    {"Mounts": [{"Type": "volume"}]},
    {"State": {"Status": "running"}},
    {"State": {"FinishedAt": datetime.now(timezone.utc).isoformat()}},
    {"State": {"Running": True}},
    {"State": {"ExitCode": 1}},
    {"Config": {"Labels": {"com.docker.compose.project": "work"}}},
    {"HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}}},
])
def test_used_containers_are_preserved(changes, record, monkeypatch):
    for key, value in changes.items():
        if isinstance(value, dict):
            record[key].update(value)
        else:
            record[key] = value
    run = Mock()
    monkeypatch.setattr(docker._Engine, "run", run)
    assert docker._container(ENGINE, record, datetime.now(timezone.utc) - timedelta(days=14)) is None
    run.assert_not_called()


def test_removal_rechecks_disk_changes_and_never_forces(record, monkeypatch):
    late_diff = ""
    commands = []

    def run(engine, *args):
        commands.append(args)
        if args[:2] == ("container", "inspect"):
            return json.dumps([record])
        if args[:2] == ("container", "diff"):
            return late_diff
        assert args == ("container", "rm", CONTAINER_ID)
        return CONTAINER_ID

    monkeypatch.setattr(docker, "_engine", lambda: ENGINE)
    monkeypatch.setattr(docker._Engine, "run", run)
    target = docker._container(ENGINE, record, datetime.now(timezone.utc) - timedelta(days=14))
    assert target and target.size_bytes is None and "old-run" in target.label
    late_diff = "A /work/report.txt"
    with pytest.raises(ValueError, match="changed"):
        docker.remove_docker(target)
    assert not any("rm" in command for command in commands)
    late_diff = ""
    docker.remove_docker(target)
    assert commands[-1] == ("container", "rm", CONTAINER_ID)


def test_discovery_and_prune_are_id_scoped_and_recheck_state(monkeypatch, record):
    commands = []
    table = HEADER + (
        f"{CACHE} true 12.34MB 3 weeks ago\n"
        f"{'y' * 25} true 2GB* 3 weeks ago\n"
        f"{'z' * 25}* true 1MB 3 weeks ago\n"
        f"{'q' * 25} true 4MB 2 days ago\n"
        f"{'r' * 25} false 4MB 4 weeks ago"
    )

    def run(engine, *args):
        commands.append(args)
        if args[:2] == ("container", "ls"):
            return CONTAINER_ID
        if args[:2] == ("container", "inspect"):
            return json.dumps([record])
        if args[:2] == ("container", "diff"):
            return ""
        if args[:2] == ("buildx", "inspect"):
            return BUILDER
        if args[:2] == ("buildx", "du"):
            return table
        assert args[:2] == ("buildx", "prune")
        return HEADER + f"{CACHE} true 12.34MB 3 weeks ago\nTotal: 12.34MB"

    monkeypatch.setattr(docker, "_engine", lambda: ENGINE)
    monkeypatch.setattr(docker._Engine, "run", run)
    targets, notes = docker.discover_docker()
    assert not notes
    assert [(t.identifier, t.size_bytes) for t in targets] == [(CONTAINER_ID, None), (CACHE, 12_340_000)]
    assert not any("rm" in c or "prune" in c for c in commands)
    assert docker.remove_docker_cache(targets[1:]) == targets[1:]
    assert "id~=^(" + CACHE + ")$" in commands[-1] and "until=336h" in commands[-1]
    table = HEADER + f"{CACHE} false 12.34MB 3 weeks ago"
    assert docker.remove_docker_cache(targets[1:]) == []
    assert sum("prune" in c for c in commands) == 1


def test_remote_builder_is_skipped(monkeypatch):
    run = Mock(side_effect=["", BUILDER.replace("Driver: docker", "Driver: remote")])
    monkeypatch.setattr(docker._Engine, "run", run)
    monkeypatch.setattr(docker, "_engine", lambda: ENGINE)
    targets, notes = docker.discover_docker()
    assert not targets and "builder" in notes[0]
    assert run.call_count == 2
