import json
from unittest.mock import Mock

import pytest
from syspulse import docker_cleanup as docker

ENGINE = docker._Engine("docker", "unix:///var/run/docker.sock", "test")

def test_remote_docker_host_never_contacted(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "ssh://server")
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setattr(docker.shutil, "which", lambda name: "docker")
    command = Mock()
    monkeypatch.setattr(docker, "_command", command)
    targets, notes = docker.discover_docker()
    assert not targets and "remote" in notes[0]
    command.assert_not_called()



@pytest.mark.parametrize("all_images", [False, True])
def test_local_df_preview_and_daemon_prune_scopes(all_images, monkeypatch):
    rows = [{"Type": kind, "Reclaimable": "1.25GB (30%)"} for kind in
            ("Images", "Containers", "Local Volumes", "Build Cache")]
    run = Mock(return_value="\n".join(map(json.dumps, rows)))
    monkeypatch.setattr(docker, "_engine", lambda: ENGINE)
    monkeypatch.setattr(docker._Engine, "run", run)
    monkeypatch.setattr(docker, "_engine_usage", lambda engine: {"Images": 1_250_000_003})
    targets, _ = docker.discover_docker(all_images)
    run.assert_called_once_with("system", "df", "--format", "{{json .}}")
    assert {t.kind for t in targets} == {docker.CONTAINER, docker.IMAGE, docker.VOLUME, docker.NETWORK, docker.BUILD_CACHE}
    assert targets[1].size_bytes == 1_250_000_003
    for target in targets:
        docker.remove_docker(target)
    image_flags = ("--all",) if all_images else ()
    run.assert_any_call("image", "prune", "--force", *image_flags)
    run.assert_any_call("volume", "prune", "--force")
    run.assert_any_call("network", "prune", "--force")
    run.assert_any_call("builder", "prune", "--all", "--force")
    run.assert_any_call("container", "prune", "--force")
    monkeypatch.setattr(docker, "_engine", lambda: docker._Engine("docker", ENGINE.host, "replacement"))
    with pytest.raises(ValueError, match="engine changed"):
        docker.remove_docker(targets[0])
