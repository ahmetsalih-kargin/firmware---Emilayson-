"""docker_mgr status reporting when `docker ps` fails or succeeds (no real Docker)."""

import json

import pytest

from gui import docker_mgr


def _fake_docker(monkeypatch, ps_result):
    def query(args, timeout):
        if args[0] == "ps":
            return ps_result
        return 0, {"info": "{}", "images": "fcore:24.04"}[args[0]], ""

    monkeypatch.setattr(docker_mgr, "docker_available", lambda: True)
    monkeypatch.setattr(docker_mgr, "_run_docker", query)


@pytest.mark.parametrize("rc", [1, 125])
def test_docker_status_reports_a_failing_container_query(monkeypatch, rc):
    _fake_docker(monkeypatch, (rc, "", "secret-token in stderr\n" * 500))
    status = docker_mgr.get_docker_status()
    assert status["daemon_running"] and status["containers"] == []
    assert status["error"] == "Docker container query failed (exit %d)" % rc
    assert docker_mgr.list_containers() == []


def test_docker_status_never_exposes_the_container_query_stderr(monkeypatch):
    _fake_docker(monkeypatch, (1, "", "secret-token in stderr\n" * 500))
    assert "secret-token" not in json.dumps(docker_mgr.get_docker_status())


def test_docker_status_parses_containers_without_error(monkeypatch):
    row = {
        "ID": "a" * 64,
        "Names": "sample",
        "Image": "fcore:24.04",
        "Status": "Up 2 minutes",
        "State": "running",
        "Ports": "",
        "CreatedAt": "2026-01-01 00:00:00 +0000 UTC",
    }
    _fake_docker(monkeypatch, (0, json.dumps(row) + "\n", ""))
    status = docker_mgr.get_docker_status()
    expected = [{
        "id": "a" * 64,
        "name": "sample",
        "image": "fcore:24.04",
        "status": "Up 2 minutes",
        "state": "running",
        "ports": "",
        "created": "2026-01-01 00:00:00 +0000 UTC",
    }]
    assert status["error"] == ""
    assert status["containers"] == expected
    assert docker_mgr.list_containers() == expected
