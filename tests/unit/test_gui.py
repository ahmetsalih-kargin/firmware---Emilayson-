"""Unit and HTTP API tests for the FirmAE Web GUI (gui/)."""

import http.client
import io
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import pytest

from gui import config_io, docker_mgr, inspector, runner, security, server, upload
from gui.__main__ import main
from gui.runner import Job, JobManager, describe_exit_code, windows_to_wsl_path
from gui.server import FirmAEHTTPServer


SAMPLE_CONFIG = """#!/bin/sh

FIRMAE_BOOT=true
FIRMAE_NET=true
FIRMAE_NVRAM=true
FIRMAE_KERNEL=true
FIRMAE_ETC=true

if (${FIRMAE_ETC}); then
  TIMEOUT=360
  CHECK_TIMEOUT=360
else
  TIMEOUT=60
  CHECK_TIMEOUT=60
fi

if [ -n "${FIRMAE_DOCKER-}" ]; then
    FIRMAE_DIR=/work/FirmAE
    PSQL_IP=172.17.0.1
else
    FIRMAE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)
    PSQL_IP=127.0.0.1
fi
"""


@pytest.fixture
def fake_workspace(tmp_path):
    """Minimal isolated FirmAE workspace for GUI tests."""
    (tmp_path / "firmae.config").write_text(SAMPLE_CONFIG, encoding="utf-8")
    (tmp_path / "firmwares" / "dlink").mkdir(parents=True)
    (tmp_path / "firmwares" / "dlink" / "DIR-868L.zip").write_bytes(b"PK\x03\x04fakefw")
    (tmp_path / "firmwares" / "README.md").write_text("firmwares readme\n", encoding="utf-8")
    (tmp_path / "binaries").mkdir()
    (tmp_path / "binaries" / "zImage.armel").write_bytes(b"kernel")
    (tmp_path / "binaries" / "libhwmock.so.armel").write_bytes(b"elf")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "custom.hwmock").write_text("watchdog /dev/watchdog\n", encoding="utf-8")

    # Sample scratch/<IID>
    s1 = tmp_path / "scratch" / "1"
    s1.mkdir(parents=True)
    (s1 / "brand").write_text("dlink\n", encoding="utf-8")
    (s1 / "name").write_text("DIR-868L_revB.zip\n", encoding="utf-8")
    (s1 / "architecture").write_text("armel\n", encoding="utf-8")
    (s1 / "ip").write_text("192.168.0.1\n", encoding="utf-8")
    (s1 / "ping").write_text("true\n", encoding="utf-8")
    (s1 / "web").write_text("true\n", encoding="utf-8")
    (s1 / "result").write_text("true\n", encoding="utf-8")
    (s1 / "hostfwd").write_text("tcp 80 10042\ntcp 443 10443\n", encoding="utf-8")
    (s1 / "time_extract").write_text("12.4\n", encoding="utf-8")
    (s1 / "qemu.final.serial.log").write_text("Linux version 4.1.17\n[+] web ready\n", encoding="utf-8")
    (s1 / "hw_profile.json").write_text(
        json.dumps(
            {
                "peripherals": {
                    "gpio": {"status": "failing", "evidence": ["/dev/gpio open ENOENT"]},
                    "watchdog": {"status": "mocked", "evidence": ["[hwmock] /dev/watchdog"]},
                    "nvram": {"status": "covered", "mechanism": "libnvram", "evidence": ["nvram_get"]},
                    "i2c": {"status": "unsupported", "evidence": ["/dev/i2c-0"]},
                    "spi": {"status": "not-referenced", "evidence": []},
                    "led": {"status": "referenced", "evidence": ["/sys/class/leds"]},
                    "mtd": {"status": "covered", "mechanism": "nandsim", "evidence": ["/dev/mtd0"]},
                    "uart": {"status": "covered", "mechanism": "QEMU serial", "evidence": ["/dev/ttyS0"]},
                    "wlan": {"status": "not-referenced", "evidence": []},
                    "other": {"status": "not-referenced", "evidence": []},
                },
                "dynamic": {"devices": {}},
                "truncated": False,
                "limits_hit": [],
            }
        ),
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def gui_server(fake_workspace):
    srv = FirmAEHTTPServer(("127.0.0.1", 0), root=str(fake_workspace), csrf_token="testtoken123")
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}", srv
    finally:
        srv.jobs.shutdown_all()
        srv.shutdown()
        srv.server_close()


def _http_json(url, method="GET", body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = body
        else:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"raw": raw}
        return e.code, parsed


# ------------------------------------------------------------------ Security tests

def test_security_validation(tmp_path):
    assert security.is_valid_iid("1")
    assert security.is_valid_iid("42")
    assert not security.is_valid_iid("0")
    assert not security.is_valid_iid("../1")
    assert not security.is_valid_iid("1/2")

    assert security.is_valid_brand("dlink")
    assert security.is_valid_brand("tp-link_2.0")
    assert not security.is_valid_brand("dlink; rm -rf /")
    assert not security.is_valid_brand("../etc")

    assert security.sanitize_filename("../../evil file$(id).bin") == "evil_file__id_.bin"
    assert security.sanitize_filename("..hidden") == "hidden"

    base = tmp_path / "base"
    base.mkdir()
    ok = base / "a" / "b.bin"
    ok.parent.mkdir()
    ok.write_bytes(b"123")
    assert security.resolve_within(str(base), "a/b.bin") == os.path.realpath(str(ok))
    assert security.resolve_within(str(base), "../base/a/b.bin") is None
    assert security.resolve_within(str(base), "a/../../etc/passwd") is None
    assert security.resolve_within(str(base), "") is None

    assert security.check_origin("", "127.0.0.1:5000")
    assert security.check_origin("http://127.0.0.1:5000", "127.0.0.1:5000")
    assert not security.check_origin("http://evil.example", "127.0.0.1:5000")


# ------------------------------------------------------------------ Config IO tests

def test_config_read_and_update(fake_workspace):
    cfg = config_io.read_config(str(fake_workspace))
    assert cfg["FIRMAE_BOOT"] is True
    assert cfg["FIRMAE_ETC"] is True
    assert cfg["TIMEOUT"] == 360
    assert cfg["CHECK_TIMEOUT"] == 360
    assert cfg["PSQL_IP"] == "127.0.0.1"

    updated = config_io.update_config(
        str(fake_workspace),
        {
            "FIRMAE_BOOT": False,
            "FIRMAE_KERNEL": False,
            "TIMEOUT": 420,
            "CHECK_TIMEOUT": 180,
            "PSQL_IP": "127.0.0.2",
        },
    )
    assert updated["FIRMAE_BOOT"] is False
    assert updated["FIRMAE_KERNEL"] is False
    assert updated["FIRMAE_NET"] is True
    assert updated["TIMEOUT"] == 420
    assert updated["CHECK_TIMEOUT"] == 180
    assert updated["PSQL_IP"] == "127.0.0.2"
    # Docker PSQL_IP must stay untouched
    assert updated["PSQL_IP_DOCKER"] == "172.17.0.1"

    with pytest.raises(ValueError):
        config_io.update_config(str(fake_workspace), {"TIMEOUT": 5})
    with pytest.raises(ValueError):
        config_io.update_config(str(fake_workspace), {"PSQL_IP": "127.0.0.1; id"})


# ------------------------------------------------------------------ Inspector tests

def test_inspector_scratch_and_hwreport(fake_workspace):
    fws = inspector.list_firmwares(str(fake_workspace))
    assert len(fws) == 1
    assert fws[0]["path"] == "dlink/DIR-868L.zip"
    assert fws[0]["guessed_brand"] == "dlink"

    items = inspector.list_scratch(str(fake_workspace))
    assert len(items) == 1
    it = items[0]
    assert it["iid"] == 1
    assert it["brand"] == "dlink"
    assert it["architecture"] == "armel"
    assert it["web"] is True
    assert it["ping"] is True
    assert it["web_urls"] == ["http://127.0.0.1:10042", "https://127.0.0.1:10443"]
    assert it["hw_profile"]["failing"] == ["gpio"]
    assert it["hw_profile"]["mocked"] == ["watchdog"]
    assert it["hw_profile"]["unsupported"] == ["i2c"]

    full = inspector.read_scratch_item(str(fake_workspace), "1", include_full=True)
    assert any(lg["name"] == "qemu.final.serial.log" for lg in full["logs"])

    log = inspector.read_scratch_log(str(fake_workspace), "1", "qemu.final.serial.log")
    assert "web ready" in log["content"]
    assert inspector.read_scratch_log(str(fake_workspace), "1", "../firmae.config") is None

    report = inspector.build_aggregate_hw_report(str(fake_workspace))
    assert report["total_runs"] == 1
    assert report["profile_ok"] == 1
    assert report["matrix"]["gpio"]["failing"] == 1
    assert report["matrix"]["watchdog"]["mocked"] == 1


# ------------------------------------------------------------------ Runner tests

def test_runner_command_validation(fake_workspace):
    jm = JobManager(str(fake_workspace))
    cmd, env, meta = jm.build_emulation_command({
        "runner": "docker",
        "mode": "check",
        "brand": "dlink",
        "firmware": "dlink/DIR-868L.zip",
        "hwprofile": False,
        "hwmock": True,
        "hwmock_conf": "examples/custom.hwmock",
        "timeout_network": 900,
        "use_wsl": False,
    })
    assert "docker-helper.py" in cmd
    assert "-ec" in cmd
    assert env["FIRMAE_HWPROFILE"] == "0"
    assert env["FIRMAE_HWMOCK"] == "1"
    assert env["FIRMAE_TIMEOUT_NETWORK"] == "900"
    assert meta["mode"] == "check"

    with pytest.raises(ValueError, match="Privileged Docker mode is disabled"):
        jm.build_emulation_command({
            "runner": "docker", "mode": "check", "brand": "dlink",
            "firmware": "dlink/DIR-868L.zip", "docker_privileged": True,
        })

    # Boot mode is disallowed in Docker
    with pytest.raises(ValueError):
        jm.build_emulation_command({
            "runner": "docker",
            "mode": "boot",
            "brand": "dlink",
            "firmware": "dlink/DIR-868L.zip",
        })

    # Path traversal rejected
    with pytest.raises(ValueError):
        jm.build_emulation_command({
            "runner": "docker",
            "mode": "check",
            "brand": "dlink",
            "firmware": "../firmae.config",
        })

    assert describe_exit_code(50)["name"] == "UNREACHABLE"
    assert windows_to_wsl_path("C:\\Users\\test\\FirmAE").startswith("/mnt/c/") or "/" in windows_to_wsl_path("/tmp/x")


# ------------------------------------------------------------------ HTTP API tests

@pytest.mark.skipif(os.name == "nt", reason="process groups")
@pytest.mark.parametrize("runner_name, kind, grace", [
    ("docker", "emulation", 60), ("docker", "docker_build", 10), ("local", "emulation", 10)])
def test_stop_gives_a_docker_run_the_time_to_remove_its_container(fake_workspace, monkeypatch, repo_root,
                                                                  runner_name, kind, grace):
    sent, waits, killed = [], [], threading.Event()

    class Proc:
        pid = 4242

        def wait(self, timeout=None):
            waits.append(timeout)
            raise subprocess.TimeoutExpired("x", timeout)

    def killpg(pid, sig):
        sent.append((pid, sig))
        if sig == signal.SIGKILL:
            killed.set()
    monkeypatch.setattr(runner.os, "killpg", killpg)
    jobs = JobManager(str(fake_workspace))
    job = Job("j1", kind, "x", "run", runner_name, "auto", "x.bin", ["x"], {})
    job.process = Proc()
    jobs._jobs["j1"] = job
    assert jobs.stop_job("j1") == (True, "Termination signal sent")
    assert killed.wait(10)
    assert waits == [grace] and sent == [(4242, signal.SIGTERM), (4242, signal.SIGKILL)]
    # longer than docker-helper.py's stop_core: the polls, then `docker stop` (10 s)
    m = re.search(r"^    STOP_GRACE_SECONDS = ([0-9]+)$", (repo_root / "docker-helper.py").read_text(), re.M)
    assert runner.DOCKER_STOP_GRACE >= 2 * int(m.group(1)) + 10


def test_exit_code_3_names_the_service_account(repo_root):
    info = describe_exit_code(3)
    assert info["name"] == "PRIVILEGE"
    for text in (info["tr"], info["en"]):
        assert "firmae-qemu" in text and "firmae.config" in text and "root" in text.lower()
    static = repo_root / "gui" / "static"
    guide = re.findall(r'"guide\.e3m": "(.*)"', (static / "app.js").read_text(encoding="utf-8"))
    assert guide == [info["tr"], info["en"]]
    assert 'data-i18n="guide.e3m">%s<' % info["tr"] in (static / "index.html").read_text(encoding="utf-8")


def test_http_api_endpoints_and_csrf(gui_server, fake_workspace):
    base, _ = gui_server

    # Index HTML embeds CSRF token
    with urllib.request.urlopen(base + "/", timeout=10) as resp:
        html = resp.read().decode("utf-8")
        assert resp.status == 200
        assert "testtoken123" in html
        assert resp.headers.get("X-Frame-Options") == "DENY"

    # GET endpoints
    st, data = _http_json(base + "/api/status")
    assert st == 200
    assert data["counts"]["firmwares"] == 1
    assert data["counts"]["scratch"] == 1
    assert data["binaries"]["has_kernels"] is True
    assert data["binaries"]["has_hwmock"] is True

    st, data = _http_json(base + "/api/scratch/1")
    assert st == 200
    assert data["item"]["iid"] == 1

    st, data = _http_json(base + "/api/hwreport")
    assert st == 200
    assert data["matrix"]["gpio"]["failing"] == 1

    # CSRF protection rejects missing token
    st, _ = _http_json(base + "/api/config", method="PUT", body={"FIRMAE_BOOT": False})
    assert st == 403

    # Cross-origin rejected even with valid token
    st, _ = _http_json(
        base + "/api/config",
        method="PUT",
        body={"FIRMAE_BOOT": False},
        headers={"X-FirmAE-Token": "testtoken123", "Origin": "http://evil.site"},
    )
    assert st == 403

    # Valid PUT updates config
    st, data = _http_json(
        base + "/api/config",
        method="PUT",
        body={"FIRMAE_BOOT": False, "TIMEOUT": 300},
        headers={"X-FirmAE-Token": "testtoken123"},
    )
    assert st == 200
    assert data["config"]["FIRMAE_BOOT"] is False
    assert data["config"]["TIMEOUT"] == 300

    # Firmware upload + delete
    st, data = _http_json(
        base + "/api/firmwares/upload",
        method="POST",
        body=b"\x7fELFdummy-firmware-bytes",
        headers={
            "X-FirmAE-Token": "testtoken123",
            "X-Firmware-Filename": "test_router.bin",
            "X-Firmware-Brand": "netgear",
        },
    )
    assert st == 201
    assert data["path"] == "netgear/test_router.bin"
    assert (fake_workspace / "firmwares" / "netgear" / "test_router.bin").is_file()

    st, data = _http_json(
        base + "/api/firmwares?path=netgear/test_router.bin",
        method="DELETE",
        headers={"X-FirmAE-Token": "testtoken123"},
    )
    assert st == 200
    assert not (fake_workspace / "firmwares" / "netgear" / "test_router.bin").exists()


def test_sse_live_job_streaming(gui_server):
    import sys

    base, srv = gui_server
    summary = srv.jobs._spawn_job(
        kind="emulation",
        label="Test Echo Job",
        mode="check",
        runner="local",
        brand="dlink",
        firmware_rel="dlink/DIR-868L.zip",
        cmd=[
            sys.executable,
            "-c",
            "print('[*] extract start'); print('IID: 7'); print('[hw] gpio=failing'); print('[+] web true')",
        ],
        env_overrides={},
    )
    job_id = summary["id"]

    with urllib.request.urlopen(f"{base}/api/jobs/{job_id}/stream", timeout=10) as resp:
        assert resp.status == 200
        assert "text/event-stream" in resp.headers.get("Content-Type", "")
        raw = resp.read().decode("utf-8")

    assert "event: status" in raw
    assert "event: log" in raw
    assert "event: done" in raw
    assert "IID: 7" in raw

    st, detail = _http_json(f"{base}/api/jobs/{job_id}")
    assert st == 200
    assert detail["job"]["status"] == "succeeded"
    assert detail["job"]["iid"] == 7
    assert detail["job"]["exit_code"] == 0
    assert "extract" in detail["job"]["stages_seen"]
    assert "hwprofile" in detail["job"]["stages_seen"]


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.1"])
def test_local_binding_enforced_in_cli_and_server(fake_workspace, host):
    with pytest.raises(ValueError, match="loopback"):
        FirmAEHTTPServer((host, 0), root=str(fake_workspace))
    with pytest.raises(SystemExit) as exc:
        main(["--root", str(fake_workspace), "--no-browser", "--host", host])
    assert exc.value.code == 2


def test_index_rejects_nonlocal_host(gui_server):
    base, _ = gui_server
    status, data = _http_json(base + "/", headers={"Host": "other.example"})
    assert status == 400
    assert "testtoken123" not in str(data)


def _multipart_body(payload):
    return (b'--example\r\nContent-Disposition: form-data; name="brand"\r\n\r\nsample'
            b'\r\n--example\r\nContent-Disposition: form-data; name="file"; filename="sample.bin"'
            b'\r\nContent-Type: application/octet-stream\r\n\r\n' + payload +
            b'\r\n--example\r\nContent-Disposition: form-data; name="note"\r\n\r\nend'
            b'\r\n--example--\r\n')


def test_streaming_multipart_upload(gui_server, fake_workspace):
    base, _ = gui_server
    payload = bytes(range(256)) * 2000 + b"\r\n--exampleX\r\n--example--extra\r\n"
    body = _multipart_body(payload)
    headers = {"X-FirmAE-Token": "testtoken123",
               "Content-Type": 'multipart/form-data; boundary="example"'}
    status, data = _http_json(base + "/api/firmwares/upload", "POST", body, headers)
    assert status == 201
    assert data["size"] == len(payload)
    assert data["path"] == "sample.bin"
    assert (fake_workspace / "firmwares" / "sample.bin").read_bytes() == payload


@pytest.mark.parametrize("fragment,payload_size", [(3, 10), (upload.CHUNK_SIZE, 4 * upload.CHUNK_SIZE)])
def test_multipart_delimiters_split_across_bounded_reads(fragment, payload_size):
    class ShortReads(io.BytesIO):
        def read(self, size=-1):
            assert 0 < size <= upload.CHUNK_SIZE
            return super().read(min(size, fragment))

    payload = b"\x00" * payload_size + b"\r\n--example?data"
    body = b"preamble\r\n" + _multipart_body(payload) + b"epilogue"
    output = io.BytesIO()
    reader = upload.MultipartReader(ShortReads(body), len(body), "example")
    assert reader.save_first_file(output) == "sample.bin"
    assert output.getvalue() == payload


@pytest.mark.parametrize("multipart,short_length", [(False, True), (True, True), (True, False)])
def test_incomplete_upload_preserves_existing_file(gui_server, fake_workspace, multipart, short_length):
    _, srv = gui_server
    folder = fake_workspace / "firmwares"
    path = folder / "sample.bin"
    path.write_bytes(b"previous firmware")
    body = _multipart_body(b"new firmware") if multipart else b"new firmware"
    headers = {"X-FirmAE-Token": "testtoken123", "X-Firmware-Filename": path.name}
    if multipart:
        headers["Content-Type"] = "multipart/form-data; boundary=example"
    if not short_length:
        body = body.removesuffix(b"\r\n--example--\r\n")
    headers["Content-Length"] = str(len(body) + int(short_length))
    connection = http.client.HTTPConnection(*srv.server_address, timeout=5)
    try:
        connection.request("POST", "/api/firmwares/upload", body=body, headers=headers)
        connection.sock.shutdown(socket.SHUT_WR)
        response = connection.getresponse()
        assert response.status == 400
        response.read()
    finally:
        connection.close()
    assert path.read_bytes() == b"previous firmware"
    assert not list(folder.glob(".upload-*"))


def test_concurrent_uploads_to_same_file(gui_server, fake_workspace, monkeypatch):
    base, _ = gui_server
    path = fake_workspace / "firmwares" / "same.bin"
    path.write_bytes(b"previous")
    ready = threading.Barrier(2, timeout=5)
    original = server.chunks

    def synchronized_chunks(stream, length):
        blocks = original(stream, length)
        yield next(blocks)
        assert path.read_bytes() == b"previous"
        ready.wait()
        yield from blocks

    monkeypatch.setattr(server, "chunks", synchronized_chunks)
    headers = {"X-FirmAE-Token": "testtoken123", "X-Firmware-Filename": path.name}
    payloads = [byte * (upload.CHUNK_SIZE + 10) for byte in (b"a", b"b")]
    with ThreadPoolExecutor(2) as pool:
        requests = [pool.submit(_http_json, base + "/api/firmwares/upload", "POST", body, headers)
                    for body in payloads]
        assert [request.result()[0] for request in requests] == [201, 201]
    assert path.read_bytes() in payloads
    assert not list(path.parent.glob(".upload-*"))


@pytest.mark.parametrize("finish", [True, False])
def test_docker_status_shares_one_deadline(monkeypatch, finish):
    now = [100.0]
    calls = []

    def query(args, timeout):
        calls.append((args[0], timeout))
        now[0] += 1 if finish else 2
        return 0, {"info": "{}", "images": "fcore:24.04", "ps": ""}[args[0]], ""

    monkeypatch.setattr(docker_mgr, "docker_available", lambda: True)
    monkeypatch.setattr(docker_mgr, "_run_docker", query)
    monkeypatch.setattr(docker_mgr.time, "monotonic", lambda: now[0])
    status = docker_mgr.get_docker_status()
    assert status["daemon_running"] and status["image_ready"]
    if finish:
        assert calls == [("info", 4), ("images", 3), ("ps", 2)]
        assert not status["error"]
    else:
        assert calls == [("info", 4), ("images", 2)]
        assert "timeout" in status["error"]


def test_docker_operations_require_labeled_container_id(monkeypatch):
    full_id = "abcdef01" * 8
    calls = []

    def run_docker(args, timeout):
        calls.append(args)
        if args[0] == "ps":
            assert "--no-trunc" in args
            assert args[args.index("--filter") + 1] == "label=org.firmae.managed=true"
            return 0, json.dumps({"Names": "sample", "ID": full_id, "Image": "fcore"}), ""
        return 0, "ok", ""

    monkeypatch.setattr(docker_mgr, "docker_available", lambda: True)
    monkeypatch.setattr(docker_mgr, "_run_docker", run_docker)
    for action in ("stop", "restart", "remove"):
        assert not docker_mgr.container_action("core-foreign", action)[0]
    assert docker_mgr.container_logs("unmanaged-firmae")[0] is None
    assert all(args[0] == "ps" for args in calls)
    assert docker_mgr.container_action("sample", "stop")[0]
    assert calls[-1] == ["stop", full_id]
    assert docker_mgr.container_logs(full_id[:12]) == ("ok", "")
    assert calls[-1][-1] == full_id
