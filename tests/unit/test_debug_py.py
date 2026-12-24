"""The debug entry point only accepts a private local serial socket."""
import os
import signal
import socket
import subprocess
import sys

import pytest

import debug

pytestmark = pytest.mark.linux


@pytest.mark.parametrize("value", ["", "-1", "1/..", "1,exec", "1\n", "²", "1" * 21])
def test_invalid_image_is_refused(value):
    assert debug.main([value]) == 2


def test_debug_only_opens_the_private_serial_socket(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    run = tmp_path / "scratch/5/run"
    run.mkdir(mode=0o700, parents=True)
    calls = []
    monkeypatch.setattr(debug.subprocess, "call", lambda argv: calls.append(argv) or 0)
    path = "./scratch/5/run/serial1.sock"
    assert debug.main(["5"]) == 1
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(path)
        run.chmod(0o755)
        assert debug.main(["5"]) == 1
        run.chmod(0o700)
        assert debug.main(["5"]) == 0
        (run / "serial1.sock").rename(run / "other")
        (run / "serial1.sock").symlink_to("other")
        assert debug.main(["5"]) == 1
    assert calls == [["socat", "-", "UNIX-CONNECT:" + path]]


@pytest.fixture
def console(tmp_path, monkeypatch):
    """A tree with image 5's private serial socket; yields its run directory."""
    monkeypatch.chdir(tmp_path)
    run = tmp_path / "scratch/5/run"
    run.mkdir(mode=0o700, parents=True)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind("scratch/5/run/serial1.sock")
        yield run


def fake_socat(tmp_path, monkeypatch, body):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "socat").write_text("#!/bin/sh\n" + body + "\n")
    (bindir / "socat").chmod(0o755)
    monkeypatch.setenv("PATH", "%s:%s" % (bindir, os.environ["PATH"]))


def test_the_exit_status_of_socat_is_returned(console, tmp_path, monkeypatch):
    fake_socat(tmp_path, monkeypatch, 'echo "$*" > args; exit 7')
    assert debug.main(["5"]) == 7
    assert (tmp_path / "args").read_text() == "- UNIX-CONNECT:./scratch/5/run/serial1.sock\n"


def test_missing_socat_is_said(console, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    assert debug.main(["5"]) == 1
    assert "Serial console unavailable: socat is not installed" in capsys.readouterr().err


@pytest.mark.parametrize("euid,message", [(1, "root is needed (sudo ./debug.py 5)"),
                                          (0, "serial socket directory must be private")])
def test_a_directory_of_another_user_is_refused(console, monkeypatch, capsys, euid, message):
    """run/ belongs to root (emulate.sh): an ordinary user is told so; root
    does not use a directory that somebody else owns."""
    if os.geteuid() == 0:
        os.chown(console, 12345, 12345)
    monkeypatch.setattr(debug.os, "geteuid", lambda: euid)
    monkeypatch.setattr(debug.subprocess, "call", lambda argv: pytest.fail("socat was started"))
    assert debug.main(["5"]) == 1
    assert capsys.readouterr().err == "Serial console unavailable: %s\n" % message


@pytest.mark.parametrize("name", ["scratch", "scratch/5", "scratch/5/run"])
def test_a_symlinked_directory_is_refused(console, tmp_path, monkeypatch, capsys, name):
    monkeypatch.setattr(debug.subprocess, "call", lambda argv: pytest.fail("socat was started"))
    (tmp_path / name).rename(tmp_path / "elsewhere")
    (tmp_path / name).symlink_to(tmp_path / "elsewhere")
    assert debug.main(["5"]) == 1
    assert "invalid serial socket directory" in capsys.readouterr().err


def test_ctrl_c_ends_the_console_without_a_traceback(console, tmp_path, monkeypatch, repo_root):
    """SIGINT to the whole foreground group, as from the terminal."""
    fake_socat(tmp_path, monkeypatch, "echo ready; exec sleep 60")
    p = subprocess.Popen([sys.executable, str(repo_root / "debug.py"), "5"], cwd=tmp_path, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        assert p.stdout.readline() == "ready\n"
        os.killpg(p.pid, signal.SIGINT)
        _, err = p.communicate(timeout=30)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    assert p.returncode == 130 and err == ""
