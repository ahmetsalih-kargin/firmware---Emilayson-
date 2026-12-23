"""The debug entry point only accepts a private local serial socket."""
import socket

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
