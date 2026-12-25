"""docker-helper.py builds docker command lines without a shell
(REFACTORING_PLAN 2.6, SECURITY.md S6). Docker itself is never called."""

import importlib.util
import io
import os
import signal
import subprocess
import sys
import time

import pytest

pytest.importorskip("coloredlogs")
pytest.importorskip("psycopg2")

EVIL = "fw$(touch PWNED);`id`.bin"


@pytest.fixture
def dh(repo_root, tmp_path, monkeypatch):
    monkeypatch.delenv("FIRMAE_EXTRACT_TMP_MIB", raising=False)
    spec = importlib.util.spec_from_file_location("docker_helper", repo_root / "docker-helper.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    calls = []

    def fake(argv, *args, **kwargs):
        assert not kwargs.get("shell"), "shell=True used"
        assert isinstance(argv, list), "command passed as a string"
        calls.append(argv)
        if argv[:3] == ["docker", "exec", "-d"] and helper.container_log is not None:
            (tmp_path / "scratch" / (argv[-1] + ".log")).write_bytes(helper.container_log)
        return b"CONTAINER ID   IMAGE   NAMES\n"

    monkeypatch.setattr(mod.sp, "check_output", fake)
    monkeypatch.setattr(mod.sp, "call", lambda *a, **kw: (fake(*a, **kw), 0)[1])

    real_run = subprocess.run      # mod.sp IS subprocess: other callers keep the real one

    def fake_run(argv, *args, **kwargs):      # docker exec ... pgrep: still running
        if isinstance(argv, list) and argv[:1] == ["docker"]:
            assert not kwargs.get("shell")
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0)
        return real_run(argv, *args, **kwargs)
    monkeypatch.setattr(mod.sp, "run", fake_run)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(mod.util, "get_iid", lambda path, ip: "")
    (tmp_path / "scratch").mkdir()
    helper = mod.docker_helper(str(tmp_path))
    helper.container_log = b"[*] start\n\n"        # what the container writes when it starts
    monkeypatch.setattr(mod, "available_loop", lambda: "5")
    calls.clear()
    handlers = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    yield helper, calls, tmp_path
    for s, handler in handlers.items():       # main() replaces them
        signal.signal(s, handler)


def test_check_mode_passes_names_as_arguments(dh):
    helper, calls, root = dh
    helper.run_core(0, "-c", "d;link", "/fw dir/" + EVIL, "docker0_x")
    run, exe = calls[0], calls[1]
    assert run[:4] == ["docker", "run", "-dit", "--rm"]
    assert "/fw dir:/work/firmwares:ro" in run
    assert exe[:4] == ["docker", "exec", "-d", "docker0_x"]
    assert exe[4:6] == ["bash", "-c"]
    script = exe[6]
    assert EVIL not in script and "d;link" not in script     # never pasted into the script
    assert exe[7:] == ["_", "-c", "d;link", EVIL]              # positional parameters $1..$3
    assert '> "/work/FirmAE/scratch/$3.log" 2>&1' in script


def test_positional_parameters_are_not_evaluated_by_bash(dh, tmp_path):
    """Run the in-container script with a fake run.sh to prove $3 stays inert."""
    helper, _, _ = dh
    work = tmp_path / "work"
    work.mkdir()
    (work / "run.sh").write_text('#!/bin/sh\nprintf "%s|" "$@"\n')
    (work / "run.sh").chmod(0o755)
    script = helper.RUN_IN_CONTAINER.replace("/work/FirmAE", str(work))
    out = subprocess.run(["bash", "-c", script, "_", "-c", "d;link", EVIL],
                         cwd=tmp_path, capture_output=True, text=True)
    assert out.stdout == "-c|d;link|/work/firmwares/%s|" % EVIL
    assert not (tmp_path / "PWNED").exists() and not (work / "PWNED").exists()


def set_tty(monkeypatch, helper, tty):
    stdin = type("Stdin", (), {"isatty": lambda self: tty})()
    monkeypatch.setattr(_mod(helper)["sys"], "stdin", stdin)


def test_debug_mode_is_interactive(dh, monkeypatch):
    helper, calls, _ = dh
    set_tty(monkeypatch, helper, True)
    helper.run_core(0, "-d", "auto", "/fw/" + EVIL, "docker0_x")
    assert calls[1][:4] == ["docker", "exec", "-it", "docker0_x"]
    assert calls[1][-3:] == ["-d", "auto", EVIL]


@pytest.mark.parametrize("mode", ["-d", "-r"])
def test_without_a_terminal_the_pipeline_runs_in_the_foreground(dh, monkeypatch, mode):
    """GUI job (stdin is /dev/null): `docker exec -t` refuses to start, and the
    shell of run mode would end at once and take the container with it."""
    helper, calls, _ = dh
    set_tty(monkeypatch, helper, False)
    assert helper._run_core(0, mode, "auto", "/fw/" + EVIL, "docker0_x") == ("docker0_x", True)
    assert calls[1:] == [["docker", "exec", "-i", "docker0_x", "bash", "-c", helper.RUN_IN_CONTAINER,
                          "_", mode, "auto", EVIL]]


def test_run_mode_on_a_terminal_starts_the_pipeline_and_opens_a_shell(dh, monkeypatch):
    helper, calls, _ = dh
    set_tty(monkeypatch, helper, True)
    assert helper._run_core(0, "-r", "auto", "/fw/x.bin", "docker0_x") == ("docker0_x", True)
    assert calls[1][:4] == ["docker", "exec", "-d", "docker0_x"]
    assert calls[2:] == [["docker", "exec", "-it", "docker0_x", "bash", "-c", "bash; exit 0"]]


def test_run_mode_does_not_delete_the_log_it_never_reads(dh, monkeypatch):
    """scratch/ may belong to root and the caller only to the docker group."""
    helper, _, root = dh
    set_tty(monkeypatch, helper, True)
    (root / "scratch" / "x.bin.log").write_text("earlier run")

    def refuse(path):
        raise PermissionError(13, "Permission denied", path)
    monkeypatch.setattr(_mod(helper)["os"], "remove", refuse)
    assert helper._run_core(0, "-r", "auto", "/fw/x.bin", "docker0_x") == ("docker0_x", True)
    with pytest.raises(PermissionError):           # these modes would read the old message
        helper._run_core(0, "-c", "auto", "/fw/x.bin", "docker0_x")


@pytest.mark.parametrize("rc", [1, 50, 126, 137])
@pytest.mark.parametrize("tty", [True, False])
@pytest.mark.parametrize("flag", ["-ed", "-er"])
def test_failed_debug_or_run_command_makes_the_process_fail(dh, monkeypatch, tmp_path, flag, tty, rc):
    helper, calls, root = dh
    mod = _mod(helper)
    set_tty(monkeypatch, helper, tty)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    monkeypatch.setattr(mod["sp"], "call", lambda argv: rc)
    monkeypatch.setattr(mod["docker_helper"], "stop_core", lambda self, n: b"")
    monkeypatch.setitem(mod, "available_loop", lambda: "5")
    monkeypatch.chdir(root)
    monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", flag, str(fw)])
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 1
    monkeypatch.setattr(mod["sp"], "call", lambda argv: 0)
    mod["main"]()                                  # success: returns normally


@pytest.mark.parametrize("tty", [True, False])
@pytest.mark.parametrize("mode, ok", [("-d", True), ("-r", False)])
def test_ctrl_c_is_the_normal_end_of_the_debug_console(dh, monkeypatch, caplog, mode, ok, tty):
    """run.sh -d ends with 130 (ExitCode.SIGINT) then."""
    helper, _, _ = dh
    set_tty(monkeypatch, helper, tty)
    monkeypatch.setattr(_mod(helper)["sp"], "call", lambda argv: 130)
    assert helper._run_core(0, mode, "auto", "/fw/x.bin", "docker0_x") == ("docker0_x", ok)
    assert bool([r for r in caplog.records if r.levelname == "ERROR"]) is not ok


# The docker client: it accepts these signals even if it was started with them
# blocked. "run" and "stop" take a moment; what they did is logged at the end.
FAKE_DOCKER = r"""#!%s
import os, signal, sys, time
signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM, signal.SIGHUP, signal.SIGINT})
argv = " ".join(sys.argv[1:])
def log(text):
    with open(os.environ["DOCKER_LOG"], "a") as f:
        f.write(text + "\n")
if argv.startswith("run --rm"):
    print(5)
elif argv.startswith("run -dit"):
    log("run begin"); time.sleep(0.5); log("run end")
elif argv.startswith("stop"):
    log("stop begin"); time.sleep(0.5); log("stop end")
elif "kill -TERM --" in argv:
    log("stop pipeline")
elif " pgrep " in argv:
    sys.exit(1)
elif "release_container_loops" in argv:
    log("release loops")
elif "./run.sh" in argv:
    log("run.sh")
    if argv.startswith("exec -i "):
        time.sleep(60)
"""

DRIVER = """
import runpy, signal, sys, time
signal.signal(signal.SIGINT, signal.default_int_handler)
real = time.sleep
time.sleep = lambda s: real(min(s, 0.05))
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


@pytest.mark.linux
@pytest.mark.parametrize("flag, when, sig", [
    ("-er", "run.sh", signal.SIGTERM), ("-ed", "run.sh", signal.SIGTERM), ("-ec", "run.sh", signal.SIGTERM),
    ("-ea", "run.sh", signal.SIGTERM), ("-er", "run begin", signal.SIGTERM), ("-er", "run.sh", signal.SIGHUP),
    ("-er", "run begin", signal.SIGINT), ("-ec", "run begin", signal.SIGINT)])
def test_sigterm_to_the_group_removes_the_container(repo_root, tmp_path, flag, when, sig):
    """The GUI's Stop: SIGTERM to the process group, maybe a second one while
    the container is being removed. Without a cleanup it stays, with its QEMU.
    Ctrl-C while the container is created: the same, but a second one is not
    held back."""
    (tmp_path / "bin").mkdir()
    docker = tmp_path / "bin" / "docker"
    docker.write_text(FAKE_DOCKER % sys.executable)
    docker.chmod(0o755)
    root = tmp_path / "root"
    root.mkdir()
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    log = tmp_path / "log"
    log.write_text("")
    env = {k: v for k, v in os.environ.items() if not k.startswith("FIRMAE_")}
    env.update(PATH="%s:%s" % (tmp_path / "bin", env["PATH"]), PYTHONPATH=str(repo_root), DOCKER_LOG=str(log),
               FIRMAE_DB_PORT="1")                       # nothing listens there
    p = subprocess.Popen([sys.executable, "-c", DRIVER, str(repo_root / "docker-helper.py"), flag]
                         + (["dlink"] if flag in ("-ec", "-ea") else []) + [str(fw)],
                         cwd=str(root), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, start_new_session=True)

    def send_at(line):
        deadline = time.monotonic() + 30
        while line not in log.read_text().splitlines():
            assert p.poll() is None and time.monotonic() < deadline, log.read_text()
            time.sleep(0.02)
        os.killpg(p.pid, sig)
    try:
        send_at(when)
        if sig != signal.SIGINT:
            send_at("stop begin")
        out = p.communicate(timeout=30)[0].decode()
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        p.stdout.close()
    done = log.read_text().splitlines()
    assert done[:2] == ["run begin", "run end"], done
    assert done[-4:] == ["stop pipeline", "release loops", "stop begin", "stop end"], done
    assert p.returncode == (-sig if sig == signal.SIGINT else 128 + sig), out


def test_ctrl_c_is_held_back_for_the_creation_only(dh, monkeypatch, tmp_path):
    helper, _, _ = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    set_tty(monkeypatch, helper, False)
    blocked = {}

    def record(name):
        blocked[name] = signal.pthread_sigmask(signal.SIG_BLOCK, []) & {signal.SIGTERM, signal.SIGINT}
    monkeypatch.setattr(mod["sp"], "check_output", lambda argv, **kw: record("create"))
    monkeypatch.setattr(mod["sp"], "call", lambda argv: record("run") or 0)
    monkeypatch.setattr(helper, "stop_core", lambda name: record("cleanup"))
    assert mod["runner"]((0, helper, "-r", "auto", str(fw))) is True
    record("after")
    assert blocked == {"create": {signal.SIGTERM, signal.SIGINT}, "run": set(), "cleanup": {signal.SIGTERM},
                       "after": set()}


def test_run_single_keeps_nohup(dh, monkeypatch):
    mod = _mod(dh[0])
    seen = []
    monkeypatch.setitem(mod, "runner", lambda args: seen.append(
        [signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)]) or True)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    assert mod["run_single"](()) is True
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    mod["run_single"](())
    assert callable(seen[0][0]) and seen[0][1] == signal.SIG_IGN
    assert callable(seen[1][1]) and seen[1][1] != signal.SIG_IGN


def test_run_command_and_script(dh):
    helper, calls, _ = dh
    helper.run_command("core1", "ls; id")
    helper.run_script("core1", "some/dir/x.sh")
    assert calls == [["docker", "exec", "core1", "bash", "-c", "ls; id"],
                     ["docker", "cp", "some/dir/x.sh", "core1:/"],
                     ["docker", "exec", "core1", "/x.sh"]]


# ---------------------------------------------------------- hardening fixes

def _mod(helper):
    return type(helper).__init__.__globals__


def test_waits_for_iid_instead_of_giving_up_on_first_empty_answer(dh, monkeypatch):
    helper, calls, root = dh
    mod = _mod(helper)
    answers = iter([""] * 20 + [5])
    n = []
    monkeypatch.setattr(mod["util"], "get_iid", lambda p, ip: (n.append(1), next(answers))[1])
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    seen = {}

    def fake_check(firmware, name, brand, iid, is_emulation=True, since=None):
        seen["since"] = since
        return True
    monkeypatch.setattr(helper, "check_result", fake_check)
    helper.run_core(0, "-c", "b", "/fw/x.bin", "docker0_x")
    assert len(n) == 21 and isinstance(seen["since"], float)


def test_iid_never_appearing_is_a_failure_and_db_errors_are_retried(dh, monkeypatch):
    helper, calls, root = dh
    mod = _mod(helper)

    def boom(p, ip):
        raise RuntimeError("db down")
    monkeypatch.setattr(mod["util"], "get_iid", boom)
    helper.IID_WAIT_SECONDS = 5
    assert helper._run_core(0, "-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", False)


def test_check_result_ignores_stale_result_file(dh):
    helper, _, root = dh
    d = root / "scratch" / "7"
    d.mkdir()
    res = d / "result"
    res.write_text("true")
    os.utime(res, (1000, 1000))
    assert helper.check_result("fw", "d", "b", 7, True, since=time.time()) is False
    os.utime(res, None)
    assert helper.check_result("fw", "d", "b", 7, True, since=time.time() - 5) is True
    res.write_text("false")
    assert helper.check_result("fw", "d", "b", 7, True, since=time.time() - 5) is False
    res.write_text("partial")                      # only an analysis can be partial
    assert helper.check_result("fw", "d", "b", 7, True, since=time.time() - 5) is False


@pytest.mark.parametrize("result, steps, level, text", [
    ("true", "nmap 0\nrsf 0\n", "INFO", "analysis finished"),
    ("partial", "initializer 1\nnmap 0\nrsf 127\n", "WARNING",
     "analysis incomplete, failed steps: initializer (1), rsf (127)"),
    ("partial", None, "WARNING", "analysis incomplete, failed steps: unknown"),
    ("false", "nmap 1\nrsf 1\n", "ERROR", "analysis failed"),
])
def test_partial_analysis_is_not_reported_as_finished(dh, monkeypatch, caplog, result, steps, level, text):
    helper, _, root = dh
    monkeypatch.setattr(_mod(helper)["util"], "get_iid", lambda p, ip: 5)
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    log = root / "scratch" / "5" / "analysis_log"
    log.mkdir(parents=True)
    for path, content in ((log.parent / "result", "true"), (log / "result", result), (log / "steps", steps)):
        if content is not None:
            path.write_text(content + ("" if path.name == "steps" else "\n"))
    future = time.time() + 60                      # written by this run
    os.utime(log.parent / "result", (future, future))
    os.utime(log / "result", (future, future))
    with caplog.at_level("INFO"):
        assert helper._run_core(0, "-a", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", True)
    outcome = [(r.levelname, r.getMessage()) for r in caplog.records if "analysis" in r.getMessage()]
    assert len(outcome) == 1 and outcome[0][0] == level and text in outcome[0][1]


def test_parse_firmware_list_skips_bad_lines(dh):
    mod = _mod(dh[0])
    out = mod["parse_firmware_list"](["asus,/a/x.bin", "", "garbage", ",/p", "b,", "c,/d,ir/y.bin"])
    assert out == [["asus", "/a/x.bin"], ["c", "/d,ir/y.bin"]]


def test_runner_reports_failure_and_always_stops_container(dh, monkeypatch, tmp_path):
    helper, calls, root = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    stopped = []
    monkeypatch.setattr(helper, "stop_core", lambda n: stopped.append(n))

    def explode(*a):
        raise RuntimeError("boom")
    monkeypatch.setattr(helper, "_run_core", explode)
    assert mod["runner"]((0, helper, "-c", "b", str(fw))) is False
    assert stopped == ["docker0_x.bin"]
    monkeypatch.setattr(helper, "_run_core", lambda *a: ("n", True))
    assert mod["runner"]((0, helper, "-c", "b", str(fw))) is True
    assert mod["runner"]((0, helper, "-c", "b", str(tmp_path / "missing"))) is False


def test_batch_exits_nonzero_when_a_firmware_fails(dh, monkeypatch, tmp_path):
    helper, calls, root = dh
    mod = _mod(helper)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    lst = tmp_path / "fw.list"
    lst.write_text("b,%s\nbad line\n\nb,%s\n" % (fw, tmp_path / "nothere"))

    class Res:
        def __init__(self, v):
            self.v = v

        def get(self):
            return self.v

    class Pool:
        def __init__(self, n):
            pass

        def apply_async(self, fn, args):
            return Res(fn(*args))

        def close(self):
            pass

        def join(self):
            pass
    monkeypatch.setattr(mod["mp"], "Pool", Pool)
    monkeypatch.setattr(mod["docker_helper"], "_run_core", lambda *a: ("n", True))
    monkeypatch.setattr(mod["docker_helper"], "stop_core", lambda self, n: b"")
    monkeypatch.chdir(root)
    monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", "-ec", "b", str(lst)])
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 1                       # the missing firmware failed
    lst.write_text("b,%s\n" % fw)
    mod["main"]()                                  # all good: returns normally


# ---------------------------------------------------------- database port (FIRMAE_DB_PORT)

@pytest.mark.parametrize("env, expected", [
    ({}, []),
    ({"FIRMAE_DB_PORT": "5434"}, ["-e", "FIRMAE_DB_PORT"]),
    ({"FIRMAE_EXTRACT_TMP_MIB": "256"}, ["-e", "FIRMAE_EXTRACT_TMP_MIB"]),
    ({"FIRMAE_DB_PASSWORD": "pw", "FIRMAE_DB_PORT": "5434"},
     ["-e", "FIRMAE_DB_PASSWORD", "-e", "FIRMAE_DB_PORT"]),
    ({"FIRMAE_DOCKER_DB_HOST": "host.docker.internal", "FIRMAE_DB_PORT": "5433"},
     ["-e", "FIRMAE_DB_PORT", "-e", "FIRMAE_DOCKER_DB_HOST"]),
])
def test_container_settings_are_passed_by_name(dh, monkeypatch, env, expected):
    helper, calls, _ = dh
    for name in ("FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT", "FIRMAE_DOCKER_DB_HOST"):
        monkeypatch.delenv(name, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    helper.run_core(0, "-c", "auto", "/fw/x.bin", "docker0_x")
    run = calls[0]
    image = run.index("fcore")
    passed = [a for i, a in enumerate(run[:image]) if a == "-e" or (i and run[i - 1] == "-e")]
    assert passed == expected
    # only the names: the values never appear on the docker command line
    assert all(v not in run for v in env.values())


# ---------------------------------------------------------- database address (FIRMAE_DOCKER_DB_HOST)

@pytest.mark.parametrize("value", [
    None, "", "172.17.0.1", "::1", "fd00::5", "::ffff:10.0.0.1", "host.docker.internal", "db",
    "db-1.example.org", "1st.example.org", "a" * 63, ".".join(["a" * 61] * 4)])
def test_db_host_accepts(dh, value):
    _mod(dh[0])["check_db_host"]({} if value is None else {"FIRMAE_DOCKER_DB_HOST": value})


@pytest.mark.parametrize("value", [
    "/var/run/postgresql", "-h", "--privileged", "a,b", "10.0.0.1,10.0.0.2", "a b", " a", "a ", "a\n", "\n",
    "a=b", "host=a", "a'b", 'a"b', "a;b", "$(id)", "a/b", "a:5433", "10.0.0.1:5433", "[::1]", "::1]",
    "fe80::1%eth0", "fe80::1%a b", "1.2.3", "127.1", "999.1.1.1", "2130706433", "0x7f000001", "::g",
    ".a", "a.", "a..b", "-a.b", "a-.b", "a.b-", "a_b", "\u00e9.example", "\u0661.1.1.1", "a" * 64,
    ".".join(["a" * 61] * 4) + "aaaaaaa", "postgres://firmadyne:s3cret@db/firmware"])
def test_db_host_rejects_without_repeating_the_value(dh, value):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_DOCKER_DB_HOST must be") as e:
        mod["check_db_host"]({"FIRMAE_DOCKER_DB_HOST": value})
    assert "s3cret" not in str(e.value)


def test_db_host_is_for_the_container_only(dh, clean_env):
    """The host side keeps asking 127.0.0.1; a bad value starts no container."""
    helper, calls, _ = dh
    mod = _mod(helper)
    asked = []
    clean_env.setattr(mod["util"], "get_iid", lambda path, ip: asked.append(ip) or "")
    clean_env.setattr(helper, "IID_WAIT_SECONDS", 2)
    clean_env.setenv("FIRMAE_DOCKER_DB_HOST", "host.docker.internal")
    assert helper._run_core(0, "-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", False)
    assert asked == ["127.0.0.1"] * 2 and "FIRMAE_DOCKER_DB_HOST" in calls[0]
    calls.clear()
    clean_env.setenv("FIRMAE_DOCKER_DB_HOST", "a,b")
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_DOCKER_DB_HOST"):
        helper._run_core(0, "-c", "b", "/fw/x.bin", "docker0_x")
    assert calls == []


NO_DATABASE = (b"[*] /work/firmwares/x\xff.bin emulation start!!!\n",        # file names need not be UTF-8
               b"[-] docker container failed to connect to the hosts' postgresql! Tried 172.17.0.1 port 5433; more\n")


@pytest.mark.parametrize("iid, late", [("", False), (5, False), (5, True)])
def test_unreachable_database_shows_the_containers_message(dh, clean_env, caplog, iid, late):
    """The container knows which address it tried; its line is repeated as is. Also
    for an image that is registered already (iid), and when the message comes only
    after a connection timeout (late): the results of its earlier run stay."""
    helper, _, root = dh
    log = root / "scratch" / "x.bin.log"
    helper.container_log = NO_DATABASE[0] if late else b"".join(NO_DATABASE)
    work = root / "scratch" / "5"
    work.mkdir()
    (work / "x.bin.log").write_text("earlier run")
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    clean_env.setattr(_mod(helper)["util"], "get_iid", lambda path, ip: iid)
    clean_env.setattr(helper, "check_result", lambda *a, **kw: log.write_bytes(b"".join(NO_DATABASE)) and False)
    assert helper._run_core(0, "-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", False)
    assert caplog.messages[-1] == ("[-] docker0_x container failed to connect to the hosts' postgresql! "
                                   "Tried 172.17.0.1 port 5433; more")
    assert [p.name for p in work.iterdir()] == ["x.bin.log"] and (work / "x.bin.log").read_text() == "earlier run"


def test_unreachable_database_ends_the_wait_for_the_tarball(dh, clean_env, caplog):
    """Registered image, images/<iid>.tar.gz gone: the message comes while we wait for it."""
    helper, _, root = dh
    helper.container_log = NO_DATABASE[0]
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) == 30:
            (root / "scratch" / "x.bin.log").write_bytes(b"".join(NO_DATABASE))
    clean_env.setattr(_mod(helper)["time"], "sleep", sleep)
    clean_env.setattr(_mod(helper)["util"], "get_iid", lambda path, ip: 5)
    assert helper._run_core(0, "-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", False)
    assert len(slept) == 30 and "container failed to connect" in caplog.messages[-1]


def test_containers_message_is_harmless_on_a_terminal(dh, caplog):
    helper, _, root = dh
    log = root / "scratch" / "x.bin.log"
    log.write_bytes(NO_DATABASE[0] + "[-] container failed \x1b]0;PWNED\x07\x1b[2J\x08\x9b31m\u202e "
                    "ge\u00e7ersiz\n".encode())
    assert helper.database_failed("docker0_x", str(log))
    assert caplog.messages == ["[-] docker0_x container failed ?]0;PWNED??[2J??31m? ge\u00e7ersiz"]


def test_containers_message_is_read_up_to_a_limit(dh, monkeypatch, caplog):
    helper, _, root = dh
    log = root / "scratch" / "x.bin.log"
    longest = ("container failed to connect to the hosts' postgresql! Tried %s port 65535: %s (settings: "
               "FIRMAE_DOCKER_DB_HOST, with Docker Desktop host.docker.internal; FIRMAE_DB_PORT; "
               "FIRMAE_DB_PASSWORD)" % ("a" * 253, "x" * 1000))      # util.py cuts the reason there
    log.write_text("[*] start\n[-] docker %s\n" % longest)
    assert helper.database_failed("docker0_x", str(log))
    assert caplog.messages.pop() == "[-] docker0_x " + longest

    class Endless(io.StringIO):
        def readline(self, size=-1):
            assert 0 < size <= 4096
            return "container failed ".ljust(size, "x")
    monkeypatch.setitem(_mod(helper), "open", lambda *a, **kw: Endless())
    assert helper.database_failed("docker0_x", str(log)) and len(caplog.messages[-1]) < 4200


def test_log_of_an_earlier_failed_run_is_not_read(dh, clean_env):
    """The container's shell may truncate the log late: until then there is none."""
    helper, calls, root = dh
    log = root / "scratch" / "x.bin.log"
    log.write_bytes(b"".join(NO_DATABASE))
    helper.container_log = None
    (root / "scratch" / "5").mkdir()
    (root / "images").mkdir()
    (root / "images" / "5.tar.gz").write_text("x")
    clean_env.setattr(_mod(helper)["util"], "get_iid", lambda path, ip: 5)
    clean_env.setattr(helper, "check_result", lambda *a, **kw: log.write_text("[*] start\n\n") and True)
    assert helper._run_core(0, "-c", "b", "/fw/x.bin", "docker0_x") == ("docker0_x", True)
    assert (root / "scratch" / "5" / "x.bin.log").read_text() == "[*] start\n\n" and not log.exists()


# ---------------------------------------------------------- libhwmock (FIRMAE_HWMOCK, opt-in)

def hwmock_run(dh, monkeypatch, hwmock, conf=None, built=True):
    helper, calls, root = dh
    for name in ("FIRMAE_HWMOCK", "FIRMAE_HWMOCK_CONF", "FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT"):
        monkeypatch.delenv(name, raising=False)
    if hwmock is not None:
        monkeypatch.setenv("FIRMAE_HWMOCK", hwmock)
    if conf is not None:
        monkeypatch.setenv("FIRMAE_HWMOCK_CONF", str(conf))
    if built:
        (root / "binaries").mkdir(exist_ok=True)
        (root / "binaries" / "libhwmock.so.mipsel").write_bytes(b"\x7fELF")
    helper.run_core(0, "-d", "auto", "/fw/x.bin", "docker0_x")
    return calls, root


@pytest.mark.parametrize("value", [None, "", "0"])
def test_hwmock_off_changes_nothing(dh, monkeypatch, value):
    calls, _ = hwmock_run(dh, monkeypatch, value, built=False)
    assert "-e" not in calls[0]


def test_hwmock_on_is_passed_by_name(dh, monkeypatch):
    calls, _ = hwmock_run(dh, monkeypatch, "1")
    run = calls[0]
    assert run[4:6] == ["-e", "FIRMAE_HWMOCK"] and "FIRMAE_HWMOCK_CONF" not in " ".join(run)


def test_hwmock_conf_inside_the_repo_becomes_the_container_path(dh, monkeypatch):
    helper, _, root = dh
    (root / "conf").mkdir()
    (root / "conf" / "my.conf").write_text("/dev/watchdog* watchdog\n")
    calls, _ = hwmock_run(dh, monkeypatch, "1", conf=root / "conf" / "my.conf")
    run = calls[0]
    assert run[4:8] == ["-e", "FIRMAE_HWMOCK", "-e", "FIRMAE_HWMOCK_CONF=/work/FirmAE/conf/my.conf"]
    assert run.index("fcore") > 7 and all(isinstance(a, str) for a in run)


def test_hwmock_conf_is_ignored_when_hwmock_is_off(dh, monkeypatch, tmp_path_factory):
    outside = tmp_path_factory.mktemp("o") / "x.conf"
    outside.write_text("")
    calls, _ = hwmock_run(dh, monkeypatch, None, conf=outside, built=False)
    assert "-e" not in calls[0]


@pytest.mark.parametrize("value", ["2", "yes", "true", "1 ", "01"])
def test_hwmock_invalid_value_is_refused_before_a_container_starts(dh, monkeypatch, value):
    helper, calls, _ = dh
    mod = _mod(helper)
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_HWMOCK must be 0 or 1"):
        hwmock_run(dh, monkeypatch, value)
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


def test_hwmock_without_the_built_library_gives_the_build_hint(dh, monkeypatch):
    helper, calls, _ = dh
    mod = _mod(helper)
    with pytest.raises(mod["DockerSetupError"], match=r"make -C sources/libhwmock install"):
        hwmock_run(dh, monkeypatch, "1", built=False)
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


def test_hwmock_conf_outside_the_repo_is_refused(dh, monkeypatch, tmp_path_factory):
    helper, calls, _ = dh
    mod = _mod(helper)
    outside = tmp_path_factory.mktemp("o") / "x.conf"
    outside.write_text("/dev/watchdog* watchdog\n")
    with pytest.raises(mod["DockerSetupError"], match="outside the FirmAE directory"):
        hwmock_run(dh, monkeypatch, "1", conf=outside)
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


def test_hwmock_conf_symlink_out_of_the_repo_and_dotdot_are_refused(dh, monkeypatch, tmp_path_factory):
    helper, _, root = dh
    mod = _mod(helper)
    outside = tmp_path_factory.mktemp("o") / "x.conf"
    outside.write_text("")
    try:
        (root / "link.conf").symlink_to(outside)
    except OSError:
        pytest.skip("no symlinks")
    for conf in (root / "link.conf", str(root) + "/../" + outside.parent.name + "/x.conf"):
        with pytest.raises(mod["DockerSetupError"], match="outside"):
            hwmock_run(dh, monkeypatch, "1", conf=conf)


def test_hwmock_conf_must_be_a_file(dh, monkeypatch):
    helper, _, root = dh
    mod = _mod(helper)
    (root / "d").mkdir()
    with pytest.raises(mod["DockerSetupError"], match="not a regular file"):
        hwmock_run(dh, monkeypatch, "1", conf=root / "d")
    with pytest.raises(mod["DockerSetupError"]):
        hwmock_run(dh, monkeypatch, "1", conf=root / "missing.conf")


def test_hwmock_setting_error_stops_main_before_any_container(dh, monkeypatch, repo_root):
    helper, calls, root = dh
    mod = _mod(helper)
    monkeypatch.setenv("FIRMAE_HWMOCK", "2")
    monkeypatch.chdir(root)
    monkeypatch.setattr(mod["sys"], "argv", ["docker-helper.py", "-ec", "b", "/fw/x.bin"])
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 1
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


# ---------------------------------------------------------- pipeline that ends without a result

def test_check_result_stops_when_the_pipeline_ended_without_a_result(dh, monkeypatch):
    """Measured in Docker mode: makeImage.sh failed, no result file was written and
    docker-helper waited the full 2400 s. Now it stops once run.sh is gone."""
    helper, calls, root = dh
    mod = _mod(helper)
    seen = []

    def gone(argv, *a, **kw):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 1)
    monkeypatch.setattr(mod["sp"], "run", gone)
    assert helper.check_result("fw", "docker0_x", "b", 9, True, since=time.time()) is False
    assert seen and seen[0] == ["docker", "exec", "docker0_x", "pgrep", "-f", "python3 -m firmae"]
    assert len(seen) == 1                       # stopped at the first check


def test_check_result_reads_a_result_written_just_before_the_pipeline_ended(dh, monkeypatch):
    helper, calls, root = dh
    mod = _mod(helper)
    d = root / "scratch" / "9"
    d.mkdir()

    def gone(argv, *a, **kw):
        (d / "result").write_text("true")       # finished between the two looks
        return subprocess.CompletedProcess(argv, 1)
    monkeypatch.setattr(mod["sp"], "run", gone)
    assert helper.check_result("fw", "docker0_x", "b", 9, True, since=time.time() - 5) is True


@pytest.mark.parametrize("outcome", [0, 2, "oserror", "timeout"])
def test_pipeline_running_is_assumed_when_unknown(dh, monkeypatch, outcome):
    helper, calls, root = dh
    mod = _mod(helper)

    def run(argv, *a, **kw):
        if outcome == "oserror":
            raise OSError("no docker")
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(argv, 60)
        return subprocess.CompletedProcess(argv, outcome)
    monkeypatch.setattr(mod["sp"], "run", run)
    assert helper.pipeline_running("docker0_x") is True


def test_check_result_keeps_waiting_while_the_pipeline_runs(dh, monkeypatch):
    helper, calls, root = dh
    helper_mod = _mod(helper)
    n = []
    monkeypatch.setattr(helper, "pipeline_running", lambda name: (n.append(1), True)[1])
    assert helper.check_result("fw", "docker0_x", "b", 9, True, since=time.time()) is False
    assert len(n) == 2400 // helper.PIPELINE_CHECK_SECONDS


# ---------------------------------------------------------- container privileges (SECURITY.md S7)

def run_argv_of(dh, monkeypatch, privileged):
    helper, calls, _ = dh
    for name in ("FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT", "FIRMAE_DOCKER_PRIVILEGED"):
        monkeypatch.delenv(name, raising=False)
    if privileged is not None:
        monkeypatch.setenv("FIRMAE_DOCKER_PRIVILEGED", privileged)
    helper.run_core(0, "-d", "auto", "/fw dir/x.bin", "docker0_x")
    return calls[0], helper.firmae_root


def default_argv(root):
    """The whole `docker run` command line with every option unset. Spelled out
    on purpose: an added mount, capability, device or namespace flag must show up
    here (SECURITY.md S7)."""
    return ["docker", "run", "-dit", "--rm", "--label", "org.firmae.managed=true",
            "-v", root + ":/work/FirmAE:ro", "-v", "/fw dir:/work/firmwares:ro",
            "-v", root + "/scratch:/work/FirmAE/scratch:rw",
            "-v", root + "/images:/work/FirmAE/images:rw",
            "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--cap-add", "SYS_PTRACE",
            "--cap-drop", "NET_BIND_SERVICE", "--cap-drop", "AUDIT_WRITE",
            "--security-opt", "no-new-privileges", "--device", "/dev/net/tun",
            "--label", "org.firmae.loop=5", "--env", "FIRMAE_LOOP_MINOR=5",
            "--device-cgroup-rule", "b 7:5 rmw",      # one loop minor, never a whole major
            "--name", "docker0_x", "fcore"]


def test_default_run_argv_is_exactly_the_narrowed_set(dh, clean_env):
    run, root = run_argv_of(dh, clean_env, None)
    assert run == default_argv(root)


@pytest.mark.parametrize("value", ["0", "", "yes", "true"])
def test_no_implicit_privileged_mode(dh, monkeypatch, value):
    run, _ = run_argv_of(dh, monkeypatch, value)
    assert "--privileged=true" not in run and "/dev:/dev" not in run


def test_privileged_mode_is_refused(dh, monkeypatch):
    with pytest.raises(_mod(dh[0])["DockerSetupError"], match="PRIVILEGED"):
        run_argv_of(dh, monkeypatch, "1")
    assert not dh[1]


@pytest.mark.parametrize("privileged", [None, "0"])
def test_env_names_come_right_after_run(dh, monkeypatch, privileged):
    helper, calls, _ = dh
    monkeypatch.delenv("FIRMAE_DB_PASSWORD", raising=False)
    monkeypatch.delenv("FIRMAE_DOCKER_PRIVILEGED", raising=False)
    if privileged:
        monkeypatch.setenv("FIRMAE_DOCKER_PRIVILEGED", privileged)
    monkeypatch.setenv("FIRMAE_DB_PORT", "5434")
    helper.run_core(0, "-d", "auto", "/fw/x.bin", "docker0_x")
    assert calls[0][4:6] == ["-e", "FIRMAE_DB_PORT"]


# ---------------------------------------------------------- AppArmor (docker-default denies mount)

@pytest.mark.parametrize("daemon, setting, expected", [
    (False, None, []), (None, None, []), (False, "unconfined", []),
    (True, "unconfined", ["--security-opt", "apparmor=unconfined"]),
])
def test_apparmor_flags(dh, daemon, setting, expected):
    assert _mod(dh[0])["apparmor_flags"](daemon, setting) == expected


@pytest.mark.parametrize("setting", [None, "", "1", "yes", "Unconfined", "unconfined "])
def test_apparmor_without_an_explicit_opt_in_refuses_with_a_clear_message(dh, setting):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"]) as e:
        mod["apparmor_flags"](True, setting)
    assert "FIRMAE_DOCKER_APPARMOR=unconfined" in str(e.value)


@pytest.mark.parametrize("out, expected", [
    (b'["name=seccomp,profile=builtin","name=cgroupns"]', False),
    (b'["name=apparmor","name=seccomp,profile=builtin"]', True),
    (b'null', None), (b'not json', None), (b'{"a": 1}', None),
])
def test_daemon_has_apparmor_parses_docker_info(dh, monkeypatch, out, expected):
    mod = _mod(dh[0])
    seen = []
    monkeypatch.setattr(mod["sp"], "check_output", lambda argv, **kw: (seen.append(argv), out)[1])
    assert mod["daemon_has_apparmor"]() is expected
    assert seen == [["docker", "info", "--format", "{{json .SecurityOptions}}"]]


def test_daemon_has_apparmor_when_docker_fails_is_unknown(dh, monkeypatch):
    mod = _mod(dh[0])

    def boom(argv, **kw):
        raise OSError("no docker")
    monkeypatch.setattr(mod["sp"], "check_output", boom)
    assert mod["daemon_has_apparmor"]() is None


def test_apparmor_host_cannot_override_privilege_policy(dh, monkeypatch):
    helper, calls, root = dh
    helper.daemon_apparmor = True
    for name in ("FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT", "FIRMAE_DOCKER_PRIVILEGED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FIRMAE_DOCKER_APPARMOR", "unconfined")
    helper.run_core(0, "-d", "auto", "/fw/x.bin", "docker0_x")
    run = calls[0]
    assert run[-5:] == ["--security-opt", "apparmor=unconfined", "--name", "docker0_x", "fcore"]
    calls.clear()
    monkeypatch.setenv("FIRMAE_DOCKER_PRIVILEGED", "1")
    with pytest.raises(_mod(helper)["DockerSetupError"], match="PRIVILEGED"):
        helper.run_core(0, "-d", "auto", "/fw/x.bin", "docker0_x")
    assert not calls


def test_apparmor_host_without_opt_in_does_not_start_a_container(dh, monkeypatch, tmp_path):
    helper, calls, root = dh
    mod = _mod(helper)
    helper.daemon_apparmor = True
    monkeypatch.delenv("FIRMAE_DOCKER_APPARMOR", raising=False)
    monkeypatch.delenv("FIRMAE_DOCKER_PRIVILEGED", raising=False)
    fw = tmp_path / "x.bin"
    fw.write_text("x")
    monkeypatch.setattr(helper, "stop_core", lambda n: b"")
    assert mod["runner"]((0, helper, "-c", "b", str(fw))) is False
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


# ---------------------------------------------------------- stopping (loop devices are the kernel's)

def test_stop_core_terminates_the_pipeline_releases_loops_then_stops(dh, monkeypatch):
    helper, calls, _ = dh
    states = iter([True, True, False])
    monkeypatch.setattr(helper, "pipeline_running", lambda name: next(states))
    helper.stop_core("docker0_x")
    docker = [c for c in calls if c[:1] == ["docker"]]
    assert docker == [
        ["docker", "exec", "docker0_x", "bash", "-c", helper.STOP_PIPELINE],
        ["docker", "exec", "docker0_x", "bash", "-c",
         "cd /work/FirmAE && source ./firmae.config && release_container_loops"],
        ["docker", "stop", "docker0_x"],
    ]


@pytest.mark.linux
def test_stop_core_reaches_a_shell_that_waits_for_its_foreground_tool(dh, monkeypatch, tmp_path):
    """run_mode.sh runs run.sh, analyses_all.sh and debug.py in the foreground:
    bash runs its TERM trap only after they ended. `docker exec` is replaced by
    running the command here; pgrep and pkill are stubs that name our process."""
    helper, _, _ = dh
    popen = subprocess.Popen
    p = popen(["bash", "-c", "trap 'exit 143' TERM; echo ready; sleep 60; exit 0"],
              stdout=subprocess.PIPE, start_new_session=True)
    try:
        assert p.stdout.readline() == b"ready\n"
        (tmp_path / "bin").mkdir()
        for name, body in (("pgrep", "echo %d" % p.pid), ("pkill", "kill -TERM %d" % p.pid)):
            (tmp_path / "bin" / name).write_text("#!/bin/sh\n%s\n" % body)
            (tmp_path / "bin" / name).chmod(0o755)
        env = dict(os.environ, PATH="%s:%s" % (tmp_path / "bin", os.environ["PATH"]))

        def run(argv, **kw):
            assert argv[:3] == ["docker", "exec", "docker0_x"]
            local = argv[3:]
            if "release_container_loops" in local[-1]:
                return subprocess.CompletedProcess(argv, 0)
            with popen(local, env=env, stdout=subprocess.DEVNULL, start_new_session=True) as q:
                return subprocess.CompletedProcess(argv, q.wait(10))
        monkeypatch.setattr(_mod(helper)["sp"], "run", run)
        waited = []
        monkeypatch.setattr(helper, "pipeline_running", lambda name: waited.append(1) or False)
        helper.stop_core("docker0_x")
        assert waited == [1]                       # a pipeline was found and signalled
        assert p.wait(timeout=10) == 143
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        p.stdout.close()


def test_stop_core_without_a_running_pipeline_does_not_wait(dh, monkeypatch):
    helper, calls, _ = dh
    mod = _mod(helper)
    real_run = subprocess.run

    def run(argv, *a, **kw):
        if argv[:1] == ["docker"]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 1 if helper.STOP_PIPELINE in argv else 0)
        return real_run(argv, *a, **kw)
    monkeypatch.setattr(mod["sp"], "run", run)
    waited = []
    monkeypatch.setattr(helper, "pipeline_running", lambda name: waited.append(1) or True)
    helper.stop_core("docker0_x")
    assert waited == []
    assert calls[-1] == ["docker", "stop", "docker0_x"]


def test_stop_core_still_stops_when_docker_exec_fails(dh, monkeypatch):
    helper, calls, _ = dh
    mod = _mod(helper)

    def run(argv, *a, **kw):
        raise OSError("docker exec failed")
    monkeypatch.setattr(mod["sp"], "run", run)
    helper.stop_core("docker0_x")
    assert calls[-1] == ["docker", "stop", "docker0_x"]


# ---------------------------------------------------------- FIRMAE_MAX_PARALLEL, docker limits, FIRMAE_QEMU_*

LIMIT_VARS = ("FIRMAE_MAX_PARALLEL", "FIRMAE_DOCKER_MEMORY", "FIRMAE_DOCKER_CPUS",
              "FIRMAE_DOCKER_PIDS", "FIRMAE_QEMU_MEM_MAX", "FIRMAE_QEMU_CPU_QUOTA",
              "FIRMAE_QEMU_TASKS_MAX", "FIRMAE_HWMOCK", "FIRMAE_DOCKER_PRIVILEGED",
              "FIRMAE_DOCKER_APPARMOR", "FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT",
              "FIRMAE_DOCKER_DB_HOST")


@pytest.fixture
def clean_env(monkeypatch):
    for name in LIMIT_VARS:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.mark.parametrize("value, expected", [
    (None, None), ("", None), ("0", None), ("1", 1), ("8", 8), ("1024", 1024), ("0004", 4),
])
def test_max_parallel_accepts(dh, value, expected):
    env = {} if value is None else {"FIRMAE_MAX_PARALLEL": value}
    assert _mod(dh[0])["max_parallel"](env) == expected


@pytest.mark.parametrize("value", ["1025", "-1", "+1", "1.5", "abc", " 2", "2 ", "2\n", "1e2",
                                   "\u0663", "00000", "99999", "0x10"])
def test_max_parallel_rejects(dh, value):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_MAX_PARALLEL"):
        mod["max_parallel"]({"FIRMAE_MAX_PARALLEL": value})


@pytest.mark.parametrize("env, expected", [
    ({}, []),
    ({"FIRMAE_DOCKER_MEMORY": ""}, []),
    ({"FIRMAE_DOCKER_MEMORY": "2g"}, ["--memory", "2g", "--memory-swap", "2g"]),
    ({"FIRMAE_DOCKER_MEMORY": "512M"}, ["--memory", "512M", "--memory-swap", "512M"]),
    ({"FIRMAE_DOCKER_MEMORY": "6291456"}, ["--memory", "6291456", "--memory-swap", "6291456"]),
    ({"FIRMAE_DOCKER_MEMORY": "6144k"}, ["--memory", "6144k", "--memory-swap", "6144k"]),
    ({"FIRMAE_DOCKER_MEMORY": "6M"}, ["--memory", "6M", "--memory-swap", "6M"]),
    ({"FIRMAE_DOCKER_MEMORY": "9999999999k"}, ["--memory", "9999999999k", "--memory-swap", "9999999999k"]),
    ({"FIRMAE_DOCKER_CPUS": "2"}, ["--cpus", "2"]),
    ({"FIRMAE_DOCKER_CPUS": "1.5"}, ["--cpus", "1.5"]),
    ({"FIRMAE_DOCKER_CPUS": "0.25"}, ["--cpus", "0.25"]),
    ({"FIRMAE_DOCKER_CPUS": "999.99"}, ["--cpus", "999.99"]),
    ({"FIRMAE_DOCKER_PIDS": "512"}, ["--pids-limit", "512"]),
    ({"FIRMAE_DOCKER_PIDS": "999999"}, ["--pids-limit", "999999"]),
    ({"FIRMAE_DOCKER_MEMORY": "3g", "FIRMAE_DOCKER_CPUS": "2", "FIRMAE_DOCKER_PIDS": "100"},
     ["--memory", "3g", "--memory-swap", "3g", "--cpus", "2", "--pids-limit", "100"]),
])
def test_docker_limit_args_accepts(dh, env, expected):
    assert _mod(dh[0])["docker_limit_args"](env) == expected


@pytest.mark.parametrize("name, value", [
    ("FIRMAE_DOCKER_MEMORY", "0"), ("FIRMAE_DOCKER_MEMORY", "01g"), ("FIRMAE_DOCKER_MEMORY", "-1g"),
    ("FIRMAE_DOCKER_MEMORY", "2gb"), ("FIRMAE_DOCKER_MEMORY", "2t"), ("FIRMAE_DOCKER_MEMORY", "g"),
    ("FIRMAE_DOCKER_MEMORY", "12345678901"), ("FIRMAE_DOCKER_MEMORY", "2g "),
    ("FIRMAE_DOCKER_MEMORY", "2g\n"), ("FIRMAE_DOCKER_MEMORY", "1.5g"),
    ("FIRMAE_DOCKER_MEMORY", "2g --privileged"), ("FIRMAE_DOCKER_MEMORY", "\u0662g"),
    # below Docker's minimum of 6 MiB
    ("FIRMAE_DOCKER_MEMORY", "1"), ("FIRMAE_DOCKER_MEMORY", "1k"), ("FIRMAE_DOCKER_MEMORY", "5m"),
    ("FIRMAE_DOCKER_MEMORY", "6143K"), ("FIRMAE_DOCKER_MEMORY", "6291455"),
    ("FIRMAE_DOCKER_CPUS", "0"), ("FIRMAE_DOCKER_CPUS", "0.0"), ("FIRMAE_DOCKER_CPUS", "0.00"),
    ("FIRMAE_DOCKER_CPUS", "1000"), ("FIRMAE_DOCKER_CPUS", "1.234"), ("FIRMAE_DOCKER_CPUS", "-1"),
    ("FIRMAE_DOCKER_CPUS", ".5"), ("FIRMAE_DOCKER_CPUS", "1."), ("FIRMAE_DOCKER_CPUS", "1e1"),
    ("FIRMAE_DOCKER_CPUS", "2\n"),
    ("FIRMAE_DOCKER_PIDS", "0"), ("FIRMAE_DOCKER_PIDS", "1000000"), ("FIRMAE_DOCKER_PIDS", "-1"),
    ("FIRMAE_DOCKER_PIDS", "05"), ("FIRMAE_DOCKER_PIDS", "5k"), ("FIRMAE_DOCKER_PIDS", "5\n"),
])
def test_docker_limit_args_rejects(dh, name, value):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"], match=name):
        mod["docker_limit_args"]({name: value})


@pytest.mark.parametrize("value", [None, ""])
def test_no_limit_variables_leave_the_run_argv_unchanged(dh, clean_env, value):
    helper, calls, root = dh
    if value is not None:
        for name in LIMIT_VARS[1:4]:               # FIRMAE_DOCKER_MEMORY, _CPUS, _PIDS
            clean_env.setenv(name, value)
    helper.run_core(0, "-d", "auto", "/fw dir/x.bin", "docker0_x")
    assert calls[0] == default_argv(str(root))


def test_docker_limits_sit_before_the_container_name(dh, clean_env):
    helper, calls, _ = dh
    clean_env.setenv("FIRMAE_DOCKER_MEMORY", "3g")
    clean_env.setenv("FIRMAE_DOCKER_CPUS", "1.5")
    clean_env.setenv("FIRMAE_DOCKER_PIDS", "400")
    helper.run_core(0, "-d", "auto", "/fw/x.bin", "docker0_x")
    run = calls[0]
    assert run[-11:] == ["--memory", "3g", "--memory-swap", "3g", "--cpus", "1.5",
                         "--pids-limit", "400", "--name", "docker0_x", "fcore"]
    assert run.index("--pids-limit") < run.index("--name") < run.index("fcore") == len(run) - 1
    assert run[:4] == ["docker", "run", "-dit", "--rm"] and all(isinstance(a, str) for a in run)


def test_docker_limits_cannot_enable_privileged_mode(dh, clean_env):
    helper, calls, _ = dh
    clean_env.setenv("FIRMAE_DOCKER_PRIVILEGED", "1")
    clean_env.setenv("FIRMAE_DOCKER_PIDS", "400")
    with pytest.raises(_mod(helper)["DockerSetupError"], match="PRIVILEGED"):
        helper.run_core(0, "-d", "auto", "/fw/x.bin", "docker0_x")
    assert not calls


def test_limit_and_qemu_variables_are_never_passed_into_the_container(dh):
    helper = dh[0]
    names = set(type(helper).PASSED_ENV)
    assert not names & set(LIMIT_VARS[:7])      # MAX_PARALLEL, DOCKER_*, QEMU_*
    assert not any(n.startswith("FIRMAE_QEMU_") for n in names)


def test_invalid_docker_limit_starts_no_container(dh, clean_env):
    helper, calls, _ = dh
    mod = _mod(helper)
    clean_env.setenv("FIRMAE_DOCKER_MEMORY", "lots")
    with pytest.raises(mod["DockerSetupError"], match="FIRMAE_DOCKER_MEMORY"):
        helper.run_core(0, "-d", "auto", "/fw/x.bin", "docker0_x")
    assert not [c for c in calls if c[:2] == ["docker", "run"]]


@pytest.mark.parametrize("mode", ["-ec", "-ea", "-er", "-ed"])
@pytest.mark.parametrize("name, value", [
    ("FIRMAE_MAX_PARALLEL", "abc"), ("FIRMAE_MAX_PARALLEL", "1025"),
    ("FIRMAE_DOCKER_MEMORY", "0"), ("FIRMAE_DOCKER_MEMORY", "5m"),
    ("FIRMAE_DOCKER_CPUS", "0"), ("FIRMAE_DOCKER_PIDS", "x"),
    ("FIRMAE_QEMU_MEM_MAX", "2G"), ("FIRMAE_QEMU_CPU_QUOTA", "100"), ("FIRMAE_QEMU_TASKS_MAX", "50"),
    ("FIRMAE_DOCKER_DB_HOST", "/var/run/postgresql"),
])
def test_bad_setting_exits_1_before_any_docker_call(dh, clean_env, mode, name, value):
    helper, calls, root = dh
    mod = _mod(helper)
    clean_env.setenv(name, value)
    clean_env.chdir(root)
    argv = ["docker-helper.py", mode] + (["b", "/fw/x.bin"] if mode in ("-ec", "-ea") else ["/fw/x.bin"])
    clean_env.setattr(mod["sys"], "argv", argv)
    with pytest.raises(SystemExit) as e:
        mod["main"]()
    assert e.value.code == 1
    assert calls == []


def test_qemu_limits_are_refused_with_a_hint(dh):
    mod = _mod(dh[0])
    with pytest.raises(mod["DockerSetupError"]) as e:
        mod["refuse_host_only_limits"]({"FIRMAE_QEMU_MEM_MAX": "2G", "FIRMAE_QEMU_TASKS_MAX": "9"})
    msg = str(e.value)
    assert "FIRMAE_QEMU_MEM_MAX" in msg and "FIRMAE_QEMU_TASKS_MAX" in msg
    assert "host-mode only" in msg and "FIRMAE_DOCKER_MEMORY/CPUS/PIDS" in msg
    mod["refuse_host_only_limits"]({})
    mod["refuse_host_only_limits"]({"FIRMAE_QEMU_MEM_MAX": "", "FIRMAE_QEMU_CPU_QUOTA": ""})


def _pool_size(dh, clean_env, n_firmwares, cpus, cap):
    helper, calls, root = dh
    mod = _mod(helper)
    lst = root / "fw.list"
    files = []
    for i in range(n_firmwares):
        f = root / ("x%d.bin" % i)
        f.write_text("x")
        files.append(f)
    lst.write_text("".join("b,%s\n" % f for f in files))
    sizes = []

    class Pool:
        def __init__(self, n):
            sizes.append(n)

        def apply_async(self, fn, args):
            class R:
                def get(self):
                    return True
            return R()

        def close(self):
            pass

        def join(self):
            pass
    clean_env.setattr(mod["mp"], "Pool", Pool)
    clean_env.setattr(mod["mp"], "cpu_count", lambda: cpus)
    if cap is not None:
        clean_env.setenv("FIRMAE_MAX_PARALLEL", cap)
    clean_env.chdir(root)
    clean_env.setattr(mod["sys"], "argv", ["docker-helper.py", "-ec", "b", str(lst)])
    mod["main"]()
    return sizes


@pytest.mark.parametrize("n_fw, cpus, cap, expected", [
    (10, 8, None, 8),      # unset: today's behaviour
    (10, 8, "", 8),
    (10, 8, "0", 8),
    (10, 8, "3", 3),       # cap below both
    (10, 8, "8", 8),
    (10, 8, "1024", 8),    # cap above cpus does not raise it
    (2, 8, "5", 2),        # fewer firmwares than the cap
    (2, 8, "1", 1),
])
def test_pool_size_is_min_of_cpus_firmwares_and_cap(dh, clean_env, n_fw, cpus, cap, expected):
    assert _pool_size(dh, clean_env, n_fw, cpus, cap) == [expected]


# ---------------------------------------------------------- loop device: probe, reservation, lock

@pytest.fixture
def loops(repo_root):
    """The module with its real available_loop (the dh fixture replaces it)."""
    spec = importlib.util.spec_from_file_location("loops", repo_root / "docker-helper.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_available_loop_hands_the_reserved_minors_to_the_probe(loops, monkeypatch):
    calls = []
    answers = iter(["5\n\n7 --privileged\n12\n", "6\n"])

    def fake(argv, **kwargs):
        calls.append(argv)
        return next(answers)
    monkeypatch.setattr(loops.sp, "check_output", fake)
    assert loops.available_loop() == "6"
    assert calls[0][:3] == ["docker", "ps", "-a"] and "label=org.firmae.loop" in calls[0]
    assert calls[1] == [
        "docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--device", "/dev/loop-control:rw", "--entrypoint", "python3", "fcore",
        "-I", "-c", loops.LOOP_PROBE_SCRIPT, "5", "12"]


@pytest.mark.parametrize("answer", ["", "5\n", "05\n", "7:6\n", "6\n7\n", "-1\n", "6 rmw\n"])
def test_unusable_probe_answer_is_refused(loops, monkeypatch, answer):
    answers = iter(["5\n", answer])               # 5 is reserved
    monkeypatch.setattr(loops.sp, "check_output", lambda argv, **kw: next(answers))
    with pytest.raises(loops.DockerSetupError, match="No unused Docker loop device"):
        loops.available_loop()


@pytest.mark.parametrize("failing", ["ps", "run"])
@pytest.mark.parametrize("error", [OSError("no docker"), subprocess.TimeoutExpired("docker", 30),
                                   subprocess.CalledProcessError(125, "docker")])
def test_probe_failure_starts_no_container_and_releases_the_lock(loops, monkeypatch, tmp_path, failing, error):
    fcntl = pytest.importorskip("fcntl")
    calls = []

    def fake(argv, **kwargs):
        calls.append(argv)
        if argv[1] == failing:
            raise error
        return ""
    monkeypatch.setattr(loops.sp, "check_output", lambda *a, **kw: b"")
    helper = loops.docker_helper(str(tmp_path))
    helper.daemon_apparmor = False
    monkeypatch.setattr(loops.sp, "check_output", fake)
    with pytest.raises(loops.DockerSetupError, match="Cannot inspect free loop devices"):
        helper.start_container([], "/fw", "docker0_x")
    assert not [c for c in calls if "-dit" in c]
    fd = os.open(str(tmp_path), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)      # raises if still held
    finally:
        os.close(fd)


def test_lock_covers_the_choice_of_the_device_and_the_label(loops, monkeypatch, tmp_path):
    """Two workers: without the lock both see the same free device, because the
    label that reserves it appears only with the container."""
    pytest.importorskip("fcntl")
    import threading
    published = []

    def fake(argv, **kwargs):
        if argv[:3] == ["docker", "ps", "-a"]:
            return "".join(m + "\n" for m in published)
        if "-dit" in argv:
            label = [a for a in argv if a.startswith("org.firmae.loop=")]
            time.sleep(0.2)                        # the container takes a while to appear
            published.append(label[0].split("=")[1])
            return b""
        if argv[:2] == ["docker", "run"]:          # the probe: highest unreserved of 0..7
            return "%d\n" % max(set(range(8)) - set(map(int, argv[argv.index("-c") + 2:])))
        return b""
    monkeypatch.setattr(loops.sp, "check_output", fake)
    helper = loops.docker_helper(str(tmp_path))
    helper.daemon_apparmor = False
    workers = [threading.Thread(target=helper.start_container, args=([], "/fw", "docker%d_x" % i))
               for i in range(3)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(30)
    assert published == ["7", "6", "5"]


def run_probe(loops, monkeypatch, capsys, tmp_path, devices, reserved=(), exists=(), error=None):
    """Execute LOOP_PROBE_SCRIPT against a fake /sys/block. `devices` maps a
    minor to "idle", "bound" or the content of its dev file; `exists` are minors
    the kernel refuses with EEXIST. Returns (printed answer, minors added)."""
    fcntl = pytest.importorskip("fcntl")
    import errno
    import sys
    block = tmp_path / "block"
    block.mkdir()
    (block / "sda").mkdir()
    for n, state in devices.items():
        d = block / ("loop%d" % n)
        d.mkdir()
        (d / "dev").write_text((state if ":" in state else "7:%d" % n) + "\n")
        if state == "bound":
            (d / "loop").mkdir()
    (tmp_path / "loop-control").write_text("")
    added = []

    def ioctl(fd, request, arg):
        assert request == 0x4C80                   # LOOP_CTL_ADD
        if error:
            raise error
        if arg in exists:
            raise OSError(errno.EEXIST, "exists")
        added.append(arg)
        return arg
    monkeypatch.setattr(fcntl, "ioctl", ioctl)
    monkeypatch.setattr(sys, "argv", ["-c"] + [str(n) for n in reserved])
    script = loops.LOOP_PROBE_SCRIPT.replace("/sys/block", str(block)) \
        .replace("/dev/loop-control", str(tmp_path / "loop-control"))
    try:
        exec(compile(script, "probe", "exec"), {"__name__": "__main__"})
    except SystemExit as e:
        if e.code:
            raise
    return capsys.readouterr().out, added


@pytest.mark.parametrize("devices, reserved, exists, answer, added", [
    # the highest free device: the host's losetup and snapd take the lowest
    ({0: "bound", 1: "idle", 2: "idle", 10: "idle"}, [], [], "10\n", []),
    ({0: "idle", 1: "idle", 2: "idle"}, [2], [], "1\n", []),
    ({0: "idle", 1: "idle", 2: "bound"}, [1], [], "0\n", []),
    # every idle device is reserved: the kernel would not add one by itself
    ({0: "idle", 1: "idle"}, [0, 1], [], "2\n", [2]),
    ({0: "bound", 1: "idle"}, [1], [], "2\n", [2]),
    ({0: "bound", 1: "bound"}, [], [], "2\n", [2]),
    ({}, [], [], "0\n", [0]),
    ({0: "idle"}, [0, 1, 2], [], "3\n", [3]),         # a label whose device is gone
    ({0: "idle"}, [0], [1, 2], "3\n", [3]),           # somebody else adds devices as well
    # bounded: nothing at or above LIMIT is ever added
    ({4095: "bound"}, [], [], "", []),
    ({3: "bound", 5000: "bound"}, [], [], "4\n", [4]),
])
def test_loop_probe_picks_or_adds_a_device(loops, monkeypatch, capsys, tmp_path,
                                           devices, reserved, exists, answer, added):
    assert run_probe(loops, monkeypatch, capsys, tmp_path, devices, reserved, exists) == (answer, added)


def test_loop_probe_does_not_add_devices_whose_minor_is_shifted(loops, monkeypatch, capsys, tmp_path):
    with pytest.raises(SystemExit, match="max_part"):      # loop1 is 7:16
        run_probe(loops, monkeypatch, capsys, tmp_path, {0: "bound", 1: "7:16"})


def test_loop_probe_reports_a_refused_ioctl(loops, monkeypatch, capsys, tmp_path):
    with pytest.raises(PermissionError):
        run_probe(loops, monkeypatch, capsys, tmp_path, {0: "bound"}, error=PermissionError(1, "no"))


def test_symlink_output_never_mounted_read_write(dh):
    helper, calls, root = dh
    (root / "images").symlink_to(root / "scratch")
    with pytest.raises(_mod(helper)["DockerSetupError"], match="symlink"):
        helper.run_argv([], "/fw", "sample")
    assert not calls
