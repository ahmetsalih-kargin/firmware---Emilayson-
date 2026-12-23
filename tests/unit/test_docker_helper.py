"""docker-helper.py builds docker command lines without a shell
(REFACTORING_PLAN 2.6, SECURITY.md S6). Docker itself is never called."""

import importlib.util
import subprocess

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
        return b"CONTAINER ID   IMAGE   NAMES\n"

    monkeypatch.setattr(mod.sp, "check_output", fake)
    monkeypatch.setattr(mod.sp, "call", fake)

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
    (tmp_path / "scratch" / (EVIL + ".log")).write_text("[*] start\n\n")
    helper = mod.docker_helper(str(tmp_path))
    monkeypatch.setattr(mod, "available_loop", lambda: "5")
    calls.clear()
    return helper, calls, tmp_path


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


def test_debug_mode_is_interactive(dh):
    helper, calls, _ = dh
    helper.run_core(0, "-d", "auto", "/fw/" + EVIL, "docker0_x")
    assert calls[1][:4] == ["docker", "exec", "-it", "docker0_x"]
    assert calls[1][-3:] == ["-d", "auto", EVIL]


def test_run_command_and_script(dh):
    helper, calls, _ = dh
    helper.run_command("core1", "ls; id")
    helper.run_script("core1", "some/dir/x.sh")
    assert calls == [["docker", "exec", "core1", "bash", "-c", "ls; id"],
                     ["docker", "cp", "some/dir/x.sh", "core1:/"],
                     ["docker", "exec", "core1", "/x.sh"]]


# ---------------------------------------------------------- hardening fixes

import os  # noqa: E402
import time  # noqa: E402

import pytest  # noqa: E402,F811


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
])
def test_container_settings_are_passed_by_name(dh, monkeypatch, env, expected):
    helper, calls, _ = dh
    for name in ("FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT"):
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


def test_default_run_argv_is_the_narrowed_set(dh, monkeypatch):
    run, root = run_argv_of(dh, monkeypatch, None)
    assert run[:6] == ["docker", "run", "-dit", "--rm", "--label", "org.firmae.managed=true"]
    for path in (root + ":/work/FirmAE:ro", "/fw dir:/work/firmwares:ro",
                 root + "/scratch:/work/FirmAE/scratch:rw", root + "/images:/work/FirmAE/images:rw"):
        assert path in run
    assert "no-new-privileges" in run
    assert "org.firmae.loop=5" in run and "FIRMAE_LOOP_MINOR=5" in run
    assert [run[i+1] for i, word in enumerate(run) if word == "--device-cgroup-rule"] == ["b 7:5 rmw"]
    assert [run[i+1] for i, word in enumerate(run) if word == "--device"] == ["/dev/net/tun"]
    assert {run[i+1] for i, word in enumerate(run) if word == "--cap-add"} == {"SYS_ADMIN", "NET_ADMIN"}
    assert run[-3:] == ["--name", "docker0_x", "fcore"]
    assert not any("privileged" in a for a in run) and "/dev:/dev" not in run
    # block major 259 is also the NVMe disk: never allowed (audit finding)
    assert not any("259" in a for a in run)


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
        ["docker", "exec", "docker0_x", "pkill", "-TERM", "-f", "python3 -m firmae"],
        ["docker", "exec", "docker0_x", "bash", "-c",
         "cd /work/FirmAE && source ./firmae.config && release_container_loops"],
        ["docker", "stop", "docker0_x"],
    ]


def test_stop_core_without_a_running_pipeline_does_not_wait(dh, monkeypatch):
    helper, calls, _ = dh
    mod = _mod(helper)
    real_run = subprocess.run

    def run(argv, *a, **kw):
        if argv[:1] == ["docker"]:
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 1 if "pkill" in argv else 0)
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
              "FIRMAE_DOCKER_APPARMOR", "FIRMAE_DB_PASSWORD", "FIRMAE_DB_PORT")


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
    ({"FIRMAE_DOCKER_MEMORY": "1048576"}, ["--memory", "1048576", "--memory-swap", "1048576"]),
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


def test_no_limit_variables_leave_the_run_argv_unchanged(dh, clean_env):
    """Golden: with everything unset the argv is exactly what it was before."""
    helper, calls, _ = dh
    helper.run_core(0, "-d", "auto", "/fw dir/x.bin", "docker0_x")
    assert calls[0] == helper.run_argv([], "/fw dir", "docker0_x")
    assert not set(calls[0]).intersection({"--memory", "--memory-swap", "--cpus", "--pids-limit"})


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
    ("FIRMAE_DOCKER_MEMORY", "0"), ("FIRMAE_DOCKER_CPUS", "0"), ("FIRMAE_DOCKER_PIDS", "x"),
    ("FIRMAE_QEMU_MEM_MAX", "2G"), ("FIRMAE_QEMU_CPU_QUOTA", "100"), ("FIRMAE_QEMU_TASKS_MAX", "50"),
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


def test_loop_probe_excludes_reserved_and_invalid_devices(repo_root, monkeypatch):
    spec = importlib.util.spec_from_file_location("loops", repo_root / "docker-helper.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    calls = []
    answers = iter(["5\n", "7:5\n259:1\n7:*\n7:6\n", "", "7:1 rmw\n7:05\n"])
    def probe(args, **kwargs):
        calls.append(args)
        return next(answers)
    monkeypatch.setattr(mod.sp, "check_output", probe)
    assert mod.available_loop() == "6"
    assert "--network" in calls[1] and "none" in calls[1] and "--cap-drop" in calls[1]
    assert "-v" not in calls[1] and "--privileged" not in calls[1]
    with pytest.raises(mod.DockerSetupError):
        mod.available_loop()


def test_symlink_output_never_mounted_read_write(dh):
    helper, calls, root = dh
    (root / "images").symlink_to(root / "scratch")
    with pytest.raises(_mod(helper)["DockerSetupError"], match="symlink"):
        helper.run_argv([], "/fw", "sample")
    assert not calls
