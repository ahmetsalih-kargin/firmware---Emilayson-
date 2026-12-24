"""FIRMAE_MAX_PARALLEL / FIRMAE_SLOT_TIMEOUT (firmae/slots.py): at most N runs
work at the same time, each holding one flock'ed scratch/.slots/slot-<i>.lock
from right after the firmware lock until after release_emulation. Opt-in:
unset, nothing is created and nothing changes. Same stub project as
test_pipeline.py; no real emulation."""

import fcntl
import io
import os
import select
import signal
import subprocess
import sys
import textwrap
import threading
import time
import types

import pytest

import firmae
from firmae import config, extractuser, slots, __main__ as cli
from firmae.errors import ExitCode
from firmae.log import Reporter
from firmae.pipeline import Pipeline

from test_locking import extractor_calls, firmware_lock, hold_locks, recording_pipeline
from test_pipeline import IID, fw, project, run  # noqa: F401  (project is a fixture)

pytestmark = pytest.mark.linux


def slot_path(project, i=0):
    return project / "scratch" / slots.SLOT_DIR / ("slot-%d.lock" % i)


def is_locked(path):
    fd = os.open(str(path), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


@pytest.fixture
def fast(monkeypatch):
    """Poll every 50 ms instead of every second."""
    monkeypatch.setattr(slots, "POLL", 0.05)


@pytest.fixture(autouse=True)
def no_slot_env(monkeypatch):
    for name in ("FIRMAE_MAX_PARALLEL", "FIRMAE_SLOT_TIMEOUT", "FIRMAE_LOCK_PRUNE_DAYS"):
        monkeypatch.delenv(name, raising=False)
    # as root FirmAE extracts as FIRMAE_EXTRACT_USER (default firmae-extract);
    # the stub extractor runs as whoever runs the tests, as in test_pipeline.py
    monkeypatch.setattr(extractuser, "requested_user", lambda environ=None: "")


# ---------------------------------------------------------------- settings

@pytest.mark.parametrize("value,expected", [(None, None), ("", None), ("0", None), ("1", 1),
                                            ("8", 8), ("0008", 8), ("1024", 1024)])
def test_max_parallel_values(value, expected):
    env = {} if value is None else {"FIRMAE_MAX_PARALLEL": value}
    assert slots.max_parallel(env) == expected


@pytest.mark.parametrize("value", ["²", "٣", "+3", " 3", "3 ", "3\n", "3.0", "-1", "00", "1025",
                                   "10000", "99999999999999999999999", "0x10", "3e2", "abc", "1_0"])
def test_max_parallel_invalid_values_are_errors(value):
    with pytest.raises(ValueError) as e:
        slots.max_parallel({"FIRMAE_MAX_PARALLEL": value})
    assert "FIRMAE_MAX_PARALLEL must be a whole number from 1 to 1024" in str(e.value)


@pytest.mark.parametrize("value,expected", [(None, None), ("", None), ("0", None), ("000", None),
                                            ("5", 5), ("600", 600),
                                            ("999999999999", slots.MAX_SLOT_TIMEOUT)])
def test_slot_timeout_values(value, expected):
    env = {} if value is None else {"FIRMAE_SLOT_TIMEOUT": value}
    assert slots.slot_timeout(env) == expected


@pytest.mark.parametrize("value", ["²", "+3", " 3", "3 ", "3.0", "-1", "1e3", "abc",
                                   "1000000000000", "9" * 5000])
def test_slot_timeout_invalid_values_are_errors(value):
    with pytest.raises(ValueError) as e:
        slots.slot_timeout({"FIRMAE_SLOT_TIMEOUT": value})
    assert "FIRMAE_SLOT_TIMEOUT must be a whole number of seconds" in str(e.value)


def test_slot_settings_mirror_docker_helper(repo_root):
    """docker-helper.py keeps its own copy of the FIRMAE_MAX_PARALLEL rule."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("docker_helper_wp1", str(repo_root / "docker-helper.py"))
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as e:                       # its own imports; not what this test is about
        pytest.skip("docker-helper.py not importable here: %s" % e)
    if not hasattr(mod, "max_parallel"):
        pytest.skip("docker-helper.py has no max_parallel")
    for value in ("", "0", "1", "0008", "1024", "1025", "00", "+3", " 3", "²", "-1", "3.0"):
        env = {"FIRMAE_MAX_PARALLEL": value}
        try:
            ours = slots.max_parallel(env)
        except ValueError:
            ours = "error"
        try:
            theirs = mod.max_parallel(env)
        except Exception:
            theirs = "error"
        assert ours == theirs, value


# ---------------------------------------------------------------- acquire()

class FakeTime:
    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s


def test_slots_are_a_fixed_set_of_files(tmp_path):
    held = [slots.acquire(str(tmp_path), 3, timeout=0) for _ in range(3)]
    try:
        d = tmp_path / slots.SLOT_DIR
        assert sorted(os.listdir(str(d))) == ["slot-0.lock", "slot-1.lock", "slot-2.lock"]
        assert oct(d.stat().st_mode & 0o7777) == oct(0o755 & ~_umask())
        for i in range(3):
            assert is_locked(d / ("slot-%d.lock" % i))
            assert (d / ("slot-%d.lock" % i)).read_text() == "%d\n" % os.getpid()
        with pytest.raises(slots.SlotBusy):
            slots.acquire(str(tmp_path), 3, timeout=0)
        assert len(os.listdir(str(d))) == 3            # no 4th file, ever
    finally:
        for fd in held:
            os.close(fd)
    fd = slots.acquire(str(tmp_path), 3, timeout=0)    # closing an fd frees its slot
    os.close(fd)


def _umask():
    m = os.umask(0)
    os.umask(m)
    return m


def test_slot_fd_is_close_on_exec(tmp_path):
    fd = slots.acquire(str(tmp_path), 1, timeout=0)
    try:
        assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
    finally:
        os.close(fd)


def test_wait_notifies_then_times_out(tmp_path):
    held = slots.acquire(str(tmp_path), 1, timeout=0)
    t = FakeTime()
    notes = []
    try:
        with pytest.raises(slots.SlotBusy) as e:
            slots.acquire(str(tmp_path), 1, timeout=150, poll=1.0, clock=t.clock, sleep=t.sleep,
                          notify=notes.append)
    finally:
        os.close(held)
    assert notes == [0.0, 60.0, 120.0]                  # start of the wait, then every 60 s
    assert t.now == 1150.0 and all(s <= 1.0 for s in t.sleeps)
    assert e.value.n == 1 and e.value.waited == 150.0
    assert "no free slot (FIRMAE_MAX_PARALLEL=1) after 150s" in str(e.value)


def test_no_wait_no_notification(tmp_path):
    notes = []
    fd = slots.acquire(str(tmp_path), 2, timeout=None, notify=notes.append)
    os.close(fd)
    assert notes == []


def test_the_wait_ends_when_a_slot_is_freed(tmp_path):
    held = slots.acquire(str(tmp_path), 1, timeout=0)
    t = FakeTime()

    def sleep(s):
        t.sleep(s)
        if t.now >= 1003:                                # the holder finishes after 3 s
            os.close(held)
    fd = slots.acquire(str(tmp_path), 1, timeout=None, poll=1.0, clock=t.clock, sleep=sleep)
    os.close(fd)
    assert t.now == 1003.0


def test_a_slot_of_a_killed_holder_is_free_at_once(tmp_path, repo_root):
    code = ("import sys, time\nsys.path.insert(0, %r)\nfrom firmae import slots\n"
            "fd = slots.acquire(%r, 1, timeout=0)\nprint('held', flush=True)\ntime.sleep(600)\n"
            % (str(repo_root), str(tmp_path)))
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    try:
        assert read_until(p.stdout, b"held\n", 20) == "held\n"
        with pytest.raises(slots.SlotBusy):
            slots.acquire(str(tmp_path), 1, timeout=0)
    finally:
        p.stdout.close()
        p.kill()                                         # SIGKILL: no cleanup code runs
        p.wait()
    fd = slots.acquire(str(tmp_path), 1, timeout=0)      # no stale slot
    os.close(fd)


def test_a_symlinked_slot_directory_is_refused(tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (tmp_path / "scratch").mkdir()
    os.symlink(str(target), str(tmp_path / "scratch" / slots.SLOT_DIR))
    with pytest.raises(slots.SlotError, match="cannot open slot directory"):
        slots.acquire(str(tmp_path / "scratch"), 1, timeout=0)
    assert os.listdir(str(target)) == []


def test_a_symlinked_slot_file_is_refused(tmp_path):
    d = tmp_path / slots.SLOT_DIR
    d.mkdir(mode=0o755)                  # never group/other writable, whatever the umask
    target = tmp_path / "elsewhere"
    os.symlink(str(target), str(d / "slot-0.lock"))
    with pytest.raises(slots.SlotError, match="cannot open slot file slot-0.lock"):
        slots.acquire(str(tmp_path), 1, timeout=0)
    assert not target.exists()


def test_a_slot_file_that_is_not_a_regular_file_is_refused(tmp_path):
    d = tmp_path / slots.SLOT_DIR
    d.mkdir(mode=0o755)
    os.mkfifo(str(d / "slot-0.lock"))
    before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(slots.SlotError, match="not a regular file"):
        slots.acquire(str(tmp_path), 1, timeout=0)
    assert len(os.listdir("/proc/self/fd")) == before    # nothing leaked


def test_a_hard_linked_slot_file_is_neither_used_nor_truncated(tmp_path):
    """Whoever could write into .slots must not make root truncate another file."""
    d = tmp_path / slots.SLOT_DIR
    d.mkdir(mode=0o755)
    precious = tmp_path / "precious"
    precious.write_text("keep me\n")
    os.link(str(precious), str(d / "slot-0.lock"))
    with pytest.raises(slots.SlotError, match="has 2 links"):
        slots.acquire(str(tmp_path), 1, timeout=0)
    assert precious.read_text() == "keep me\n"


# ---------------------------------------------------------------- pipeline

def test_unset_creates_nothing(project):
    assert run(project)[0] == ExitCode.OK
    assert not (project / "scratch" / slots.SLOT_DIR).exists()


def test_zero_is_no_limit_and_creates_nothing(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "0")
    monkeypatch.setenv("FIRMAE_SLOT_TIMEOUT", "5")
    code, out, _ = run(project)
    assert code == ExitCode.OK and "free slot" not in out
    assert not (project / "scratch" / slots.SLOT_DIR).exists()


def test_a_free_slot_is_taken_without_a_word(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "2")
    code, out, work = run(project)
    assert code == ExitCode.OK and "free slot" not in out       # console unchanged
    assert "got a free slot without waiting (FIRMAE_MAX_PARALLEL=2)" in (work / "firmae.log").read_text()
    assert not is_locked(slot_path(project, 0))                 # given back


def test_the_slot_is_held_until_after_release_emulation(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    pipe, _, calls = recording_pipeline(project)
    seen = []
    recorded = pipe._bash_fn

    def bash_fn(name, *args):
        if name == "release_emulation":
            seen.append(is_locked(slot_path(project)))
        return recorded(name, *args)
    pipe._bash_fn = bash_fn
    assert pipe.run_firmware(fw(project)) == ExitCode.OK
    assert seen == [True, True]                  # stale leftovers at start + the final release
    assert pipe._slot_fd is None and not is_locked(slot_path(project))


def test_the_slot_is_given_back_after_a_failure(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    monkeypatch.setenv("STUB_IMAGE_RC", "3")
    pipe, _, calls = recording_pipeline(project)
    assert pipe.run_firmware(fw(project)) == ExitCode.IMAGE
    assert pipe._slot_fd is None and not is_locked(slot_path(project))
    monkeypatch.delenv("STUB_IMAGE_RC")
    assert pipe.run_firmware(fw(project)) == ExitCode.OK


def test_the_slot_fd_is_not_inherited_by_stages(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    (project / "scripts/makeImage.sh").write_text(
        '#!/bin/bash\nls -l /proc/$$/fd > "$PROJECT/stage_fds"\n')
    assert run(project)[0] == ExitCode.OK
    assert slots.SLOT_DIR not in (project / "stage_fds").read_text()


def test_a_full_house_waits_then_proceeds(project, monkeypatch, fast):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    holder = hold_locks(slot_path(project))
    pipe, out, calls = recording_pipeline(project)
    result = {}
    t = threading.Thread(target=lambda: result.setdefault("code", pipe.run_firmware(fw(project))))
    t.start()
    try:
        for _ in range(200):
            if "waiting for a free slot" in out.getvalue():
                break
            time.sleep(0.02)
        time.sleep(0.5)
        # waiting holds only the firmware lock: no stage, nothing released
        assert "[*] waiting for a free slot (FIRMAE_MAX_PARALLEL=1)" in out.getvalue()
        assert extractor_calls(project) == [] and calls == []
        assert is_locked(firmware_lock(project, fw(project)))
    finally:
        holder.kill()
        holder.wait()
        t.join(timeout=60)
    assert result["code"] == ExitCode.OK
    assert "[*] got a free slot after" in out.getvalue()
    log = (project / "scratch" / IID / "firmae.log").read_text()
    assert "INFO  [iid=-][slot] waiting for a free slot (FIRMAE_MAX_PARALLEL=1)" in log
    assert "[slot] got a free slot after" in log


def test_wait_reminders_do_not_accumulate_before_log_binding(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    pipe, out, _ = recording_pipeline(project)

    def wait(scratch_dir, n, timeout, notify):
        for minute in range(121):
            notify(minute * 60)
        return slots.try_acquire(scratch_dir, n)

    monkeypatch.setattr(slots, "acquire", wait)
    try:
        pipe._acquire_slot()
        assert out.getvalue().count("still waiting for a free slot") == 120
        log = project / "wait.log"
        pipe.say.bind("1", log)
        assert len(log.read_text().splitlines()) == 2
        assert "got a free slot after" in log.read_text()
    finally:
        pipe._release_lock()
        pipe.say.close()


def test_no_free_slot_before_the_timeout_is_busy(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    monkeypatch.setenv("FIRMAE_SLOT_TIMEOUT", "1")
    holder = hold_locks(slot_path(project))
    try:
        pipe, out, calls = recording_pipeline(project)
        t0 = time.monotonic()
        code = pipe.run_firmware(fw(project))
        took = time.monotonic() - t0
    finally:
        holder.kill()
        holder.wait()
    assert code == ExitCode.BUSY == 75
    assert 1 <= took < 10
    text = out.getvalue()
    assert "[*] waiting for a free slot (FIRMAE_MAX_PARALLEL=1)" in text
    assert "[-] no free slot (FIRMAE_MAX_PARALLEL=1) after 1s; skipping this firmware" in text
    assert extractor_calls(project) == [] and calls == []      # no stage, nothing released
    assert pipe._slot_fd is None and pipe._fw_lock_fd is None
    assert not is_locked(firmware_lock(project, fw(project)))


def test_a_duplicate_firmware_is_busy_at_once_without_waiting(project, monkeypatch, fast):
    """The firmware lock comes first: a second run of the same firmware never
    queues for a slot."""
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    firmware = fw(project)
    holder = hold_locks(firmware_lock(project, firmware), slot_path(project))
    try:
        pipe, out, calls = recording_pipeline(project)
        t0 = time.monotonic()
        assert pipe.run_firmware(firmware) == ExitCode.BUSY
        assert time.monotonic() - t0 < 1
    finally:
        holder.kill()
        holder.wait()
    assert "is being processed by another FirmAE run" in out.getvalue()
    assert "free slot" not in out.getvalue() and calls == []


def test_another_firmware_runs_while_a_slot_is_left(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "2")
    monkeypatch.setenv("FIRMAE_SLOT_TIMEOUT", "1")
    holder = hold_locks(slot_path(project, 0))
    try:
        code, out, _ = run(project)
    finally:
        holder.kill()
        holder.wait()
    assert code == ExitCode.OK and "waiting for a free slot" not in out


def test_an_invalid_setting_reaching_the_pipeline_is_a_usage_error(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "+3")
    pipe, out, calls = recording_pipeline(project)
    assert pipe.run_firmware(fw(project)) == ExitCode.USAGE
    assert "FIRMAE_MAX_PARALLEL must be a whole number" in out.getvalue()
    assert extractor_calls(project) == [] and calls == []
    assert pipe._fw_lock_fd is None and not (project / "scratch" / slots.SLOT_DIR).exists()


def test_a_symlinked_slot_directory_fails_the_run_before_any_stage(project, monkeypatch, tmp_path):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    target = tmp_path / "elsewhere"
    target.mkdir()
    (project / "scratch").mkdir()
    os.symlink(str(target), str(project / "scratch" / slots.SLOT_DIR))
    pipe, out, calls = recording_pipeline(project)
    assert pipe.run_firmware(fw(project)) == ExitCode.INTERNAL
    assert "cannot open slot directory" in out.getvalue()
    assert os.listdir(str(target)) == [] and extractor_calls(project) == [] and calls == []


# ---------------------------------------------------------------- command line

class _RootOs(types.ModuleType):
    """`os` for the CLI module only, with geteuid() == 0: just its privilege
    check is passed. The pipeline (stubs, lock and slot directory owners)
    keeps the real uid."""

    def __getattr__(self, name):
        return getattr(os, name)


def _as_root(monkeypatch, project):
    monkeypatch.chdir(project)
    fake = _RootOs("os")
    fake.geteuid = lambda: 0
    monkeypatch.setattr(cli, "os", fake)
    # the firmae-qemu preflight is tested in test_pipeline.py
    monkeypatch.setattr(cli.qemu, "check_guest_account", lambda: None)


@pytest.fixture
def limits_stub(monkeypatch):
    """firmae/limits.py (WP2) stand-in: records its calls; raises if told to."""
    class LimitsError(Exception):
        def __init__(self, message, code):
            super().__init__(message)
            self.message = message
            self.code = code
    stub = types.ModuleType("firmae.limits")
    stub.LimitsError = LimitsError
    stub.calls = []
    stub.error = None

    def check_environment(environ):
        stub.calls.append(environ)
        if stub.error:
            raise stub.error
    stub.check_environment = check_environment
    monkeypatch.setitem(sys.modules, "firmae.limits", stub)
    monkeypatch.setattr(firmae, "limits", stub, raising=False)
    monkeypatch.setattr(cli, "limits", stub)
    return stub


@pytest.mark.parametrize("name,value", [("FIRMAE_MAX_PARALLEL", "²"), ("FIRMAE_MAX_PARALLEL", "-1"),
                                        ("FIRMAE_MAX_PARALLEL", "2000"), ("FIRMAE_SLOT_TIMEOUT", "3.0"),
                                        ("FIRMAE_SLOT_TIMEOUT", " 3"), ("FIRMAE_LOCK_PRUNE_DAYS", "+3"),
                                        ("FIRMAE_LOCK_PRUNE_DAYS", "99999")])
def test_cli_refuses_invalid_settings_before_the_first_firmware(project, tmp_path, monkeypatch, capsys,
                                                                 limits_stub, name, value):
    d = tmp_path / "fw"
    d.mkdir()
    for n in ("a.bin", "b.bin"):
        (d / n).write_text(n)
    _as_root(monkeypatch, project)
    monkeypatch.setenv(name, value)
    assert cli.main(["-c", "dlink", str(d)]) == ExitCode.USAGE == 2
    assert "%s must be a whole number" % name in capsys.readouterr().out
    assert extractor_calls(project) == [] and not (project / "scratch").exists()
    assert limits_stub.calls == []


def test_cli_checks_resource_limits_once_before_any_stage(project, tmp_path, monkeypatch, limits_stub):
    d = tmp_path / "fw"
    d.mkdir()
    for n in ("a.bin", "b.bin"):
        (d / n).write_text(n)
    _as_root(monkeypatch, project)
    cli.main(["-c", "dlink", str(d)])
    assert len(limits_stub.calls) == 1 and limits_stub.calls[0] is os.environ
    assert len(extractor_calls(project)) == 4             # both firmwares ran (-nk, -nf each)


def test_cli_stops_when_resource_limits_are_unavailable(project, monkeypatch, capsys, limits_stub):
    _as_root(monkeypatch, project)
    limits_stub.error = limits_stub.LimitsError(
        "FIRMAE_QEMU_MEM_MAX is set but cgroup v2/systemd is unavailable", ExitCode.PRIVILEGE)
    assert cli.main(["-c", "dlink", fw(project)]) == ExitCode.PRIVILEGE == 3
    assert "[-] FIRMAE_QEMU_MEM_MAX is set but cgroup v2/systemd is unavailable" in capsys.readouterr().out
    assert extractor_calls(project) == [] and not (project / "scratch").exists()


def test_cli_does_not_check_resource_limits_without_root(project, monkeypatch, limits_stub):
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli.main(["-c", "dlink", fw(project)]) == ExitCode.PRIVILEGE
    assert limits_stub.calls == []


CHILD = textwrap.dedent("""\
    import os, sys, types
    sys.path.insert(0, sys.argv[1])
    from firmae import __main__ as cli
    if os.geteuid() != 0:
        # only the CLI's privilege check; the stubs and the lock/slot directory
        # owner checks see the real uid
        class RootOs(types.ModuleType):
            def __getattr__(self, name):
                return getattr(os, name)
        cli.os = RootOs("os")
        cli.os.geteuid = lambda: 0
        cli.qemu.check_guest_account = lambda: None
    os.chdir(sys.argv[2])
    sys.exit(cli.main(["-c", "dlink", sys.argv[3]]))
""")


def read_until(stream, needle, timeout):
    """What `stream` (a child's pipe) says up to `needle`, EOF or `timeout`
    seconds, whichever comes first: a broken child fails the test instead of
    hanging it in a blocking readline."""
    fd = stream.fileno()
    data = b""
    deadline = time.monotonic() + timeout
    while needle not in data:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            break
        chunk = os.read(fd, 4096)
        if not chunk:                    # EOF: the child is gone
            break
        data += chunk
    return data.decode(errors="replace")


@pytest.mark.parametrize("sig,code", [(signal.SIGINT, ExitCode.SIGINT), (signal.SIGTERM, ExitCode.SIGTERM)])
def test_a_signal_during_the_wait_exits_cleanly(project, repo_root, monkeypatch, sig, code):
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    firmware = fw(project)
    holder = hold_locks(slot_path(project))
    try:
        p = subprocess.Popen([sys.executable, "-c", CHILD, str(repo_root), str(project), firmware],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            seen = read_until(p.stdout, b"waiting for a free slot (FIRMAE_MAX_PARALLEL=1)", 20)
            assert "waiting for a free slot (FIRMAE_MAX_PARALLEL=1)" in seen, seen
            p.send_signal(sig)
            rest = p.communicate(timeout=20)[0].decode(errors="replace")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        assert p.returncode == code, seen + rest
        assert "Traceback" not in rest
        # nothing left behind: the firmware lock is free, no stage ran
        assert not is_locked(firmware_lock(project, firmware))
        assert extractor_calls(project) == []
        assert sorted(os.listdir(str(project / "scratch" / slots.SLOT_DIR))) == ["slot-0.lock"]
    finally:
        holder.kill()
        holder.wait()
