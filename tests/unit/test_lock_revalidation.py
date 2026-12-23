"""The firmware lock vs. lockprune.py. The pruner unlinks a lock file only
while it holds its flock; a run that opened that file just before (and gets
its flock just after) would hold a lock on a file nobody else can see any
more, while a third run creates and locks a new file under the same name:
two runs of one firmware. So after its flock a run checks that the name still
points to the file it locked, and starts over if not (Pipeline._flock).

The pruner also holds a lock file's flock for a moment itself: a run whose
flock lands then tries again (BUSY_RETRIES x BUSY_RETRY_DELAY) instead of
being skipped as BUSY, while a lock another run holds stays BUSY.

Here: the race forced deterministically (monkeypatch between open+flock and
the check), and a bounded stress run with real processes -- two acquirers and
a pruner loop -- whose mutual exclusion is checked with an O_EXCL marker."""

import fcntl
import json
import os
import subprocess
import sys
import textwrap
import threading
import time

import pytest

from firmae import extractuser, lockprune, pipeline
from firmae.errors import ExitCode, FirmAEError
from firmae.pipeline import (BUSY_RETRIES, BUSY_RETRY_DELAY, FIRMWARE_LOCK_DIR, LOCK_REVALIDATE_TRIES,
                             Pipeline)

from test_locking import firmware_lock, recording_pipeline
from test_pipeline import fw, project  # noqa: F401  (project is a fixture)

pytestmark = pytest.mark.linux

NAME = "0123456789abcdef0123456789abcdef.lock"


@pytest.fixture(autouse=True)
def no_env(monkeypatch):
    for name in ("FIRMAE_MAX_PARALLEL", "FIRMAE_SLOT_TIMEOUT", "FIRMAE_LOCK_PRUNE_DAYS"):
        monkeypatch.delenv(name, raising=False)
    # as root FirmAE extracts as FIRMAE_EXTRACT_USER (default firmae-extract);
    # the stub extractor runs as whoever runs the tests, as in test_pipeline.py
    monkeypatch.setattr(extractuser, "requested_user", lambda environ=None: "")


@pytest.fixture
def lockdir(tmp_path):
    d = tmp_path / FIRMWARE_LOCK_DIR
    d.mkdir()
    dfd = os.open(str(d), os.O_RDONLY | os.O_DIRECTORY)
    yield d, dfd
    os.close(dfd)


def held_by_someone(path):
    fd = os.open(str(path), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def open_fds():
    return len(os.listdir("/proc/self/fd"))


@pytest.mark.parametrize("firmware", [True, False])
@pytest.mark.parametrize("kind", ["hardlink", "fifo"])
def test_unsafe_locks_never_receive_a_pid(lockdir, firmware, kind):
    d, dfd = lockdir
    path = d / NAME if firmware else d.parent / ".firmae.lock"
    target = d.parent / "data"
    if kind == "hardlink":
        target.write_text("keep me")
        os.link(target, path)
    else:
        os.mkfifo(path)
    before = open_fds()
    with pytest.raises(FirmAEError) as error:
        Pipeline._flock(str(path), "test", dir_fd=dfd if firmware else None)
    assert error.value.code == ExitCode.INTERNAL
    assert open_fds() == before
    if kind == "hardlink":
        assert target.read_text() == "keep me"
        assert not held_by_someone(path)
    else:
        assert path.is_fifo()


def test_failed_revalidation_releases_the_lock(lockdir, monkeypatch):
    d, dfd = lockdir

    def fail(*args):
        raise OSError("stat unavailable")

    monkeypatch.setattr(Pipeline, "_still_linked", staticmethod(fail))
    before = open_fds()
    with pytest.raises(FirmAEError) as error:
        Pipeline._flock(str(d / NAME), "test", dir_fd=dfd)
    assert error.value.code == ExitCode.INTERNAL
    assert open_fds() == before
    assert not held_by_someone(d / NAME)


def racing_fcntl(after_flock, times=1):
    """pipeline.fcntl stand-in: the real flock, then `after_flock(fd)` -- i.e.
    between a successful flock and the check of the name -- the first `times`
    times."""
    real = fcntl.flock
    calls = []

    class Fcntl:
        LOCK_EX, LOCK_NB = fcntl.LOCK_EX, fcntl.LOCK_NB

        @staticmethod
        def flock(fd, op):
            r = real(fd, op)
            calls.append(os.fstat(fd).st_ino)
            if len(calls) <= times:
                after_flock(fd)
            return r
    return Fcntl, calls


def replace(path):
    """What a pruner + a new run's O_CREAT do: the old file goes, a new one comes."""
    def go(fd):
        os.unlink(str(path))
        path.write_text("")
    return go


def test_a_lock_file_replaced_after_the_flock_is_locked_again(lockdir, monkeypatch):
    d, dfd = lockdir
    path = d / NAME
    path.write_text("")
    first = path.stat().st_ino
    fake, calls = racing_fcntl(replace(path))
    monkeypatch.setattr(pipeline, "fcntl", fake)
    before = open_fds()
    fd = Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    try:
        assert len(calls) == 2 and calls[0] == first        # tried again ...
        assert os.fstat(fd).st_ino == path.stat().st_ino != first   # ... and holds the current file
        assert held_by_someone(path)
        assert path.read_text() == "%d\n" % os.getpid()
        assert open_fds() == before + 1                     # the stale fd was closed
    finally:
        os.close(fd)


def test_a_lock_file_removed_after_the_flock_is_created_and_locked_again(lockdir, monkeypatch):
    d, dfd = lockdir
    path = d / NAME
    fake, calls = racing_fcntl(lambda fd: os.unlink(str(path)))
    monkeypatch.setattr(pipeline, "fcntl", fake)
    fd = Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    try:
        assert len(calls) == 2
        assert os.fstat(fd).st_ino == path.stat().st_ino and held_by_someone(path)
    finally:
        os.close(fd)


def test_a_replacement_already_held_by_another_run_is_busy(lockdir, monkeypatch):
    """The new file was locked by a third run first: that run owns the
    firmware now, this one must step back -- never both."""
    d, dfd = lockdir
    path = d / NAME
    path.write_text("")
    other = []

    def pruned_then_taken(fd):
        os.unlink(str(path))
        o = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
        fcntl.flock(o, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.write(o, b"4242\n")
        other.append(o)
    fake, calls = racing_fcntl(pruned_then_taken)
    monkeypatch.setattr(pipeline, "fcntl", fake)
    before = open_fds()
    try:
        with pytest.raises(FirmAEError) as e:
            Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
        assert e.value.code == ExitCode.BUSY
        assert "is being processed by another FirmAE run (pid 4242)" in e.value.message
        assert open_fds() == before + 1                     # only the other run's fd is open
    finally:
        for o in other:
            os.close(o)


def test_a_lock_file_that_keeps_being_replaced_is_an_error(lockdir, monkeypatch):
    d, dfd = lockdir
    path = d / NAME
    path.write_text("")
    fake, calls = racing_fcntl(replace(path), times=10 ** 6)
    monkeypatch.setattr(pipeline, "fcntl", fake)
    before = open_fds()
    with pytest.raises(FirmAEError) as e:
        Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    assert e.value.code == ExitCode.INTERNAL
    assert "was replaced %d times" % LOCK_REVALIDATE_TRIES in e.value.message
    assert len(calls) == LOCK_REVALIDATE_TRIES
    assert open_fds() == before


def test_a_symlink_put_in_place_is_not_followed(lockdir, monkeypatch, tmp_path):
    d, dfd = lockdir
    path = d / NAME
    path.write_text("")
    target = tmp_path / "elsewhere"

    def to_symlink(fd):
        os.unlink(str(path))
        os.symlink(str(target), str(path))
    fake, calls = racing_fcntl(to_symlink)
    monkeypatch.setattr(pipeline, "fcntl", fake)
    with pytest.raises(FirmAEError) as e:
        Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    assert e.value.code == ExitCode.INTERNAL and "cannot open lock file" in e.value.message
    assert not target.exists()


def test_the_image_lock_is_not_rechecked(tmp_path, monkeypatch):
    """Only the firmware lock (dir_fd) can be pruned; the image lock path is unchanged."""
    def boom(*a):
        raise AssertionError("must not be called")
    monkeypatch.setattr(Pipeline, "_still_linked", staticmethod(boom))
    fd = Pipeline._flock(str(tmp_path / ".firmae.lock"), "image 1")
    os.close(fd)


def test_a_run_whose_lock_file_is_replaced_holds_the_current_file(project, monkeypatch):
    """Whole pipeline: the race hits the firmware lock; the run goes on and,
    while its stages run, another process cannot take the current lock file."""
    firmware = fw(project)
    lock = firmware_lock(project, firmware)
    lock.parent.mkdir(parents=True, mode=0o755)     # .locks: never group/other writable
    lock.write_text("")
    real = fcntl.flock
    hit = []

    class Fake:
        LOCK_EX, LOCK_NB = fcntl.LOCK_EX, fcntl.LOCK_NB

        @staticmethod
        def flock(fd, op):
            r = real(fd, op)
            if not hit and os.fstat(fd).st_ino == lock.stat().st_ino:
                hit.append(1)
                os.unlink(str(lock))
                lock.write_text("")
            return r
    monkeypatch.setattr(pipeline, "fcntl", Fake)
    (project / "scripts/makeImage.sh").write_text(
        '#!/bin/bash\npython3 -c "import fcntl, os, sys\n'
        'fd = os.open(sys.argv[1], os.O_RDONLY)\n'
        'try:\n    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); print(\'free\')\n'
        'except BlockingIOError:\n    print(\'held\')" "%s" > "$PROJECT/lockstate"\n' % lock)
    pipe, _, _ = recording_pipeline(project)
    assert pipe.run_firmware(firmware) == ExitCode.OK
    assert hit == [1]
    assert (project / "lockstate").read_text() == "held\n"


# ------------------------------------------------- the pruner holding a lock for a moment

class Clock:
    """pipeline.time stand-in: records the retry sleeps instead of sleeping;
    on_sleep(n) runs at the n-th one (e.g. the pruner lets go meanwhile)."""

    def __init__(self, on_sleep=None):
        self.sleeps = []
        self.on_sleep = on_sleep

    def sleep(self, s):
        self.sleeps.append(s)
        if self.on_sleep is not None:
            self.on_sleep(len(self.sleeps))

    monotonic = staticmethod(time.monotonic)


def take(path, pid=None):
    """flock `path` through an open file description of its own -- the
    pruner (pid None: it writes nothing) or another run (pid: what a run writes)."""
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if pid is not None:
        os.ftruncate(fd, 0)
        os.pwrite(fd, b"%d\n" % pid, 0)
    return fd


def busy_message(path):
    return ("firmware x is being processed by another FirmAE run (pid 4242) (lock %s); "
            "skipping this firmware" % path)


def test_the_retry_budget_is_small():
    assert BUSY_RETRIES >= 1 and BUSY_RETRY_DELAY > 0
    assert BUSY_RETRIES * BUSY_RETRY_DELAY <= 0.1 + 1e-9      # added latency of a real BUSY


def test_a_lock_the_pruner_keeps_is_taken_after_it_lets_go(lockdir, monkeypatch):
    """The pruner looked at the file and kept it (too young): the run gets it."""
    d, dfd = lockdir
    path = d / NAME
    path.write_text("1234\n")                                # the pid of an earlier run
    pruner = take(path)
    clock = Clock(on_sleep=lambda n: n == 1 and os.close(pruner))
    monkeypatch.setattr(pipeline, "time", clock)
    fd = Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    try:
        assert clock.sleeps == [BUSY_RETRY_DELAY]
        assert held_by_someone(path) and path.read_text() == "%d\n" % os.getpid()
    finally:
        os.close(fd)


def test_a_lock_the_pruner_removes_is_created_and_taken_again(lockdir, monkeypatch):
    """The pruner removed the file while it held it: the run's retried flock
    lands on the removed file, the recheck sees that and locks a new one."""
    d, dfd = lockdir
    path = d / NAME
    path.write_text("1234\n")
    old = os.open(str(path), os.O_RDONLY)    # keeps the old inode (and its number) taken
    pruner = take(path)

    def lets_go(n):
        if n == 1:
            os.unlink(str(path))                             # as lockprune: unlink, then close
            os.close(pruner)
    clock = Clock(on_sleep=lets_go)
    monkeypatch.setattr(pipeline, "time", clock)
    before = open_fds()
    fd = Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    try:
        assert clock.sleeps == [BUSY_RETRY_DELAY]
        assert os.fstat(old).st_nlink == 0                   # the old file is gone ...
        assert os.fstat(fd).st_ino == path.stat().st_ino != os.fstat(old).st_ino   # ... we hold the new
        assert held_by_someone(path)
        assert open_fds() == before                          # ours open, the pruner's closed
    finally:
        os.close(fd)
        os.close(old)


def pruner_in_a_thread(monkeypatch, locks):
    """The real lockprune.prune(locks, 0) in a thread, stopped right after its
    flock of a file until release is set."""
    holding, release = threading.Event(), threading.Event()
    real = fcntl.flock

    class HoldingFcntl:
        LOCK_EX, LOCK_NB = fcntl.LOCK_EX, fcntl.LOCK_NB

        @staticmethod
        def flock(fd, op):
            r = real(fd, op)
            holding.set()
            release.wait(10)
            return r
    monkeypatch.setattr(lockprune, "fcntl", HoldingFcntl)
    result = {}
    t = threading.Thread(target=lambda: result.setdefault("pruned", lockprune.prune(str(locks), 0)))
    t.start()
    assert holding.wait(10)
    return t, release, result


def test_a_run_meeting_the_real_pruner_is_not_busy(lockdir, monkeypatch):
    d, dfd = lockdir
    path = d / NAME
    path.write_text("1234\n")
    old = os.open(str(path), os.O_RDONLY)    # keeps the old inode (and its number) taken
    t, release, result = pruner_in_a_thread(monkeypatch, d)
    try:
        def lets_go(n):
            if n == 1:
                release.set()
                t.join(10)
        clock = Clock(on_sleep=lets_go)
        monkeypatch.setattr(pipeline, "time", clock)
        fd = Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    finally:
        release.set()
        t.join(10)
    try:
        assert result["pruned"] == (1, 1)                    # the pruner did remove the old file
        assert os.fstat(old).st_nlink == 0
        assert clock.sleeps == [BUSY_RETRY_DELAY]
        assert os.fstat(fd).st_ino == path.stat().st_ino != os.fstat(old).st_ino
        assert path.read_text() == "%d\n" % os.getpid()
    finally:
        os.close(fd)
        os.close(old)


def test_without_retries_the_pruner_made_a_run_busy(lockdir, monkeypatch):
    """Control: the same meeting with the retries switched off is the old
    spurious BUSY, naming the pid of whatever run used the file last."""
    d, dfd = lockdir
    path = d / NAME
    path.write_text("1234\n")
    monkeypatch.setattr(pipeline, "BUSY_RETRIES", 0)
    t, release, _ = pruner_in_a_thread(monkeypatch, d)
    try:
        with pytest.raises(FirmAEError) as e:
            Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
    finally:
        release.set()
        t.join(10)
    assert e.value.code == ExitCode.BUSY and "(pid 1234)" in e.value.message


def test_a_lock_another_run_holds_is_still_busy(lockdir, monkeypatch):
    d, dfd = lockdir
    path = d / NAME
    other = take(path, pid=4242)
    clock = Clock()
    monkeypatch.setattr(pipeline, "time", clock)
    before = open_fds()
    try:
        with pytest.raises(FirmAEError) as e:
            Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
        assert e.value.code == ExitCode.BUSY == 75
        assert e.value.message == busy_message(path)       # unchanged by the retries
        assert clock.sleeps == [BUSY_RETRY_DELAY] * BUSY_RETRIES
        assert open_fds() == before
        assert path.read_text() == "4242\n"                  # never written by the loser
    finally:
        os.close(other)


def test_a_real_busy_comes_within_the_retry_budget(lockdir):
    """Real sleeps: BUSY after the retries, not much later."""
    d, dfd = lockdir
    path = d / NAME
    other = take(path, pid=4242)
    try:
        t0 = time.monotonic()
        with pytest.raises(FirmAEError) as e:
            Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
        took = time.monotonic() - t0
    finally:
        os.close(other)
    assert e.value.code == ExitCode.BUSY
    assert BUSY_RETRIES * BUSY_RETRY_DELAY <= took < 0.5, took    # ~0.1 s; slack for a busy host


def test_one_retry_budget_for_the_whole_call(lockdir, monkeypatch):
    """The pruner removes the file and a third run takes the new one: the run
    gets a stale lock, starts over and meets a real holder -- BUSY, after no
    more retries in total than one budget."""
    d, dfd = lockdir
    path = d / NAME
    path.write_text("")
    pruner = take(path)
    third = []

    def lets_go(n):
        if n == 1:
            os.unlink(str(path))
            os.close(pruner)
            third.append(take(path, pid=4242))
    clock = Clock(on_sleep=lets_go)
    monkeypatch.setattr(pipeline, "time", clock)
    try:
        with pytest.raises(FirmAEError) as e:
            Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
        assert e.value.code == ExitCode.BUSY and e.value.message == busy_message(path)
        assert clock.sleeps == [BUSY_RETRY_DELAY] * BUSY_RETRIES
    finally:
        for fd in third:
            os.close(fd)


def test_ctrl_c_during_a_retry_leaks_nothing(lockdir, monkeypatch):
    d, dfd = lockdir
    path = d / NAME
    other = take(path, pid=4242)

    def interrupt(n):
        raise KeyboardInterrupt
    monkeypatch.setattr(pipeline, "time", Clock(on_sleep=interrupt))
    before = open_fds()
    try:
        with pytest.raises(KeyboardInterrupt):
            Pipeline._flock(str(path), "firmware x", dir_fd=dfd)
        assert open_fds() == before
    finally:
        os.close(other)


def test_the_image_lock_is_not_retried(tmp_path, monkeypatch):
    """Only the firmware lock meets the pruner; the image lock is BUSY at once."""
    path = tmp_path / ".firmae.lock"
    other = take(path, pid=4242)
    clock = Clock()
    monkeypatch.setattr(pipeline, "time", clock)
    try:
        with pytest.raises(FirmAEError) as e:
            Pipeline._flock(str(path), "image 1")
        assert e.value.code == ExitCode.BUSY and clock.sleeps == []
    finally:
        os.close(other)


def test_a_run_meeting_the_pruner_is_not_skipped(project, monkeypatch):
    """Whole pipeline: the run's first flock of its firmware lock lands while
    the pruner holds (and then removes) the file; the run goes on."""
    firmware = fw(project)
    lock = firmware_lock(project, firmware)
    lock.parent.mkdir(parents=True, mode=0o755)
    lock.write_text("1234\n")
    pruner = take(lock)

    def lets_go(n):
        if n == 1:
            os.unlink(str(lock))
            os.close(pruner)
    clock = Clock(on_sleep=lets_go)
    monkeypatch.setattr(pipeline, "time", clock)
    pipe, out, calls = recording_pipeline(project)
    assert pipe.run_firmware(firmware) == ExitCode.OK, out.getvalue()
    assert "is being processed by another FirmAE run" not in out.getvalue()
    assert clock.sleeps == [BUSY_RETRY_DELAY] and "release_emulation" in calls


# ------------------------------------------------- real processes, bounded

ACQUIRER = textwrap.dedent("""\
    import fcntl, json, os, random, sys, time
    repo, locks, marker, duration, revalidate, seed = sys.argv[1:7]
    sys.path.insert(0, repo)
    from firmae import pipeline
    from firmae.errors import ExitCode, FirmAEError
    from firmae.pipeline import Pipeline
    random.seed(int(seed))
    real_flock = fcntl.flock

    class Fcntl:                     # widen the window between open() and flock()
        LOCK_EX, LOCK_NB = fcntl.LOCK_EX, fcntl.LOCK_NB

        @staticmethod
        def flock(fd, op):
            time.sleep(random.random() * 0.002)
            return real_flock(fd, op)
    pipeline.fcntl = Fcntl
    stats = {"held": 0, "busy": 0, "gave_up": 0, "violations": 0, "stale": 0}
    real_check = Pipeline._still_linked

    def check(*a):
        ok = real_check(*a)
        if not ok:
            stats["stale"] += 1
        return ok or revalidate == "0"   # "0": behave as if there were no recheck
    Pipeline._still_linked = staticmethod(check)
    dfd = os.open(locks, os.O_RDONLY | os.O_DIRECTORY)
    path = os.path.join(locks, %(name)r)
    end = time.monotonic() + float(duration)
    while time.monotonic() < end:
        try:
            fd = Pipeline._flock(path, "firmware x", dir_fd=dfd)
        except FirmAEError as e:
            if e.code == ExitCode.BUSY:
                stats["busy"] += 1
            elif "was replaced" in e.message:     # fail-closed after LOCK_REVALIDATE_TRIES
                stats["gave_up"] += 1
            else:
                raise
            continue
        try:
            try:
                m = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            except FileExistsError:
                stats["violations"] += 1      # someone else is inside too
            else:
                stats["held"] += 1
                time.sleep(0.001)
                os.close(m)
                os.unlink(marker)
        finally:
            os.close(fd)
    print(json.dumps(stats))
""") % {"name": NAME}

PRUNER = textwrap.dedent("""\
    import json, random, sys, time
    repo, locks, duration = sys.argv[1:4]
    sys.path.insert(0, repo)
    from firmae import lockprune
    random.seed(3)
    removed = rounds = 0
    end = time.monotonic() + float(duration)
    while time.monotonic() < end:
        removed += lockprune.prune(locks, 0)[0]     # 0 days: every lock nobody holds
        rounds += 1
        time.sleep(random.random() * 0.002)         # far more often than any real pruning
    print(json.dumps({"removed": removed, "rounds": rounds}))
""")


# Allow for slow filesystem operations on a busy WSL host while keeping
# the same minimum number of successful acquisitions per contender.
def stress(repo_root, tmp_path, revalidate, duration=6.0):
    locks = tmp_path / FIRMWARE_LOCK_DIR
    locks.mkdir()
    marker = tmp_path / "inside"
    procs = [subprocess.Popen([sys.executable, "-c", PRUNER, str(repo_root), str(locks), str(duration)],
                              stdout=subprocess.PIPE)]
    for seed in (1, 2):
        procs.append(subprocess.Popen([sys.executable, "-c", ACQUIRER, str(repo_root), str(locks), str(marker),
                                       str(duration), "1" if revalidate else "0", str(seed)],
                                      stdout=subprocess.PIPE))
    results = []
    try:
        for p in procs:
            out = p.communicate(timeout=duration + 20)[0]
            assert p.returncode == 0
            results.append(json.loads(out))
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait()
    return results[0], results[1:]


def test_two_runs_and_a_pruner_never_share_the_lock(repo_root, tmp_path):
    pruner, runs = stress(repo_root, tmp_path, revalidate=True)
    assert [r["violations"] for r in runs] == [0, 0]
    assert all(r["held"] > 20 for r in runs), runs          # both got in, many times
    assert pruner["removed"] > 0, pruner                    # the pruner really removed files meanwhile
    assert sum(r["stale"] for r in runs) > 0, runs          # and the recheck really caught stale locks


def test_without_the_recheck_the_stress_test_does_catch_a_shared_lock(repo_root, tmp_path):
    """Control: the same run with the recheck switched off finds two holders
    at once, so the test above can see the failure it guards against."""
    pruner, runs = stress(repo_root, tmp_path, revalidate=False)
    assert sum(r["violations"] for r in runs) > 0, (pruner, runs)
