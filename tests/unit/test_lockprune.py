"""Removal of old firmware lock files (firmae/lockprune.py): only free,
regular <md5>.lock files old enough; a lock someone holds is skipped, never
waited for; a file is unlinked only while the pruner holds its flock and only
if the name still points to it. Triggers: `python3 -m firmae prune-locks
[DAYS]` and the opt-in FIRMAE_LOCK_PRUNE_DAYS."""

import fcntl
import os
import time

import pytest

from firmae import __main__ as cli, extractuser, lockprune, slots
from firmae.errors import ExitCode
from firmae.pipeline import FIRMWARE_LOCK_DIR

from test_locking import firmware_lock, hold_locks, recording_pipeline, safe_mkdir
from test_pipeline import fw, project, run  # noqa: F401  (project is a fixture)

pytestmark = pytest.mark.linux

DAY = 24 * 3600
NOW = 2_000_000_000.0


@pytest.fixture(autouse=True)
def no_prune_env(monkeypatch):
    for name in ("FIRMAE_MAX_PARALLEL", "FIRMAE_SLOT_TIMEOUT", "FIRMAE_LOCK_PRUNE_DAYS"):
        monkeypatch.delenv(name, raising=False)
    # as root FirmAE extracts as FIRMAE_EXTRACT_USER (default firmae-extract);
    # the stub extractor runs as whoever runs the tests, as in test_pipeline.py
    monkeypatch.setattr(extractuser, "requested_user", lambda environ=None: "")


def md5name(i):
    return "%032x.lock" % i


def make_lock(d, name, age_days, now=NOW):
    p = d / name
    p.write_text("123\n")
    t = now - age_days * DAY
    os.utime(str(p), (t, t))
    return p


@pytest.fixture
def locks(tmp_path):
    d = tmp_path / FIRMWARE_LOCK_DIR
    safe_mkdir(d)
    return d


def test_only_old_free_lock_files_are_removed(locks):
    old = make_lock(locks, md5name(1), 10)
    new = make_lock(locks, md5name(2), 1)
    assert lockprune.prune(str(locks), 7 * DAY, now=lambda: NOW) == (1, 2)
    assert not old.exists() and new.exists()


def test_zero_days_removes_every_free_lock(locks):
    for i in range(3):
        make_lock(locks, md5name(i), 0, now=time.time() + 3600)    # even "from the future"
    assert lockprune.prune(str(locks), 0) == (3, 3)
    assert os.listdir(str(locks)) == []


def test_prune_leaves_hard_links_alone(locks):
    target = locks.parent / "data"
    target.write_text("keep me")
    path = locks / md5name(1)
    os.link(target, path)
    assert lockprune.prune(str(locks), 0)[0] == 0
    assert path.samefile(target)
    assert target.read_text() == "keep me"


def test_a_held_lock_is_skipped_without_waiting(locks):
    held = make_lock(locks, md5name(1), 30)
    free = make_lock(locks, md5name(2), 30)
    fd = os.open(str(held), os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)     # another open file: as good as another process
    try:
        t0 = time.monotonic()
        assert lockprune.prune(str(locks), 7 * DAY, now=lambda: NOW) == (1, 2)
        assert time.monotonic() - t0 < 1
        assert held.exists() and not free.exists()
    finally:
        os.close(fd)


def test_a_lock_held_by_another_process_is_skipped(locks):
    held = make_lock(locks, md5name(1), 30)
    holder = hold_locks(held)
    try:
        assert lockprune.prune(str(locks), 0) == (0, 1)
        assert held.exists()
    finally:
        holder.kill()
        holder.wait()
    assert lockprune.prune(str(locks), 0) == (1, 1)


def test_other_names_and_kinds_are_never_touched(locks, tmp_path):
    keep = ["foo.lock", md5name(1).upper(), md5name(2) + ".bak", "x" + md5name(3),
            "%031x.lock" % 4, ".slots", "slot-0.lock"]
    for name in keep:
        (locks / name).write_text("")
    (locks / md5name(5)).mkdir()                         # a directory with a lock name
    os.mkfifo(str(locks / md5name(6)))                   # a FIFO with a lock name
    target = tmp_path / "target"
    target.write_text("precious")
    os.symlink(str(target), str(locks / md5name(7)))     # a symlink with a lock name
    for name in keep + [md5name(5), md5name(6), md5name(7)]:
        os.utime(str(locks / name), (0, 0), follow_symlinks=False)
    assert lockprune.prune(str(locks), 0) == (0, 3)
    assert sorted(os.listdir(str(locks))) == sorted(keep + [md5name(5), md5name(6), md5name(7)])
    assert target.read_text() == "precious"


def test_missing_directory_is_nothing_to_do(tmp_path):
    assert lockprune.prune(str(tmp_path / "nope"), 0) == (0, 0)


def test_a_symlinked_lock_directory_is_refused(tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    make_lock(target, md5name(1), 30)
    os.symlink(str(target), str(tmp_path / FIRMWARE_LOCK_DIR))
    with pytest.raises(OSError):
        lockprune.prune(str(tmp_path / FIRMWARE_LOCK_DIR), 0)
    assert os.listdir(str(target)) == [md5name(1)]


def test_the_directory_itself_stays(locks):
    make_lock(locks, md5name(1), 30)
    lockprune.prune(str(locks), 0)
    assert locks.is_dir()


def test_a_lock_used_again_after_the_first_look_is_kept(locks, monkeypatch):
    """The age is checked again under the flock: a run that took and released
    the lock in between made it recent (its pid write updates the mtime)."""
    p = make_lock(locks, md5name(1), 30, now=time.time())
    real = lockprune.fcntl.flock

    class Fcntl:
        LOCK_EX, LOCK_NB = fcntl.LOCK_EX, fcntl.LOCK_NB

        @staticmethod
        def flock(fd, op):
            os.utime(str(p))                             # "used just now"
            return real(fd, op)
    monkeypatch.setattr(lockprune, "fcntl", Fcntl)
    assert lockprune.prune(str(locks), 7 * DAY) == (0, 1)
    assert p.exists()


def test_a_file_replaced_under_the_pruner_is_not_removed(locks, monkeypatch):
    """Between the pruner's flock and its unlink the name points to another
    file: that file is not the one the pruner holds, so it stays."""
    p = make_lock(locks, md5name(1), 30)
    real = lockprune.fcntl.flock
    replaced = {}

    class Fcntl:
        LOCK_EX, LOCK_NB = fcntl.LOCK_EX, fcntl.LOCK_NB

        @staticmethod
        def flock(fd, op):
            r = real(fd, op)
            os.unlink(str(p))
            p.write_text("new holder\n")
            replaced["ino"] = p.stat().st_ino
            return r
    monkeypatch.setattr(lockprune, "fcntl", Fcntl)
    assert lockprune.prune(str(locks), 0) == (0, 1)
    assert p.exists() and p.stat().st_ino == replaced["ino"] and p.read_text() == "new holder\n"


def test_nothing_leaks(locks):
    for i in range(20):
        make_lock(locks, md5name(i), 30)
    held = os.open(str(locks / md5name(0)), os.O_RDWR)
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        before = len(os.listdir("/proc/self/fd"))
        assert lockprune.prune(str(locks), 0) == (19, 20)
        assert len(os.listdir("/proc/self/fd")) == before
    finally:
        os.close(held)


@pytest.mark.parametrize("value,expected", [("0", 0), ("7", 7), ("0030", 30), ("3650", 3650)])
def test_days_values(value, expected):
    assert lockprune.parse_days(value, "DAYS") == expected
    assert lockprune.prune_days({"FIRMAE_LOCK_PRUNE_DAYS": value}) == expected


@pytest.mark.parametrize("value", ["", "²", "+3", " 3", "3 ", "3.0", "-1", "3651", "99999", "0x1", "a"])
def test_days_invalid_values(value):
    with pytest.raises(ValueError, match="DAYS must be a whole number of days from 0 to 3650"):
        lockprune.parse_days(value, "DAYS")


def test_prune_days_unset_is_never():
    assert lockprune.prune_days({}) is None
    assert lockprune.prune_days({"FIRMAE_LOCK_PRUNE_DAYS": ""}) is None


# ---------------------------------------------------------------- python3 -m firmae prune-locks

def _project_locks(project):
    d = project / "scratch" / FIRMWARE_LOCK_DIR
    safe_mkdir(d)
    return d


def test_cli_prunes_with_the_default_of_seven_days(project, monkeypatch, capsys):
    d = _project_locks(project)
    now = time.time()
    old = make_lock(d, md5name(1), 8, now=now)
    recent = make_lock(d, md5name(2), 6, now=now)
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["prune-locks"]) == ExitCode.OK
    assert "[*] pruned 1 of 2" in capsys.readouterr().out
    assert not old.exists() and recent.exists()


def test_cli_prunes_every_free_lock_with_zero_days(project, monkeypatch, capsys):
    d = _project_locks(project)
    a, b, c = (make_lock(d, md5name(i), 0, now=time.time()) for i in range(3))
    holder = hold_locks(b)
    try:
        monkeypatch.chdir(project)
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        assert cli.main(["prune-locks", "0"]) == ExitCode.OK
        assert "[*] pruned 2 of 3" in capsys.readouterr().out
        assert not a.exists() and b.exists() and not c.exists()
    finally:
        holder.kill()
        holder.wait()


def test_cli_without_a_lock_directory(project, monkeypatch, capsys):
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["prune-locks"]) == ExitCode.OK
    assert "[*] pruned 0 of 0" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["x"], ["-1"], ["+3"], [" 3"], ["3.0"], ["²"], ["3651"], ["99999999"]])
def test_cli_invalid_days_is_a_usage_error(project, monkeypatch, capsys, args):
    d = _project_locks(project)
    lock = make_lock(d, md5name(1), 30, now=time.time())
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["prune-locks"] + args) == ExitCode.USAGE
    assert "DAYS must be a whole number of days" in capsys.readouterr().out
    assert lock.exists()


def test_cli_too_many_arguments(project, monkeypatch, capsys):
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["prune-locks", "1", "2"]) == ExitCode.USAGE
    assert "Usage: python3 -m firmae prune-locks [DAYS]" in capsys.readouterr().out


def test_cli_needs_root(project, monkeypatch, capsys):
    d = _project_locks(project)
    lock = make_lock(d, md5name(1), 30, now=time.time())
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli.main(["prune-locks", "0"]) == ExitCode.PRIVILEGE
    assert "This script must run with 'root' privilege" in capsys.readouterr().out
    assert lock.exists()


def test_cli_never_touches_the_slots(project, monkeypatch):
    d = _project_locks(project)
    s = project / "scratch" / slots.SLOT_DIR
    safe_mkdir(s)
    (s / "slot-0.lock").write_text("")
    os.utime(str(s / "slot-0.lock"), (0, 0))
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["prune-locks", "0"]) == ExitCode.OK
    assert (s / "slot-0.lock").exists() and d.is_dir()


# ---------------------------------------------------------------- FIRMAE_LOCK_PRUNE_DAYS

def test_unset_never_prunes(project):
    d = _project_locks(project)
    old = make_lock(d, md5name(1), 365, now=time.time())
    assert run(project)[0] == ExitCode.OK
    assert old.exists()


def test_set_prunes_once_at_the_start_of_a_run(project, monkeypatch):
    d = _project_locks(project)
    now = time.time()
    old = make_lock(d, md5name(1), 10, now=now)
    recent = make_lock(d, md5name(2), 1, now=now)
    monkeypatch.setenv("FIRMAE_LOCK_PRUNE_DAYS", "7")
    code, _, work = run(project)
    assert code == ExitCode.OK
    assert not old.exists() and recent.exists()
    assert firmware_lock(project, fw(project)).exists()           # this run's own lock
    assert "pruned 1 of 2 firmware lock files (FIRMAE_LOCK_PRUNE_DAYS=7)" in (work / "firmae.log").read_text()


def test_zero_prunes_even_the_runs_own_old_lock_and_still_locks(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_LOCK_PRUNE_DAYS", "0")
    assert run(project)[0] == ExitCode.OK
    lock = firmware_lock(project, fw(project))
    assert lock.exists()
    pipe, _, _ = recording_pipeline(project)
    assert pipe.run_firmware(fw(project)) == ExitCode.OK            # removed at its start, created again
    assert lock.exists() and pipe._fw_lock_fd is None


def test_an_invalid_value_reaching_the_pipeline_is_a_usage_error(project, monkeypatch):
    monkeypatch.setenv("FIRMAE_LOCK_PRUNE_DAYS", "seven")
    pipe, out, calls = recording_pipeline(project)
    assert pipe.run_firmware(fw(project)) == ExitCode.USAGE
    assert "FIRMAE_LOCK_PRUNE_DAYS must be a whole number" in out.getvalue()
    assert calls == [] and pipe._fw_lock_fd is None
