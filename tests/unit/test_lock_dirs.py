"""scratch/.slots and scratch/.locks hold the lock files every FirmAE run (as
root) relies on. An existing one must belong to the effective uid and must not
be writable by group or others, or the run fails (INTERNAL) before it puts
anything there (slots.unsafe_dir); one FirmAE creates itself always passes,
whatever the umask. No root needed: another owner is simulated through
os.fstat; as root a real chown is tried too. Same stub project as
test_pipeline.py; no real emulation."""

import os
import stat

import pytest

from firmae import extractuser, slots
from firmae.errors import ExitCode
from firmae.pipeline import FIRMWARE_LOCK_DIR

from test_locking import extractor_calls, recording_pipeline
from test_pipeline import fw, project  # noqa: F401  (project is a fixture)

pytestmark = pytest.mark.linux

DIRS = {"slot": slots.SLOT_DIR, "lock": FIRMWARE_LOCK_DIR}


@pytest.fixture(autouse=True)
def no_env(monkeypatch):
    for name in ("FIRMAE_MAX_PARALLEL", "FIRMAE_SLOT_TIMEOUT", "FIRMAE_LOCK_PRUNE_DAYS"):
        monkeypatch.delenv(name, raising=False)
    # both directories are used: the firmware lock always, the slots with this
    monkeypatch.setenv("FIRMAE_MAX_PARALLEL", "1")
    # as root FirmAE extracts as FIRMAE_EXTRACT_USER (default firmae-extract);
    # the stub extractor runs as whoever runs the tests, as in test_pipeline.py
    monkeypatch.setattr(extractuser, "requested_user", lambda environ=None: "")


@pytest.fixture
def umask():
    """os.umask for one test; the old umask is back after it."""
    old = os.umask(0o022)
    os.umask(old)
    yield os.umask
    os.umask(old)


def open_fds():
    return len(os.listdir("/proc/self/fd"))


def existing(project, kind, mode):
    """scratch/.slots or scratch/.locks as someone else left it: chmod, no umask."""
    d = project / "scratch" / DIRS[kind]
    d.mkdir(parents=True)
    os.chmod(str(d), mode)
    return d


def refusal(kind, uid, mode):
    return ("%s directory scratch/%s is not owned by uid %d or is group/other writable "
            "(owner uid %d, mode %04o); refusing to use it" % (kind, DIRS[kind], os.geteuid(), uid, mode))


def run_refused(project, kind):
    """Run the stub pipeline; it must fail at `kind`'s directory before any stage."""
    pipe, out, calls = recording_pipeline(project)
    before = open_fds()
    code = pipe.run_firmware(fw(project))
    text = out.getvalue()
    assert code == ExitCode.INTERNAL, text
    assert open_fds() == before                              # nothing leaked
    assert extractor_calls(project) == [] and calls == []    # no stage, nothing released
    assert pipe._fw_lock_fd is None and pipe._slot_fd is None
    return text


# ---------------------------------------------------------------- what FirmAE creates

@pytest.mark.parametrize("mask", [0o000, 0o002, 0o022, 0o077])
def test_directories_firmae_creates_pass_whatever_the_umask(project, umask, mask):
    umask(mask)
    pipe, out, _ = recording_pipeline(project)
    code = pipe.run_firmware(fw(project))
    assert code == ExitCode.OK, out.getvalue()
    for name in DIRS.values():
        st = os.stat(str(project / "scratch" / name))
        assert stat.S_IMODE(st.st_mode) == 0o755 & ~mask
        assert st.st_uid == os.geteuid()


@pytest.mark.parametrize("mask", [0o000, 0o077])
def test_slots_alone_create_a_passing_directory(tmp_path, umask, mask):
    umask(mask)
    fd = slots.acquire(str(tmp_path / "scratch"), 2, timeout=0)
    os.close(fd)
    assert stat.S_IMODE(os.stat(str(tmp_path / "scratch" / slots.SLOT_DIR)).st_mode) == 0o755 & ~mask


@pytest.mark.parametrize("kind", sorted(DIRS))
@pytest.mark.parametrize("mode", [0o755, 0o750, 0o711, 0o700, 0o1755])
def test_existing_safe_directories_are_used(project, kind, mode):
    existing(project, kind, mode)
    pipe, out, _ = recording_pipeline(project)
    assert pipe.run_firmware(fw(project)) == ExitCode.OK, out.getvalue()


# ---------------------------------------------------------------- what is refused

@pytest.mark.parametrize("kind", sorted(DIRS))
@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777, 0o1777, 0o730, 0o702])
def test_group_or_other_writable_directories_are_refused(project, kind, mode):
    d = existing(project, kind, mode)
    text = run_refused(project, kind)
    assert refusal(kind, os.geteuid(), mode) in text
    line = next(l for l in text.splitlines() if "refusing to use it" in l)
    assert str(project) not in line                          # named relative to scratch
    assert os.listdir(str(d)) == []                          # nothing created in it
    assert stat.S_IMODE(os.stat(str(d)).st_mode) == mode     # and nothing "repaired"


def other_owner(monkeypatch, d, uid=4242):
    """os.fstat as if `d` belonged to `uid` (only that directory)."""
    real = os.fstat
    ino = os.stat(str(d)).st_ino

    def fstat(fd):
        st = real(fd)
        if st.st_ino == ino and stat.S_ISDIR(st.st_mode):
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, st.st_gid,
                                   st.st_size, int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
        return st
    monkeypatch.setattr(os, "fstat", fstat)


@pytest.mark.parametrize("kind", sorted(DIRS))
def test_a_directory_of_another_owner_is_refused(project, monkeypatch, kind):
    d = existing(project, kind, 0o755)
    other_owner(monkeypatch, d)
    text = run_refused(project, kind)
    assert refusal(kind, 4242, 0o755) in text
    assert os.listdir(str(d)) == []


def test_another_effective_uid_refuses_the_slot_directory(tmp_path, monkeypatch):
    """The same rule through geteuid: the directory is ours, FirmAE is someone else."""
    fd = slots.acquire(str(tmp_path), 1, timeout=0)          # created by us: fine
    os.close(fd)
    me = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: me + 1)
    with pytest.raises(slots.SlotError) as e:
        slots.acquire(str(tmp_path), 1, timeout=0)
    assert "is not owned by uid %d" % (me + 1) in str(e.value)


def test_an_unsafe_slot_directory_is_refused_on_every_round(tmp_path, monkeypatch):
    """A waiter looks at the directory again each round: made unsafe while it
    waits, the wait ends with an error instead of a slot from it."""
    held = [slots.acquire(str(tmp_path), 1, timeout=0)]
    d = tmp_path / slots.SLOT_DIR

    def sleep(s):                    # while the waiter sleeps: unsafe, and the slot is freed
        os.chmod(str(d), 0o777)
        while held:
            os.close(held.pop())
    try:
        with pytest.raises(slots.SlotError, match="group/other writable"):
            slots.acquire(str(tmp_path), 1, timeout=None, poll=0.01, sleep=sleep)
    finally:
        while held:
            os.close(held.pop())
        os.chmod(str(d), 0o755)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="chown needs root")
@pytest.mark.parametrize("kind", sorted(DIRS))
def test_a_directory_really_owned_by_another_user_is_refused(project, kind):
    d = existing(project, kind, 0o755)
    os.chown(str(d), 65534, 65534)
    text = run_refused(project, kind)
    assert refusal(kind, 65534, 0o755) in text
