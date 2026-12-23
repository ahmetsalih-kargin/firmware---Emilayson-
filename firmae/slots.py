"""Global concurrency slots: FIRMAE_MAX_PARALLEL=N lets at most N FirmAE runs
of this project tree work at the same time (opt-in; unset, "" or "0": no limit,
and nothing is created).

A slot is one of the fixed files scratch/.slots/slot-<i>.lock, i in 0..N-1. A
run holds a slot by flock'ing one of them; the kernel drops the flock when the
holder dies (also on SIGKILL), so a slot can never stay taken by a dead run and
the files are never removed or rewritten other than with the holder's pid.

The pipeline takes a slot right after the firmware lock (a second run of the
same firmware fails with BUSY at once and never waits) and gives it back in its
final cleanup, after release_emulation has returned. What a free slot says
about the run that held it depends on how that run ended:
- normal end, a failed stage, one SIGINT/SIGTERM/SIGHUP: the running stage's
  process group is stopped first (run_with_timeout) and the slot is held until
  release_emulation has returned, so the run's QEMU, mounts, loop devices and
  TAPs have been torn down -- as far as release_emulation managed: its exit
  status is not checked, the slot is given back either way.
- release_emulation runs into pipeline.RELEASE_TIMEOUT (180 s), or a second
  signal arrives during the cleanup: the bash running it is killed, nothing
  waits for the commands it had started, and the slot is given back while the
  teardown may still be going on.
- SIGKILL of the FirmAE process (also the OOM killer): the kernel drops the
  flock at once, but the stages run in their own sessions
  (start_new_session=True), so a running stage and its QEMU live on and
  nothing is released. The slot is free while they still run; only the next
  run of the same image frees its leftovers (release_emulation at its start).
So N bounds the runs that hold a slot, not strictly the QEMU instances alive.

Caveats:
- run/debug/boot modes hold their slot until the user quits them.
- Waiting runs poll (every POLL seconds); there is no queue. Whichever waiter
  looks first after a slot is freed gets it, in no particular order: with
  FIRMAE_SLOT_TIMEOUT a run that has waited long can time out (BUSY) while
  runs that started waiting later get slots.
- Every concurrent run must use the same N: the slot files are shared, so with
  different values the effective limit is the larger N.
- Only runs that use the same scratch directory count against each other;
  docker-helper.py containers and host runs (or two helpers) are not capped
  together.
- scratch/.slots (and the firmware locks' scratch/.locks, see pipeline.py) must
  belong to the effective uid and must not be writable by group or others
  (unsafe_dir); otherwise the run fails instead of using it.

stdlib only.
"""

import fcntl
import os
import re
import stat
import time

SLOT_DIR = ".slots"                 # in SCRATCH_DIR
MAX_PARALLEL_LIMIT = 1024           # keep in step with docker-helper.py
MAX_SLOT_TIMEOUT = 7 * 24 * 3600    # = pipeline.MAX_STAGE_TIMEOUT (no import cycle)
POLL = 1.0                          # seconds between two rounds over the slot files
NOTIFY_EVERY = 60                   # seconds between two "still waiting" notifications

_PARALLEL_RE = re.compile(r"[0-9]{1,4}")
_TIMEOUT_RE = re.compile(r"[0-9]{1,12}")


class SlotError(Exception):
    """The slot files cannot be used (symlink, not a regular file, I/O error)."""


class SlotBusy(Exception):
    """Every slot stayed taken until the deadline."""

    def __init__(self, n, waited):
        super().__init__("no free slot (FIRMAE_MAX_PARALLEL=%d) after %ds" % (n, waited))
        self.n = n
        self.waited = waited


def max_parallel(environ=None):
    """FIRMAE_MAX_PARALLEL: None (no limit) when unset, "" or "0"; otherwise
    ASCII digits 1..1024. Anything else ("+3", " 3", "3.0", "-1", "²", "00",
    "1025", ...) raises ValueError: a limit that was asked for is never
    silently dropped. Same rule as docker-helper.py's max_parallel."""
    environ = os.environ if environ is None else environ
    value = environ.get("FIRMAE_MAX_PARALLEL")
    if value is None or value in ("", "0"):
        return None
    if not _PARALLEL_RE.fullmatch(value) or not 1 <= int(value) <= MAX_PARALLEL_LIMIT:
        raise ValueError("FIRMAE_MAX_PARALLEL must be a whole number from 1 to %d "
                         "(or unset/0 for no limit), not %r" % (MAX_PARALLEL_LIMIT, value[:40]))
    return int(value)


def slot_timeout(environ=None):
    """FIRMAE_SLOT_TIMEOUT: how long (seconds) a run waits for a free slot.
    None (wait as long as it takes) when unset, "" or "0"; otherwise ASCII
    digits, at most 12 of them (more raises ValueError, like any other
    character); values above a week are cut to a week."""
    environ = os.environ if environ is None else environ
    value = environ.get("FIRMAE_SLOT_TIMEOUT")
    if value is None or value == "":
        return None
    if not _TIMEOUT_RE.fullmatch(value):
        raise ValueError("FIRMAE_SLOT_TIMEOUT must be a whole number of seconds "
                         "(or unset/0 to wait without limit), not %r" % value[:40])
    return min(int(value), MAX_SLOT_TIMEOUT) or None


def slot_names(n):
    return ["slot-%d.lock" % i for i in range(n)]


def shown_dir(scratch_dir, name):
    """How a directory of the scratch directory is named in a message:
    "scratch/.slots", without the rest of the path."""
    return os.path.join(os.path.basename(os.path.normpath(scratch_dir)), name)


def unsafe_dir(fd, shown):
    """None if the open directory `fd` may hold lock files; else why not, as
    text that names it `shown`. It must belong to the effective uid and must
    not be writable by group or others (as extractuser's base directory):
    whoever else could write into it could remove, replace or hold the lock
    files every run relies on. A directory this code creates always passes:
    it is created with mode 0o755, and the umask only takes bits away. (Not
    on a filesystem that does not keep the creator as owner, e.g. NFS with
    root_squash, where root's new directories belong to nobody: refused.)"""
    try:
        st = os.fstat(fd)
    except OSError as e:
        return "%s cannot be checked: %s" % (shown, e)
    euid = os.geteuid()
    if st.st_uid != euid or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return ("%s is not owned by uid %d or is group/other writable (owner uid %d, mode %04o)"
                % (shown, euid, st.st_uid, stat.S_IMODE(st.st_mode)))
    return None


def _open_dir(scratch_dir):
    path = os.path.join(scratch_dir, SLOT_DIR)
    try:
        os.makedirs(path, mode=0o755, exist_ok=True)
        # O_NOFOLLOW: a symlinked .slots must not make root create files elsewhere
        dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise SlotError("cannot open slot directory %s: %s" % (path, e))
    reason = unsafe_dir(dfd, shown_dir(scratch_dir, SLOT_DIR))
    if reason is not None:
        os.close(dfd)
        raise SlotError("slot directory %s; refusing to use it (fix it, or remove it while "
                        "no FirmAE run is active)" % reason)
    return dfd


def _try_slot(dfd, name):
    """fd of `name` flock'ed by us, or None when another process holds it."""
    try:
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     0o644, dir_fd=dfd)
    except OSError as e:
        raise SlotError("cannot open slot file %s: %s" % (name, e))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SlotError("slot file %s is not a regular file" % name)
        if st.st_nlink != 1:             # a hard link to some other file: never truncate that
            raise SlotError("slot file %s has %d links; refusing to use it" % (name, st.st_nlink))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        except OSError as e:
            raise SlotError("cannot lock slot file %s: %s" % (name, e))
        try:                         # informational only: who holds it
            os.ftruncate(fd, 0)
            os.pwrite(fd, ("%d\n" % os.getpid()).encode(), 0)
        except OSError:
            pass
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def try_acquire(scratch_dir, n):
    """One round over the n slot files without waiting: an fd or None."""
    dfd = _open_dir(scratch_dir)
    try:
        for name in slot_names(n):
            fd = _try_slot(dfd, name)
            if fd is not None:
                return fd
        return None
    finally:
        os.close(dfd)


def acquire(scratch_dir, n, timeout, poll=None, clock=time.monotonic, sleep=time.sleep, notify=None):
    """flock one of scratch_dir/.slots/slot-0..n-1.lock and return its fd
    (O_CLOEXEC: stages do not inherit it; closing it frees the slot).

    All taken: try again every `poll` seconds (None: POLL) until `timeout`
    seconds (None: no limit) have passed, then raise SlotBusy.
    notify(waited_seconds) is called when the wait starts and every
    NOTIFY_EVERY seconds after that. KeyboardInterrupt / SystemExit (SIGTERM)
    end the wait at once; nothing is held then."""
    poll = POLL if poll is None else poll
    start = clock()
    deadline = None if timeout is None else start + timeout
    last_notice = None
    while True:
        fd = try_acquire(scratch_dir, n)
        if fd is not None:
            return fd
        now = clock()
        if deadline is not None and now >= deadline:
            raise SlotBusy(n, now - start)
        if notify is not None and (last_notice is None or now - last_notice >= NOTIFY_EVERY):
            last_notice = now
            notify(now - start)
        sleep(poll if deadline is None else max(0.0, min(poll, deadline - now)))
