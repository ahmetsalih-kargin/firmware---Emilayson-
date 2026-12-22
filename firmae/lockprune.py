"""Removal of old, unused firmware lock files scratch/.locks/<md5>.lock.

Every firmware ever run leaves one such file (the flock itself dies with its
holder; the file stays). This removes the ones that nobody holds and that were
last taken more than a given age ago. Safe against a run that takes the same
lock at the same moment:

- a file is unlinked only while we hold its flock, and only if the name still
  points to the very file we locked (so nobody can hold it, and we never remove
  a newer file that replaced it);
- the run's side (pipeline.Pipeline._flock) checks after its flock that the
  name still points to the file it locked; if the file was unlinked or
  replaced in between, it starts over and locks the current file.

A busy lock is skipped, never waited for. Only names <32 hex digits>.lock that
are regular files are considered; nothing else in the directory (and never the
directory itself or scratch/.slots) is touched.

Triggers: `python3 -m firmae prune-locks [DAYS]` and, opt-in,
FIRMAE_LOCK_PRUNE_DAYS=N once at the start of each firmware run.

stdlib only.
"""

import fcntl
import os
import re
import stat
import time

DEFAULT_DAYS = 7
MAX_DAYS = 3650
DAY = 24 * 3600

LOCK_NAME_RE = re.compile(r"[0-9a-f]{32}\.lock")
_DAYS_RE = re.compile(r"[0-9]{1,4}")


def parse_days(value, what):
    """ASCII digits 0..MAX_DAYS, else ValueError."""
    if not _DAYS_RE.fullmatch(value) or int(value) > MAX_DAYS:
        raise ValueError("%s must be a whole number of days from 0 to %d, not %r"
                         % (what, MAX_DAYS, value[:40]))
    return int(value)


def prune_days(environ=None):
    """FIRMAE_LOCK_PRUNE_DAYS: None (never prune) when unset or ""; else
    parse_days (0: every lock that nobody holds)."""
    environ = os.environ if environ is None else environ
    value = environ.get("FIRMAE_LOCK_PRUNE_DAYS")
    if value is None or value == "":
        return None
    return parse_days(value, "FIRMAE_LOCK_PRUNE_DAYS")


def _same_file(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _remove_if_free(dfd, name, max_age_s, now):
    """Unlink `name` if nobody holds it and it is old enough. True if removed."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return False                     # gone, a symlink, unreadable: not ours to touch
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:                  # busy (or cannot be locked): skip, never wait
            return False
        # From here on nobody else can hold this file. Its age again, under the
        # lock (a run may have taken and released it since the first look) ...
        mine = os.fstat(fd)
        if mine.st_nlink != 1:
            return False
        if max_age_s > 0 and now - mine.st_mtime < max_age_s:
            return False
        # ... and the name must still be this file, not one that replaced it.
        try:
            current = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            return False
        if not _same_file(mine, current):
            return False
        try:
            os.unlink(name, dir_fd=dfd)  # while holding the lock
        except OSError:
            return False
        return True
    finally:
        os.close(fd)                     # drops the flock


def prune(locks_dir, max_age_s, now=time.time):
    """Remove the lock files of locks_dir that nobody holds and whose last use
    (mtime: the holder's pid is written at every acquisition) is at least
    max_age_s seconds ago (0: every free one). Returns (removed, scanned);
    scanned counts the <md5>.lock names seen. A missing directory is (0, 0);
    a directory that is a symlink raises OSError."""
    try:
        dfd = os.open(locks_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return 0, 0
    removed = scanned = 0
    try:
        t = now()
        for name in sorted(os.listdir(dfd)):
            if not LOCK_NAME_RE.fullmatch(name):
                continue
            scanned += 1
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if max_age_s > 0 and t - st.st_mtime < max_age_s:
                continue
            if _remove_if_free(dfd, name, max_age_s, t):
                removed += 1
    finally:
        os.close(dfd)
    return removed, scanned
