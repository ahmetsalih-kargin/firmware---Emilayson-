"""Command line: python3 -m firmae <mode> <brand> <firmware|directory>
               python3 -m firmae prune-locks [DAYS]

Same arguments as the old run.sh (which is now a thin wrapper around this)."""

import os
import sys

from scripts.procgroup import raise_on_sigterm

from . import config, limits, lockprune, qemu, slots
from .errors import ExitCode, FirmAEError
from .log import Reporter
from .pipeline import FIRMWARE_LOCK_DIR, Pipeline

MODES = {"-c": "check", "--check": "check", "-a": "analyze", "--analyze": "analyze",
         "-r": "run", "--run": "run", "-d": "debug", "--debug": "debug",
         "-b": "boot", "--boot": "boot"}

USAGE = """Usage: {prog} [mode]... [brand] [firmware|firmware_directory]
mode: use one option at once
      -r, --run     : run mode         - run emulation (no quit)
      -c, --check   : check mode       - check network reachable and web access (quit)
      -a, --analyze : analyze mode     - analyze vulnerability (quit)
      -d, --debug   : debug mode       - debugging emulation (no quit)
      -b, --boot    : boot debug mode  - kernel boot debugging using QEMU (no quit)
"""

PRUNE_COMMAND = "prune-locks"
PRUNE_USAGE = """Usage: python3 -m firmae prune-locks [DAYS]
Remove the firmware lock files scratch/.locks/<md5>.lock that no run holds and
that were last used DAYS days ago or earlier (default {default}; 0: every one
that no run holds).
"""


def firmware_list(path):
    """A file, or every file below a directory (sorted: find's order was arbitrary)."""
    if not os.path.isdir(path):
        return [path]
    return [os.path.join(d, f) for d, _, files in sorted(os.walk(path)) for f in sorted(files)]


def _load_config(say):
    """(cfg, None) as root in the project root, else (None, exit code)."""
    try:
        cfg = config.load()
    except FirmAEError as e:
        say.error("Error: %s" % e.message)
        return None, int(e.code)
    os.chdir(cfg.root)           # the stage scripts use paths relative to the project root

    if os.geteuid() != 0:
        say.error("This script must run with 'root' privilege")
        return None, int(ExitCode.PRIVILEGE)
    return cfg, None


def prune_locks(args):
    """`prune-locks [DAYS]`: prints "pruned N of M"."""
    if len(args) > 1 or (args and args[0] in ("-h", "--help")):
        sys.stdout.write(PRUNE_USAGE.format(default=lockprune.DEFAULT_DAYS))
        return int(ExitCode.USAGE)
    say = Reporter()
    try:
        days = lockprune.parse_days(args[0], "DAYS") if args else lockprune.DEFAULT_DAYS
    except ValueError as e:
        say.error(str(e))
        return int(ExitCode.USAGE)
    cfg, code = _load_config(say)
    if cfg is None:
        return code
    locks = os.path.join(cfg.SCRATCH_DIR, FIRMWARE_LOCK_DIR)
    try:
        removed, scanned = lockprune.prune(locks, days * lockprune.DAY)
    except OSError as e:
        say.error("cannot prune %s: %s" % (locks, e))
        return int(ExitCode.INTERNAL)
    say.info("pruned %d of %d" % (removed, scanned))
    return int(ExitCode.OK)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == PRUNE_COMMAND:
        return prune_locks(argv[1:])
    prog = os.environ.get("FIRMAE_PROG", "./run.sh")
    if len(argv) != 3 or argv[0] not in MODES:
        sys.stdout.write(USAGE.format(prog=prog))
        return int(ExitCode.USAGE)
    option, brand, firmware = MODES[argv[0]], argv[1], argv[2]
    say = Reporter()

    cfg, code = _load_config(say)
    if cfg is None:
        return code
    if option == "debug" and os.path.isdir(firmware):
        say.error("select firmware file on debug mode!")
        return int(ExitCode.USAGE)
    # opt-in settings that are set but invalid: refused before the first
    # firmware, not halfway through a directory
    try:
        slots.max_parallel(os.environ)
        slots.slot_timeout(os.environ)
        lockprune.prune_days(os.environ)
    except ValueError as e:
        say.error(str(e))
        return int(ExitCode.USAGE)

    raise_on_sigterm()           # SIGTERM/SIGHUP -> SystemExit so cleanup runs
    pipeline = Pipeline(cfg, option, brand, say)
    failures = []
    try:
        # opt-in QEMU resource limits (FIRMAE_QEMU_*): checked once, for real,
        # before any stage; requested but unavailable is an error, never "unlimited"
        try:
            limits.check_environment(os.environ)
        except limits.LimitsError as e:
            say.error(e.message)         # a FirmAEError (stage "limits"); .code is USAGE or PRIVILEGE
            return int(e.code)
        # nor can QEMU run without its unprivileged account: say so now, not
        # after the extraction and the image build
        try:
            qemu.check_guest_account()
        except qemu.QemuError as e:
            say.error("Error: %s" % e)
            return int(e.code)
        for path in firmware_list(firmware):
            code = pipeline.run_firmware(path)
            if code != ExitCode.OK:
                failures.append(code)
    except KeyboardInterrupt:
        say.error("interrupted")
        return int(ExitCode.SIGINT)
    except SystemExit as e:
        say.error("terminated")
        return int(e.code) if isinstance(e.code, int) else int(ExitCode.SIGTERM)
    # one firmware: its own code; a directory: the first failure (all were processed)
    return int(failures[0]) if failures else int(ExitCode.OK)


if __name__ == "__main__":
    sys.exit(main())
