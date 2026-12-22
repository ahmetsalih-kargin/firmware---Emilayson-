"""Opt-in cgroup v2 resource limits for QEMU (REFACTORING_PLAN 4.7, phase 3 WP2).

FirmAE runs as root and QEMU runs firmware nobody vetted. Three variables, all
unset by default, cap what one QEMU process may take from the host:

    FIRMAE_QEMU_MEM_MAX    bytes, optional K/M/G/T suffix (base 1024)
                           ^[1-9][0-9]{0,9}[KMGT]?$   -p MemoryMax=<v> -p MemorySwapMax=0
    FIRMAE_QEMU_CPU_QUOTA  percent of ONE CPU (200 = two CPUs)
                           ^[1-9][0-9]{0,4}$          -p CPUQuota=<v>%
    FIRMAE_QEMU_TASKS_MAX  processes + threads
                           ^[1-9][0-9]{0,5}$          -p TasksMax=<v>

Unset or empty means "not requested"; any other value must match the pattern
exactly (no blanks, signs, leading zeros, newlines or other suffixes), else
LimitsError with ExitCode.USAGE. With none requested nothing here runs a
command and wrap() returns the argv unchanged: the QEMU command lines are
byte-identical to what they were before this module existed.

When something is requested, QEMU is started as

    systemd-run --scope --quiet --collect --unit=firmae-<role>-<IID>-<8 hex> \\
        -p MemoryMax=... -p MemorySwapMax=0 -p CPUQuota=...% -p TasksMax=... -- <qemu argv>

No shell is involved: every value is one argv element and has matched its
pattern first; the unit name is built from a fixed role, a decimal image ID and
random hex digits. `systemd-run --scope` has the service manager create the
scope around systemd-run's own PID and then runs the command itself, by exec
(systemd-run(1): "executed by systemd-run itself as parent process"; measured
with systemd 255): QEMU keeps the PID, the parent, the process group and
session, stdio and the environment. So `$!` / QEMU_PID in scripts/emulate.sh,
killpg() in scripts/procgroup.py and qemu_pids work as before (systemd 255
passes the resolved absolute path as argv[0]; qemu_pids compares its basename).
--collect lets systemd drop the unit even when QEMU was killed (OOM killer).

systemd silently ignores a property whose controller is not delegated to the
scope's slice, so check_environment() does not trust systemd-run's exit status:
it starts a real probe scope with the same properties and reads them back from
the cgroup files. If anything is missing it raises LimitsError with
ExitCode.PRIVILEGE -- FirmAE refuses to run QEMU unlimited when limits were
asked for. The CLI checks early, and both QEMU entry points (qemu.py and
scripts/emulate.sh) check independently for direct wrapper calls.

    python3 -I firmae/limits.py prefix {initial|final} <IID>
        checks the host, then prints the prefix, one argument per line
        (nothing when no limit is requested); exit 2 invalid value/usage,
        exit 3 limits unavailable
    python3 -I firmae/limits.py check
        only the check

The guest gets -m 1024 in the final emulation (256 in the initial one), plus
QEMU's own overhead: with FIRMAE_QEMU_MEM_MAX below about 1500M the kernel may
OOM-kill QEMU once the guest uses enough of its RAM. That ends the emulation
(web=false); it does not hang. The probe itself needs a few MB (python3).

Not limited this round: extraction, image building and every other stage; and
docker-helper.py runs (FIRMAE_DOCKER set: refused here, limit the container).
"""

import os
import re
import shutil
import subprocess
import sys

if not __package__:
    # Started as a file by scripts/emulate.sh (python3 -I .../firmae/limits.py),
    # exactly as firmae/qemu.py: only the installation directory may provide
    # `firmae`, and it comes last so it never shadows the standard library;
    # neither the working directory nor this file's directory stays on sys.path.
    _HERE = os.path.dirname(os.path.abspath(__file__))
    sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.getcwd()) not in (_HERE, os.getcwd())]
    sys.path.append(os.path.dirname(_HERE))

from firmae.errors import ExitCode, FirmAEError  # noqa: E402

MEM_MAX = "FIRMAE_QEMU_MEM_MAX"
CPU_QUOTA = "FIRMAE_QEMU_CPU_QUOTA"
TASKS_MAX = "FIRMAE_QEMU_TASKS_MAX"
VARIABLES = (MEM_MAX, CPU_QUOTA, TASKS_MAX)

# always fullmatch(): "$" would also accept a value with a trailing newline
PATTERNS = {
    MEM_MAX: re.compile(r"[1-9][0-9]{0,9}[KMGT]?", re.ASCII),
    CPU_QUOTA: re.compile(r"[1-9][0-9]{0,4}", re.ASCII),
    TASKS_MAX: re.compile(r"[1-9][0-9]{0,5}", re.ASCII),
}
_FORMAT = {
    MEM_MAX: "bytes with an optional K, M, G or T suffix, e.g. 2G",
    CPU_QUOTA: "percent of one CPU, 1-99999, e.g. 150",
    TASKS_MAX: "number of tasks, 1-999999, e.g. 256",
}
CONTROLLERS = {MEM_MAX: "memory", CPU_QUOTA: "cpu", TASKS_MAX: "pids"}

# systemd's MemoryMax= suffixes are base 1024
_FACTOR = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
# far above any real host, far below what the kernel would clamp to "max"
# (LONG_MAX) or systemd would refuse (UINT64_MAX): 9999999999T passes the pattern
MEM_MAX_LIMIT = 1 << 60

ROLES = ("initial", "final")
_IID = re.compile(r"[0-9]{1,20}", re.ASCII)
_TOKEN = re.compile(r"[0-9a-f]{8}", re.ASCII)

SD_BOOTED = "/run/systemd/system"            # sd_booted(3)
CGROUP_CONTROLLERS = "/sys/fs/cgroup/cgroup.controllers"
PROBE_TIMEOUT = 20                           # seconds
# a page is at most 64 KiB on any Linux architecture; memory.max reads back
# rounded down to whole pages
_PAGE_SLACK = 1 << 16


class LimitsError(FirmAEError):
    """.code: ExitCode.USAGE (invalid value) or ExitCode.PRIVILEGE (requested,
    but this host cannot enforce it)."""

    def __init__(self, code, message):
        super().__init__("limits", code, message)


# ---------------------------------------------------------------- values

def memory_bytes(value):
    """FIRMAE_QEMU_MEM_MAX (already matched) in bytes, as systemd reads it."""
    if value[-1] in "KMGT":
        return int(value[:-1]) * _FACTOR[value[-1]]
    return int(value)


def requested(environ=None):
    """{variable: value} of the limits that are set (VARIABLES order); {} when
    none is. Raises LimitsError(USAGE) for a value that does not match."""
    env = os.environ if environ is None else environ
    out = {}
    for name in VARIABLES:
        value = env.get(name)
        if value is None or value == "":
            continue
        if not isinstance(value, str) or PATTERNS[name].fullmatch(value) is None:
            shown = value[:40] if isinstance(value, str) else value
            raise LimitsError(ExitCode.USAGE, "invalid %s=%r: expected %s" % (name, shown, _FORMAT[name]))
        if name == MEM_MAX and memory_bytes(value) > MEM_MAX_LIMIT:
            raise LimitsError(ExitCode.USAGE, "invalid %s=%r: larger than 1 EiB" % (name, value))
        out[name] = value
    return out


def properties(req):
    """systemd unit properties for requested(): ["MemoryMax=2G", ...]."""
    props = []
    if MEM_MAX in req:
        # no swap either: otherwise the guest's memory would just move to swap
        props += ["MemoryMax=%s" % req[MEM_MAX], "MemorySwapMax=0"]
    if CPU_QUOTA in req:
        props.append("CPUQuota=%s%%" % req[CPU_QUOTA])
    if TASKS_MAX in req:
        props.append("TasksMax=%s" % req[TASKS_MAX])
    return props


def describe(environ=None):
    """One line for the log: "MemoryMax=2G MemorySwapMax=0 ..." or ""."""
    return " ".join(properties(requested(environ)))


def _token(token):
    if token is None:
        token = os.urandom(4).hex()
    if not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
        raise ValueError("unit name token must be 8 lowercase hex digits, not %r" % (token,))
    return token


def unit_name(role, iid, token=None):
    """firmae-<role>-<IID>-<8 hex>: only [a-z0-9-], unique per start (a unit
    name that is still loaded cannot be reused)."""
    if role not in ROLES:
        raise LimitsError(ExitCode.USAGE, "invalid role %r: expected one of %s" % (role, ", ".join(ROLES)))
    if not isinstance(iid, str) or _IID.fullmatch(iid) is None:
        raise LimitsError(ExitCode.USAGE, "invalid image ID %r" % (iid,))
    return "firmae-%s-%s-%s" % (role, iid, _token(token))


def _refuse_docker(env, req):
    if env.get("FIRMAE_DOCKER"):
        raise LimitsError(ExitCode.PRIVILEGE,
                          "%s: QEMU limits via systemd-run are host-mode only and this is the FirmAE "
                          "Docker container (FIRMAE_DOCKER is set); limit the container instead "
                          "(docker run --memory/--cpus/--pids-limit)" % ", ".join(req))


def _scope_argv(systemd_run, unit, req):
    argv = [systemd_run, "--scope", "--quiet", "--collect", "--unit=%s" % unit]
    for prop in properties(req):
        argv += ["-p", prop]
    return argv + ["--"]


def prefix(role, iid, environ=None, *, token=None):
    """The words to put in front of QEMU's argv; [] when no limit is requested
    (role and IID are then not even looked at)."""
    env = os.environ if environ is None else environ
    req = requested(env)
    if not req:
        return []
    _refuse_docker(env, req)
    return _scope_argv("systemd-run", unit_name(role, iid, token), req)


def wrap(argv, role, iid, environ=None, *, token=None):
    """prefix() + argv (a new list; argv itself is not modified)."""
    return prefix(role, iid, environ, token=token) + list(argv)


# ---------------------------------------------------------------- host check

# Runs INSIDE the probe scope: where am I, and what did systemd write into my
# cgroup? (argv[1]: the cgroup v2 mount point)
_PROBE_CODE = r"""
import os, sys
path = None
with open("/proc/self/cgroup") as f:
    for line in f:
        if line.startswith("0::"):
            path = line[3:].rstrip("\n")
if path is None:
    sys.exit("no cgroup v2 entry in /proc/self/cgroup")
print("cgroup=" + path)
d = os.path.join(sys.argv[1], path.lstrip("/"))
for name in ("memory.max", "memory.swap.max", "cpu.max", "pids.max"):
    try:
        with open(os.path.join(d, name)) as f:
            value = f.read().strip()
    except FileNotFoundError:
        value = "-"
    print(name + "=" + value)
"""


def _parse_probe(text):
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key] = value
    return values


def _digits(text):
    return text is not None and re.fullmatch(r"[0-9]+", text, re.ASCII) is not None


def _mismatches(req, values, unit):
    """What the probe scope did not get; [] when everything is in place."""
    bad = []
    path = values.get("cgroup", "")
    if not path.endswith("/%s.scope" % unit):
        bad.append("the probe ran in cgroup %r, not in %s.scope" % (path, unit))
        return bad
    if MEM_MAX in req:
        want = memory_bytes(req[MEM_MAX])
        got = values.get("memory.max")
        if not (_digits(got) and 0 <= want - int(got) < _PAGE_SLACK):
            bad.append("memory.max is %r, want %d (MemoryMax=%s)" % (got, want, req[MEM_MAX]))
        swap = values.get("memory.swap.max")
        # "-": no swap accounting in this kernel, so nothing to set or read
        if swap not in ("0", "-"):
            bad.append("memory.swap.max is %r, want '0' (MemorySwapMax=0)" % (swap,))
    if CPU_QUOTA in req:
        pct = int(req[CPU_QUOTA])
        got = values.get("cpu.max") or ""
        quota, _, period = got.partition(" ")
        # quota/period == pct/100, give or take systemd's rounding (1% of a CPU)
        if not (_digits(quota) and _digits(period) and int(period) > 0
                and abs(int(quota) * 100 - pct * int(period)) <= int(period)):
            bad.append("cpu.max is %r, want %d%% of one CPU (CPUQuota=%s%%)" % (got, pct, req[CPU_QUOTA]))
    if TASKS_MAX in req and values.get("pids.max") != req[TASKS_MAX]:
        bad.append("pids.max is %r, want %r (TasksMax=%s)" % (values.get("pids.max"), req[TASKS_MAX], req[TASKS_MAX]))
    return bad


def _last_line(text, limit=200):
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    return lines[-1][:limit] if lines else ""


def check_environment(environ=None, *, which=shutil.which, sd_booted=SD_BOOTED,
                      controllers=CGROUP_CONTROLLERS, run=subprocess.run, geteuid=None,
                      python=None, token=None):
    """Nothing requested: returns {} without looking at the host or running
    anything. Otherwise make sure the limits really apply, or raise
    LimitsError: USAGE for an invalid value, PRIVILEGE when this host cannot
    enforce them (Docker container, not root, no systemd-run, systemd not
    PID 1, no cgroup v2, controller missing, probe scope without the limits).
    Returns requested()."""
    env = os.environ if environ is None else environ
    req = requested(env)
    if not req:
        return {}
    _refuse_docker(env, req)

    def unavailable(reason):
        return LimitsError(ExitCode.PRIVILEGE,
                           "%s %s set but cgroup v2/systemd resource limits are unavailable (%s); "
                           "refusing to run QEMU without them"
                           % (", ".join(req), "is" if len(req) == 1 else "are", reason))

    if (geteuid or os.geteuid)() != 0:
        raise unavailable("not running as root: systemd-run --scope needs the system manager")
    systemd_run = which("systemd-run", path=env.get("PATH"))
    if not systemd_run:
        raise unavailable("systemd-run not found on PATH")
    if not os.path.isabs(systemd_run):
        # a relative PATH entry ("." or "bin") would run whatever the working
        # directory holds, as root
        raise unavailable("systemd-run found as %r through a relative PATH entry" % systemd_run)
    if not os.path.isdir(sd_booted):
        raise unavailable("%s does not exist: systemd is not the init system" % sd_booted)
    try:
        with open(controllers) as f:
            available = f.read().split()
    except FileNotFoundError:
        raise unavailable("%s does not exist: /sys/fs/cgroup is not a cgroup v2 (unified) hierarchy"
                          % controllers)
    except OSError as e:
        raise unavailable("cannot read %s: %s" % (controllers, e.strerror))
    missing = [CONTROLLERS[name] for name in req if CONTROLLERS[name] not in available]
    if missing:
        raise unavailable("cgroup controller %s not in %s" % (", ".join(missing), controllers))

    unit = "firmae-probe-%s" % _token(token)
    argv = _scope_argv(systemd_run, unit, req) + [python or sys.executable or "python3", "-I", "-c",
                                                   _PROBE_CODE, os.path.dirname(controllers)]
    try:
        res = run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                  env=dict(env), cwd="/", timeout=PROBE_TIMEOUT, universal_newlines=True)
    except subprocess.TimeoutExpired:
        raise unavailable("the systemd-run probe did not finish within %d s" % PROBE_TIMEOUT)
    except OSError as e:
        raise unavailable("cannot run %s: %s" % (systemd_run, e.strerror))
    if res.returncode != 0:
        why = "the systemd-run probe failed (exit status %d" % res.returncode
        if res.returncode in (-9, 137):
            why += ", killed: is %s too small even for the probe?" % MEM_MAX
        detail = _last_line(res.stderr)
        raise unavailable(why + (": %s)" % detail if detail else ")"))
    bad = _mismatches(req, _parse_probe(res.stdout), unit)
    if bad:
        raise unavailable("systemd did not apply them -- controller not delegated? " + "; ".join(bad))
    return req


# ---------------------------------------------------------------- command line

USAGE = ("usage: limits.py prefix {%s} <IID>   check the host, print the systemd-run prefix\n"
         "       limits.py check                  only check the host\n" % "|".join(ROLES))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ok_prefix = (len(argv) == 3 and argv[0] == "prefix" and argv[1] in ROLES
                 and _IID.fullmatch(argv[2]) is not None)
    if not (ok_prefix or argv == ["check"]):
        sys.stderr.write(USAGE)
        return int(ExitCode.USAGE)
    try:
        check_environment(os.environ)
        words = prefix(argv[1], argv[2], os.environ) if ok_prefix else []
    except LimitsError as e:
        sys.stderr.write("Error: %s\n" % e.message)
        return int(e.code)
    # one word per line; none can contain a newline (patterns above)
    sys.stdout.write("".join(w + "\n" for w in words))
    return int(ExitCode.OK)


if __name__ == "__main__":
    sys.exit(main())
