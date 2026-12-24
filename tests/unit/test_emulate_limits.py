"""scripts/emulate.sh with FIRMAE_QEMU_* (phase 3 WP2): the final emulation's
QEMU is started through `systemd-run --scope ... --` when limits are asked
for, and exactly as before when they are not.

Stubbed world (tests/unit/emulation_world.py): a fake systemd-run records its
arguments and execs what follows "--", as the real one does in scope mode.
A fake python3 runs the real firmae/limits.py with only its host check
replaced (no root or systemd here); the fail-closed tests use the real check.
"""

import os
import re
import shutil
import signal
import sys

import pytest

from emulation_world import World
from firmae import check
from scripts import makeNetwork as mn

pytestmark = pytest.mark.linux

INIT = "rdinit=/firmadyne/preInit.sh"
VARS = ("FIRMAE_QEMU_MEM_MAX", "FIRMAE_QEMU_CPU_QUOTA", "FIRMAE_QEMU_TASKS_MAX")
ALL = {"FIRMAE_QEMU_MEM_MAX": "1500M", "FIRMAE_QEMU_CPU_QUOTA": "150", "FIRMAE_QEMU_TASKS_MAX": "64"}
PROPS = "-p MemoryMax=1500M -p MemorySwapMax=0 -p CPUQuota=150% -p TasksMax=64"

FAKE_SYSTEMD_RUN = r'''echo "systemd-run pid=$$ $*" >> "$LOG"
while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done
[ $# -gt 0 ] || { echo "fake systemd-run: no --" >&2; exit 64; }
shift
exec "$@"'''

FAKE_PYTHON3 = r'''if [ "${1-}" = -I ] && [[ "${2-}" == */firmae/limits.py ]]; then
    echo "limits.py ${*:3}" >> "$LOG"
    exec "@REAL@" -I "@DRIVER@" "${@:2}"
fi
exec "@REAL@" "$@"'''

# the real limits.py (loaded from the world's tree, as a file), host check replaced
DRIVER = r'''import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("limits_cli", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def fake_check(environ=None, **kw):
    req = mod.requested(environ)
    with open(os.environ["LOG"], "a") as f:
        f.write("check_environment %s\n" % " ".join(req))
    if req and os.environ.get("FAKE_CHECK") == "unavailable":
        raise mod.LimitsError(mod.ExitCode.PRIVILEGE, "FAKE: cgroup v2/systemd unavailable")
    return req


mod.check_environment = fake_check
if "FAKE_OUTPUT" in os.environ:
    sys.stdout.write(os.environ["FAKE_OUTPUT"])
    sys.exit(0)
sys.exit(mod.main(sys.argv[2:]))
'''

MIPS_TAP = ("mips", lambda: mn.qemuCmd(1, [("192.168.0.1", "eth0", None, None, "br0")], [], "normal",
                                       "mips", "el", INIT, False))
ARM_NONET = ("arm", lambda: mn.qemuCmd(1, [], [], "None", "arm", "el", INIT, False))


@pytest.fixture
def make_world(repo_root, tmp_path, iptables_stubs, firmae_env):
    def make(name="w", fake_python=True, package=True):
        w = World(tmp_path / name, repo_root, iptables_stubs)
        if package:
            shutil.copytree(str(repo_root / "firmae"), str(w.root / "firmae"),
                            ignore=shutil.ignore_patterns("__pycache__"))
        w.stub("systemd-run", FAKE_SYSTEMD_RUN)
        if fake_python:
            driver = w.base / "limits_driver.py"
            driver.write_text(DRIVER)
            w.stub("python3", FAKE_PYTHON3.replace("@REAL@", sys.executable).replace("@DRIVER@", str(driver)))
        for n in VARS + ("FAKE_CHECK", "FAKE_OUTPUT"):
            w.env.pop(n, None)
        return w
    return make


def run(world, emulation, signal_after_start=None, **extra):
    if world.log.exists():
        world.log.unlink()
    world.install(emulation)
    extra.setdefault("QEMU_LOG_ARGS", "1")
    if signal_after_start is None:
        extra.setdefault("QEMU_EXIT_AFTER", "0.3")
    p = world.start(**extra)
    if signal_after_start is not None:
        world.wait_for("qemu start")
        p.send_signal(signal_after_start)
    out, _ = p.communicate(timeout=90)
    return p, out, world.calls(firewall=True)


def qemu_args(calls):
    lines = [c for c in calls if c.startswith("qemu args ")]
    assert len(lines) == 1, calls
    return lines[0][len("qemu args "):]


def nothing_touched(world, calls, out):
    # no mount, loop device, TAP, firewall, systemd-run or QEMU; no file created
    assert not [c for c in calls if not c.startswith(("limits.py ", "check_environment "))], calls
    assert not (world.work / "run").exists()
    assert "Done!" not in out                      # the cleanup trap was not even set


# --------------------------------------------------------------- not requested

@pytest.mark.parametrize("layout", [MIPS_TAP, ARM_NONET], ids=["mips", "arm"])
def test_unset_or_empty_runs_neither_the_helper_nor_systemd_run(make_world, layout):
    world = make_world()
    p, out, calls = run(world, layout[1]())
    assert p.returncode == 0, out
    baseline = qemu_args(calls)
    assert not any(c.startswith(("systemd-run", "limits.py", "check_environment")) for c in calls)
    p2, out2, calls2 = run(world, layout[1](), **{n: "" for n in VARS})
    assert p2.returncode == 0, out2
    assert not any(c.startswith(("systemd-run", "limits.py", "check_environment")) for c in calls2)
    norm = lambda cs: [re.sub(r"(qemu start |ppid=)[0-9]+", r"\1N", c) for c in cs]
    assert norm(calls2) == norm(calls) and qemu_args(calls2) == baseline
    assert out2 == out


# --------------------------------------------------------------- requested

@pytest.mark.parametrize("layout", [MIPS_TAP, ARM_NONET], ids=["mips", "arm"])
def test_requested_limits_start_qemu_through_a_systemd_run_scope(make_world, layout):
    arch, emulation = layout
    world = make_world()
    p, out, calls = run(world, emulation())
    assert p.returncode == 0, out
    baseline = qemu_args(calls)

    p, out, calls = run(world, emulation(), **ALL)
    assert p.returncode == 0, out
    assert out.rstrip().endswith("Done!")
    assert calls[:2] == ["limits.py prefix final 1",
                         "check_environment FIRMAE_QEMU_MEM_MAX FIRMAE_QEMU_CPU_QUOTA FIRMAE_QEMU_TASKS_MAX"]
    sd = [c for c in calls if c.startswith("systemd-run ")]
    assert len(sd) == 1
    qemu = "qemu-system-arm" if arch == "arm" else "qemu-system-mipsel"
    m = re.fullmatch(r"systemd-run pid=([0-9]+) --scope --quiet --collect --unit=firmae-final-1-[0-9a-f]{8} "
                     + re.escape(PROPS) + r" -- " + re.escape(qemu) + r" (.*)", sd[0])
    assert m, sd[0]
    # QEMU got exactly the arguments it gets without limits ...
    assert m.group(2) == qemu_args(calls) == baseline
    # ... in the process systemd-run had (exec), whose parent is emulate.sh (= run.sh, exec'd)
    assert "qemu start %s" % m.group(1) in calls
    audio = "none" if arch == "arm" else "unset"
    assert "qemu env QEMU_AUDIO_DRV=%s ppid=%d" % (audio, p.pid) in calls
    # the helper ran before anything was touched
    first_real = min(i for i, c in enumerate(calls) if not c.startswith(("limits.py", "check_environment")))
    assert first_real == 2


def test_qemu_pid_is_qemu_so_cleanup_stops_it(make_world):
    """QEMU_PID=$! is the PID systemd-run exec'd QEMU in: SIGTERM to run.sh
    -> cleanup() kills ${QEMU_PID} -> the (fake) QEMU itself gets the TERM."""
    world = make_world()
    p, out, calls = run(world, MIPS_TAP[1](), signal_after_start=signal.SIGTERM, **ALL)
    assert p.returncode == 143, out
    assert "qemu got TERM" in calls
    sd_pid = re.match(r"systemd-run pid=([0-9]+) ", [c for c in calls if c.startswith("systemd-run")][0]).group(1)
    assert "qemu start %s" % sd_pid in calls
    assert out.rstrip().endswith("Done!")


@pytest.mark.parametrize("limits", [{"FIRMAE_QEMU_MEM_MAX": "64M"}, {"FIRMAE_QEMU_TASKS_MAX": "64"}, {}])
def test_qemu_killed_under_a_memory_limit_is_said_in_the_log(make_world, limits):
    """The kernel's OOM killer sends SIGKILL; firmae/check.py looks for the line."""
    world = make_world()
    world.stub("qemu-system-mipsel", 'echo "qemu start $$" >> "$LOG"; kill -9 $$')
    p, out, calls = run(world, MIPS_TAP[1](), **limits)
    assert p.returncode == 0 and any(c.startswith("qemu start") for c in calls), out
    pattern = check.KNOWN_CAUSES[1][0]
    assert bool(pattern.search(out.encode())) == ("FIRMAE_QEMU_MEM_MAX" in limits), out
    assert out.rstrip().endswith("Done!")
    # ended by itself: nothing to report
    world.stub("qemu-system-mipsel", "exit 1")
    p, out, _ = run(world, MIPS_TAP[1](), **limits)
    assert p.returncode == 0 and not pattern.search(out.encode()), out


def test_single_limit(make_world):
    world = make_world()
    p, out, calls = run(world, ARM_NONET[1](), FIRMAE_QEMU_TASKS_MAX="256", FIRMAE_QEMU_CPU_QUOTA="")
    assert p.returncode == 0, out
    sd = [c for c in calls if c.startswith("systemd-run ")]
    assert len(sd) == 1 and " --collect --unit=firmae-final-1-" in sd[0]
    assert sd[0].split(" -- ")[0].endswith(" -p TasksMax=256")
    assert "MemoryMax" not in sd[0] and "CPUQuota" not in sd[0]


# --------------------------------------------------------------- fail closed

@pytest.mark.parametrize("name,value", [
    ("FIRMAE_QEMU_MEM_MAX", "1.5G"),
    ("FIRMAE_QEMU_MEM_MAX", "2G\n-p\nMemoryMax=infinity"),     # one word per line must stay one word
    ("FIRMAE_QEMU_MEM_MAX", " "),
    ("FIRMAE_QEMU_CPU_QUOTA", "50%"),
    ("FIRMAE_QEMU_TASKS_MAX", "$(touch MARKER)"),
    ("FIRMAE_QEMU_TASKS_MAX", "`touch MARKER`"),
])
def test_invalid_value_stops_before_anything_is_touched(make_world, tmp_path, name, value):
    marker = tmp_path / "PWNED"
    world = make_world(fake_python=False)                      # the real limits.py, real check
    p, out, calls = run(world, MIPS_TAP[1](), **{name: value.replace("MARKER", str(marker))})
    assert p.returncode == 1, out
    assert "invalid %s" % name in out and "not starting the emulation" in out
    assert calls == []
    nothing_touched(world, calls, out)
    assert not marker.exists()


def test_host_that_cannot_enforce_them_stops_before_anything_is_touched(make_world):
    world = make_world()
    p, out, calls = run(world, MIPS_TAP[1](), FAKE_CHECK="unavailable", FIRMAE_QEMU_MEM_MAX="2G")
    assert p.returncode == 1, out
    assert "FAKE: cgroup v2/systemd unavailable" in out and "not starting the emulation" in out
    assert calls == ["limits.py prefix final 1", "check_environment FIRMAE_QEMU_MEM_MAX"]
    nothing_touched(world, calls, out)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="the real check passes as root")
def test_real_check_refuses_a_non_root_run(make_world):
    world = make_world(fake_python=False)
    p, out, calls = run(world, MIPS_TAP[1](), FIRMAE_QEMU_MEM_MAX="2G")
    assert p.returncode == 1, out
    assert "FIRMAE_QEMU_MEM_MAX is set but cgroup v2/systemd resource limits are unavailable" in out
    assert "refusing to run QEMU without them" in out and "not starting the emulation" in out
    assert calls == []
    nothing_touched(world, calls, out)


def test_missing_helper_fails_closed(make_world):
    world = make_world(fake_python=False, package=False)
    p, out, calls = run(world, MIPS_TAP[1](), FIRMAE_QEMU_TASKS_MAX="64")
    assert p.returncode == 1 and "not starting the emulation" in out, out
    nothing_touched(world, calls, out)


@pytest.mark.parametrize("output", [
    "",
    "\n",
    "sh\n-c\nid\n",
    "systemd-run\n--scope\n",                    # no "--" at the end
    "--\nqemu-system-mipsel\n--\n",
    "systemd-run\n",
    "env\nLD_PRELOAD=/tmp/x.so\n--\n",
])
def test_unexpected_helper_output_fails_closed(make_world, output):
    world = make_world()
    p, out, calls = run(world, MIPS_TAP[1](), FAKE_OUTPUT=output, FIRMAE_QEMU_MEM_MAX="2G")
    assert p.returncode == 1, out
    assert "unexpected output of firmae/limits.py" in out
    assert calls == ["limits.py prefix final 1"]
    nothing_touched(world, calls, out)


LAUNCH = '''if [ ${#LIMIT_PREFIX[@]} -gt 0 ] && [ "${EMU_ARCH}" = arm ]; then
    QEMU_AUDIO_DRV=none ${LIMIT_PREFIX[@]+"${LIMIT_PREFIX[@]}"} "${QEMU}" "${QEMU_ARGS[@]}" &
elif [ ${#LIMIT_PREFIX[@]} -gt 0 ]; then
    ${LIMIT_PREFIX[@]+"${LIMIT_PREFIX[@]}"} "${QEMU}" "${QEMU_ARGS[@]}" &
elif [ "${EMU_ARCH}" = arm ]; then
    QEMU_AUDIO_DRV=none "${QEMU}" "${QEMU_ARGS[@]}" &
else
    "${QEMU}" "${QEMU_ARGS[@]}" &
fi
QEMU_PID=$!
'''


def test_emulate_sh_launch_lines(repo_root):
    """Without limits the two old launch lines run unchanged; with them arm
    keeps QEMU_AUDIO_DRV=none, and the prefix is expanded set -u safely (bash
    < 4.4 calls an empty "${a[@]}" unbound) although it is never empty there."""
    text = (repo_root / "scripts" / "emulate.sh").read_text()
    assert text.count(LAUNCH) == 1
    assert text.count('"${QEMU}" "${QEMU_ARGS[@]}" &') == 4
    assert 'python3 -I "${FIRMAE_DIR}/firmae/limits.py" prefix final "${IID}"' in text
    # computed before the cleanup trap, the mount and the network
    assert text.index("LIMIT_PREFIX=()") < text.index("trap cleanup EXIT") < text.index(LAUNCH)
