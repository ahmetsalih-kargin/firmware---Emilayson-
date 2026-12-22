"""firmae/qemu.py run_initial with FIRMAE_QEMU_* (phase 3 WP2): the initial
emulation's argv is wrapped in `systemd-run --scope ... --` only when a limit
is requested; unset, it is the golden argv of the old Bash scripts.

The pure tests replace config.load; the wrapper tests (Linux) run
scripts/run.<arch>.sh with a fake systemd-run that records its arguments and
execs what follows "--" (as the real one does in scope mode) and a fake QEMU.
"""

import json
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

from firmae import config, limits, qemu
from scripts.procgroup import stop_group

HERE = Path(__file__).resolve().parent
GOLDEN = json.loads((HERE / "golden_qemu_initial.json").read_text())
ARCHS = ("armel", "mipseb", "mipsel")
INIT = "rdinit=/firmadyne/preInit.sh"
VARS = ("FIRMAE_QEMU_MEM_MAX", "FIRMAE_QEMU_CPU_QUOTA", "FIRMAE_QEMU_TASKS_MAX")
ALL = {"FIRMAE_QEMU_MEM_MAX": "1500M", "FIRMAE_QEMU_CPU_QUOTA": "150", "FIRMAE_QEMU_TASKS_MAX": "64"}
PROPS = ["-p", "MemoryMax=1500M", "-p", "MemorySwapMax=0", "-p", "CPUQuota=150%", "-p", "TasksMax=64", "--"]


def _id(g):
    c = g["case"]
    return "%s-net%s-k%s-%s-%s" % (c["arch"], c["net"], c["kernel"], c["iid"], "i%d" % len(c["init"]))


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, env):
        self.calls.append((list(argv), dict(env)))
        return "executed"


@pytest.fixture
def fake_config(tmp_path, monkeypatch):
    """config.load -> a Config for a project in tmp_path, switches as given."""
    root = str(tmp_path / "R")
    os.makedirs(root)
    switches = {"FIRMAE_NET": "true", "FIRMAE_NVRAM": "true", "FIRMAE_KERNEL": "true", "FIRMAE_ETC": "true"}

    def load(r=None):
        return config.Config(root=root, FIRMAE_BOOT="true", TIMEOUT=240, CHECK_TIMEOUT=60, PSQL_IP="127.0.0.1",
                             FIRMAE_DIR=root, SCRATCH_DIR=root + "/scratch", TARBALL_DIR=root + "/images/",
                             SCRIPT_DIR=root + "/scripts/", **switches)
    monkeypatch.setattr(qemu.config, "load", load)
    return root, switches


def _initial(g, fake_config, environ):
    root, switches = fake_config
    c = g["case"]
    switches.update(FIRMAE_NET=c["net"], FIRMAE_NVRAM=c["nvram"], FIRMAE_KERNEL=c["kernel"], FIRMAE_ETC=c["etc"])
    rec = Recorder()
    assert qemu.run_initial(c["arch"], c["iid"], c["init"], root, environ=environ, execute=rec) == "executed"
    (argv, env), = rec.calls
    return argv, env, [a.replace("@ROOT@", root) for a in g["argv"]]


# --------------------------------------------------------------- not requested: golden argv

@pytest.mark.parametrize("g", GOLDEN, ids=_id)
def test_unset_or_empty_gives_the_golden_argv(g, fake_config):
    for environ in ({"PATH": "/usr/bin"}, dict({n: "" for n in VARS}, PATH="/usr/bin"),
                    {"PATH": "/usr/bin", "FIRMAE_DOCKER": "1"}):
        argv, env, want = _initial(g, fake_config, environ)
        assert argv == want
        assert env == qemu.initial_env(g["case"]["arch"], environ)


def test_wrap_is_the_identity_for_every_golden_argv():
    for g in GOLDEN:
        argv = list(g["argv"])
        assert limits.wrap(argv, "initial", g["case"]["iid"], {}) == argv


# --------------------------------------------------------------- requested

@pytest.mark.parametrize("g", [g for g in GOLDEN if g["case"]["iid"] == "1"][:6], ids=_id)
def test_requested_wraps_the_golden_argv(g, fake_config, monkeypatch):
    monkeypatch.setattr(limits, "check_environment", limits.requested)
    environ = dict(ALL, PATH="/usr/bin")
    argv, env, want = _initial(g, fake_config, environ)
    assert argv[:4] == ["systemd-run", "--scope", "--quiet", "--collect"]
    assert re.fullmatch(r"--unit=firmae-initial-%s-[0-9a-f]{8}" % g["case"]["iid"], argv[4])
    assert argv[5:5 + len(PROPS)] == PROPS
    assert argv[5 + len(PROPS):] == want
    # QEMU (through systemd-run) gets the same environment as without limits
    assert env == qemu.initial_env(g["case"]["arch"], environ)
    assert env.get("QEMU_AUDIO_DRV") == ("none" if g["case"]["arch"] == "armel" else None)


def test_os_environ_is_used_by_default(fake_config, monkeypatch):
    monkeypatch.setattr(limits, "check_environment", limits.requested)
    for n in VARS:
        monkeypatch.delenv(n, raising=False)
    monkeypatch.delenv("FIRMAE_DOCKER", raising=False)
    monkeypatch.setenv("FIRMAE_QEMU_TASKS_MAX", "32")
    root, _ = fake_config
    rec = Recorder()
    qemu.run_initial("mipsel", "3", INIT, root, execute=rec)
    argv, env = rec.calls[0]
    assert argv[0] == "systemd-run" and argv[5:8] == ["-p", "TasksMax=32", "--"]
    assert argv[8] == "qemu-system-mipsel"
    assert env["FIRMAE_QEMU_TASKS_MAX"] == "32"


@pytest.mark.parametrize("environ,code,text", [
    ({"FIRMAE_QEMU_MEM_MAX": "1.5G"}, 2, "invalid FIRMAE_QEMU_MEM_MAX"),
    ({"FIRMAE_QEMU_CPU_QUOTA": "0"}, 2, "invalid FIRMAE_QEMU_CPU_QUOTA"),
    ({"FIRMAE_QEMU_TASKS_MAX": "64\n"}, 2, "invalid FIRMAE_QEMU_TASKS_MAX"),
    ({"FIRMAE_QEMU_MEM_MAX": "2G", "FIRMAE_DOCKER": "1"}, 3, "FIRMAE_DOCKER"),
])
def test_bad_limits_stop_before_anything_is_touched(fake_config, environ, code, text):
    root, _ = fake_config
    rec = Recorder()
    with pytest.raises(qemu.QemuError) as e:
        qemu.run_initial("armel", "1", INIT, root, environ=environ, execute=rec)
    assert e.value.code == code and text in str(e.value) and str(e.value).startswith("Error: ")
    assert rec.calls == []
    assert not os.path.exists(os.path.join(root, "scratch", "1", "run"))    # prepare_workdir did not run


def test_direct_call_stops_if_limits_cannot_be_enforced(fake_config, monkeypatch):
    root, _ = fake_config
    rec = Recorder()

    def unavailable(env):
        assert env == ALL
        raise limits.LimitsError(limits.ExitCode.PRIVILEGE, "missing controller")

    monkeypatch.setattr(limits, "check_environment", unavailable)
    with pytest.raises(qemu.QemuError) as error:
        qemu.run_initial("armel", "1", INIT, root, environ=dict(ALL), execute=rec)
    assert error.value.code == 3 and "missing controller" in str(error.value)
    assert not rec.calls and not os.path.exists(os.path.join(root, "scratch", "1", "run"))


def test_an_image_id_too_long_for_a_unit_name(fake_config):
    root, _ = fake_config
    iid = "1" * 21
    rec = Recorder()
    qemu.run_initial("mipsel", iid, INIT, root, environ={}, execute=rec)     # unchanged without limits
    assert rec.calls[0][0][0] == "qemu-system-mipsel"
    with pytest.raises(qemu.QemuError) as e:
        qemu.run_initial("mipsel", iid, INIT, root, environ=dict(ALL), execute=rec)
    assert e.value.code == 2 and len(rec.calls) == 1


def test_main_reports_a_limits_error_with_its_code(fake_config, monkeypatch, capsys):
    monkeypatch.setenv("FIRMAE_QEMU_MEM_MAX", "lots")
    root, _ = fake_config
    monkeypatch.setattr(qemu, "package_root", lambda: root)
    assert qemu.main(["initial", "armel", "1", INIT]) == 2
    assert "invalid FIRMAE_QEMU_MEM_MAX" in capsys.readouterr().err


# --------------------------------------------------------------- wrapper end to end (Linux)

STUB = r'''#!/bin/sh
out="$STUB_OUT"
{
  echo "pid=$$"; echo "ppid=$PPID"
  echo "pgid=$(ps -o pgid= -p $$ | tr -d ' ')"
  echo "audio=${QEMU_AUDIO_DRV-unset}"
  echo "limit=${FIRMAE_QEMU_MEM_MAX-unset}"
  echo "argv0=$0"
  for a in "$@"; do echo "arg=$a"; done
} > "$out.tmp"
mv "$out.tmp" "$out"
case "$STUB_MODE" in
  wait)
    trap 'echo got-int > "$out.sig"; exit 42' INT
    : > "$out.ready"
    while :; do sleep 0.05; done ;;
esac
'''

FAKE_SYSTEMD_RUN = r'''#!/bin/sh
{ echo "pid=$$"; for a in "$@"; do echo "arg=$a"; done; } > "$SDRUN_OUT"
while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done
[ $# -gt 0 ] || exit 64
shift
exec "$@"
'''


@pytest.fixture
def tree(repo_root, tmp_path):
    root = tmp_path / "FirmAE"
    (root / "scripts").mkdir(parents=True)
    shutil.copy(str(repo_root / "firmae.config"), str(root))
    shutil.copytree(str(repo_root / "firmae"), str(root / "firmae"), ignore=shutil.ignore_patterns("__pycache__"))
    for arch in ARCHS:
        shutil.copy(str(repo_root / "scripts" / ("run.%s.sh" % arch)), str(root / "scripts"))
        (root / "scripts" / ("run.%s.sh" % arch)).chmod(0o755)
    (root / "scratch" / "1").mkdir(parents=True)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for n in ("qemu-system-arm", "qemu-system-mips", "qemu-system-mipsel"):
        (bindir / n).write_text(STUB)
        (bindir / n).chmod(0o755)
    (bindir / "systemd-run").write_text(FAKE_SYSTEMD_RUN)
    (bindir / "systemd-run").chmod(0o755)
    out = tmp_path / "stub.txt"
    sd = tmp_path / "systemd-run.txt"
    env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]), STUB_OUT=str(out), STUB_MODE="exit",
               SDRUN_OUT=str(sd))
    for v in ("FIRMAE_DOCKER", "PYTHONPATH") + VARS:
        env.pop(v, None)
    return root, env, out, sd


@pytest.fixture
def verified_tree(tree):
    # Only the success-path fixtures replace the privileged host probe in
    # their disposable copy. The fake systemd-run models exec, not cgroups.
    with (tree[0] / "firmae/limits.py").open("a") as f:
        f.write("\ncheck_environment = requested\n")
    return tree


def _read(path):
    d = {"arg": []}
    for line in path.read_text().splitlines():
        k, _, v = line.partition("=")
        if k == "arg":
            d["arg"].append(v)
        else:
            d[k] = v
    return d


def _want(root, arch):
    return qemu.build_initial_argv(arch, "1", INIT, firmae_net="true", firmae_nvram="true", firmae_kernel="true",
                                   firmae_etc="true", binary_dir=str(root) + "/binaries/",
                                   scratch_dir=str(root) + "/scratch")


@pytest.mark.linux
@pytest.mark.parametrize("arch", ARCHS)
def test_wrapper_with_limits_runs_qemu_in_the_process_it_started(verified_tree, arch):
    """bash -> python3 -> systemd-run -> QEMU, all by exec: the QEMU the
    caller's group signals is the process it started (PID, parent, group)."""
    root, env, out, sd = verified_tree
    env.update(ALL)
    proc = subprocess.Popen([str(root / "scripts" / ("run.%s.sh" % arch)), "1", INIT], cwd=str(root), env=env,
                            start_new_session=True)
    assert proc.wait(timeout=60) == 0
    q, s = _read(out), _read(sd)
    want = _want(root, arch)
    assert int(q["pid"]) == int(s["pid"]) == proc.pid
    assert int(q["ppid"]) == os.getpid() and int(q["pgid"]) == proc.pid
    assert os.path.basename(q["argv0"]) == want[0] and q["arg"] == want[1:]
    assert q["audio"] == ("none" if arch == "armel" else "unset") and q["limit"] == "1500M"
    assert s["arg"][:3] == ["--scope", "--quiet", "--collect"]
    assert re.fullmatch(r"--unit=firmae-initial-1-[0-9a-f]{8}", s["arg"][3])
    assert s["arg"][4:] == PROPS + want


@pytest.mark.linux
@pytest.mark.parametrize("empty", [False, True])
def test_wrapper_without_limits_never_calls_systemd_run(tree, empty):
    root, env, out, sd = tree
    if empty:
        env.update({n: "" for n in VARS})
    proc = subprocess.Popen([str(root / "scripts/run.armel.sh"), "1", INIT], cwd=str(root), env=env,
                            start_new_session=True)
    assert proc.wait(timeout=60) == 0
    assert not sd.exists()
    q = _read(out)
    assert int(q["pid"]) == proc.pid and q["arg"] == _want(root, "armel")[1:]


@pytest.mark.linux
def test_wrapper_invalid_limit_exits_2_without_qemu(tree):
    root, env, out, sd = tree
    env["FIRMAE_QEMU_CPU_QUOTA"] = "150%"
    res = subprocess.run([str(root / "scripts/run.mipseb.sh"), "1", INIT], cwd=str(root), env=env,
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 2 and "invalid FIRMAE_QEMU_CPU_QUOTA" in res.stderr
    assert not out.exists() and not sd.exists()
    assert not (root / "scratch" / "1" / "run").exists()


@pytest.mark.linux
def test_wrapper_without_systemd_run_does_not_start_qemu_unlimited(tree, tmp_path):
    root, env, out, sd = tree
    bare = tmp_path / "bare"          # python3, bash, dirname and the fake QEMUs, but no systemd-run
    bare.mkdir()
    for tool in ("python3", "dirname", "bash"):
        (bare / tool).symlink_to(shutil.which(tool))
    (bare / "qemu-system-mipsel").symlink_to(tmp_path / "bin" / "qemu-system-mipsel")
    env = dict(env, PATH=str(bare), FIRMAE_QEMU_MEM_MAX="2G")
    res = subprocess.run([str(root / "scripts/run.mipsel.sh"), "1", INIT], cwd=str(root), env=env,
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 3 and "refusing to run QEMU" in res.stderr
    assert not out.exists() and not sd.exists()
    assert not (root / "scratch" / "1" / "run").exists()


@pytest.mark.linux
def test_sigint_of_the_group_reaches_qemu_through_the_prefix(verified_tree):
    root, env, out, sd = verified_tree
    env.update(ALL, STUB_MODE="wait")
    proc = subprocess.Popen([str(root / "scripts/run.mipsel.sh"), "1", INIT], cwd=str(root), env=env,
                            start_new_session=True)
    ready = Path(str(out) + ".ready")
    deadline = time.time() + 30
    while not ready.exists() and time.time() < deadline:
        time.sleep(0.05)
    assert ready.exists()
    stop_group(proc, signal.SIGINT, grace=10)         # what run_with_timeout does
    assert proc.returncode == 42
    assert Path(str(out) + ".sig").read_text().strip() == "got-int"
    assert int(_read(sd)["pid"]) == proc.pid
