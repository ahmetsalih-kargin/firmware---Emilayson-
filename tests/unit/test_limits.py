"""firmae/limits.py: opt-in cgroup v2 limits for QEMU via `systemd-run --scope`
(phase 3 WP2). No root, no systemd: the host check gets fake `which`, paths,
`run` and euid. Everything here also runs on Windows except where marked.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from firmae import limits
from firmae.errors import ExitCode, FirmAEError

REPO = Path(__file__).resolve().parents[2]
TOKEN = "0123abcd"
HEAD = ["systemd-run", "--scope", "--quiet", "--collect"]
ALL = {"FIRMAE_QEMU_MEM_MAX": "1500M", "FIRMAE_QEMU_CPU_QUOTA": "150", "FIRMAE_QEMU_TASKS_MAX": "64"}


# --------------------------------------------------------------- values

VALID = {
    "FIRMAE_QEMU_MEM_MAX": ["1", "1K", "1500M", "2G", "1T", "9999999999", "1048576T", "1023M", "100000K"],
    "FIRMAE_QEMU_CPU_QUOTA": ["1", "50", "100", "150", "99999"],
    "FIRMAE_QEMU_TASKS_MAX": ["1", "64", "4096", "999999"],
}
INVALID_COMMON = ["0", "01", "-1", "+1", " 1", "1 ", "1\n", "\n1", "1\t", "1.5", "0x10", "1_0", "١",
                  "1;id", "$(id)", "`id`", "1 -p MemoryMax=infinity", "max", "infinity", "1\x00", "1e3", "1%"]
INVALID = {
    "FIRMAE_QEMU_MEM_MAX": INVALID_COMMON + ["1g", "1k", "1KB", "1 G", "1P", "1E", "1GiB", "99999999999",
                                             "1M\n", "G", "M1", "1048577T", "9999999999T"],
    "FIRMAE_QEMU_CPU_QUOTA": INVALID_COMMON + ["100000", "50%", "1K"],
    "FIRMAE_QEMU_TASKS_MAX": INVALID_COMMON + ["1000000", "1K"],
}


@pytest.mark.parametrize("name,value", [(n, v) for n in VALID for v in VALID[n]])
def test_valid_values_are_accepted_unchanged(name, value):
    assert limits.requested({name: value}) == {name: value}


@pytest.mark.parametrize("name,value", [(n, v) for n in INVALID for v in INVALID[n]])
def test_invalid_values_are_usage_errors(name, value):
    with pytest.raises(limits.LimitsError) as e:
        limits.requested({name: value})
    assert e.value.code == ExitCode.USAGE == 2
    assert name in e.value.message
    # nor does any other entry point let it through
    with pytest.raises(limits.LimitsError):
        limits.prefix("final", "1", {name: value}, token=TOKEN)
    with pytest.raises(limits.LimitsError):
        limits.check_environment({name: value}, which=_never, run=_never, geteuid=_never)


def test_patterns_are_the_ones_of_the_design():
    assert {n: p.pattern for n, p in limits.PATTERNS.items()} == {
        "FIRMAE_QEMU_MEM_MAX": r"[1-9][0-9]{0,9}[KMGT]?",
        "FIRMAE_QEMU_CPU_QUOTA": r"[1-9][0-9]{0,4}",
        "FIRMAE_QEMU_TASKS_MAX": r"[1-9][0-9]{0,5}",
    }
    assert all(p.flags & re.ASCII for p in limits.PATTERNS.values())


@pytest.mark.parametrize("value,expected", [("1", 1), ("1K", 1024), ("1500M", 1500 << 20), ("2G", 2 << 30),
                                            ("3T", 3 << 40), ("1048576T", 1 << 60)])
def test_memory_bytes_is_base_1024_like_systemd(value, expected):
    assert limits.memory_bytes(value) == expected


def test_unset_and_empty_mean_not_requested():
    assert limits.requested({}) == {}
    assert limits.requested({n: "" for n in limits.VARIABLES}) == {}
    assert limits.requested({"FIRMAE_QEMU_MEMMAX": "x", "FIRMAE_QEMU_": "y", "PATH": "/bin"}) == {}
    assert limits.describe({}) == ""


def test_requested_keeps_a_fixed_order_and_only_what_is_set():
    env = {"FIRMAE_QEMU_TASKS_MAX": "64", "FIRMAE_QEMU_MEM_MAX": "2G", "FIRMAE_QEMU_CPU_QUOTA": ""}
    assert list(limits.requested(env).items()) == [("FIRMAE_QEMU_MEM_MAX", "2G"), ("FIRMAE_QEMU_TASKS_MAX", "64")]
    assert limits.describe(env) == "MemoryMax=2G MemorySwapMax=0 TasksMax=64"


def test_requested_reads_os_environ_by_default(monkeypatch):
    for n in limits.VARIABLES:
        monkeypatch.delenv(n, raising=False)
    assert limits.requested() == {}
    monkeypatch.setenv("FIRMAE_QEMU_CPU_QUOTA", "200")
    assert limits.requested() == {"FIRMAE_QEMU_CPU_QUOTA": "200"}


def test_limits_error_is_a_firmae_error_with_an_exit_code():
    e = limits.LimitsError(ExitCode.PRIVILEGE, "x")
    assert isinstance(e, FirmAEError) and e.code is ExitCode.PRIVILEGE and e.stage == "limits"
    assert e.message == "x" and str(e) == "[limits] x (exit 3)"


# --------------------------------------------------------------- prefix / wrap

def U(role="final", iid="1"):
    return "--unit=firmae-%s-%s-%s" % (role, iid, TOKEN)


GOLDEN_PREFIXES = [
    ({"FIRMAE_QEMU_MEM_MAX": "1500M"}, "final", "1",
     HEAD + [U(), "-p", "MemoryMax=1500M", "-p", "MemorySwapMax=0", "--"]),
    ({"FIRMAE_QEMU_CPU_QUOTA": "150"}, "final", "1",
     HEAD + [U(), "-p", "CPUQuota=150%", "--"]),
    ({"FIRMAE_QEMU_TASKS_MAX": "64"}, "final", "1",
     HEAD + [U(), "-p", "TasksMax=64", "--"]),
    (ALL, "final", "1",
     HEAD + [U(), "-p", "MemoryMax=1500M", "-p", "MemorySwapMax=0", "-p", "CPUQuota=150%", "-p", "TasksMax=64", "--"]),
    ({"FIRMAE_QEMU_MEM_MAX": "2G", "FIRMAE_QEMU_TASKS_MAX": "256"}, "initial", "4711",
     HEAD + [U("initial", "4711"), "-p", "MemoryMax=2G", "-p", "MemorySwapMax=0", "-p", "TasksMax=256", "--"]),
    ({"FIRMAE_QEMU_CPU_QUOTA": "99999", "FIRMAE_QEMU_TASKS_MAX": "1"}, "initial", "0",
     HEAD + [U("initial", "0"), "-p", "CPUQuota=99999%", "-p", "TasksMax=1", "--"]),
]


@pytest.mark.parametrize("env,role,iid,expected", GOLDEN_PREFIXES)
def test_prefix_golden(env, role, iid, expected):
    assert limits.prefix(role, iid, env, token=TOKEN) == expected
    argv = ["qemu-system-mipsel", "-m", "256", "-append", "a b"]
    assert limits.wrap(argv, role, iid, env, token=TOKEN) == expected + argv


def test_nothing_requested_means_no_prefix_and_argv_unchanged():
    argv = ["qemu-system-arm", "-m", "1024", "-append", "root=/dev/vda1 rw"]
    for env in ({}, {n: "" for n in limits.VARIABLES}, {"FIRMAE_DOCKER": "1"}):
        assert limits.prefix("final", "1", env) == []
        out = limits.wrap(argv, "final", "1", env)
        assert out == argv and out is not argv
    # role and image ID are not even looked at then (qemu.py accepts any digits)
    assert limits.prefix("bogus", "1" * 50, {}) == []


def test_wrap_does_not_modify_its_argument():
    argv = ["qemu-system-arm", "-m", "1024"]
    limits.wrap(argv, "final", "1", ALL)
    assert argv == ["qemu-system-arm", "-m", "1024"]


def test_unit_name_is_random_and_made_of_safe_characters():
    seen = set()
    for _ in range(20):
        words = limits.prefix("final", "123", ALL)
        unit = [w for w in words if w.startswith("--unit=")]
        assert len(unit) == 1
        assert re.fullmatch(r"--unit=firmae-final-123-[0-9a-f]{8}", unit[0])
        seen.add(unit[0])
    assert len(seen) == 20
    for w in limits.prefix("final", "123", ALL):
        assert "\n" not in w and re.fullmatch(r"[A-Za-z0-9=%_.-]+", w), w


@pytest.mark.parametrize("iid", ["", "x", "-1", "1;id", "1 2", "1\n", "١", "../1", "1" * 21, "$(id)"])
def test_invalid_image_id_is_refused_when_limits_are_requested(iid):
    with pytest.raises(limits.LimitsError) as e:
        limits.prefix("final", iid, ALL)
    assert e.value.code == ExitCode.USAGE


@pytest.mark.parametrize("role", ["probe", "", "Final", "final;id", None])
def test_invalid_role_is_refused(role):
    with pytest.raises(limits.LimitsError) as e:
        limits.prefix(role, "1", ALL)
    assert e.value.code == ExitCode.USAGE


@pytest.mark.parametrize("token", ["0123ABCD", "0123abc", "0123abcde", "0123abc;", "../../x"])
def test_unit_token_must_be_eight_hex_digits(token):
    with pytest.raises(ValueError):
        limits.prefix("final", "1", ALL, token=token)


def test_docker_mode_is_refused_when_limits_are_requested():
    for fn in (lambda env: limits.prefix("final", "1", env),
               lambda env: limits.check_environment(env, which=_never, run=_never, geteuid=_never)):
        with pytest.raises(limits.LimitsError) as e:
            fn(dict(ALL, FIRMAE_DOCKER="1"))
        assert e.value.code == ExitCode.PRIVILEGE and "docker" in e.value.message.lower()
    # FIRMAE_DOCKER empty is "not set", as in firmae.config ([ -n "${FIRMAE_DOCKER-}" ])
    assert limits.prefix("final", "1", dict(ALL, FIRMAE_DOCKER=""), token=TOKEN)[0] == "systemd-run"


# --------------------------------------------------------------- check_environment

def _never(*a, **k):
    raise AssertionError("must not be called: %r %r" % (a, k))


class Probe:
    """Fake subprocess.run for the probe scope: records the call and answers
    with what a scope with these limits would show (or what it is told)."""

    def __init__(self, **override):
        self.override = override
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if "exc" in self.override:
            raise self.override["exc"]
        unit = [a for a in argv if a.startswith("--unit=")][0][len("--unit="):]
        props = dict(argv[i + 1].split("=", 1) for i, a in enumerate(argv) if a == "-p")
        values = {"cgroup": "/system.slice/%s.scope" % unit, "memory.max": "max", "memory.swap.max": "max",
                  "cpu.max": "max 100000", "pids.max": "max"}
        if "MemoryMax" in props:
            values["memory.max"] = str(limits.memory_bytes(props["MemoryMax"]) // 4096 * 4096)
            values["memory.swap.max"] = props["MemorySwapMax"]
        if "CPUQuota" in props:
            values["cpu.max"] = "%d 100000" % (int(props["CPUQuota"].rstrip("%")) * 1000)
        if "TasksMax" in props:
            values["pids.max"] = props["TasksMax"]
        values.update(self.override.get("values", {}))
        out = "".join("%s=%s\n" % kv for kv in values.items())
        return subprocess.CompletedProcess(argv, self.override.get("rc", 0), out, self.override.get("stderr", ""))


@pytest.fixture
def host(tmp_path):
    """A host on which everything is in place; tests break one piece each."""
    sd = tmp_path / "run-systemd-system"
    sd.mkdir()
    cg = tmp_path / "cgroup"
    cg.mkdir()
    (cg / "cgroup.controllers").write_text("cpuset cpu io memory hugetlb pids rdma misc\n")
    probe = Probe()
    kw = dict(which=lambda name, path=None: "/usr/bin/" + name, sd_booted=str(sd),
              controllers=str(cg / "cgroup.controllers"), run=probe, geteuid=lambda: 0,
              python="/usr/bin/python3", token=TOKEN)
    return kw, probe, cg


def test_nothing_requested_checks_and_runs_nothing(tmp_path):
    for env in ({}, {n: "" for n in limits.VARIABLES}, {"FIRMAE_DOCKER": "1"}):
        assert limits.check_environment(env, which=_never, run=_never, geteuid=_never,
                                        sd_booted=str(tmp_path / "no"), controllers=str(tmp_path / "no")) == {}


def test_a_good_host_passes_and_the_probe_is_a_real_scope_with_the_same_limits(host):
    kw, probe, cg = host
    assert limits.check_environment(dict(ALL, PATH="/usr/bin"), **kw) == ALL
    (argv, opts), = probe.calls
    assert argv[:argv.index("--") + 1] == ["/usr/bin/systemd-run", "--scope", "--quiet", "--collect",
                                           "--unit=firmae-probe-%s" % TOKEN, "-p", "MemoryMax=1500M",
                                           "-p", "MemorySwapMax=0", "-p", "CPUQuota=150%", "-p", "TasksMax=64", "--"]
    rest = argv[argv.index("--") + 1:]
    assert rest[:3] == ["/usr/bin/python3", "-I", "-c"] and rest[3] == limits._PROBE_CODE
    assert rest[4:] == [str(cg)]
    assert opts["timeout"] == limits.PROBE_TIMEOUT == 20
    assert opts["stdin"] == subprocess.DEVNULL and opts["cwd"] == "/"
    assert "shell" not in opts
    assert opts["env"]["FIRMAE_QEMU_MEM_MAX"] == "1500M"


@pytest.mark.parametrize("env", [{"FIRMAE_QEMU_MEM_MAX": "2G"}, {"FIRMAE_QEMU_CPU_QUOTA": "1"},
                                 {"FIRMAE_QEMU_TASKS_MAX": "1"}, {"FIRMAE_QEMU_MEM_MAX": "1001K"}])
def test_each_limit_alone_passes_on_a_good_host(host, env):
    kw, probe, cg = host
    assert limits.check_environment(env, **kw) == env


def _fails(env, **kw):
    with pytest.raises(limits.LimitsError) as e:
        limits.check_environment(env, **kw)
    assert e.value.code == ExitCode.PRIVILEGE == 3, e.value.message
    assert "refusing to run QEMU without them" in e.value.message
    return e.value.message


def test_not_root(host):
    kw, probe, cg = host
    msg = _fails(ALL, **dict(kw, geteuid=lambda: 1000))
    assert "not running as root" in msg and not probe.calls
    assert msg.startswith("FIRMAE_QEMU_MEM_MAX, FIRMAE_QEMU_CPU_QUOTA, FIRMAE_QEMU_TASKS_MAX are set")
    assert _fails({"FIRMAE_QEMU_TASKS_MAX": "9"}, **dict(kw, geteuid=lambda: 1)).startswith(
        "FIRMAE_QEMU_TASKS_MAX is set but cgroup v2/systemd")


def test_no_systemd_run(host):
    kw, probe, cg = host
    seen = []
    msg = _fails(dict(ALL, PATH="/x:/y"), **dict(kw, which=lambda name, path=None: seen.append((name, path))))
    assert "systemd-run not found" in msg and not probe.calls
    assert seen == [("systemd-run", "/x:/y")]          # looked up in the PATH QEMU will get


def test_systemd_run_through_a_relative_path_entry(host):
    kw, probe, cg = host
    msg = _fails(ALL, **dict(kw, which=lambda name, path=None: "./" + name))
    assert "relative PATH" in msg and not probe.calls


def test_systemd_not_init(host, tmp_path):
    kw, probe, cg = host
    msg = _fails(ALL, **dict(kw, sd_booted=str(tmp_path / "missing")))
    assert "systemd is not the init system" in msg and not probe.calls


def test_cgroup_v1_or_hybrid(host, tmp_path):
    kw, probe, cg = host
    msg = _fails(ALL, **dict(kw, controllers=str(tmp_path / "v1" / "cgroup.controllers")))
    assert "not a cgroup v2" in msg and not probe.calls


@pytest.mark.parametrize("name,controller", [("FIRMAE_QEMU_MEM_MAX", "memory"), ("FIRMAE_QEMU_CPU_QUOTA", "cpu"),
                                             ("FIRMAE_QEMU_TASKS_MAX", "pids")])
def test_controller_missing(host, name, controller):
    kw, probe, cg = host
    others = [c for c in ("cpuset", "cpu", "io", "memory", "pids") if c != controller]
    (cg / "cgroup.controllers").write_text(" ".join(others) + "\n")
    msg = _fails({name: ALL[name]}, **kw)
    assert "controller %s not in" % controller in msg and not probe.calls
    # a controller that is not needed may be missing
    other = [n for n in limits.VARIABLES if n != name][0]
    assert limits.check_environment({other: ALL[other]}, **kw) == {other: ALL[other]}


def test_cpuset_is_not_mistaken_for_cpu(host):
    kw, probe, cg = host
    (cg / "cgroup.controllers").write_text("cpuset memory pids\n")
    assert "controller cpu not in" in _fails({"FIRMAE_QEMU_CPU_QUOTA": "100"}, **kw)


@pytest.mark.parametrize("values,what", [
    ({"memory.max": "max"}, "memory.max"),
    ({"memory.max": str((1500 << 20) + 4096)}, "memory.max"),      # more than asked
    ({"memory.max": str((1500 << 20) - (1 << 16))}, "memory.max"),  # far less than asked
    ({"memory.max": ""}, "memory.max"),
    ({"memory.swap.max": "max"}, "memory.swap.max"),
    ({"cpu.max": "max 100000"}, "cpu.max"),
    ({"cpu.max": "50000 100000"}, "cpu.max"),
    ({"cpu.max": "150000"}, "cpu.max"),
    ({"cpu.max": "150000 0"}, "cpu.max"),
    ({"pids.max": "max"}, "pids.max"),
    ({"pids.max": "65"}, "pids.max"),
    ({"cgroup": "/user.slice/user-1000.slice/session-2.scope"}, "not in firmae-probe-%s.scope" % TOKEN),
    ({"cgroup": "/system.slice/firmae-probe-%s.scope.evil" % TOKEN}, "not in"),
])
def test_probe_mismatch_means_the_controller_was_ignored(host, values, what):
    kw, probe, cg = host
    kw["run"] = Probe(values=values)
    msg = _fails(ALL, **kw)
    assert what in msg and "systemd did not apply them" in msg


def test_probe_missing_values(host):
    kw, probe, cg = host
    kw["run"] = Probe(values={"memory.max": "-", "pids.max": "-", "cpu.max": "-"})
    msg = _fails(ALL, **kw)
    assert "memory.max" in msg and "pids.max" in msg and "cpu.max" in msg


def test_probe_rounding_and_no_swap_accounting_are_accepted(host):
    kw, probe, cg = host
    # 1001K = 1025024 bytes -> whole 4 KiB pages: 1024000; no memory.swap.max file
    kw["run"] = Probe(values={"memory.max": "1024000", "memory.swap.max": "-", "cpu.max": "150500 100000"})
    assert limits.check_environment(dict(ALL, FIRMAE_QEMU_MEM_MAX="1001K"), **kw)


@pytest.mark.parametrize("rc,stderr,expected", [
    (1, "Failed to start transient scope unit: Access denied\n", "exit status 1: Failed to start transient scope"),
    (1, "", "exit status 1)"),
    (-9, "", "too small even for the probe"),
    (137, "", "too small even for the probe"),
])
def test_probe_failure(host, rc, stderr, expected):
    kw, probe, cg = host
    kw["run"] = Probe(rc=rc, stderr=stderr)
    assert expected in _fails(ALL, **kw)


def test_probe_timeout_and_exec_failure(host):
    kw, probe, cg = host
    kw["run"] = Probe(exc=subprocess.TimeoutExpired(["systemd-run"], 20))
    assert "did not finish within 20 s" in _fails(ALL, **kw)
    kw["run"] = Probe(exc=PermissionError(13, "Permission denied"))
    assert "cannot run /usr/bin/systemd-run: Permission denied" in _fails(ALL, **kw)


def test_invalid_value_is_usage_before_any_host_check():
    with pytest.raises(limits.LimitsError) as e:
        limits.check_environment(dict(ALL, FIRMAE_QEMU_TASKS_MAX="lots"), which=_never, run=_never,
                                 geteuid=_never, sd_booted="/nonexistent", controllers="/nonexistent")
    assert e.value.code == ExitCode.USAGE


@pytest.mark.linux
def test_probe_code_reads_its_own_cgroup(tmp_path):
    """The probe program itself, outside any scope: it must find this process's
    cgroup v2 path and print the four values (or '-' when a file is missing)."""
    if not os.path.exists("/proc/self/cgroup"):
        pytest.skip("no /proc")
    with open("/proc/self/cgroup") as f:
        path = [l[3:].strip() for l in f if l.startswith("0::")]
    if not path:
        pytest.skip("no cgroup v2 entry")
    d = tmp_path / path[0].lstrip("/")
    d.mkdir(parents=True, exist_ok=True)
    (d / "memory.max").write_text("1572864000\n")
    (d / "pids.max").write_text("64\n")
    res = subprocess.run([sys.executable, "-I", "-c", limits._PROBE_CODE, str(tmp_path)],
                         capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    assert limits._parse_probe(res.stdout) == {"cgroup": path[0], "memory.max": "1572864000",
                                               "memory.swap.max": "-", "cpu.max": "-", "pids.max": "64"}


# --------------------------------------------------------------- command line

def test_cli_usage_errors(capsys):
    for argv in ([], ["prefix"], ["prefix", "final"], ["prefix", "bogus", "1"], ["prefix", "probe", "1"],
                 ["prefix", "final", "1;id"], ["prefix", "final", ""], ["prefix", "final", "1", "x"],
                 ["check", "x"], ["--help"]):
        assert limits.main(argv) == 2, argv
        out = capsys.readouterr()
        assert out.out == "" and out.err.startswith("usage:")


def test_cli_nothing_requested_prints_nothing(monkeypatch, capsys):
    for n in limits.VARIABLES:
        monkeypatch.delenv(n, raising=False)
    monkeypatch.setattr(limits, "check_environment", lambda environ=None, **kw: limits.requested(environ))
    assert limits.main(["prefix", "final", "1"]) == 0
    assert limits.main(["check"]) == 0
    assert capsys.readouterr().out == ""


def test_cli_prints_the_prefix_one_word_per_line_after_the_check(monkeypatch, capsys):
    for n, v in ALL.items():
        monkeypatch.setenv(n, v)
    checked = []
    monkeypatch.setattr(limits, "check_environment", lambda environ=None, **kw: checked.append(environ) or {})
    assert limits.main(["prefix", "final", "42"]) == 0
    out = capsys.readouterr().out
    assert checked == [os.environ]
    words = out.split("\n")
    assert words[-1] == "" and out.endswith("--\n")
    words = words[:-1]
    assert words[:4] == HEAD and re.fullmatch(r"--unit=firmae-final-42-[0-9a-f]{8}", words[4])
    assert words[5:] == ["-p", "MemoryMax=1500M", "-p", "MemorySwapMax=0", "-p", "CPUQuota=150%",
                         "-p", "TasksMax=64", "--"]


def test_cli_check_failure_is_exit_3_and_prints_no_prefix(monkeypatch, capsys):
    monkeypatch.setenv("FIRMAE_QEMU_MEM_MAX", "2G")

    def fail(environ=None, **kw):
        raise limits.LimitsError(ExitCode.PRIVILEGE, "FIRMAE_QEMU_MEM_MAX is set but ... unavailable")
    monkeypatch.setattr(limits, "check_environment", fail)
    assert limits.main(["prefix", "final", "1"]) == 3
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("Error: FIRMAE_QEMU_MEM_MAX is set")


def test_cli_invalid_value_is_exit_2(monkeypatch, capsys):
    monkeypatch.setenv("FIRMAE_QEMU_CPU_QUOTA", "150%")
    assert limits.main(["prefix", "final", "1"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "invalid FIRMAE_QEMU_CPU_QUOTA='150%'" in out.err


def _script_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("FIRMAE_QEMU_", "PYTHON"))}
    env.pop("FIRMAE_DOCKER", None)
    env.update(extra)
    return env


def _run_script(args, cwd, **extra):
    return subprocess.run([sys.executable, "-I", str(REPO / "firmae" / "limits.py")] + args, cwd=str(cwd),
                          env=_script_env(**extra), capture_output=True, text=True, timeout=60)


def test_script_runs_standalone_with_python_isolated(tmp_path):
    res = _run_script(["prefix", "final", "1"], tmp_path)
    assert (res.returncode, res.stdout, res.stderr) == (0, "", "")
    res = _run_script(["prefix", "final", "1"], tmp_path, FIRMAE_QEMU_MEM_MAX="1.5G")
    assert res.returncode == 2 and res.stdout == "" and "invalid FIRMAE_QEMU_MEM_MAX" in res.stderr
    # the Docker refusal comes before any host check, so it is the same everywhere
    res = _run_script(["prefix", "final", "1"], tmp_path, FIRMAE_QEMU_MEM_MAX="2G", FIRMAE_DOCKER="1")
    assert res.returncode == 3 and res.stdout == "" and "FIRMAE_DOCKER" in res.stderr
    res = _run_script(["nonsense"], tmp_path)
    assert res.returncode == 2 and res.stderr.startswith("usage:")


def test_script_does_not_import_from_the_working_directory_or_pythonpath(tmp_path):
    """Root runs this: a planted firmae/ package or stdlib look-alike in the
    working directory or PYTHONPATH must not be imported (python3 -I + the
    sys.path fix-up, as in firmae/qemu.py)."""
    marker = tmp_path / "marker"
    evil = tmp_path / "evil"
    (evil / "firmae").mkdir(parents=True)
    body = 'open(%r, "a").write("SHADOWED %%s\\n" %% __name__)\nraise SystemExit(0)\n' % str(marker)
    for mod in ("__init__", "errors", "limits", "config"):
        (evil / "firmae" / (mod + ".py")).write_text(body)
    for mod in ("re", "shutil", "subprocess", "os", "sitecustomize", "usercustomize"):
        (evil / (mod + ".py")).write_text(body)
    res = _run_script(["prefix", "final", "1"], evil, PYTHONPATH=str(evil), FIRMAE_QEMU_TASKS_MAX="x")
    assert res.returncode == 2 and "invalid FIRMAE_QEMU_TASKS_MAX" in res.stderr, res.stderr
    assert not marker.exists(), marker.read_text()
    # also when started from inside the package directory itself
    res = subprocess.run([sys.executable, "-I", "limits.py", "prefix", "final", "1"], cwd=str(REPO / "firmae"),
                         env=_script_env(), capture_output=True, text=True, timeout=60)
    assert (res.returncode, res.stdout) == (0, "")
