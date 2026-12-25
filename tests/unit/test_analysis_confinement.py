"""scripts/run_mode.sh analyze (TAP images): the tools attack the guest's address
as root, and without the emulation that address can be a real device, e.g. the
user's router. They start only against this run's emulation, their traffic is
confined to its TAP, they stop with it, and nothing of them stays behind.

ip, iptables, curl and QEMU are stubs, the target is a documentation address.
unshare is the real one, in a user namespace (no root needed)."""

import fcntl
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.linux

IP = "192.0.2.7"
UNSHARE = ["/usr/bin/unshare", "--user", "--map-root-user"]

IPTABLES = r'''
echo "iptables $*" >> "$T_LOG"
[ "$1" = -w ] && shift 2
op=$1; chain=$2; shift 2
case "$op" in
  -I) [ -z "${NO_REJECT:-}" ] || { echo "No chain/target/match by that name." >&2; exit 1; }
      echo "$chain $*" >> "$T_RULES";;
  -D) grep -qxF -- "$chain $*" "$T_RULES" || exit 1
      grep -vxF -- "$chain $*" "$T_RULES" > "$T_RULES.new"; mv "$T_RULES.new" "$T_RULES";;
  -L) grep "^$chain " "$T_RULES" | while read -r _ _ dst _ _ out _ _ _ tag _; do
          echo "  3  180 REJECT  0  --  *  !$out  0.0.0.0/0  $dst  /* $tag */ reject-with icmp-port-unreachable"
      done;;
esac
exit 0
'''
# a tool in a session of its own outlives a kill of the process group
TOOLS = r'''
echo "tools $*" >> "$T_LOG"
echo "rules: $(cat "$T_RULES")" >> "$T_LOG"
mkdir -p "$T_DIR/analysis_log"; echo "nmap 0" > "$T_DIR/analysis_log/steps"
/usr/bin/setsid bash -c 'while [ ! -e "$T_DIR/test_over" ]; do echo "tool alive" >> "$T_LOG"; /bin/sleep 0.05; done' tool-of-this-test &
[ -z "${KILL_QEMU:-}" ] || { /bin/sleep 0.5; touch "$T_DIR/qemu_dies"; }
/bin/sleep "${TOOLS_RUN:-1}"
echo true > "${FIRMAE_ANALYSIS_RESULT:-$T_DIR/analysis_log/result}"
echo "tools done" >> "$T_LOG"
'''
QEMU = 'echo "emulation" >> "$T_LOG"\n' \
       'exec -a "${QEMU_NAME:-qemu-system-mipsel}" bash -c \'while [ ! -e "$T_DIR/qemu_dies" ] && [ ! -e "$T_DIR/test_over" ]; do /bin/sleep 0.05; done\' ' \
       '_ -drive "if=ide,format=raw,file=$T_DIR/image.raw"\n'


class World:
    def __init__(self, repo_root, tmp_path):
        self.root = root = tmp_path / "FirmAE"
        self.work = work = root / "scratch" / "9"
        work.mkdir(parents=True)
        (root / "scripts").mkdir()
        (root / "analyses").mkdir()
        shutil.copy(repo_root / "firmae.config", root)
        shutil.copy(repo_root / "scripts/run_mode.sh", root / "scripts")
        self.bindir = tmp_path / "bin"
        self.bindir.mkdir()
        self.log, self.rules, self.out = tmp_path / "log", tmp_path / "rules", tmp_path / "out"
        self.log.write_text("")
        self.rules.write_text("")
        (work / "isDhcp").write_text("false")
        (work / "ip").write_text(IP + "\n")
        (work / "image.raw").write_text("")
        (work / "analysis_log").mkdir()
        (work / "analysis_log/result").write_text("true\n")         # of an earlier run
        self.env = dict(os.environ, PATH="%s:%s" % (self.bindir, os.environ["PATH"]),
                        T_LOG=str(self.log), T_RULES=str(self.rules), T_DIR=str(work))
        self.env.pop("FIRMAE_DOCKER", None)
        self.prefix = self.bash("tap_prefix 9").stdout
        self.stub(self.bindir / "iptables", IPTABLES)
        self.stub(self.bindir / "ip6tables", "exit 1")
        self.stub(self.bindir / "ip", '[ "$1 $2 $3" != "-4 route get" ] || echo "$4 dev ${T_DEV:-%s0.1} src 192.0.2.1"'
                  % self.prefix)
        self.stub(self.bindir / "curl", 'echo "curl ${@: -1}" >> "$T_LOG"; [ -z "${WEB_DOWN:-}" ]')
        self.stub(self.bindir / "ping", "exit 0")
        self.stub(self.bindir / "sleep", "exec /bin/sleep 0.05")
        self.stub(self.bindir / "unshare", 'exec %s "$@"' % " ".join(UNSHARE))
        self.stub(work / "run_analyze.sh", QEMU)
        self.stub(root / "analyses/analyses_all.sh", TOOLS)

    @staticmethod
    def stub(path, body):
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)

    def bash(self, script, **extra):
        return subprocess.run(["bash", "-c", "source ./firmae.config && " + script], cwd=self.root,
                              env=dict(self.env, **extra), capture_output=True, text=True, timeout=60)

    def start(self, web="true", **extra):
        return subprocess.Popen(["bash", "scripts/run_mode.sh", "analyze", "9", "mipsel", "brand", IP, web,
                                 "true", "127.0.0.1"], cwd=self.root, env=dict(self.env, **extra), text=True,
                                stdin=subprocess.DEVNULL, stdout=self.out.open("w"), stderr=subprocess.STDOUT,
                                start_new_session=True)

    def analyze(self, **extra):
        p = self.start(**extra)
        p.wait(timeout=60)
        return p.returncode, self.out.read_text()

    def lines(self):
        return self.log.read_text().splitlines()

    def wait_for(self, line, timeout=30):
        end = time.monotonic() + timeout
        while line not in self.lines():
            assert time.monotonic() < end, (line, self.lines())
            time.sleep(0.05)

    def recorded(self):
        return tuple((self.work / "analysis_log" / f).read_text().split("\n")[:-1] for f in ("steps", "result"))

    def rule(self):
        return "OUTPUT -d %s ! -o %s+ -m comment --comment firmae:%s -j REJECT" % (IP, self.prefix, self.prefix)

    def assert_clean(self):
        """No tool alive, no emulation, no rule."""
        before = self.lines().count("tool alive")
        time.sleep(0.5)
        assert self.lines().count("tool alive") == before
        assert self.bash("qemu_pids 9").stdout == ""
        assert self.rules.read_text() == ""


@pytest.fixture
def world(repo_root, tmp_path):
    if subprocess.run(UNSHARE + ["--pid", "--fork", "--mount-proc", "true"], capture_output=True).returncode:
        pytest.skip("no unprivileged user namespaces here")
    w = World(repo_root, tmp_path)
    yield w
    (w.work / "test_over").touch()       # nothing outlives a failed test either


def test_the_tools_run_confined_and_the_result_is_published(world):
    rc, out = world.analyze()
    assert rc == 0, out
    log = world.lines()
    installed = next(i for i, c in enumerate(log) if " -I OUTPUT " in c)
    removed = next(i for i, c in enumerate(log) if " -D OUTPUT " in c)
    assert installed < log.index("emulation") < log.index("tools 9 brand %s 127.0.0.1" % IP) < removed
    assert "rules: " + world.rule() in log
    assert not any(c.startswith("tool") for c in log[removed:])
    assert world.recorded() == (["nmap 0"], ["true"])
    assert "rejected (iptables OUTPUT): 3" in (world.work / "isolation").read_text()
    world.assert_clean()


@pytest.mark.parametrize("case,extra,code,message", [
    ("emulation ends", {}, 50, "The emulation ended before its web service answered"),
    ("web down", {"WEB_DOWN": "1"}, 50, "Web unreachable"),
    ("no QEMU", {"QEMU_NAME": "something-else"}, 50, "Web unreachable"),
    ("other route", {"T_DEV": "eth0"}, 60, IP + " is reached through eth0, not through this image's TAP"),
])
def test_without_this_images_emulation_no_tool_starts(world, case, extra, code, message):
    if case == "emulation ends":
        world.stub(world.work / "run_analyze.sh", "exit 1")
    with open(world.root / "firmae.config", "a") as f:
        f.write("CHECK_TIMEOUT=1\n")
    rc, out = world.analyze(**extra)
    assert rc == code and message in out, out
    assert not any(c.startswith("tool") for c in world.lines())
    assert world.recorded() == (["emulation %d" % code], ["false"])       # not the old "true"
    world.assert_clean()


@pytest.mark.parametrize("case,extra,reason", [
    ("rule fails", {"NO_REJECT": "1"}, "iptables: No chain/target/match by that name."),
    ("own address", {"T_DEV": "lo"}, "it is an address of this host"),
    ("route of another image", {"T_DEV": "f012345670.1"},
     "another FirmAE emulation uses this address (device f012345670.1, not an image of this installation)"),
    ("rule of another image", {"T_DEV": "eth0"}, "another FirmAE analysis uses this address "
     "(iptables OUTPUT rule firmae:f01234567, not an image of this installation)"),
])
def test_an_address_that_cannot_be_confined_is_refused_before_the_emulation(world, case, extra, reason):
    other = world.rule().replace(world.prefix, "f01234567") + "\n"
    if case == "rule of another image":
        world.rules.write_text(other)
    rc, out = world.analyze(**extra)
    assert rc == 60 and "cannot confine the traffic for %s" % IP in out and reason in out, out
    log = world.lines()
    assert "emulation" not in log and not any(c.startswith(("tool", "curl")) for c in log)
    assert world.recorded() == (["emulation 60"], ["false"])
    assert world.rules.read_text() == (other if case == "rule of another image" else "")


@pytest.mark.parametrize("running", ["", "lock", "process"])
def test_a_rule_that_a_killed_analysis_of_another_image_left_is_removed(world, running):
    other = world.root / "scratch" / "10"
    other.mkdir()
    prefix = world.bash("tap_prefix 10").stdout
    rule = world.rule().replace(world.prefix, prefix) + "\n"
    world.rules.write_text(rule)
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)" if running == "process" else "",
                                str(other / "image.raw")])
    if running != "process":
        process.wait()
    with open(other / ".firmae.lock", "w") as lock:
        if running == "lock":       # the pipeline, run_mode.sh and the tools hold it
            fcntl.flock(lock, fcntl.LOCK_EX)
        rc, out = world.analyze()
    process.kill()
    process.wait()
    if running:
        assert rc == 60 and "(iptables OUTPUT rule firmae:%s, image 10)" % prefix in out, out
        assert "scripts/delete.sh <IID>" in out
        assert world.rules.read_text() == rule
    else:
        assert rc == 0 and world.recorded() == (["nmap 0"], ["true"]), out
        world.assert_clean()


@pytest.mark.parametrize("missing,reason", [
    ("ip", "the recorded guest address is not an IPv4 address"),
    ("result.new", "The analysis tools stopped with an error"),
])
def test_a_missing_file_ends_with_a_result_too(world, missing, reason):
    if missing == "ip":
        (world.work / "ip").unlink()
    else:
        world.stub(world.root / "analyses/analyses_all.sh", "exit 0")
    rc, out = world.analyze()
    assert rc == 60 and reason in out, out
    assert world.recorded() == (["emulation 60"], ["false"])
    world.assert_clean()


def test_the_tools_stop_with_the_emulation(world):
    rc, out = world.analyze(KILL_QEMU="1", TOOLS_RUN="40")
    assert rc == 0 and "The emulation ended during the analysis" in out, out
    log = world.lines()
    assert "tools done" not in log
    assert not any(c.startswith("tool") for c in log[next(i for i, c in enumerate(log) if " -D OUTPUT " in c):])
    assert world.recorded() == (["nmap 0", "emulation 50"], ["partial"])
    world.assert_clean()


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
def test_a_signal_to_the_shell_alone_leaves_nothing(world, sig):
    p = world.start(TOOLS_RUN="40")
    world.wait_for("tool alive")
    start = time.monotonic()
    p.send_signal(sig)
    p.wait(timeout=60)
    assert p.returncode == 128 + sig and time.monotonic() - start < 15
    assert not (world.work / "analysis_log/result").exists()
    world.assert_clean()


def test_sigkill_ends_the_tools_and_the_next_run_removes_the_rule(world):
    p = world.start(TOOLS_RUN="40")
    world.wait_for("tool alive")
    p.kill()
    p.wait(timeout=60)
    time.sleep(0.5)
    before = world.lines().count("tool alive")
    time.sleep(0.5)
    assert world.lines().count("tool alive") == before
    assert world.rules.read_text() == world.rule() + "\n"
    # emulate.sh leaves it alone (the tools can still run), delete.sh and
    # release_emulation, with which every run starts, do not
    assert world.bash("unisolate_guest_network 9 keep-analysis").returncode == 0
    assert world.rules.read_text() == world.rule() + "\n"
    assert world.bash("QEMU_STOP_GRACE=1; release_emulation 9").returncode == 0
    world.assert_clean()


def test_release_removes_only_the_rule_of_this_image(world):
    other = world.rule().replace(world.prefix, "f01234567") + "\n"
    world.rules.write_text(other)
    assert world.bash("confine_analysis 9 198.51.100.3 && confine_analysis 9 198.51.100.4", T_DEV="eth0").returncode == 0
    assert sorted(world.rules.read_text().splitlines()) == sorted([other.strip(), world.rule().replace(IP, "198.51.100.4")])
    assert world.bash("unisolate_guest_network 9").returncode == 0
    assert world.rules.read_text() == other
    for bad in ("", "None", "192.0.2.7 -j ACCEPT", "::1", "192.0.2"):
        assert world.bash('confine_analysis 9 "$BAD"', BAD=bad).returncode != 0
    assert world.rules.read_text() == other
