"""Guest network isolation (REFACTORING_PLAN Phase 5 remainder, SECURITY.md S8):
firewall rules that keep the emulated firmware from opening connections to the
host or being routed anywhere. iptables/ip6tables are stubs; no real firewall
is touched."""

import hashlib
import os
import shutil
import subprocess

import pytest

from firmae import check

pytestmark = pytest.mark.linux

# IPv4: only answers to the host come in, and no ICMP errors (RELATED), which can
# change the host's routes; IPv6 (router advertisements!): nothing
INPUT = {"iptables": "-i {iid}+ -m conntrack ! --ctstate ESTABLISHED -m comment --comment firmae:{iid} -j DROP",
         "ip6tables": "-i {iid}+ -m comment --comment firmae:{iid} -j DROP"}
OLD_INPUT = "-i {iid}+ -m conntrack --ctstate NEW -m comment --comment firmae:{iid} -j DROP"
FORWARD = "-i {iid}+ -m comment --comment firmae:{iid} -j DROP"


@pytest.fixture
def world(repo_root, tmp_path, iptables_stubs):
    root = tmp_path / "FirmAE"
    (root / "scratch" / "7").mkdir(parents=True)
    (root / "scratch" / "17").mkdir()
    shutil.copy(repo_root / "firmae.config", root)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log, state = tmp_path / "log", tmp_path / "rules"
    env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]),
               **iptables_stubs(bindir, log, state))
    env.pop("FIRMAE_DOCKER", None)

    def run(script, **extra):
        return subprocess.run(["bash", "-c", "source ./firmae.config && " + script], cwd=root,
                              env=dict(env, **extra), capture_output=True, text=True, timeout=60)
    return root, run, state, log


def rules(state):
    return sorted(state.read_text().splitlines())


def expected(root, tool, iid):
    iid = "f" + hashlib.sha256(f"{root.resolve()}/{iid}".encode()).hexdigest()[:8]
    return [tool + " INPUT " + INPUT[tool].format(iid=iid), tool + " FORWARD " + FORWARD.format(iid=iid)]


def test_isolate_applies_two_rules_per_family_and_unisolate_removes_them(world):
    root, run, state, _ = world
    res = run("isolate_guest_network 7")
    assert res.returncode == 0, res.stderr
    assert rules(state) == sorted(expected(root, "iptables", 7) + expected(root, "ip6tables", 7))
    assert (root / "scratch/7/isolation").read_text().strip() == "applied: iptables ip6tables"

    assert run("unisolate_guest_network 7", IPT_DROPPED="5").returncode == 0
    assert rules(state) == []
    text = (root / "scratch/7/isolation").read_text()
    assert "dropped (iptables INPUT): 5" in text and "dropped (ip6tables INPUT): 5" in text


def test_isolate_is_idempotent(world):
    root, run, state, _ = world
    run("isolate_guest_network 7; isolate_guest_network 7; isolate_guest_network 7")
    assert len(rules(state)) == 4


def test_other_images_rules_are_untouched(world):
    root, run, state, _ = world
    run("isolate_guest_network 17; isolate_guest_network 7")
    assert len(rules(state)) == 8
    run("unisolate_guest_network 7")
    assert rules(state) == sorted(expected(root, "iptables", 17) + expected(root, "ip6tables", 17))


def test_unisolate_without_rules_is_a_quiet_noop(world):
    root, run, state, _ = world
    res = run("unisolate_guest_network 7; echo done")
    assert res.stdout.strip() == "done" and res.stderr == ""
    assert not (root / "scratch/7/isolation").exists()


def test_half_applied_set_is_rolled_back_and_reported(world):
    root, run, state, _ = world
    res = run("isolate_guest_network 7", IPT_FAIL_FORWARD="1")
    assert res.returncode != 0
    assert rules(state) == []                        # INPUT rule did not stay behind alone
    assert "NOT applied" in res.stderr
    assert (root / "scratch/7/isolation").read_text().startswith("not applied")


def test_missing_iptables_is_fatal(world, tmp_path):
    root, run, state, _ = world
    strict_path = "/usr/bin:/bin"
    if subprocess.run(["bash", "-c", "command -v iptables"], env={"PATH": strict_path},
                      capture_output=True).returncode == 0:
        pytest.skip("iptables lives in /usr/bin on this system")
    res = run("isolate_guest_network 7", PATH=strict_path)
    assert res.returncode != 0
    assert "Error: guest network isolation NOT applied (iptables: not installed)" in res.stderr
    assert (root / "scratch/7/isolation").read_text().startswith("not applied: iptables: not installed")


def test_every_firewall_call_waits_a_bounded_time_for_the_xtables_lock(world):
    """Legacy iptables, while Docker, say, holds the lock: without -w old
    versions fail at once and 1.8.10 waits without a limit."""
    root, run, state, log = world
    assert run("isolate_guest_network 7 && unisolate_guest_network 7 && remove_legacy_network 7").returncode == 0
    calls = log.read_text().splitlines()
    assert {c.split()[3] for c in calls} == {"-I", "-D", "-L"}
    assert all(c.split()[1:3] == ["-w", "5"] for c in calls), calls


def test_the_tools_own_message_is_reported_bounded_and_printable(world):
    root, run, state, _ = world
    message = "Another app is currently holding the xtables lock"
    res = run("isolate_guest_network 7", IPT_FAIL_FORWARD="1", IPT_MESSAGE=message)
    assert res.returncode != 0
    line = "Error: guest network isolation NOT applied (iptables: %s); refusing TAP emulation" % message
    assert res.stderr.splitlines() == [line]
    assert check.KNOWN_CAUSES[0][0].search(res.stderr.encode())       # what firmae/check.py looks for
    assert (root / "scratch/7/isolation").read_text() == "not applied: iptables: %s\n" % message
    res = run("isolate_guest_network 7", IPT_FAIL_FORWARD="1", IPT_MESSAGE="\x1b[31m\n" + "x" * 5000)
    assert res.returncode != 0 and "\x1b" not in res.stderr
    assert len(res.stderr.splitlines()) == 1 and 300 < len(res.stderr) < 450


@pytest.mark.parametrize("states", ["--ctstate NEW", "! --ctstate ESTABLISHED,RELATED"])
def test_rules_of_the_versions_that_dropped_less_are_replaced(world, states):
    root, run, state, _ = world
    prefix = expected(root, "iptables", 7)[0].split("firmae:")[1].split()[0]
    old = OLD_INPUT.replace("--ctstate NEW", states).format(iid=prefix)
    state.write_text("".join("%s INPUT %s\n" % (tool, old)
                             for tool in ("iptables", "ip6tables")))
    assert run("isolate_guest_network 7").returncode == 0
    assert rules(state) == sorted(expected(root, "iptables", 7) + expected(root, "ip6tables", 7))


def test_ipv6_is_switched_off_per_device_where_proc_sys_is_writable(world, tmp_path):
    root, run, _, _ = world
    knob = tmp_path / "conf" / "f0123" / "disable_ipv6"
    knob.parent.mkdir(parents=True)
    knob.write_text("0\n")
    res = run('IPV6_CONF="$CONF"; set -e; disable_ipv6 f0123; disable_ipv6 missing; echo done', CONF=str(tmp_path / "conf"))
    assert res.stdout == "done\n" and res.stderr == ""         # read-only (Docker): the rules must do
    assert knob.read_text() == "1\n"


def test_legacy_rules_of_one_iid_are_removed_and_no_others(world):
    """Versions before tap_prefix tagged the rules firmae:<IID> (tap<IID>_+)."""
    root, run, state, _ = world
    def legacy(iid):
        return ["%s %s" % (tool, r.replace("-i {iid}+", "-i tap%s_+" % iid).format(iid=iid))
                for tool in ("iptables", "ip6tables") for r in ("INPUT " + OLD_INPUT, "FORWARD " + FORWARD)]
    assert run("isolate_guest_network 7").returncode == 0
    current = rules(state)
    # 7 twice, and once more half a set
    state.write_text("\n".join(current + legacy(7) * 2 + legacy(7)[:1] + legacy(17) + legacy(77)) + "\n")
    assert run("remove_legacy_network 7").returncode == 0
    assert rules(state) == sorted(current + legacy(17) + legacy(77))
    for bad in ("", ".", "7.*", "7 8"):
        assert run('remove_legacy_network "$BAD"', BAD=bad).returncode != 0
    assert rules(state) == sorted(current + legacy(17) + legacy(77))


def test_release_emulation_removes_the_rules(world):
    root, run, state, _ = world
    run("isolate_guest_network 7")
    assert len(rules(state)) == 4
    res = run("QEMU_STOP_GRACE=1; release_emulation 7")
    assert res.returncode == 0, res.stderr
    assert rules(state) == []


def test_emulate_sh_isolates_before_the_network_and_qemu(repo_root):
    """Structure of scripts/emulate.sh (the former run.sh template); the
    runtime order is checked in test_generated_run_sh.py and, against the old
    script, in test_emulate_equivalence.py."""
    out = (repo_root / "scripts" / "emulate.sh").read_text()
    assert out.index('    isolate_guest_network "$IID" || exit 1') < out.index("\nstart_net\n") \
        < out.index('"${QEMU}" "${QEMU_ARGS[@]}" &')
    cleanup = out[out.index("cleanup () {"):out.index("trap cleanup EXIT")]
    assert cleanup.index("        stop_net\n") < cleanup.index('unisolate_guest_network "$IID"')


def test_failed_ipv6_rolls_back_ipv4_and_refuses_to_start(world):
    root, run, state, _ = world
    res = run("ip6tables() { return 1; }; isolate_guest_network 7")
    assert res.returncode != 0 and "ip6tables: failed without a message" in res.stderr
    assert rules(state) == []
    assert "ip6tables" in (root / "scratch/7/isolation").read_text()


def test_same_iid_in_two_installations_has_distinct_rules(world, tmp_path):
    root, run, state, _ = world
    other = tmp_path / "second installation"
    other.mkdir()
    assert run('isolate_guest_network 7 && FIRMAE_DIR="$OTHER" isolate_guest_network 7',
               OTHER=str(other)).returncode == 0
    assert len(rules(state)) == 8
    assert run('FIRMAE_DIR="$OTHER" unisolate_guest_network 7', OTHER=str(other)).returncode == 0
    assert rules(state) == sorted(expected(root, "iptables", 7) + expected(root, "ip6tables", 7))
