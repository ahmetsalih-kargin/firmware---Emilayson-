"""scripts/inferFile.sh, run for real (chroot, /bash-static, /busybox) on small
trees: a firmware file name or kernel string is never evaluated, and normal
firmware gives the init candidates it always gave. Without root the chroot is
made in a user namespace; skipped where that is not allowed."""

import os
import shutil
import subprocess
import sys

import pytest

pytestmark = pytest.mark.linux

ENV = {"PATH": "/firmadyne/nopath", "HOME": "/", "SHELL": "/bin/sh", "LC_ALL": "C",
       "FIRMAE_BOOT": "true", "FIRMAE_ETC": "true"}
LAST = "/firmadyne/preInit.sh"
# evaluated anywhere, this leaves /PWNED in the image
EVIL = "$(. x)"
PAYLOAD = "echo > /PWNED\n"


def _chroot(tools, root):
    return (([] if os.geteuid() == 0 else [tools["unshare"], "--user", "--map-root-user"])
            + [tools["chroot"], str(root)])


@pytest.fixture(scope="module")
def static_tools():
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux only")
    tools = {n: shutil.which(n) for n in ("busybox", "bash-static", "chroot", "unshare", "timeout")}
    if None in tools.values():
        pytest.skip("needs busybox-static, bash-static, chroot, unshare and timeout")
    if subprocess.run(_chroot(tools, "/") + ["/bin/true"], capture_output=True).returncode:
        pytest.skip("no chroot here (user namespaces are restricted)")
    return tools


@pytest.fixture
def firmware(tmp_path, repo_root, static_tools):
    return Firmware(tmp_path / "image", repo_root, static_tools)


class Firmware:
    def __init__(self, root, repo_root, tools):
        self.root, self.tools = root, tools
        for d in ("firmadyne", "bin", "sbin", "usr/sbin", "etc/init.d"):
            (root / d).mkdir(parents=True)
        for n in ("busybox", "bash-static"):
            shutil.copy(tools[n], str(root / n))
        shutil.copy(str(repo_root / "scripts/inferFile.sh"), str(root / "inferFile.sh"))

    def file(self, rel, data="#!/bin/sh\n"):
        p = os.path.join(str(self.root), rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(data)

    def link(self, rel, target):
        os.symlink(target, str(self.root / rel))

    def found(self):
        """What `busybox find` prints, in its order (directory order)."""
        out = subprocess.run([self.tools["busybox"], "find", str(self.root), "-name", "preinitMT", "-o",
                              "-name", "preinit", "-o", "-name", "rcS"], capture_output=True, text=True, check=True)
        return [line[len(str(self.root)):] for line in out.stdout.splitlines()]

    def infer(self, **env):
        """The candidates in /firmadyne/init, without the preInit.sh line."""
        r = subprocess.run([self.tools["timeout"], "-s", "KILL", "20"]          # and its children
                           + _chroot(self.tools, self.root) + ["/bash-static", "/inferFile.sh"],
                           env=dict(ENV, **env), stdin=subprocess.DEVNULL, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        lines = (self.root / "firmadyne/init").read_bytes().decode("utf-8", "surrogateescape").split("\n")
        assert lines[-2:] == [LAST, ""]
        return lines[:-2]

    def pwned(self):
        return os.path.lexists(str(self.root / "PWNED"))


# ---------------------------------------------------------------- hostile names

def test_names_that_are_patterns_do_not_reach_test_v(firmware):
    """Reproduced on the old script: each unquoted use expanded one name of the
    chain to the next; the last one became `[ -d + -o -v 'arr[$(. x)]' ]`, and
    `test -v` evaluates the subscript -- commands of the firmware as host root."""
    p4, p3, p2, p1 = "[+a-]*", "[[]+*", "[[][[][]]+*", "[[][[][]][[]*"
    for name in ("+", "-o", "-v", "arr[%s]" % EVIL, p4, p3, p2):
        firmware.file(name, "")
    firmware.file("x", PAYLOAD)
    firmware.file("z %s z/preinit" % p1)
    firmware.file("etc/init.d/rcS")
    assert firmware.infer() == ["/etc/init.d/rcS"]
    assert not firmware.pwned()


HOSTILE_DIRS = ["*", "?tc", "[e]tc", "a b", " ", "-v", "arr[%s]" % EVIL, EVIL, "`. x`", "$HOME", "${x}", "~", "a;b", "a&b", "a|b",
                "a>PWNED", "(a)", "{a,b}", "a'b", 'a"b', "a\\b", "a\tb", "a\nb", "a\n-e\n", "\n", "%s%n", "!!", "caf\udce9", "\u011f", "x=y"]


def test_hostile_directory_names(firmware):
    for d in HOSTILE_DIRS:
        firmware.file("w/%s/preinit" % d)
        firmware.link("w/%s/rcS" % d, "/nowhere")           # the branch that looks for a program
    firmware.file("x", PAYLOAD)
    firmware.file("bin/tool", "rcS %s" % EVIL)
    firmware.file("bin/%s" % EVIL, "rcS")
    got = firmware.infer()
    # quoted, these characters are harmless; everything else is dropped
    sane = [d for d in HOSTILE_DIRS if d in ("-v", "~", "%s%n", "x=y")]
    assert sorted(got) == sorted("/w/%s/%s" % (d, n) for d in sane for n in ("preinit", "rcS"))
    assert not firmware.pwned()


def test_hostile_kernel_strings(firmware):
    firmware.file("x", PAYLOAD)
    firmware.file("bin/tool", "-f x rcS preinit linuxrc")
    firmware.file("kernelInit", "".join("init=/%s\n" % s for s in (
        EVIL, "`.\tx`", "etc/*", "?in/tool", "arr[%s]" % EVIL, "-o", "-f", "--help", "a;. x", "bin/../bin/tool", "\\x41", "'", '"')))
    # /-o, /-f: absent, "looked up" by name in the binaries like any other
    assert firmware.infer() == ["/-f", "/bin/../bin/tool"]
    assert not firmware.pwned()
    assert os.readlink(str(firmware.root / "-f")) == "/bin/tool"


def test_relative_candidate_is_not_accepted(firmware):
    firmware.file("kernelInit", "root=bin/tool;init=/linuxrc\n")
    firmware.file("bin/tool", "bin/tool tool")
    assert firmware.infer() == []


def test_a_name_is_looked_up_literally(firmware):
    """`.` and `+` of a name are no operators, neither to the grep that tests
    nor to the one that picks the program."""
    firmware.file("kernelInit", "init=/etc/a.b\ninit=/etc/c+d\ninit=/etc/e.f+g\n")
    firmware.file("bin/decoy", "\x7fELF\0aXb\0ccd\0eXffg\0")
    assert firmware.infer() == []
    firmware.file("sbin/tool", "\x7fELF\0a.b\0c+d\0e.f+g\0")
    os.unlink(str(firmware.root / "firmadyne/init"))
    assert firmware.infer() == ["/etc/a.b", "/etc/c+d", "/etc/e.f+g"]
    assert {os.readlink(str(firmware.root / "etc" / n)) for n in ("a.b", "c+d", "e.f+g")} == {"/sbin/tool"}


@pytest.mark.parametrize("name", [".+.+.+Z", "." * 250 + "Z", "." * 60000 + "Z"], ids=["quantifiers", "dots", "too long"])
def test_lookup_time_does_not_explode(firmware, name):
    """As a pattern, the first name took about 50 s on this one line (infer() gives up after 20)."""
    firmware.file("kernelInit", "init=/%s\n" % name)
    firmware.file("bin/tool", "\x7fELF\0" + "." * (200 << 10) + "\0")
    assert firmware.infer() == []


# ---------------------------------------------------------------- normal firmware
# these pass with the old script as well

def test_normal_firmware_gives_the_same_candidates_in_the_same_order(firmware):
    firmware.file("kernelInit", "init=/etc/preinit\nrdinit=/sbin/init\nnoinitrd init=/etc/preinit\ninit=/etc/gone\n")
    firmware.file("etc/preinit")
    firmware.file("sbin/init", "\x7fELF")
    firmware.file("init")
    firmware.file("etc/init.d/rcS")
    firmware.file("usr/etc/rcS")
    firmware.file("opt/fw_1.0-r2,b@x+y/preinitMT")
    (firmware.root / "lib/preinit").mkdir(parents=True)        # a directory (OpenWrt): not a candidate
    found = [f for f in firmware.found() if f not in ("/etc/preinit", "/lib/preinit")]
    assert sorted(found) == ["/etc/init.d/rcS", "/opt/fw_1.0-r2,b@x+y/preinitMT", "/usr/etc/rcS"]
    assert firmware.infer() == ["/etc/preinit", "/sbin/init", "/init"] + found


def test_missing_program_is_linked_to_the_binary_that_names_it(firmware):
    firmware.file("kernelInit", "init=/etc/preinit init=/linuxrc\n")
    firmware.file("bin/busybox", "\x7fELF\0linuxrc\0")
    firmware.file("sbin/rc", "\x7fELF\0preinit\0init\0")
    firmware.link("etc/preinit", "/tmp/not/there")
    assert firmware.infer() == ["/etc/preinit", "/linuxrc"]
    assert os.readlink(str(firmware.root / "etc/preinit")) == "/sbin/rc"
    assert os.readlink(str(firmware.root / "linuxrc")) == "/bin/busybox"


def test_no_candidates_and_boot_off(firmware):
    assert firmware.infer() == []
    firmware.file("etc/init.d/rcS")
    os.unlink(str(firmware.root / "firmadyne/init"))
    assert firmware.infer(FIRMAE_BOOT="false") == []


def test_service_is_still_inferred(firmware):
    firmware.file("usr/sbin/httpd")
    firmware.infer()
    assert (firmware.root / "firmadyne/service").read_text() == "/usr/sbin/httpd"
    assert (firmware.root / "firmadyne/service_name").read_text() == "httpd"
