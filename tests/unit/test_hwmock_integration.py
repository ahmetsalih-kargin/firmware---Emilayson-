"""libhwmock integration (FIRMAE_HWMOCK): host config, installation into the
image (firmae/image.py), the init wrapper (scripts/hwinit.sh) and the init
decision of scripts/makeNetwork.py, and the [hwmock] lines in
firmae.hwserial / hwprofile / hwreport.

No root, no loop device, no QEMU: image.py runs against the recording fake of
test_image_py.World, makeNetwork's inferNetwork against stubbed mount/emulation
(as in test_makenetwork_security), the wrapper with a host sh in a temp root.
"""

import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

from firmae import hwprofile, hwreport, hwserial, qemu
from scripts import makeNetwork as mn

LINUX = sys.platform.startswith("linux")
if LINUX:
    from firmae import image
    from test_image_py import LOOP, OLD_HEADINGS, OLD_SEQUENCE, World, _fake_image, _tree
else:                                   # O_NOFOLLOW & co. do not exist on Windows
    image = None

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WRAPPER = os.path.join(REPO, "scripts", "hwinit.sh")
needs_linux = pytest.mark.linux

HWMOCK_FILES = ("firmadyne/libhwmock.so", "firmadyne/hwinit.sh", "firmadyne/hwmock.conf")


# =========================================================== host config

GOOD = [(None, False), ("", False), ("0", False), ("1", True)]
BAD = ["2", "true", "yes", "on", " 1", "1 ", "1\n", "01", "-1", "1;rm -rf /", "\x001"]


@pytest.mark.parametrize("value,expected", GOOD)
def test_makenetwork_accepts_only_0_and_1(value, expected):
    env = {} if value is None else {"FIRMAE_HWMOCK": value}
    assert mn.hwmockEnabled(env) is expected


@pytest.mark.parametrize("value", BAD)
def test_makenetwork_refuses_other_values(value):
    with pytest.raises(mn.HwmockError, match="FIRMAE_HWMOCK must be 0 or 1"):
        mn.hwmockEnabled({"FIRMAE_HWMOCK": value})


@needs_linux
@pytest.mark.parametrize("value,expected", GOOD)
def test_image_accepts_only_0_and_1(value, expected):
    env = {} if value is None else {"FIRMAE_HWMOCK": value}
    assert image.hwmock_enabled(env) is expected


@needs_linux
@pytest.mark.parametrize("value", BAD)
def test_image_refuses_other_values(value):
    with pytest.raises(image.ImageError, match="FIRMAE_HWMOCK must be 0 or 1"):
        image.hwmock_enabled({"FIRMAE_HWMOCK": value})


def test_firmae_config_documents_the_switch():
    with open(os.path.join(REPO, "firmae.config"), encoding="utf-8") as f:
        text = f.read()
    assert "FIRMAE_HWMOCK" in text and "make -C sources/libhwmock install" in text
    # documentation only: firmae.config never sets it (the environment does)
    assert not any(l.startswith(("FIRMAE_HWMOCK=", "export FIRMAE_HWMOCK")) for l in text.splitlines())


# =========================================================== image.py

@pytest.fixture
def world(tmp_path, repo_root, monkeypatch):
    if not LINUX:
        pytest.skip("Linux only")
    w = World(tmp_path, repo_root)
    w.cfg.FIRMAE_DIR = str(tmp_path / "fa")
    (tmp_path / "fa" / "binaries").mkdir(parents=True)
    w.lib = tmp_path / "fa" / "binaries" / "libhwmock.so.mipsel"
    w.lib.write_bytes(b"\x7fELF libhwmock mipsel\n")
    w.lib.chmod(0o644)
    monkeypatch.setattr(image, "run", w.run)
    monkeypatch.setattr(image, "is_mounted", lambda p: w.mounted)
    monkeypatch.setattr(image.time, "sleep", lambda s: None)
    real_which = image.shutil.which
    monkeypatch.setattr(image.shutil, "which",
                        lambda n: str(w.bin / n) if n in ("busybox", "bash-static") else real_which(n))
    devices = []

    def char_device(dir_fd, name, mode, major, minor):    # mknod needs root
        image.remove_entry(dir_fd, name, name)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
        os.close(fd)
        devices.append((name, mode, major, minor))
    monkeypatch.setattr(image, "make_char_device", char_device)
    w.devices = devices
    monkeypatch.setenv("USER", "root")
    monkeypatch.delenv("FIRMAE_HWMOCK", raising=False)
    monkeypatch.delenv("FIRMAE_HWMOCK_CONF", raising=False)
    return w


def _mode(p):
    return stat.S_IMODE(os.lstat(str(p)).st_mode)


def _build_tree(world, tmp_path, name, monkeypatch, value):
    """Build once with FIRMAE_HWMOCK=value (None: unset) in a fresh work dir;
    returns (calls, tree of the image)."""
    if value is None:
        monkeypatch.delenv("FIRMAE_HWMOCK", raising=False)
    else:
        monkeypatch.setenv("FIRMAE_HWMOCK", value)
    world.calls.clear()
    world.make_tarball({"etc/rcS": b"#!/bin/sh\n", "bin/sh": b"sh\n", "sbin/init": b"init\n"})
    world.build()
    tree = _tree(world.mnt)
    dest = tmp_path / name
    shutil.move(str(world.work), str(dest))
    return list(world.calls), tree


@needs_linux
def test_default_off_builds_exactly_what_it_built_before(world, tmp_path, monkeypatch, capsys):
    calls_unset, unset = _build_tree(world, tmp_path, "unset", monkeypatch, None)
    out = capsys.readouterr().out
    calls_zero, zero = _build_tree(world, tmp_path, "zero", monkeypatch, "0")
    calls_empty, empty = _build_tree(world, tmp_path, "empty", monkeypatch, "")
    assert calls_unset == calls_zero == calls_empty == ["binaries"] + OLD_SEQUENCE
    assert [l for l in out.splitlines() if l.startswith("----")] == OLD_HEADINGS
    assert unset == zero == empty
    for f in HWMOCK_FILES + ("firmadyne/hwinit.target",):
        assert f not in unset


@needs_linux
def test_default_off_ignores_a_table_override(world, tmp_path, monkeypatch):
    """FIRMAE_HWMOCK_CONF without FIRMAE_HWMOCK=1 is not even read."""
    monkeypatch.setenv("FIRMAE_HWMOCK_CONF", str(tmp_path / "does-not-exist"))
    _, tree = _build_tree(world, tmp_path, "off", monkeypatch, None)
    assert not any(f in tree for f in HWMOCK_FILES)


@needs_linux
def test_on_adds_exactly_the_three_files(world, tmp_path, monkeypatch):
    calls_off, off = _build_tree(world, tmp_path, "off", monkeypatch, None)
    calls_on, on = _build_tree(world, tmp_path, "on", monkeypatch, "1")
    assert calls_on == calls_off                 # same steps, same order
    assert set(on) - set(off) == set(HWMOCK_FILES)
    assert {k: v for k, v in on.items() if k not in HWMOCK_FILES} == off
    fdir = tmp_path / "on" / "image" / "firmadyne"
    assert (fdir / "libhwmock.so").read_bytes() == world.lib.read_bytes()
    assert _mode(fdir / "libhwmock.so") & 0o111
    with open(WRAPPER, "rb") as f:
        assert (fdir / "hwinit.sh").read_bytes() == f.read()
    assert _mode(fdir / "hwinit.sh") == 0o755
    assert (fdir / "hwmock.conf").read_bytes() == image.HWMOCK_DEFAULT_CONF
    assert _mode(fdir / "hwmock.conf") == 0o644


def test_default_table_mocks_only_the_watchdog():
    if not LINUX:
        pytest.skip("Linux only")
    rules = [l.split() for l in image.HWMOCK_DEFAULT_CONF.decode().splitlines()
             if l.strip() and not l.lstrip().startswith("#")]
    assert rules == [["/dev/watchdog*", "watchdog"], ["/dev/wdt*", "watchdog"],
                     ["/dev/misc/watchdog", "watchdog"]]
    for kind in ("gpio", "i2c", "spi"):            # present, but only as comments
        assert any(l.startswith("# /dev/") and l.endswith(" " + kind)
                   for l in image.HWMOCK_DEFAULT_CONF.decode().splitlines())
    image.check_hwmock_conf(image.HWMOCK_DEFAULT_CONF, "default")
    # inline comments and the library's own example table are accepted
    image.check_hwmock_conf(b"/dev/watchdog watchdog timeout=30 # keep\n   # x\n", "x")
    example = os.path.join(REPO, "sources", "libhwmock", "hwmock.conf")
    if os.path.isfile(example):
        with open(example, "rb") as f:
            image.check_hwmock_conf(f.read(), example)


@needs_linux
def test_firmae_etc_false_edits_the_wrapper_shebang_too(world, monkeypatch):
    world.cfg.FIRMAE_ETC = "false"
    monkeypatch.setenv("FIRMAE_HWMOCK", "1")
    world.build()
    new = (world.mnt / "firmadyne" / "hwinit.sh").read_bytes()
    with open(WRAPPER, "rb") as f:
        orig = f.read()
    assert orig.startswith(b"#!/firmadyne/sh\n")
    assert new == b"#!/bin/sh\n" + orig.split(b"\n", 1)[1]


@needs_linux
def test_missing_library_fails_before_anything_is_built(world, monkeypatch):
    world.lib.unlink()
    monkeypatch.setenv("FIRMAE_HWMOCK", "1")
    with pytest.raises(image.ImageError) as e:
        world.build()
    assert "make -C sources/libhwmock install" in str(e.value)
    assert "libhwmock.so.mipsel" in str(e.value)
    assert world.calls == ["binaries"]


@needs_linux
def test_invalid_switch_fails_before_anything_runs(world, monkeypatch):
    monkeypatch.setenv("FIRMAE_HWMOCK", "yes")
    with pytest.raises(image.ImageError, match="FIRMAE_HWMOCK"):
        world.build()
    assert world.calls == []


@needs_linux
def test_table_override_is_installed(world, tmp_path, monkeypatch):
    conf = tmp_path / "my.conf"
    conf.write_bytes(b"# mine\n/dev/gpio* gpio value=1\n\n/dev/watchdog watchdog\n")
    monkeypatch.setenv("FIRMAE_HWMOCK", "1")
    monkeypatch.setenv("FIRMAE_HWMOCK_CONF", str(conf))
    world.build()
    assert (world.mnt / "firmadyne/hwmock.conf").read_bytes() == conf.read_bytes()


@needs_linux
@pytest.mark.parametrize("content,why", [
    (b"/dev/watchdog watchdog\n" + b"#" * 8192, "larger than 8192"),
    (b"/dev/watchdog watchdog\x00\n", "plain ASCII"),
    (b"/dev/watchdog watchdog\n\xff\xfe\n", "plain ASCII"),
    (b"/dev/watchdog\n", "line 1"),
    (b"dev/watchdog watchdog\n", "line 1"),
    (b"# ok\n/dev/x flux\n", "line 2"),
    (b"/dev/x null novalue\n", "line 1"),
    (b"/dev/x null =1\n", "line 1"),
    (b"/dev/*x null\n", "line 1"),
    (b"/dev/" + b"x" * 130 + b" null\n", "line 1"),
    (b"/dev/x null " + b"a=1 " * 70 + b"\n", "line 1"),
    (b"".join(b"/dev/x%d null\n" % i for i in range(33)), "at most 32"),
])
def test_bad_table_override_is_refused_early(world, tmp_path, monkeypatch, content, why):
    conf = tmp_path / "bad.conf"
    conf.write_bytes(content)
    monkeypatch.setenv("FIRMAE_HWMOCK", "1")
    monkeypatch.setenv("FIRMAE_HWMOCK_CONF", str(conf))
    with pytest.raises(image.ImageError, match=why):
        world.build()
    assert world.calls == ["binaries"]


@needs_linux
@pytest.mark.parametrize("rule", [
    b"/dev/i2c-0 i2c fill=abc", b"/dev/i2c-0 i2c fill=", b"/dev/i2c-0 i2c fill=256",
    b"/dev/i2c-0 i2c fill=0x100", b"/dev/watchdog watchdog timeout=0",
    b"/dev/watchdog watchdog timeout=65536", b"/dev/gpio gpio value=1234567890",
    b"/dev/gpio gpio value=0x123456789", b"/dev/gpio gpio value=0x", b"/dev/gpio gpio value=-1",
    b"/dev/gpio gpio colour=red", b"/dev/gpio gpio =1", b"/dev/gpio gpio value",
    b"/dev/a null\r/dev/b gpio",            # a lone CR is a blank, not a line break
    b"/dev/x*y null", b"/dev/** null", b"/dev/x", b"dev/x null", b"/dev/x Null",
    b"/" + b"p" * 128 + b" null",
])
def test_conf_rules_libhwmock_would_drop_are_refused(rule):
    with pytest.raises(image.ImageError, match="line 1: .*libhwmock would ignore"):
        image.check_hwmock_conf(rule + b"\n", "t")


@needs_linux
@pytest.mark.parametrize("data", [
    b"/dev/i2c-0 i2c fill=0xff\n", b"/dev/i2c-0 i2c fill=255\n", b"/dev/i2c-0 i2c fill=0XFF\n",
    b"/dev/watchdog watchdog timeout=65535\n", b"/dev/watchdog watchdog timeout=1\n",
    b"/dev/gpio gpio value=0xFFFFFFFF\n", b"/dev/gpio gpio value=999999999\n",
    b"/dev/gpio gpio colour=5\n",                          # unknown key, numeric value: ignored
    b"/dev/watchdog watchdog\r\n/dev/wdt* watchdog\r\n",  # CRLF file
    b"/dev/watchdog\twatchdog # comment\n#x\n\n   \n",
    b"/" + b"p" * 126 + b" null\n", b"/" + b"p" * 126 + b"* null\n",   # PAT_MAX-1 characters
    b"/dev/watchdog watchdog",                               # last line without LF, short file
    b"# " + b"c" * 300 + b"\n/dev/x null\n",               # long comment lines are harmless
])
def test_conf_tables_libhwmock_reads_fully_are_accepted(data):
    assert image.check_hwmock_conf(data, "t") == data


@needs_linux
def test_conf_of_exactly_8_kib_must_end_with_a_newline():
    body = b"/dev/watchdog watchdog\n"
    filler = b"#" * (image.HWMOCK_CONF_MAX - len(body) - len(b"/dev/x null") - 1) + b"\n"
    cut = filler + body + b"/dev/x null"
    assert len(cut) == image.HWMOCK_CONF_MAX
    with pytest.raises(image.ImageError, match="end the file with a newline"):
        image.check_hwmock_conf(cut, "t")
    ok = filler[1:] + body + b"/dev/x null\n"
    assert len(ok) == image.HWMOCK_CONF_MAX
    image.check_hwmock_conf(ok, "t")


@needs_linux
@pytest.mark.parametrize("kind", ["missing", "directory", "fifo"])
def test_table_override_must_be_a_regular_file(world, tmp_path, monkeypatch, kind):
    conf = tmp_path / "c"
    if kind == "directory":
        conf.mkdir()
    elif kind == "fifo":
        os.mkfifo(str(conf))                     # must not block
    monkeypatch.setenv("FIRMAE_HWMOCK", "1")
    monkeypatch.setenv("FIRMAE_HWMOCK_CONF", str(conf))
    with pytest.raises(image.ImageError, match="FIRMAE_HWMOCK_CONF"):
        world.build()
    assert world.calls == ["binaries"]


@needs_linux
@pytest.mark.parametrize("name", ["libhwmock.so", "hwinit.sh", "hwmock.conf"])
def test_install_never_writes_through_a_planted_symlink(world, tmp_path, name):
    img = _fake_image(tmp_path, "img")
    os.symlink(str(world.host / "victim"), str(img / "firmadyne" / name))
    image.setup_firmadyne(str(img), world.binaries, world.cfg.SCRIPT_DIR, False,
                          (str(world.lib), image.HWMOCK_DEFAULT_CONF))
    assert (world.host / "victim").read_bytes() == b"host data\n"
    p = img / "firmadyne" / name
    assert p.is_file() and not p.is_symlink()


@needs_linux
def test_install_stays_inside_a_symlinked_firmadyne(world, tmp_path):
    img = _fake_image(tmp_path, "img")
    (img / "firmadyne").rmdir()
    (img / "elsewhere").mkdir()
    os.symlink("/elsewhere", str(img / "firmadyne"))       # re-rooted at the image
    image.setup_firmadyne(str(img), world.binaries, world.cfg.SCRIPT_DIR, True,
                          (str(world.lib), image.HWMOCK_DEFAULT_CONF))
    assert (img / "elsewhere" / "hwinit.sh").is_file()


@needs_linux
def test_setup_without_hwmock_is_the_old_four_argument_call(world, tmp_path):
    a, b = _fake_image(tmp_path, "a"), _fake_image(tmp_path, "b")
    image.setup_firmadyne(str(a), world.binaries, world.cfg.SCRIPT_DIR, True)
    image.setup_firmadyne(str(b), world.binaries, world.cfg.SCRIPT_DIR, True, None)
    assert _tree(a) == _tree(b)


# =========================================================== init decision table

PRODUCED = ["init=/firmadyne/preInit.sh", "rdinit=/firmadyne/preInit.sh"]


def test_decision_table():
    assert mn.hwmockInit("init=/firmadyne/preInit.sh") == ("init=/firmadyne/hwinit.sh",
                                                           "/firmadyne/preInit.sh")
    assert mn.hwmockInit("rdinit=/firmadyne/preInit.sh") == ("init=/firmadyne/hwinit.sh", "")
    # any other init= is wrapped the same way; rdinit= always means "default order"
    assert mn.hwmockInit("init=/usr/sbin/procd_init.sh") == (mn.HWMOCK_INIT, "/usr/sbin/procd_init.sh")
    assert mn.hwmockInit("rdinit=/usr/sbin/whatever.sh") == (mn.HWMOCK_INIT, "")
    assert mn.KERNEL_DEFAULT_INITS == ("/sbin/init", "/etc/init", "/bin/init", "/bin/sh")


@pytest.mark.parametrize("value", ["init=/a", "init=/sbin/in", "init=/firmadyne/hwinit.sh",
                                   "init=relative", "init=/x y", "init=/x;reboot", "", None,
                                   "console=ttyS0", "init=/x\n"])
def test_decision_table_refuses(value):
    with pytest.raises(mn.UnsafeValue):
        mn.hwmockInit(value)


def test_the_inits_makenetwork_produces_are_the_two_of_the_table():
    """inferNetwork has exactly these two literals (rd stripped for ELF inits)."""
    with open(os.path.join(REPO, "scripts", "makeNetwork.py"), encoding="utf-8") as f:
        src = f.read()
    assert src.count('qemuInitValue = "rdinit=/firmadyne/preInit.sh"') == 1
    assert src.count("qemuInitValue = qemuInitValue[2:]  # remove 'rd'") == 1


@pytest.mark.parametrize("value", PRODUCED)
def test_wrapped_init_is_never_longer(value):
    assert len(mn.hwmockInit(value)[0]) <= len(value)


@pytest.mark.parametrize("arch", ["armel", "mipseb", "mipsel"])
@pytest.mark.parametrize("value", PRODUCED)
@pytest.mark.parametrize("flags", ["true", "false"])
def test_initial_emulation_cmdline_does_not_grow(arch, value, flags):
    def append(init):
        argv = qemu.build_initial_argv(arch, "12345", init, firmae_net=flags, firmae_nvram=flags,
                                       firmae_kernel=flags, firmae_etc=flags,
                                       binary_dir="/b/", scratch_dir="/s")
        return argv[argv.index("-append") + 1]
    before, after = append(value), append(mn.hwmockInit(value)[0])
    assert len(after) <= len(before)
    assert after == before.replace(value, mn.HWMOCK_INIT)
    assert mn.HWMOCK_INIT.split()[0] in after.split()


def test_final_emulation_cmdline_carries_qemu_init_once():
    """emulate.sh puts QEMU_INIT of emulation.conf into -append exactly once
    and adds nothing for hwmock: no growth beyond the shorter init value."""
    with open(os.path.join(REPO, "scripts", "emulate.sh"), encoding="utf-8") as f:
        src = f.read()
    appends = [l for l in src.splitlines() if "-append" in l]
    assert len(appends) == 1 and appends[0].count("${QEMU_INIT}") == 1
    assert "HWMOCK" not in src


def test_emulation_conf_accepts_the_wrapper_init(firmae_env):
    net = [("192.168.0.1", "eth0", None, None, "br0")]
    text = mn.qemuCmd(1, net, [], "normal", "mips", "el", mn.HWMOCK_INIT, False)
    assert "QEMU_INIT=init=/firmadyne/hwinit.sh\n" in text
    assert mn.parseEmulation(text)["qemu_init"] == mn.HWMOCK_INIT


# =========================================================== makeNetwork.inferNetwork

def _log_line(msg):
    return "[%12s] firmadyne: %s" % ("1.000000", msg)


@pytest.fixture
def infer(tmp_path, monkeypatch, firmae_env):
    """inferNetwork() with mount, `file`, emulation and inferDefault stubbed."""
    t = tmp_path / "scratch" / "1"
    (t / "image" / "firmadyne").mkdir(parents=True)
    (t / "image" / "etc").mkdir()
    host = tmp_path / "host"
    host.mkdir()
    (host / "victim").write_bytes(b"host data\n")
    calls = []
    st = {"file": b"POSIX shell script, ASCII text\n"}
    monkeypatch.delenv("FIRMAE_HWMOCK", raising=False)
    monkeypatch.setattr(mn, "SCRATCHDIR", str(t.parent))
    monkeypatch.setattr(mn, "SCRIPTDIR", "/nonexistent")
    monkeypatch.setattr(mn, "mountImage", lambda d: calls.append("mount") or "/dev/loop9p1")
    monkeypatch.setattr(mn, "umountImage", lambda d, l: calls.append("umount"))
    monkeypatch.setattr(mn.subprocess, "check_output", lambda argv, **kw: st["file"])

    def emulate(argv, timeout, **kw):
        if argv[0].endswith("inferDefault.py"):
            calls.append("inferDefault")
            return 0, False
        calls.append(("emulate", argv[1:]))
        (t / "qemu.initial.serial.log").write_bytes(
            (_log_line("__inet_insert_ifa[PID: 1 (ip)]: device:eth0 ifa:0x0100a8c0") + "\n").encode())
        return 0, True
    monkeypatch.setattr(mn, "run_with_timeout", emulate)
    (t / "image/etc/rcS").write_bytes(b"#!/bin/sh\n")
    (t / "image/firmadyne/preInit.sh").write_bytes(b"#!/firmadyne/sh\n")
    return t, host, calls, st, monkeypatch


def _hwmock_image(t):
    for name in mn.HWMOCK_IMAGE_FILES:
        (t / "image/firmadyne" / name).write_bytes(b"x\n")


def _emulated_init(calls):
    return [c[1][1] for c in calls if isinstance(c, tuple)]


@pytest.mark.parametrize("init,file_type,expected", [
    ("/etc/rcS", b"POSIX shell script, ASCII text\n", "rdinit=/firmadyne/preInit.sh"),
    ("/sbin/init", b"ELF 32-bit MSB executable, MIPS\n", "init=/firmadyne/preInit.sh"),
    ("/firmadyne/preInit.sh", b"a /firmadyne/sh script\n", "rdinit=/firmadyne/preInit.sh"),
])
def test_default_off_init_is_unchanged(infer, init, file_type, expected):
    t, _, calls, st, _ = infer
    st["file"] = file_type
    _hwmock_image(t)                    # even an image built with hwmock: env decides
    res = mn.inferNetwork(1, "mips", "el", init)
    assert res[0] == expected
    assert _emulated_init(calls) == [expected]
    assert not (t / "image/firmadyne/hwinit.target").exists()


@pytest.mark.parametrize("init,file_type,target", [
    ("/etc/rcS", b"POSIX shell script, ASCII text\n", b"\n"),
    ("/sbin/init", b"ELF 32-bit MSB executable, MIPS\n", b"/firmadyne/preInit.sh\n"),
    ("/sbin/init", b"symbolic link to busybox\n", b"/firmadyne/preInit.sh\n"),
    ("/firmadyne/preInit.sh", b"a /firmadyne/sh script\n", b"\n"),
])
def test_hwmock_wraps_initial_and_final_init(infer, init, file_type, target):
    t, _, calls, st, mp = infer
    st["file"] = file_type
    _hwmock_image(t)
    mp.setenv("FIRMAE_HWMOCK", "1")
    res = mn.inferNetwork(1, "mips", "el", init)
    assert res[0] == "init=/firmadyne/hwinit.sh"         # -> emulation.conf (final)
    assert _emulated_init(calls) == ["init=/firmadyne/hwinit.sh"]   # initial
    assert (t / "image/firmadyne/hwinit.target").read_bytes() == target


def test_hwmock_on_an_image_built_without_it_fails_clearly(infer):
    t, _, calls, _, mp = infer
    mp.setenv("FIRMAE_HWMOCK", "1")
    with pytest.raises(mn.HwmockError, match="build the image again with FIRMAE_HWMOCK=1"):
        mn.inferNetwork(1, "mips", "el", "/etc/rcS")
    assert calls == ["mount", "umount"]                  # no emulation, unmounted


def test_hwmock_target_is_never_written_through_a_planted_link(infer):
    t, host, calls, _, mp = infer
    _hwmock_image(t)
    (t / "image/firmadyne/hwinit.target").symlink_to(host / "victim")
    mp.setenv("FIRMAE_HWMOCK", "1")
    with pytest.raises(mn.UnsafeImagePath):
        mn.inferNetwork(1, "mips", "el", "/etc/rcS")
    assert (host / "victim").read_bytes() == b"host data\n"
    assert calls == ["mount", "umount"]


def test_hwmock_marker_is_written_only_with_hwmock(infer):
    t, _, _, _, mp = infer
    _hwmock_image(t)
    mn.inferNetwork(1, "mips", "el", "/etc/rcS")
    assert not (t / mn.HWMOCK_MARKER).exists()
    mp.setenv("FIRMAE_HWMOCK", "1")
    mn.inferNetwork(1, "mips", "el", "/etc/rcS")
    assert (t / mn.HWMOCK_MARKER).read_bytes() == b"1\n"
    assert mn.HWMOCK_MARKER == hwserial.HWMOCK_MARKER


def test_process_removes_a_stale_marker(infer):
    t, _, _, _, mp = infer
    (t / "init").write_text("/etc/rcS\n")
    (t / mn.HWMOCK_MARKER).write_text("1\n")
    mp.setattr(mn, "inferNetwork", lambda *a: None)          # no usable candidate
    assert mn.process(1, "mips", "el", False, str(t / "run.sh")) is False
    assert not (t / mn.HWMOCK_MARKER).exists()


def test_open_image_file_never_truncates_before_the_check(tmp_path, monkeypatch):
    f = tmp_path / "f"
    f.write_bytes(b"old content\n")
    seen = []
    real_open = os.open

    def spy(path, flags, *a, **kw):
        seen.append(flags)
        return real_open(path, flags, *a, **kw)
    monkeypatch.setattr(mn.os, "open", spy)
    with mn.openImageFile(str(f), "wb") as out:
        out.write(b"new\n")
    assert f.read_bytes() == b"new\n"
    assert seen and not seen[0] & os.O_TRUNC
    fifo = tmp_path / "fifo"
    os.mkfifo(str(fifo))
    with pytest.raises((mn.UnsafeImagePath, OSError)):       # ENXIO: no reader; never blocks
        mn.openImageFile(str(fifo), "wb")
    # a guest-planted character device: refused after fstat, and ftruncate
    # (the only truncation left) is never reached
    calls = []
    monkeypatch.setattr(mn.os, "ftruncate", lambda fd, n: calls.append(n))
    with pytest.raises(mn.UnsafeImagePath):
        mn.openImageFile("/dev/null", "wb")
    assert calls == []


def test_invalid_switch_stops_makenetwork_main(monkeypatch):
    monkeypatch.setattr(mn, "getWorkDir", lambda: "/w")
    monkeypatch.setattr(mn, "process", lambda *a: pytest.fail("process must not run"))
    monkeypatch.setattr(sys, "argv", ["makeNetwork.py", "-i", "1", "-o", "-a", "mipsel"])
    monkeypatch.setenv("FIRMAE_HWMOCK", "maybe")
    with pytest.raises(mn.HwmockError):
        mn.main()


# =========================================================== the wrapper (guest side)

def _shells():
    out = []
    bb = shutil.which("busybox")
    if bb:
        out.append(("busybox", [bb, "sh"]))
    for name in ("dash", "sh"):
        p = shutil.which(name)
        if p:
            out.append((name, [p]))
    return out


SHELLS = _shells()


def test_wrapper_shebang_and_plain_sh():
    with open(WRAPPER, "rb") as f:
        data = f.read()
    assert data.startswith(b"#!/firmadyne/sh\n") and b"\r" not in data
    for bashism in (b"[[", b"$(( ", b"function ", b"local ", b"<<<", b"${!", b"source "):
        assert bashism not in data, bashism


class Guest:
    """A temp root for the wrapper: every absolute guest path of the script is
    re-rooted (text substitution of a copy), the inits are fake scripts that
    record argv and environment."""

    def __init__(self, tmp_path, shell):
        self.root = tmp_path / "root"
        self.shell = shell
        for d in ("firmadyne", "sbin", "etc", "bin"):
            (self.root / d).mkdir(parents=True)
        r = str(self.root)
        with open(WRAPPER, encoding="ascii") as f:
            text = f.read()
        text = text.replace("/firmadyne/", r + "/firmadyne/")
        old_loop = "for hwinit_try in /sbin/init /etc/init /bin/init /bin/sh; do"
        assert text.count(old_loop) == 1
        text = text.replace(old_loop, "for hwinit_try in %s/sbin/init %s/etc/init %s/bin/init %s/bin/sh; do"
                            % (r, r, r, r))
        # the re-rooted shebang interpreter: a loop back to the wrapper must
        # really start it again (busybox runs its sh applet by this name)
        os.symlink(shell[0], str(self.root / "firmadyne" / "sh"))
        # the reference ELF of the header checks (FirmAE's guest busybox)
        self.busybox = shutil.which("busybox")
        if self.busybox:
            os.symlink(self.busybox, str(self.root / "firmadyne" / "busybox"))
        self.wrapper = self.root / "firmadyne" / "hwinit.sh"
        self.wrapper.write_text(text)
        self.wrapper.chmod(0o755)
        self.lib = self.root / "firmadyne" / "libhwmock.so"
        self.lib.write_bytes(b"lib")
        self.out = tmp_path / "out.json"

    def path(self, p):
        return str(self.root) + p

    def init(self, p):
        f = self.root / p.lstrip("/")
        f.parent.mkdir(parents=True, exist_ok=True)
        rec = self.out.parent / "record.py"
        if not rec.exists():
            rec.write_text("import json, os, sys\n"
                           "with open(%r, 'w') as f:\n"
                           "    json.dump({'argv': sys.argv[1:], 'env': dict(os.environ)}, f)\n"
                           % str(self.out))
        f.write_text('#!/bin/sh\nexec "%s" "%s" "$0" "$@"\n' % (sys.executable, rec))
        f.chmod(0o755)
        return str(f)

    def target(self, value):
        (self.root / "firmadyne" / "hwinit.target").write_text(value)

    def run(self, *args, env=None):
        base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/", "TERM": "linux",
                "FIRMAE_NET": "true"}
        base.update(env or {})
        res = subprocess.run(self.shell + [str(self.wrapper)] + list(args), env=base,
                             capture_output=True, text=True, timeout=30)
        seen = None
        if self.out.exists():
            with open(str(self.out)) as f:
                seen = json.load(f)
        return res, seen


@pytest.fixture(params=SHELLS or [None], ids=[n for n, _ in SHELLS] or ["no-shell"])
def guest(request, tmp_path):
    if request.param is None:
        pytest.skip("no sh/dash/busybox on this host")
    if os.name != "posix":
        pytest.skip("POSIX only")
    return Guest(tmp_path, request.param[1])


NVRAM = "/firmadyne/libnvram_ioctl.so"


def test_wrapper_execs_the_target_with_appended_preload(guest):
    t = guest.init("/firmadyne/preInit.sh")
    guest.init("/sbin/init")
    guest.target(t + "\n")
    res, seen = guest.run("arg1", "-s", env={"LD_PRELOAD": NVRAM})
    assert res.returncode == 0, res.stderr
    assert seen["argv"] == [t, "arg1", "-s"]                  # argv[0] = the target's path
    assert seen["env"]["LD_PRELOAD"] == NVRAM + " " + str(guest.lib)
    assert "FIRMAE_HWMOCK" not in seen["env"]           # the table is the switch now
    assert seen["env"]["FIRMAE_HWINIT"] == "1"
    assert seen["env"]["FIRMAE_NET"] == "true" and seen["env"]["TERM"] == "linux"


def test_wrapper_target_without_final_newline(guest):
    t = guest.init("/firmadyne/preInit.sh")
    guest.target(t)
    res, seen = guest.run()
    assert res.returncode == 0, res.stderr
    assert seen["argv"] == [t]


def test_wrapper_without_ld_preload_sets_only_the_library(guest):
    guest.target(guest.init("/firmadyne/preInit.sh") + "\n")
    _, seen = guest.run()
    assert seen["env"]["LD_PRELOAD"] == str(guest.lib)


def test_wrapper_does_not_add_the_library_twice(guest):
    guest.target(guest.init("/firmadyne/preInit.sh") + "\n")
    pre = "%s %s" % (str(guest.lib), NVRAM)
    _, seen = guest.run(env={"LD_PRELOAD": pre})
    assert seen["env"]["LD_PRELOAD"] == pre


def test_wrapper_without_library_does_not_preload_it(guest):
    guest.lib.unlink()
    guest.target(guest.init("/firmadyne/preInit.sh") + "\n")
    res, seen = guest.run(env={"LD_PRELOAD": NVRAM})
    assert seen["env"]["LD_PRELOAD"] == NVRAM
    assert "is missing" in res.stderr


@pytest.mark.parametrize("present,expected", [
    (("/sbin/init", "/etc/init", "/bin/init", "/bin/sh"), "/sbin/init"),
    (("/etc/init", "/bin/init", "/bin/sh"), "/etc/init"),
    (("/bin/init", "/bin/sh"), "/bin/init"),
    (("/bin/sh",), "/bin/sh"),
])
@pytest.mark.parametrize("target", ["", "\n", None, "relative/init\n", "/firmadyne/hwinit.sh\n"])
def test_wrapper_empty_target_uses_the_kernel_default_order(guest, present, expected, target):
    for p in present:
        guest.init(p)
    if target is not None:
        guest.target(target.replace("/firmadyne/", guest.path("/firmadyne/")))
    res, seen = guest.run("x", env={"LD_PRELOAD": NVRAM})
    assert res.returncode == 0, res.stderr
    assert seen["argv"] == [guest.path(expected), "x"]
    assert seen["env"]["LD_PRELOAD"].endswith(" " + str(guest.lib))


def test_wrapper_missing_target_falls_back_to_the_default_order(guest):
    guest.init("/sbin/init")
    guest.target(guest.path("/firmadyne/preInit.sh") + "\n")       # not there
    res, seen = guest.run()
    assert seen["argv"] == [guest.path("/sbin/init")]
    assert "cannot be run" in res.stderr


def test_wrapper_non_executable_target_falls_back(guest):
    t = guest.init("/firmadyne/preInit.sh")
    os.chmod(t, 0o644)
    guest.init("/bin/sh")
    guest.target(t + "\n")
    _, seen = guest.run()
    assert seen["argv"] == [guest.path("/bin/sh")]


def test_wrapper_never_loops(guest):
    """/sbin/init leads back to the wrapper: the second start gives up."""
    os.symlink(str(guest.wrapper), guest.path("/sbin/init"))
    res, seen = guest.run(env={"LD_PRELOAD": NVRAM})
    assert seen is None
    assert res.returncode == 127
    assert res.stderr.count("started again") == 1


def _need_busybox(guest):
    if not guest.busybox:
        pytest.skip("no busybox on this host (reference ELF for the header checks)")


def _elf_like(path, machine):
    """A 64-byte file with an ELF header for `machine` (bytes 18-19)."""
    with open(guest_bb_header(), "rb") as f:
        head = bytearray(f.read(64))
    head[18:20] = machine
    with open(path, "wb") as f:
        f.write(bytes(head))
    os.chmod(path, 0o755)


def guest_bb_header():
    return os.path.realpath(shutil.which("busybox"))


def test_wrapper_skips_a_script_whose_interpreter_is_missing(guest):
    _need_busybox(guest)
    bad = guest.root / "firmadyne" / "preInit.sh"
    bad.write_text("#!/no/such/sh\necho hi\n")
    bad.chmod(0o755)
    guest.init("/sbin/init")
    guest.target(str(bad) + "\n")
    res, seen = guest.run()
    assert seen["argv"] == [guest.path("/sbin/init")]
    assert "cannot be run" in res.stderr


def test_wrapper_skips_an_elf_for_another_machine(guest):
    _need_busybox(guest)
    with open(guest_bb_header(), "rb") as f:
        own = f.read(20)[18:20]
    other = b"\x08\x00" if own != b"\x08\x00" else b"\x28\x00"       # MIPS or ARM
    _elf_like(guest.path("/sbin/init"), other)
    guest.init("/bin/sh")
    res, seen = guest.run()
    assert res.returncode == 0, res.stderr
    assert seen["argv"] == [guest.path("/bin/sh")]
    assert "/sbin/init cannot be run; skipped" in res.stderr


def test_wrapper_runs_an_elf_of_the_guest_machine(guest):
    _need_busybox(guest)
    true = shutil.which("true")
    if not true or open(os.path.realpath(true), "rb").read(4) != b"\x7fELF":
        pytest.skip("no ELF true")
    shutil.copy(os.path.realpath(true), guest.path("/sbin/init"))
    res, seen = guest.run()
    assert res.returncode == 0 and seen is None, res.stderr
    assert "exec %s" % guest.path("/sbin/init") in res.stdout


@pytest.mark.parametrize("content", [b"", b"plain text, no #!\n", b"\x7fELF"])
def test_wrapper_skips_what_the_kernel_cannot_exec(guest, content):
    _need_busybox(guest)
    with open(guest.path("/sbin/init"), "wb") as f:
        f.write(content)
    os.chmod(guest.path("/sbin/init"), 0o755)
    guest.init("/etc/init")
    _, seen = guest.run()
    assert seen["argv"] == [guest.path("/etc/init")]


def test_wrapper_only_elf_of_another_machine_is_no_init(guest):
    _need_busybox(guest)
    _elf_like(guest.path("/sbin/init"), b"\x08\x00" if os.uname().machine != "mips" else b"\x28\x00")
    res, seen = guest.run()
    assert seen is None and res.returncode == 127
    assert "no working init found" in res.stderr


def test_wrapper_without_any_init_exits(guest):
    res, seen = guest.run()
    assert seen is None and res.returncode == 127
    assert "no working init found" in res.stderr


@pytest.mark.parametrize("name,shell", SHELLS or [("none", None)])
def test_wrapper_syntax(name, shell):
    if shell is None:
        pytest.skip("no shell")
    res = subprocess.run(shell + ["-n", WRAPPER], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr


# =========================================================== hwserial

def _scan(tmp_path, data, name="qemu.final.serial.log", hwmock=True):
    """hwmock=True: as for a run the host booted through the wrapper."""
    p = tmp_path / name
    p.write_bytes(data)
    return hwserial.scan_serial_log(str(p), hwmock=hwmock)


HW_LINES = (b"[hwmock] open pid=301 comm=watchdog path=/dev/watchdog\n"
            b"[hwmock] ioctl pid=301 comm=watchdog path=/dev/watchdog req=0x80045705\n"
            b"[   12.345678] [hwmock] ioctl pid=301 comm=watchdog path=/dev/watchdog req=0xC0045706\n"
            b"[hwmock] open pid=12 comm=wdtd path=/dev/misc/watchdog\n"
            b"[hwmock] read pid=13 comm=gpiod path=/dev/gpio0\n"
            b"[hwmock] open pid=14 comm=x path=/dev/brcmboard\n")


def test_hwserial_counts_hwmock_lines_per_category(tmp_path):
    res = _scan(tmp_path, b"booting\n" + HW_LINES)
    hw = res["hwmock"]
    assert hw["lines"] == 6 and hw["malformed"] == 0
    assert hw["events"] == {"open": 3, "ioctl": 2, "read": 1}
    assert hw["categories"] == {"watchdog": 4, "gpio": 1, "other": 1}
    assert hw["devices"]["/dev/watchdog"] == {"count": 3, "category": "watchdog"}
    assert hw["devices"]["/dev/misc/watchdog"] == {"count": 1, "category": "watchdog"}
    assert hw["truncated"] is False
    assert all(e["count"] == 0 for e in res["events"].values())     # mocks are not errors


def test_hwserial_result_without_hwmock_lines_is_unchanged(tmp_path):
    data = (b"[    1.0] firmadyne: Cannot register watchdog\nError in opening the device\n"
            b"something about [hwmock] in the middle open pid=1 comm=a path=/dev/watchdog\n")
    res = _scan(tmp_path, data)
    assert "hwmock" not in res
    assert set(res) == {"logs", "events", "devices", "modules", "respawn", "truncated"}


@pytest.mark.parametrize("line,lines,malformed,devices", [
    # traversal / odd paths: counted, never a device
    (b"[hwmock] open pid=1 comm=a path=/dev/../etc/shadow", 1, 0, {}),
    (b"[hwmock] open pid=1 comm=a path=/dev/./watchdog", 1, 0, {}),
    (b"[hwmock] open pid=1 comm=a path=/dev//watchdog", 1, 0, {}),
    (b"[hwmock] open pid=1 comm=a path=/dev/$(reboot)", 1, 0, {}),
    (b"[hwmock] open pid=1 comm=a path=dev/watchdog", 1, 0, {}),
    # not the layout: malformed
    (b"[hwmock] exec pid=1 comm=a path=/dev/watchdog", 0, 1, {}),
    (b"[hwmock] open pid=1 comm=a b path=/dev/watchdog", 0, 1, {}),
    (b"[hwmock] open pid=x comm=a path=/dev/watchdog", 0, 1, {}),
    (b"[hwmock] open pid=1 comm=a path=/dev/w x", 0, 1, {}),
    (b"[hwmock] ioctl pid=1 comm=a path=/dev/w req=0xZZ", 0, 1, {}),
    (b"[hwmock] ioctl pid=1 comm=a path=/dev/w req=0x" + b"1" * 17, 0, 1, {}),
    (b"[hwmock] open pid=1 comm=" + b"c" * 33 + b" path=/dev/w", 0, 1, {}),
    (b"[hwmock] open pid=1 comm=a path=/" + b"d" * 300, 0, 1, {}),
    # control bytes, ANSI and non-ASCII are dropped before matching
    (b"[hwmock] open pid=1 comm=a\x1b[31m\xff path=/dev/wat\x00chdog", 1, 0,
     {"/dev/watchdog": {"count": 1, "category": "watchdog"}}),
])
def test_hwserial_hostile_hwmock_lines(tmp_path, line, lines, malformed, devices):
    good = b"[hwmock] open pid=9 comm=ok path=/dev/wdt0\n"
    res = _scan(tmp_path, good + line + b"\n")
    hw = res["hwmock"]
    assert hw["lines"] == 1 + lines and hw["malformed"] == malformed
    expected = {"/dev/wdt0": {"count": 1, "category": "watchdog"}}
    expected.update(devices)
    assert hw["devices"] == expected
    for key in hw["devices"]:
        assert hwserial.hwmock_path(key) == key


def test_hwserial_hwmock_line_is_not_a_generic_error(tmp_path):
    res = _scan(tmp_path, b"[hwmock] open pid=1 comm=gpio_failed path=/dev/gpio_error\n")
    assert res["events"]["gpio_error"]["count"] == 0
    assert res["hwmock"]["categories"] == {"gpio": 1}


def test_hwserial_hwmock_line_is_still_checked_for_crashes(tmp_path):
    res = _scan(tmp_path, b"[hwmock] open pid=1 comm=segfault path=/dev/watchdog\n")
    assert res["events"]["segfault"]["count"] == 1


def test_hwserial_hwmock_device_table_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(hwserial, "MAX_HWMOCK_DEVICES", 3)
    data = b"".join(b"[hwmock] open pid=1 comm=a path=/dev/watchdog%d\n" % i for i in range(10))
    hw = _scan(tmp_path, data)["hwmock"]
    assert len(hw["devices"]) == 3 and hw["truncated"] is True
    assert hw["lines"] == 10 and hw["categories"] == {"watchdog": 10}


# Sanitised excerpts of real WNAP320 (mipseb) serial logs: B-on with
# FIRMAE_HWMOCK=1, B-off without (initial and final emulation).
ESC = b"\x1b"
WNAP_ON = (
    b"[    0.153320] firmadyne: Cannot register character device: watchdog, 0xa, 0x82!\n"
    + ESC + b"[1;29mStarting Panel LED.         " + ESC + b"[1;0m" + ESC + b"[1;32m[DONE]" + ESC + b"[1;0m\n"
    + ESC + b"[1;29mStarting watchdog.          " + ESC + b"[1;0mError in opening the device.\n"
    b": No such device\n"
    + ESC + b"[1;29mStarting Reset Detect.      " + ESC + b"[1;0m[hwmock] open pid=113 comm=watchdog "
    b"path=/dev/watchdog\n"
    b"[hwmock] ioctl pid=113 comm=watchdog path=/dev/watchdog req=0xc0045706\n"
    b"Error in opening the device.\n"
    b": No such device\n")
WNAP_OFF = (
    b"[    0.140763] firmadyne: Cannot register character device: watchdog, 0xa, 0x82!\n"
    + ESC + b"[1;29mStarting watchdog.          " + ESC + b"[1;0mError in opening the device.\n"
    b": No such device\n"
    + ESC + b"[1;29mStarting Reset Detect.      " + ESC + b"[1;0mError in opening the device\n"
    b"Error in opening the device.\n")


def test_hwserial_finds_interleaved_hwmock_records(tmp_path):
    """The console line starts with another program's banner: the record still counts."""
    res = _scan(tmp_path, WNAP_ON)
    hw = res["hwmock"]
    assert hw["events"] == {"open": 1, "ioctl": 1, "read": 0}
    assert hw["malformed"] == 0
    assert hw["devices"] == {"/dev/watchdog": {"count": 2, "category": "watchdog"}}


def test_hwserial_several_records_in_one_line(tmp_path):
    line = (b"[hwmock] open pid=1 comm=a path=/dev/wdt0[hwmock] ioctl pid=1 comm=a path=/dev/wdt0 "
            b"req=0x80045705 [hwmock] read pid=2 comm=b path=/dev/gpio1\n")
    hw = _scan(tmp_path, line)["hwmock"]
    assert hw["events"] == {"open": 1, "ioctl": 1, "read": 1} and hw["malformed"] == 0
    assert hw["categories"] == {"watchdog": 2, "gpio": 1}


@pytest.mark.parametrize("line,kind", [
    (b"watchdog: cannot open /dev/wdt0 [hwmock] open pid=1 comm=a path=/dev/watchdog", "watchdog_error"),
    (b"ifconfig: SIOCSIFFLAGS: No such device [hwmock] open pid=1 comm=a path=/dev/watchdog",
     "no_such_device"),
    (b"Starting X.  [hwmock] open pid=1 comm=a path=/dev/gpio_error", None),
])
def test_hwserial_text_before_the_record_is_classified_as_before(tmp_path, line, kind):
    res = _scan(tmp_path, line + b"\n")
    assert res["hwmock"]["lines"] == 1 and res["hwmock"]["malformed"] == 0
    fired = {k: v["count"] for k, v in res["events"].items() if v["count"]}
    assert fired == ({kind: 1} if kind else {})
    for s in (res["events"][kind]["samples"] if kind else []):
        assert all(0x20 <= ord(ch) < 0x7f for ch in s)


def test_hwserial_malformed_record_mid_line_is_counted_and_classified(tmp_path):
    line = (b"Starting Y.  [hwmock] open pid=1 comm=a path=/dev/watchdog failed now "
            b"[hwmock] open pid=2 comm=b path=/dev/wdt\n")
    res = _scan(tmp_path, line)
    hw = res["hwmock"]
    assert hw["lines"] == 1 and hw["malformed"] == 1
    assert res["events"]["watchdog_error"]["count"] == 1      # the malformed text is ordinary text


def test_hwserial_clipped_line_last_record_is_malformed(tmp_path):
    line = (b"x [hwmock] open pid=1 comm=a path=/dev/wdt [hwmock] open pid=2 comm=b path=/dev/watchdog"
            + b"Z" * hwserial.MAX_LINE_BYTES)
    hw = _scan(tmp_path, line + b"\n")["hwmock"]
    assert hw["lines"] == 1 and hw["malformed"] == 1


def test_error_in_opening_the_device_names_no_class(tmp_path):
    res = _scan(tmp_path, WNAP_OFF)
    ev = {k: v["count"] for k, v in res["events"].items() if v["count"]}
    assert ev == {"device_open_failed": 3, "hook_register_failed": 1, "no_such_device": 1}
    assert res["devices"] == {}
    # with a path it is attributed by that path
    res = _scan(tmp_path, b"Error in opening the device /dev/watchdog\n", "b.log")
    assert res["devices"] == {"/dev/watchdog": {"errors": 1}}


@pytest.mark.parametrize("line,kind", [
    (ESC + b"[31mwatchdog: open failed" + ESC + b"[0m\n", "watchdog_error"),      # one piece
    (b"watchdog: open failed\n", "watchdog_error"),
    (ESC + b"[1;29mStarting watchdog.   " + ESC + b"[1;0mopen failed\n", None),   # two pieces
    (ESC + b"[1;29mStarting gpio.   " + ESC + b"[0mtimeout\n", None),
    (ESC + b"[1;29mmtd: " + ESC + b"[1;31merase failed" + ESC + b"[0m\n", "mtd_error"),  # no reset between
])
def test_class_words_count_only_within_one_sgr_piece(tmp_path, line, kind):
    res = _scan(tmp_path, line)
    fired = [k for k, v in res["events"].items() if v["count"]]
    assert fired == ([kind] if kind else [])


def test_hwprofile_wnap_on_watchdog_is_mocked_with_a_note(tmp_path):
    st = _static(**{"/dev/watchdog": 1, "/dev/led": 1})
    p = hwprofile.build_profile(st, _scan(tmp_path, WNAP_ON))
    assert p["peripherals"]["watchdog"]["status"] == "mocked"
    note = [n for n in p["notes"] if n.startswith("mocked despite unattributed device errors")]
    assert note and "device_open_failed x2" in note[0]


def test_hwprofile_wnap_off_watchdog_is_not_failing(tmp_path):
    st = _static(**{"/dev/watchdog": 1})
    p = hwprofile.build_profile(st, _scan(tmp_path, WNAP_OFF))
    assert p["peripherals"]["watchdog"]["status"] == "referenced"
    assert any(n.startswith("dynamic: device_open_failed x3: Starting watchdog.") for n in p["notes"])


def test_hwprofile_attributed_failure_still_beats_mocked(tmp_path):
    data = WNAP_ON + b"wdtd: can't open /dev/wdt1: No such file\n"
    p = hwprofile.build_profile({}, _scan(tmp_path, data))
    assert p["peripherals"]["watchdog"]["status"] == "failing"
    assert not any(n.startswith("mocked despite") for n in p["notes"])
    assert any(n.startswith("dynamic: device_open_failed: 2 of the first 3 samples name no device")
               for n in p["notes"])


def test_hwserial_overlong_hwmock_line_is_malformed(tmp_path):
    line = b"[hwmock] open pid=1 comm=a path=/dev/watchdog" + b" " * (hwserial.MAX_LINE_BYTES + 10)
    hw = _scan(tmp_path, b"[hwmock] open pid=1 comm=a path=/dev/wdt\n" + line + b"\n")["hwmock"]
    assert hw["lines"] == 1 and hw["malformed"] == 1


def test_hwmock_categories_agree_with_hwprofile_path_rules():
    for prefix, cls in hwserial.HWMOCK_CATEGORY_RULES:
        path = prefix + "0"
        if prefix == "/dev/misc/watchdog":
            continue                    # PATH_RULES files /dev/misc/* under "other"
        assert hwprofile.classify_path(path) == cls, path
    assert hwserial.hwmock_category("/dev/brcmboard") == "other"


# =========================================================== hwprofile

def _static(**paths):
    return {"device_paths": {p: {"count": n} for p, n in paths.items()}}


def test_hwprofile_watchdog_becomes_mocked(tmp_path):
    dyn = _scan(tmp_path, HW_LINES)
    p = hwprofile.build_profile(_static(**{"/dev/watchdog": 2}), dyn)
    wd = p["peripherals"]["watchdog"]
    assert wd["status"] == "mocked"
    assert wd["evidence"][0] == "hwmock: 4 accesses answered by libhwmock"
    assert "hwmock /dev/watchdog x3" in wd["evidence"]
    assert "static /dev/watchdog (2 files)" in wd["evidence"]
    assert wd["evidence"][-1].startswith("firmae: libhwmock")
    assert p["peripherals"]["gpio"]["status"] == "mocked"
    assert any(n.startswith("MOCKED by libhwmock") and "watchdog" in n for n in p["notes"])
    assert any(n.startswith("dynamic hwmock: 6 [hwmock] lines (open=3 ioctl=2 read=1)")
               for n in p["notes"])


def test_hwprofile_failing_wins_over_mocked(tmp_path):
    dyn = _scan(tmp_path, HW_LINES + b"Error in opening the device /dev/watchdog\n")
    assert hwprofile.build_profile({}, dyn)["peripherals"]["watchdog"]["status"] == "failing"


def test_hwprofile_without_hwmock_is_unchanged(tmp_path):
    base = b"watchdog: cannot open /dev/watchdog\n[    2.0] insmod: can't insert 'i2c-dev.ko'\n"
    st = _static(**{"/dev/watchdog": 1, "/dev/gpio": 1, "/dev/spidev0.0": 1, "/dev/mtd0": 1})
    off = hwprofile.build_profile(st, _scan(tmp_path, base, "a.log"))
    on = hwprofile.build_profile(st, _scan(tmp_path, base + HW_LINES, "b.log"))
    assert "hwmock" not in off["dynamic"]
    assert not any("hwmock" in n.lower() for n in off["notes"])
    assert all(v["status"] != "mocked" for v in off["peripherals"].values())
    for cls in ("spi", "mtd", "i2c", "watchdog", "uart", "nvram"):   # i2c failing, watchdog failing
        assert on["peripherals"][cls]["status"] == off["peripherals"][cls]["status"], cls
    assert on["peripherals"]["gpio"]["status"] == "mocked"


FAKE_I2C = b"[hwmock] open pid=1 comm=x path=/dev/i2c-0\n"


def test_fake_hwmock_line_is_ignored_without_the_host_marker(tmp_path):
    log = tmp_path / "qemu.final.serial.log"
    log.write_bytes(FAKE_I2C + b"[hwmock] open pid=1 comm=x path=/dev/watchdog\n")
    dyn, _ = hwprofile._scan_serial([str(log)])
    assert "hwmock" not in dyn and dyn["hwmock_ignored"] == 2
    p = hwprofile.build_profile(_static(**{"/dev/i2c-0": 1, "/dev/watchdog": 1}), dyn)
    st = {c: v["status"] for c, v in p["peripherals"].items()}
    assert st["i2c"] == "unsupported" and st["watchdog"] == "referenced"
    assert any(n.startswith("dynamic: 2 [hwmock] records ignored") for n in p["notes"])
    assert any(n.startswith("UNSUPPORTED") and "i2c" in n for n in p["notes"])


def test_hwmock_records_count_with_the_host_marker(tmp_path):
    log = tmp_path / "qemu.final.serial.log"
    log.write_bytes(FAKE_I2C + b"[hwmock] open pid=1 comm=x path=/dev/watchdog\n")
    (tmp_path / hwserial.HWMOCK_MARKER).write_text("1\n")
    dyn, _ = hwprofile._scan_serial([str(log)])
    assert dyn["hwmock"]["lines"] == 2 and "hwmock_ignored" not in dyn
    p = hwprofile.build_profile(_static(**{"/dev/i2c-0": 1, "/dev/watchdog": 1}), dyn)
    st = {c: v["status"] for c, v in p["peripherals"].items()}
    # unsupported keeps precedence; mocked only replaces referenced-type statuses
    assert st["i2c"] == "unsupported" and st["watchdog"] == "mocked"
    assert "hwmock /dev/i2c-0 x1" in p["peripherals"]["i2c"]["evidence"]
    # without static i2c reference the class is mocked
    p = hwprofile.build_profile({}, dyn)
    assert p["peripherals"]["i2c"]["status"] == "mocked"


def test_marker_must_be_a_regular_file_next_to_every_log(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    for d in (a, b):
        (d / "s.log").write_bytes(FAKE_I2C)
    (a / hwserial.HWMOCK_MARKER).write_text("1\n")
    dyn, _ = hwprofile._scan_serial([str(a / "s.log"), str(b / "s.log")])
    assert "hwmock" not in dyn and dyn["hwmock_ignored"] == 2
    (b / hwserial.HWMOCK_MARKER).symlink_to(a / hwserial.HWMOCK_MARKER)   # not trusted
    assert not hwserial.hwmock_marker_present(str(b / "s.log"))
    assert hwserial.hwmock_marker_present(str(a / "s.log"))


def test_covered_and_failing_are_never_replaced_by_mocked():
    dyn = {"hwmock": {"lines": 2, "categories": {"other": 1, "watchdog": 1},
                      "devices": {}, "events": {}},
           "devices": {"/dev/watchdog": {"errors": 1}}}
    st = {c: v["status"] for c, v in hwprofile.build_profile(_static(**{"/dev/brcm": 1}), dyn)
          ["peripherals"].items()}
    assert st["watchdog"] == "failing" and st["other"] == "mocked"


def test_hwprofile_ignores_hostile_hwmock_sections():
    dyn = {"hwmock": {"lines": 3, "events": {"open": "x"},
                      "categories": {"watchdog": True, "nope": 5, "gpio": -1, "i2c": 2},
                      "devices": {"/dev/../x": {"count": 9, "category": "i2c"},
                                  "/dev/i2c-0\n<b>": {"count": 9, "category": "i2c"},
                                  "/dev/i2c-1": {"count": 9, "category": "bogus"},
                                  "/dev/i2c-2": {"count": 1, "category": "i2c"}}}}
    p = hwprofile.build_profile({}, dyn)
    st = {c: v["status"] for c, v in p["peripherals"].items()}
    assert st["i2c"] == "mocked" and st["watchdog"] == "not-referenced" and st["gpio"] == "not-referenced"
    ev = p["peripherals"]["i2c"]["evidence"]
    assert "hwmock /dev/i2c-2 x1" in ev
    assert not any("/dev/.." in e or "<b>" in e or "i2c-1" in e for e in ev)
    for e in ev + p["notes"]:
        assert all(0x20 <= ord(ch) < 0x7f for ch in e)


# =========================================================== hwreport

def _fw(root, iid, statuses, web="true"):
    d = root / str(iid)
    d.mkdir(parents=True)
    for name, value in (("brand", "Acme"), ("name", "fw.bin"), ("architecture", "mipseb"),
                        ("result", "true"), ("ping", "true"), ("web", web)):
        (d / name).write_text(value + "\n")
    prof = {"schema": 1, "static": {}, "dynamic": {}, "notes": [],
            "peripherals": {k: {"status": statuses.get(k, "not-referenced"), "evidence": []}
                            for k in hwprofile.PERIPHERALS}}
    (d / "hw_profile.json").write_text(json.dumps(prof))


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="POSIX")
def test_hwreport_without_mocked_is_unchanged(tmp_path):
    _fw(tmp_path, 1, {"watchdog": "failing", "i2c": "unsupported"})
    rep = hwreport.build_report(str(tmp_path))
    agg = rep["aggregate"]
    assert "mocked_firmware" not in agg
    assert list(agg["peripheral_status"]["watchdog"]) == list(hwreport.ALL_STATUSES)
    md = hwreport.render_md(rep)
    assert "MOCKED" not in md and "mocked" not in md


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="POSIX")
def test_hwreport_counts_and_lists_mocked(tmp_path):
    _fw(tmp_path, 1, {"watchdog": "mocked"}, web="true")
    _fw(tmp_path, 2, {"watchdog": "failing"}, web="false")
    rep = hwreport.build_report(str(tmp_path))
    rows = {r["iid"]: r for r in rep["firmware"]}
    assert rows[1]["peripherals"]["watchdog"] == "mocked"
    agg = rep["aggregate"]
    assert agg["peripheral_status"]["watchdog"]["mocked"] == 1
    assert agg["peripheral_status"]["watchdog"]["failing"] == 1
    assert list(agg["peripheral_status"]["gpio"]) == (list(hwreport.STATUSES) + ["mocked"]
                                                      + list(hwreport.EXTRA_STATUSES))
    assert [f["iid"] for f in agg["mocked_firmware"]] == [1]
    md = hwreport.render_md(rep)
    assert "## Firmware with a MOCKED peripheral" in md
    assert "- 1 Acme / fw\\.bin (web=true): watchdog" in md
    assert "| peripheral | not-referenced | referenced | failing | covered | unsupported | mocked |" in md
    rows_csv = hwreport.render_csv(rep).splitlines()
    header = rows_csv[0].split(",")
    first = rows_csv[1].split(",")
    assert first[header.index("watchdog")] == "mocked"
    assert json.loads(hwreport.render_json(rep))["aggregate"]["mocked_firmware"][0]["iid"] == 1
