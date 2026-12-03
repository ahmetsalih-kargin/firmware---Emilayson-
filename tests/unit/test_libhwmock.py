"""Tests of sources/libhwmock, the LD_PRELOAD fallback for missing hardware nodes.

Host part: builds the x86_64 test variant (`make host`, compiled with -DHWMOCK_TEST,
which enables the HWMOCK_CONF / HWMOCK_CONSOLE / HWMOCK_SELF overrides) and the C driver
tests/unit/hwmock_driver.c into a pytest tmp dir, then runs the driver with
LD_PRELOAD. The driver uses the kernel UAPI headers, so the request numbers are
checked against the real ones for x86_64.

Cross part: if the three cross compilers are installed, builds the guest variants
and checks their ELF properties with readelf.

No root, no QEMU.
"""

import os
import platform
import re
import shutil
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(REPO, "sources", "libhwmock")
DRIVER_SRC = os.path.join(REPO, "tests", "unit", "hwmock_driver.c")

HOST_OK = (platform.system() == "Linux" and platform.machine() == "x86_64"
           and shutil.which("gcc") is not None and shutil.which("make") is not None)
host_only = pytest.mark.skipif(not HOST_OK, reason="needs Linux x86_64 with gcc and make")

LOG_RE = re.compile(r"^\[hwmock\] (open|ioctl|read) pid=(\d+) comm=(\S+) path=(\S+)(?: req=0x([0-9a-f]{8}))?$")

ENOENT, EBADF, EFAULT, EINVAL, ENOTTY = 2, 9, 14, 22, 25


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    if not HOST_OK:
        pytest.skip("needs Linux x86_64 with gcc and make")
    d = tmp_path_factory.mktemp("hwmock_build")
    res = subprocess.run(["make", "-s", "-C", SRC, "host", "BUILD=%s" % d],
                         capture_output=True, text=True, timeout=300)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "warning" not in res.stderr.lower(), res.stderr
    lib = d / "libhwmock.so.host"
    driver = d / "hwmock_driver"
    res = subprocess.run(["gcc", "-O0", "-Wall", "-U_FORTIFY_SOURCE", "-o", str(driver), DRIVER_SRC],
                         capture_output=True, text=True, timeout=300)
    if res.returncode != 0 and "No such file" in res.stderr:
        pytest.skip("kernel UAPI headers missing: " + res.stderr[:200])
    assert res.returncode == 0, res.stderr
    return lib, driver


class Env:
    """One test's world: a tmp dir with hwmock.conf, the console log file and dev/ paths."""

    def __init__(self, built, tmp_path):
        self.lib, self.driver = built
        self.tmp = tmp_path
        self.conf = tmp_path / "hwmock.conf"
        self.console = tmp_path / "console.log"
        self.console.write_text("")
        self.dev = tmp_path / "dev"            # does not exist: open() gives ENOENT

    def p(self, name):
        return str(self.dev / name)

    def write_conf(self, text):
        self.conf.write_text(text)

    def run(self, scenario, path, *extra, enabled="1", conf=True, console=True, env_extra=None):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LD_PRELOAD": str(self.lib)}
        if enabled is not None:
            env["FIRMAE_HWMOCK"] = enabled
        env["HWMOCK_CONF"] = str(self.conf) if conf else str(self.tmp / "missing.conf")
        env["HWMOCK_CONSOLE"] = str(self.console) if console else str(self.tmp / "no" / "console")
        env["HWMOCK_SELF"] = str(self.lib)
        env.update(env_extra or {})
        res = subprocess.run([str(self.driver), scenario, path] + [str(e) for e in extra],
                             env=env, capture_output=True, text=True, timeout=60)
        assert res.returncode == 0, res.stdout + res.stderr
        out = {}
        for line in res.stdout.splitlines():
            k, _, v = line.partition("=")
            out[k] = v
        return out

    def log(self):
        return self.console.read_text().splitlines()


def rv(out, key):
    """(return value, errno) of one call."""
    r, e = out[key].split("/")
    return int(r), int(e)


@pytest.fixture
def world(built, tmp_path):
    return Env(built, tmp_path)


# ---------------------------------------------------------------- pass-through

@host_only
def test_environment_switch_no_longer_matters(world):
    # the table is the on-switch; FIRMAE_HWMOCK is tolerated but ignored
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    for enabled in (None, "0", "", "1", "yes"):
        out = world.run("open", world.p("watchdog"), enabled=enabled)
        assert rv(out, "open")[0] >= 0, enabled
        assert rv(out, "ioctl") == (0, 0), enabled


@host_only
def test_missing_table_is_pass_through_even_with_the_env_switch(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    for enabled in (None, "1"):
        out = world.run("open", world.p("watchdog"), enabled=enabled, conf=False)
        assert rv(out, "open") == (-1, ENOENT), enabled
    assert world.log() == []


@host_only
def test_empty_table_enables_but_mocks_nothing(world):
    world.write_conf("")
    assert rv(world.run("open", world.p("watchdog")), "open") == (-1, ENOENT)


@host_only
def test_unlisted_path_is_pass_through(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    assert rv(world.run("open", world.p("watchdog1")), "open") == (-1, ENOENT)
    assert rv(world.run("open", world.p("watchdo")), "open") == (-1, ENOENT)
    assert world.log() == []


@host_only
def test_existing_path_is_not_mocked(world):
    real = world.tmp / "realdev"
    real.write_text("abc")
    world.write_conf("%s watchdog\n" % real)
    out = world.run("open", str(real))
    assert rv(out, "open")[0] >= 0
    assert rv(out, "ioctl") == (-1, ENOTTY)          # the real file's answer
    assert world.log() == []


@host_only
def test_missing_conf_is_pass_through(world):
    out = world.run("open", world.p("watchdog"), conf=False)
    assert rv(out, "open") == (-1, ENOENT)


@host_only
def test_open_with_o_creat_passes_the_mode(world):
    world.write_conf("")
    target = world.tmp / "created"
    old = os.umask(0)
    try:
        out = world.run("creat", str(target))
    finally:
        os.umask(old)
    assert rv(out, "creat")[0] >= 0
    assert (target.stat().st_mode & 0o777) == 0o640


# ---------------------------------------------------------------- mocking

@host_only
@pytest.mark.parametrize("scenario", ["open", "open64"])
def test_mock_on_enoent(world, scenario):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run(scenario, world.p("watchdog"))
    assert rv(out, "open")[0] >= 0
    assert rv(out, "ioctl") == (0, 0)
    assert rv(out, "close") == (0, 0)
    log = world.log()
    assert len(log) == 2
    m = LOG_RE.match(log[0])
    assert m and m.group(1) == "open" and m.group(3) == "hwmock_driver" and m.group(4) == world.p("watchdog")
    assert m.group(5) is None
    m = LOG_RE.match(log[1])
    assert m and m.group(1) == "ioctl" and m.group(5) == "80045705"     # WDIOC_KEEPALIVE


@host_only
def test_watchdog(world):
    world.write_conf("%s watchdog timeout=45\n" % world.p("watchdog"))
    out = world.run("watchdog", world.p("watchdog"))
    assert rv(out, "getsupport") == (0, 0)
    assert int(out["options"], 16) == 0x0080 | 0x0100 | 0x8000
    assert out["firmware_version"] == "0"
    assert out["identity"] == "firmae-hwmock"
    assert out["identity_tail_zero"] == "1"
    for k in ("getstatus", "getbootstatus"):
        assert rv(out, k) == (0, 0) and out[k + ".v"] == "0"
    assert rv(out, "keepalive") == (0, 0)
    assert rv(out, "setoptions") == (0, 0)
    assert rv(out, "gettimeout") == (0, 0) and out["gettimeout.v"] == "45"
    assert rv(out, "settimeout") == (0, 0) and out["settimeout.v"] == "30"
    assert out["gettimeout2.v"] == "30"
    assert out["gettimeleft.v"] == "30"
    assert rv(out, "settimeout0") == (-1, EINVAL)
    assert rv(out, "gettemp") == (-1, ENOTTY)
    assert rv(out, "getsupport_null") == (-1, EFAULT)
    assert rv(out, "write") == (1, 0)
    assert rv(out, "read") == (-1, EBADF)                   # opened O_WRONLY, like the real node
    assert rv(out, "close") == (0, 0)
    assert rv(out, "ioctl_after_close") == (-1, EBADF)


@host_only
def test_watchdog_default_timeout(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    assert world.run("watchdog", world.p("watchdog"))["gettimeout.v"] == "60"


@host_only
def test_gpio_heuristic(world):
    world.write_conf("%s* gpio value=0x1234\n" % world.p("gpio"))
    out = world.run("gpio", world.p("gpio7"))
    assert rv(out, "open")[0] >= 0
    assert rv(out, "ior4") == (0, 0) and out["ior4.v"] == "0x1234"
    assert rv(out, "iow4") == (0, 0) and out["iow4.v"] == "0xdeadbeef"
    assert rv(out, "legacy") == (0, 0) and out["legacy.v"] == "0xdeadbeef"
    assert rv(out, "ior4_null") == (0, 0)
    assert rv(out, "read8") == (4, 0) and out["read8.v"] == "0x1234" and out["read8.tail"] == "aaaaaaaa"
    assert rv(out, "read2") == (0, 0)


@host_only
def test_gpio_default_value(world):
    world.write_conf("%s gpio\n" % world.p("gpio"))
    out = world.run("gpio", world.p("gpio"))
    assert out["ior4.v"] == "0x0" and out["read8.v"] == "0x0"


@host_only
def test_i2c(world):
    world.write_conf("%s i2c\n" % world.p("i2c-0"))
    out = world.run("i2c", world.p("i2c-0"))
    for k in ("slave", "slave_force", "tenbit", "pec", "retries", "timeout", "funcs"):
        assert rv(out, k) == (0, 0), k
    funcs = int(out["funcs.v"], 16)
    assert funcs & 0x1 and funcs & 0x00180000 and funcs & 0x00600000     # I2C, BYTE_DATA, WORD_DATA
    assert rv(out, "rdwr") == (2, 0)
    assert out["rdwr.r"] == "ffffffff" and out["rdwr.w"] == "0001"
    assert rv(out, "rdwr_43") == (-1, EINVAL)
    assert rv(out, "rdwr_42") == (42, 0)
    assert rv(out, "rdwr_0") == (-1, EINVAL)
    assert rv(out, "rdwr_null") == (-1, EFAULT)
    assert rv(out, "rdwr_8193") == (-1, EINVAL) and out["rdwr_8193.untouched"] == "1"
    assert rv(out, "rdwr_8192") == (2, 0) and out["rdwr_8192.filled"] == "1"
    assert rv(out, "rdwr_nullbuf") == (-1, EFAULT)
    assert rv(out, "smb_byte") == (0, 0) and out["smb_byte.v"] == "0xff"
    assert rv(out, "smb_word") == (0, 0) and out["smb_word.v"] == "0xffff"
    assert rv(out, "smb_block") == (0, 0)
    assert out["smb_block.len"] == "32" and out["smb_block.filled"] == "1" and out["smb_block.after"] == "0x11"
    assert rv(out, "smb_i2cblock") == (0, 0)
    assert out["smb_i2cblock.len"] == "5" and out["smb_i2cblock.filled"] == "1"
    assert out["smb_i2cblock.after"] == "0x11"
    assert rv(out, "smb_i2cblock_33") == (-1, EINVAL)
    assert rv(out, "smb_write") == (0, 0) and out["smb_write.v"] == "0x11"
    assert rv(out, "smb_quick") == (0, 0)
    assert rv(out, "smb_nulldata") == (-1, EINVAL)
    assert rv(out, "smb_badsize") == (-1, EINVAL)
    assert rv(out, "smb_badrw") == (-1, EINVAL)
    assert rv(out, "unknown") == (-1, ENOTTY)
    assert rv(out, "read16") == (16, 0) and out["read16.filled"] == "1"
    assert rv(out, "read_big") == (8192, 0)


@host_only
def test_i2c_fill_key(world):
    world.write_conf("%s i2c fill=0x5a\n" % world.p("i2c-1"))
    out = world.run("i2c", world.p("i2c-1"))
    assert out["rdwr.r"] == "5a5a5a5a"
    assert out["smb_byte.v"] == "0x5a"


@host_only
def test_spi(world):
    world.write_conf("%s spi fill=0xa5\n" % world.p("spidev0.0"))
    out = world.run("spi", world.p("spidev0.0"))
    assert rv(out, "wr_mode") == (0, 0) and out["rd_mode.v"] == "3"
    assert out["rd_mode32.v"] == "0x123"
    assert out["rd_lsb.v"] == "1"
    assert out["rd_bits0.v"] == "8"
    assert out["rd_bits.v"] == "16"
    assert out["rd_speed.v"] == "2000000"
    assert rv(out, "rd_mode_null") == (-1, EFAULT)
    assert rv(out, "msg2") == (11, 0)
    assert out["msg2.rx"] == "a5" * 8 and out["msg2.tx"] == "010203"
    assert rv(out, "msg_65537") == (-1, EINVAL) and out["msg_65537.untouched"] == "1"
    assert rv(out, "msg_65536") == (65539, 0) and out["msg_65536.filled"] == "1"
    assert rv(out, "msg_17x64k") == (-1, EINVAL)
    assert rv(out, "msg_16x64k") == (1 << 20, 0)
    assert rv(out, "msg_oddsize") == (-1, EINVAL)
    assert rv(out, "msg_readdir") == (-1, ENOTTY)
    assert rv(out, "msg_0") == (0, 0)
    assert rv(out, "msg_null") == (-1, EFAULT)
    assert rv(out, "unknown") == (-1, ENOTTY)
    assert rv(out, "othermagic") == (-1, ENOTTY)
    assert rv(out, "read16") == (16, 0) and out["read16.v"] == "a5" * 16


@host_only
def test_null_kind(world):
    world.write_conf("%s null\n" % world.p("foo"))
    out = world.run("null", world.p("foo"))
    assert rv(out, "open")[0] >= 0
    assert rv(out, "tcgets") == (0, 0)
    assert rv(out, "keepalive") == (0, 0)
    assert rv(out, "read") == (0, 0)


@host_only
def test_close_removes_tracking(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run("reuse", world.p("watchdog"))
    assert out["same_fd"] == "1"
    assert rv(out, "ioctl_reused") == (-1, ENOTTY)
    assert rv(out, "read_reused") == (4, 0) and out["read_reused.v"] == "00000000"
    assert out["same_fd2"] == "1"
    assert rv(out, "ioctl_reused2") == (-1, ENOTTY)


@host_only
def test_number_replaced_behind_our_back_passes_through(world):
    world.write_conf("%s gpio value=0x41414141\n" % world.p("gpio"))
    out = world.run("stale", world.p("gpio"))
    # dup2(pipe, mocked fd): the pipe's data, not the mock
    assert rv(out, "dup2")[0] >= 0
    assert rv(out, "dup2.read") == (5, 0) and out["dup2.data"] == "hello"
    assert rv(out, "dup2.ioctl") == (-1, ENOTTY)
    # fclose(fdopen(mocked fd)), then pipe() reuses the number
    assert out["reused"] == "1"
    assert rv(out, "fdopen.read") == (5, 0) and out["fdopen.data"] == "world"
    # a mocked fd that is still ours keeps working
    assert rv(out, "live.ioctl") == (0, 0) and out["live.v"] == "0x41414141"


@host_only
def test_probe_pipe_fallback_without_pipe2(world):
    # old kernels: pipe2 is ENOSYS -> pipe + FD_CLOEXEC (forced in the test build)
    write_all_kinds_conf(world)
    out = world.run("badptr", str(world.dev) + "/", env_extra={"HWMOCK_NOPIPE2": "1"})
    for k in out:
        if k.startswith("bad."):
            assert rv(out, k) == (-1, EFAULT), k
    assert rv(out, "ok.spi_msg_big") == (1 << 20, 0) and out["ok.spi_msg_big.filled"] == "1"
    assert out["fds_before"] == out["fds_after"]


# ---------------------------------------------------------------- caller memory

def write_all_kinds_conf(world):
    world.write_conf("".join("%s/%s %s\n" % (world.dev, k, k) for k in ("watchdog", "gpio", "i2c", "spi")))


@host_only
def test_bad_pointers_give_efault_without_crash_or_fd_leak(world):
    write_all_kinds_conf(world)
    out = world.run("badptr", str(world.dev) + "/")
    assert out["bad_unmapped"] == "1"
    assert out["opened"] == "1"
    bad = [k for k in out if k.startswith("bad.")]
    ok = [k for k in out if k.startswith("ok.") and "/" in out[k]]
    assert len(bad) == 3 * 27 + 13
    for k in bad:
        assert rv(out, k) == (-1, EFAULT), k
    for k in ok:
        assert rv(out, k)[0] >= 0, k
    assert out["ok.wd_settimeout.v"] == "77"
    assert out["ok.i2c_read.filled"] == "1"
    assert rv(out, "ok.i2c_rdwr_big") == (42, 0) and out["ok.i2c_rdwr_big.filled"] == "1"
    assert rv(out, "ok.spi_msg_big") == (1 << 20, 0) and out["ok.spi_msg_big.filled"] == "1"
    assert out["fds_before"] == out["fds_after"]


@host_only
def test_wnap320_watchdog_settimeout_with_a_value_instead_of_a_pointer(world):
    write_all_kinds_conf(world)
    out = world.run("badptr", str(world.dev) + "/")
    assert rv(out, "bad.wd_settimeout.989680") == (-1, EFAULT)     # 0x989680 == 10000000


@host_only
def test_no_free_fd_for_the_probe_passes_the_errno(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run("nofd", world.p("watchdog"))
    assert rv(out, "getstatus") == (-1, 24)                 # EMFILE from pipe()
    assert out["getstatus.v"] == "0x5a5a5a5a"               # caller memory untouched
    assert rv(out, "getstatus2") == (0, 0) and out["getstatus2.v"] == "0x0"


# ---------------------------------------------------------------- exec with a replaced environment

@host_only
@pytest.mark.parametrize("scenario", ["execle_clean", "execve_env"])
def test_exec_with_clean_env_keeps_libhwmock(world, scenario):
    # servd-like: the child gets a fixed environment without LD_PRELOAD
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run(scenario, world.p("watchdog"))
    assert "execle" not in out and "execve" not in out           # exec succeeded
    assert out["child.mapped"] == "1"
    assert out["child.preload"] == str(world.lib)
    assert out["child.npreload"] == "1"
    assert rv(out, "child.open")[0] >= 0                          # the table rule fires in the child
    assert rv(out, "child.ioctl") == (0, 0)


@host_only
def test_exec_appends_to_an_existing_preload_once(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run("execve_env", world.p("watchdog"), "/nonexistent/libfoo.so")
    assert out["child.preload"] == "/nonexistent/libfoo.so %s" % world.lib
    assert out["child.mapped"] == "1" and out["child.npreload"] == "1"
    assert rv(out, "child.open")[0] >= 0


@host_only
@pytest.mark.parametrize("fmt", ["{lib}", "/nonexistent/libfoo.so {lib}", "/nonexistent/libfoo.so:{lib}",
                                 "{lib}:/nonexistent/libfoo.so"])
def test_exec_does_not_duplicate_the_token(world, fmt):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    value = fmt.format(lib=world.lib)
    out = world.run("execve_env", world.p("watchdog"), value)
    assert out["child.preload"] == value
    assert out["child.mapped"] == "1"


@host_only
def test_exec_token_must_match_a_whole_entry(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    value = "%s.old" % world.lib                                   # prefix only, not the token
    out = world.run("execve_env", world.p("watchdog"), value)
    assert out["child.preload"] == "%s %s" % (value, world.lib)


@host_only
@pytest.mark.parametrize("scenario", ["execle_clean", "execve_env"])
def test_exec_disabled_passes_env_unchanged(world, scenario):
    out = world.run(scenario, world.p("watchdog"), conf=False)
    assert out["child.preload"] == "(unset)"
    assert out["child.mapped"] == "0"
    assert rv(out, "child.open") == (-1, ENOENT)


@host_only
def test_exec_over_env_cap_passes_env_unchanged(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run("execve_bigenv", world.p("watchdog"), 1100)
    assert out["child.preload"] == "(unset)" and out["child.mapped"] == "0"
    out = world.run("execve_bigenv", world.p("watchdog"), 1000)
    assert out["child.preload"] == str(world.lib) and out["child.mapped"] == "1"


@host_only
def test_exec_over_preload_cap_passes_env_unchanged(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    value = "/nonexistent/" + "a" * 1100 + ".so"
    out = world.run("execve_env", world.p("watchdog"), value)
    assert out["child.preload"] == value and out["child.mapped"] == "0"


@host_only
@pytest.mark.parametrize("conf", [True, False])
def test_exec_failure_returns_enoent_and_caller_continues(world, conf):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run("execve_fail", world.p("watchdog"), conf=conf)
    assert rv(out, "execve") == (-1, ENOENT)
    assert rv(out, "execle") == (-1, ENOENT)
    assert out["env_unchanged"] == "1" and out["continued"] == "1"


@host_only
def test_execle_argument_cap(world):
    world.write_conf("")
    out = world.run("execle_manyargs", world.p("x"))
    assert rv(out, "execle_1101") == (-1, 7)                      # E2BIG
    assert out["continued"] == "1"


# ---------------------------------------------------------------- hwmock.conf parsing

@host_only
def test_malformed_table_lines_are_ignored(world):
    good = world.p("good")
    lines = [
        "# comment",
        "",
        "   \t  ",
        "relative/path watchdog",                       # must start with '/'
        "%s" % world.p("nokind"),                       # kind missing
        "%s bogus" % world.p("badkind"),                # unknown kind
        "%s*x watchdog" % world.p("star"),              # '*' not at the end
        "%s i2c fill=256" % world.p("badfill"),         # out of range
        "%s i2c fill=zz" % world.p("badnum"),           # not a number
        "%s watchdog timeout=0" % world.p("badto"),     # out of range
        "%s i2c fill=" % world.p("emptyval"),           # empty value
        "/%s watchdog" % ("x" * 300),                   # over-long line
        "/" + "y" * 200 + " watchdog",                  # pattern too long (line < 256)
        "%s watchdog\x00junk" % world.p("nul"),
        "%s watchdog unknown=1 # trailing comment" % good,   # unknown keys are ignored
    ]
    world.write_conf("\r\n".join(lines) + "\r\n")
    for name in ("nokind", "badkind", "star", "starx", "badfill", "badnum", "badto", "emptyval"):
        assert rv(world.run("open", world.p(name)), "open") == (-1, ENOENT), name
    assert rv(world.run("open", good), "open")[0] >= 0


@host_only
def test_table_is_capped_at_8k(world):
    early = world.p("early")
    late = world.p("late")
    filler = "# " + "f" * 100 + "\n"
    text = "%s null\n" % early + filler * 90                      # ~9.2 KiB
    text += "%s null\n" % late
    world.write_conf(text)
    assert rv(world.run("open", early), "open")[0] >= 0
    assert rv(world.run("open", late), "open") == (-1, ENOENT)


@host_only
def test_truncated_last_line_is_dropped(world):
    # the 8 KiB cut falls inside the last rule: it must not be used half-read
    # (the part that is read, "<path> null # tr", would be a valid rule on its own)
    cut = world.p("cutrule")
    kept = "%s null # tr" % cut
    offset = 8192 - len(kept)
    rem = offset % 100
    filler = ("#" + "f" * 98 + "\n") * (offset // 100) + ("#" * (rem - 1) + "\n" if rem else "")
    assert len(filler) == offset
    text = filler + kept + "ailing comment\n"
    world.write_conf(text)
    assert len(text.encode()) > 8192
    assert rv(world.run("open", cut), "open") == (-1, ENOENT)
    # control: the same line, read whole, is a valid rule
    world.write_conf(kept + "ailing comment\n")
    assert rv(world.run("open", cut), "open")[0] >= 0


@host_only
def test_example_conf_rules_are_all_accepted(world):
    with open(os.path.join(SRC, "hwmock.conf")) as f:
        rules = [l.split() for l in f if l.strip() and not l.startswith("#")]
    assert rules
    world.write_conf("".join("%s%s\n" % (world.dev, " ".join(r)) for r in rules))
    for r in rules:
        path = str(world.dev) + r[0].rstrip("*") + ("0" if r[0].endswith("*") else "")
        assert rv(world.run("open", path), "open")[0] >= 0, r


@host_only
def test_first_matching_rule_wins_and_prefix(world):
    world.write_conf("%s null\n%s* watchdog\n" % (world.p("wd0"), world.p("wd")))
    assert rv(world.run("open", world.p("wd0")), "ioctl") == (0, 0)          # null: any ioctl 0
    out = world.run("watchdog", world.p("wdX"))
    assert out["identity"] == "firmae-hwmock"


# ---------------------------------------------------------------- console log

@host_only
def test_log_lines_rate_limited_per_path(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run("spam_same", world.p("watchdog"), 10)
    assert out["opened"] == "10"
    log = world.log()
    assert len(log) == 12                                   # 4 x (open, ioctl, read)
    events = []
    for line in log:
        m = LOG_RE.match(line)
        assert m, line
        assert m.group(3) == "hwmock_driver"
        events.append(m.group(1))
        assert (m.group(5) is not None) == (m.group(1) == "ioctl")
    assert events.count("open") == events.count("ioctl") == events.count("read") == 4
    assert len({LOG_RE.match(l).group(2) for l in log}) == 1


@host_only
def test_log_lines_capped_per_process(world):
    world.write_conf("%s* null\n" % world.p("n"))
    out = world.run("spam_many", world.p("n"), 100)
    assert out["opened"] == "100"
    log = world.log()
    assert len(log) == 64
    assert all(LOG_RE.match(l) for l in log)


@host_only
def test_log_sanitizes_path(world):
    world.write_conf("%s* null\n" % world.p("s"))
    world.run("open", world.p("s a\tb"))
    log = world.log()
    assert log and log[0].endswith("path=%s" % world.p("s?a?b"))


@host_only
def test_missing_console_is_silent(world):
    world.write_conf("%s watchdog\n" % world.p("watchdog"))
    out = world.run("open", world.p("watchdog"), console=False)
    assert rv(out, "ioctl") == (0, 0)


# ---------------------------------------------------------------- cross builds

CROSS = {
    "armel": "arm-linux-gnueabi-gcc",
    "mipseb": "mips-linux-gnu-gcc",
    "mipsel": "mipsel-linux-gnu-gcc",
}
EXPORTS = {"open", "open64", "__libc_open", "ioctl", "read", "close", "execve", "execle"}


@pytest.fixture(scope="module")
def cross_built(tmp_path_factory):
    if platform.system() != "Linux" or shutil.which("make") is None or shutil.which("readelf") is None:
        pytest.skip("needs Linux with make and readelf")
    missing = [cc for cc in CROSS.values() if shutil.which(cc) is None]
    if missing:
        pytest.skip("cross compilers missing: %s" % " ".join(missing))
    d = tmp_path_factory.mktemp("hwmock_cross")
    res = subprocess.run(["make", "-s", "-C", SRC, "all", "BUILD=%s" % d],
                         capture_output=True, text=True, timeout=600)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "warning" not in res.stderr.lower(), res.stderr
    return {a: d / ("libhwmock.so." + a) for a in CROSS}


def readelf(*args):
    res = subprocess.run(["readelf", "-W"] + list(args), capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    return res.stdout


@pytest.mark.parametrize("arch", sorted(CROSS))
def test_cross_build_elf_properties(cross_built, arch):
    so = str(cross_built[arch])
    header = readelf("-h", so)
    dynamic = readelf("-d", so)
    assert "(NEEDED)" not in dynamic
    assert "(VERSYM)" not in dynamic and "(VERNEED)" not in dynamic and "(VERDEF)" not in dynamic
    assert "(GNU_HASH)" not in dynamic and "(HASH)" in dynamic
    assert "(TEXTREL)" not in dynamic
    assert "No version information" in readelf("-V", so)
    flags = int(re.search(r"Flags:\s+(0x[0-9a-f]+)", header).group(1), 16)
    if arch == "armel":
        assert "ARM" in header and "ELF32" in header and "little endian" in header
        assert flags == 0x05000200                         # EABI5, soft-float
    else:
        assert "MIPS" in header and "ELF32" in header
        assert ("big endian" if arch == "mipseb" else "little endian") in header
        assert flags & 0x1007 == 0x1007                    # noreorder, pic, cpic
        assert flags & 0xF0000000 == 0                     # EF_MIPS_ARCH_1
        assert flags & 0x0000F000 == 0x1000                # E_MIPS_ABI_O32
        assert flags == 0x1007
    undef, exported = set(), set()
    for line in readelf("--dyn-syms", so).splitlines():
        f = line.split()
        if len(f) < 8 or not f[0].rstrip(":").isdigit() or not f[7:]:
            continue
        bind, ndx, name = f[4], f[6], f[7]
        if ndx == "UND":
            assert bind == "WEAK", line
            undef.add(name)
        elif bind == "GLOBAL":
            exported.add(name)
    assert undef <= {"__environ", "__errno_location"}, undef
    assert exported == EXPORTS


@pytest.mark.parametrize("arch", ["mipseb", "mipsel"])
def test_mips_syscalls_reload_v0_right_before_syscall(cross_built, arch):
    # kernels < 2.6.36 restart a syscall by re-running the instruction before it
    objdump = shutil.which("mips-linux-gnu-objdump") or shutil.which("mipsel-linux-gnu-objdump")
    if objdump is None:
        pytest.skip("mips objdump missing")
    res = subprocess.run([objdump, "-d", "--no-show-raw-insn", str(cross_built[arch])],
                         capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr
    insns = []
    for line in res.stdout.splitlines():
        m = re.match(r"^\s+[0-9a-f]+:\s+(\S+)\s*(\S*)", line)
        if m:
            insns.append((m.group(1), m.group(2)))
    sites = [i for i, (op, _) in enumerate(insns) if op == "syscall"]
    assert len(sites) >= 10
    for i in sites:
        op, args = insns[i - 1]
        assert (op == "li" and re.match(r"^v0,\d+$", args)) or \
               (op == "addiu" and re.match(r"^v0,zero,\d+$", args)), (i, insns[i - 1])


@pytest.mark.parametrize("arch", sorted(CROSS))
def test_cross_build_has_no_test_overrides(cross_built, arch):
    data = cross_built[arch].read_bytes()
    assert b"HWMOCK_CONF" not in data and b"HWMOCK_CONSOLE" not in data
    assert b"/firmadyne/hwmock.conf\x00" in data and b"/dev/console\x00" in data
    assert b"/firmadyne/libhwmock.so\x00" in data and b"HWMOCK_SELF" not in data


# ---------------------------------------------------------------- static checks (any OS)

def test_install_sh_builds_libhwmock_only_optionally():
    with open(os.path.join(REPO, "install.sh")) as f:
        text = f.read()
    block = text.split("# BEGIN libhwmock", 1)[1].split("# END libhwmock", 1)[0]
    assert "make -C sources/libhwmock install" in block
    for cc in CROSS.values():
        assert cc in block
    assert "|| echo" in block                              # a failed build never stops install.sh
