"""firmae/ pipeline (REFACTORING_PLAN Phase 4): exit codes, stage names, results
and per-firmware independence. The real firmae.config is used; the stage
scripts are stubs whose behaviour is chosen with STUB_* environment variables,
in a temporary project tree (IID 987654, so nothing real can be touched).
"""

import io
import os
import shutil
import signal
import stat
import time
from unittest.mock import Mock

import pytest

from firmae import config, __main__ as cli
from firmae.errors import ExitCode
from firmae.log import Reporter
from firmae.pipeline import Pipeline
from scripts import makeNetwork as mn
from scripts.procgroup import raise_on_sigterm

pytestmark = pytest.mark.linux

IID = "987654"


def proc_gone(pid):
    """True if the process is gone or a zombie. It can be reaped between any two
    steps, so a vanished/empty/truncated /proc/<pid>/stat means "gone" too."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().split(")")[-1].split()[0] == "Z"
    except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
        return True


STUBS = {
    "sources/extractor/extractor.py": """#!/bin/bash
echo "$@" >> "$PROJECT/extractor_calls"
mkdir -p images
if [ "${STUB_EXTRACT_RC:-0}" != 0 ]; then exit $STUB_EXTRACT_RC; fi
[ -n "${STUB_NO_TARBALL:-}" ] || : > images/${STUB_IID:-%(iid)s}.tar.gz
""",
    "scripts/util.py": """#!/bin/bash
case "$1" in
  get_iid) echo -n "${STUB_IID-%(iid)s}";;
  get_brand) [ "${STUB_DB_RC:-0}" = 0 ] || exit $STUB_DB_RC; echo "dlink";;
  check_connection) echo -n "${STUB_DB_WHY-}"; exit ${STUB_DB_RC:-0};;
esac
""",
    "scripts/getArch.py": '#!/bin/bash\necho -n "${STUB_ARCH-mipsel}"\n',
    "scripts/inferKernel.py": "#!/bin/bash\nexit 0\n",
    "scripts/tar2db.py": "import os, sys\nsys.exit(int(os.environ.get('STUB_TAR2DB_RC', '0')))\n",
    "scripts/makeImage.sh": """#!/bin/bash
echo "building image for $1 $2 $3"
if [ "${STUB_IMAGE_RC:-0}" != 0 ]; then echo "image boom"; exit $STUB_IMAGE_RC; fi
touch "$PROJECT/image_done"
""",
    "scripts/makeNetwork.py": """import os, sys
if os.environ.get('STUB_NET_RC', '0') != '0':
    print('network boom'); sys.exit(int(os.environ['STUB_NET_RC']))
iid = sys.argv[sys.argv.index('-i') + 1]
d = os.path.join('scratch', iid)
open(os.path.join(d, 'ping'), 'w').write('true\\n')
open(os.path.join(d, 'ip'), 'w').write('192.168.0.1\\n')
open(os.path.join(d, 'web'), 'w').write(os.environ.get('STUB_WEB', 'true') + '\\n')
""",
}


@pytest.fixture
def project(repo_root, tmp_path, monkeypatch):
    root = tmp_path / "FirmAE"
    root.mkdir()
    shutil.copy(repo_root / "firmae.config", root)
    for rel, body in STUBS.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body % {"iid": IID} if "%(iid)s" in body else body)
        p.chmod(0o755)
    monkeypatch.delenv("FIRMAE_DOCKER", raising=False)
    # the hardware profile steps are tested in test_pipeline_hwprofile.py; here they
    # would only start a python3 that cannot import firmae.hwprofile (no such module in the stub tree)
    monkeypatch.setenv("FIRMAE_HWPROFILE", "0")
    monkeypatch.setenv("PROJECT", str(root))
    monkeypatch.setenv("STUB_IID", IID)
    return root


def fw(project, name="DIR-868L.zip"):
    """A firmware file (the pipeline hashes it for its lock); content = name."""
    d = project.parent / "x"
    d.mkdir(exist_ok=True)
    p = d / name
    if not p.exists():
        p.write_text(name)
    return str(p)


def run(project, option="check", firmware=None, brand="dlink"):
    firmware = firmware or fw(project)
    cfg = config.load(str(project))
    out = io.StringIO()
    pipe = Pipeline(cfg, option, brand, Reporter(out=out, color=False))
    code = pipe.run_firmware(firmware)
    return code, out.getvalue(), project / "scratch" / IID


def test_success(project):
    code, out, work = run(project)
    assert code == ExitCode.OK
    assert (work / "result").read_text() == "true\n"
    assert (work / "architecture").read_text() == "mipsel\n"
    assert (work / "name").read_text() == "DIR-868L\n"
    assert (work / "brand").read_text() == "dlink\n"
    for t in ("extract", "arch", "tar", "image", "network"):
        assert float((work / ("time_" + t)).read_text()) >= 0
    for mode in ("debug", "analyze", "boot"):
        assert os.readlink(work / ("run_%s.sh" % mode)) == "./run.sh"
    assert "[*] %s emulation start!!!" % fw(project) in out
    assert "[+] Web service on 192.168.0.1" in out
    assert "[IID] %s\n[MODE] check" % IID in out
    assert (work / "makeImage.log").read_text() == "building image for %s mipsel DIR-868L\n" % IID
    # extractor: -nk then -nf, brand passed as -b
    calls = (project / "extractor_calls").read_text().splitlines()
    assert [c.split()[5] for c in calls] == ["-nk", "-nf"]
    assert calls[0].startswith("-b dlink -sql 127.0.0.1 -np")


def test_log_file_has_timestamp_level_iid_and_stage(project):
    _, _, work = run(project)
    lines = (work / "firmae.log").read_text().splitlines()
    assert lines, "no log"
    assert all(" [iid=" in l for l in lines)
    assert any("[iid=-][start] %s emulation start!!!" % fw(project) in l for l in lines)   # buffered until the id was known
    assert any("INFO  [iid=%s][arch] get architecture done!!!" % IID in l for l in lines)
    assert any("[iid=%s][network] infer network start!!!" % IID in l for l in lines)
    assert lines[0][:4].isdigit() and "T" in lines[0][:20]


def test_web_unreachable_is_exit_50_and_result_false(project, monkeypatch):
    monkeypatch.setenv("STUB_WEB", "false")
    code, out, work = run(project)
    assert code == ExitCode.UNREACHABLE == 50
    assert (work / "result").read_text() == "false\n"
    assert "[-] Web unreachable" in out
    assert "Web service on" not in out


def test_web_unreachable_says_that_the_emulation_ended_early(project, monkeypatch):
    """scratch/<IID>/ended_early is written by firmae/check.py; an old one does not count."""
    reason = "the emulation ended early (run.sh exit status 1); see scratch/%s/emulation.log" % IID
    script = project / "scripts/makeNetwork.py"
    normal = script.read_text()
    script.write_text(normal + "open(os.path.join(d, 'ended_early'), 'w').write(%r)\n" % (reason + "\n"))
    monkeypatch.setenv("STUB_WEB", "false")
    code, out, work = run(project)
    assert code == ExitCode.UNREACHABLE and (work / "result").read_text() == "false\n"
    assert "[-] Web unreachable: %s\n" % reason in out
    script.write_text(normal)
    code, out, _ = run(project)
    assert code == ExitCode.UNREACHABLE and "[-] Web unreachable\n" in out


def built(work, run_sh=None, emulation=True):
    """scratch/<IID> of an earlier successful run; run_sh None: this version's wrapper."""
    work.mkdir(parents=True)
    (work / "run.sh").write_text(mn.runShWrapper(int(IID)) if run_sh is None else run_sh)
    (work / "run.sh").chmod(0o755)
    os.symlink("./run.sh", work / "run_debug.sh")
    for name, text in (("web", "true"), ("ping", "true"), ("ip", "192.168.0.1")):
        (work / name).write_text(text + "\n")
    if emulation:
        (work / mn.EMULATION_FILE).write_text("FORMAT=1\n")


OLD_RUN_SH = '#!/bin/bash\ntouch "$PROJECT/old_script_ran"\n'
MODE_STUB = '#!/bin/bash\necho "$1" >> "$PROJECT/modes"\n[ ! -e "scratch/$2/run.sh" ] || "scratch/$2/run.sh"\n'


MODE_SESSION = """#!/bin/bash
echo "$(ps -o pgid= -p $$) $(readlink /proc/$$/fd/0)" > "$PROJECT/mode"
/bin/sleep 300 9<&0 & echo $! > "$PROJECT/leftover"
[ -z "${STUB_MODE_WAITS:-}" ] || { trap 'exit 143' TERM; wait; }
"""


@pytest.mark.parametrize("option", ["analyze", "run"])
def test_only_analyze_has_a_session_and_holds_the_image_lock(project, option):
    """run/debug/boot need the terminal's process group (Ctrl-C). analyze runs its
    tools in the background: nothing of it may survive the pipeline, and the image
    stays locked while something does (a killed pipeline)."""
    (project / "scripts/run_mode.sh").write_text(MODE_SESSION)
    code, _, work = run(project, option=option)
    assert code == ExitCode.OK
    pgid, stdin = (project / "mode").read_text().split(None, 1)
    leftover = int((project / "leftover").read_text())
    if option == "analyze":
        assert int(pgid) != os.getpgrp() and stdin.strip() == str(work / ".firmae.lock")
        for _ in range(50):
            if proc_gone(leftover):
                break
            time.sleep(0.1)
        assert proc_gone(leftover)
    else:
        assert int(pgid) == os.getpgrp() and ".firmae.lock" not in stdin
        os.kill(leftover, signal.SIGKILL)


@pytest.mark.parametrize("option", ["analyze", "run"])
def test_sigterm_to_the_pipeline_alone_stops_the_mode_at_once(project, option):
    """bash runs its trap only after its foreground command: the mode went on for
    30 s, and then only its shell was killed."""
    (project / "scripts/run_mode.sh").write_text(
        'trap "exit 143" TERM\n/bin/sleep 300 & echo $! > "$PROJECT/leftover"\n'
        + ("wait\n" if option == "analyze" else "kill $!; /bin/sleep 301\n"))
    pid = os.fork()
    if pid == 0:
        os.setpgid(0, 0)
        raise_on_sigterm()
        try:
            run(project, option=option)
        except SystemExit as e:
            os._exit(e.code)
        finally:
            os._exit(99)
    for _ in range(300):
        if (project / "leftover").exists() and (project / "leftover").read_text():
            break
        time.sleep(0.1)
    time.sleep(0.5)
    start = time.monotonic()
    os.kill(pid, signal.SIGTERM)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    assert status == 143 and time.monotonic() - start < 15
    assert proc_gone(int((project / "leftover").read_text()))


def test_a_current_image_is_reused(project):
    (project / "scripts/run_mode.sh").write_text('echo "$1" >> "$PROJECT/modes"\n')
    built(project / "scratch" / IID)
    code, out, work = run(project, option="run")
    assert code == ExitCode.OK and (project / "modes").read_text() == "run\n"
    assert "already succeed emulation!!!" in out
    assert not (project / "image_done").exists()
    assert (work / "run.sh").read_text() == mn.runShWrapper(int(IID))


@pytest.mark.parametrize("how", ["old script", "no emulation.conf", "symlink", "no network found"])
def test_an_image_of_another_version_is_built_again(project, how):
    """The run.sh of upstream and of older versions is a complete script that
    runs QEMU as root and opens network shells: never start it."""
    (project / "scripts/run_mode.sh").write_text(MODE_STUB)
    work = project / "scratch" / IID
    if how == "no emulation.conf":
        built(work, emulation=False)
    elif how == "symlink":
        built(work)
        (work / "run.sh").rename(work / "wrapper")
        os.symlink("wrapper", work / "run.sh")
    else:
        built(work, run_sh=OLD_RUN_SH)
    if how == "no network found":        # makeNetwork.py succeeds without writing run.sh
        (project / "scripts/makeNetwork.py").write_text("")
    code, out, _ = run(project, option="run")
    assert code == ExitCode.OK and (project / "modes").read_text() == "run\n"
    assert (project / "image_done").exists()
    assert not (project / "old_script_ran").exists() and not (work / "run.sh").exists()
    assert out.count("was built by another FirmAE version") == 1
    assert "already succeed emulation" not in out
    assert (work / "result").read_text() == ("false\n" if how == "no network found" else "true\n")


def test_an_old_script_of_a_failed_image_is_not_started_either(project):
    """web is not true, so the image is built anyway; if no network is found
    then, `run` started the run.sh that was still there."""
    (project / "scripts/run_mode.sh").write_text(MODE_STUB)
    (project / "scripts/makeNetwork.py").write_text("")
    work = project / "scratch" / IID
    built(work, run_sh=OLD_RUN_SH)
    (work / "web").unlink()
    code, out, _ = run(project, option="run")
    assert code == ExitCode.OK and (project / "image_done").exists()
    assert not (project / "old_script_ran").exists()
    assert "was built by another FirmAE version" not in out


def test_a_failed_rebuild_does_not_leave_the_old_success(project, monkeypatch):
    """check mode takes a "true" in scratch/<IID>/result as it is: it must not
    outlive the image it belongs to."""
    (project / "scripts/run_mode.sh").write_text(MODE_STUB)
    work = project / "scratch" / IID
    built(work, run_sh=OLD_RUN_SH)
    (work / "result").write_text("true\n")
    monkeypatch.setenv("STUB_IMAGE_RC", "1")
    code, out, _ = run(project, option="run")
    assert code == ExitCode.IMAGE and "was built by another FirmAE version" in out
    code, _, _ = run(project)
    assert code == ExitCode.IMAGE and not (work / "result").exists()
    monkeypatch.delenv("STUB_IMAGE_RC")
    code, _, _ = run(project)
    assert code == ExitCode.OK and (project / "image_done").exists()
    assert (work / "result").read_text() == "true\n"


def test_rootfs_not_extracted(project, monkeypatch):
    monkeypatch.setenv("STUB_NO_TARBALL", "1")
    code, out, work = run(project)
    assert code == ExitCode.EXTRACTION == 10
    assert (work / "result").read_text() == "extraction fail\n"
    assert "[-] Extracting root filesystem failed!" in out
    assert not (project / "image_done").exists()


def test_extractor_error_exit(project, monkeypatch):
    monkeypatch.setenv("STUB_EXTRACT_RC", "5")
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION
    assert "extractor.py (-nk) failed with exit 5" in out


def test_no_image_id(project, monkeypatch):
    monkeypatch.setenv("STUB_IID", "")
    code, out, _ = run(project)
    assert code == ExitCode.IMAGE_ID == 11
    assert "[-] extractor.py failed!" in out
    assert not (project / "scratch" / IID).exists()


@pytest.mark.parametrize("arch,text", [("", "get architecture fail"),
                                       ("x86", "not valid architecture : x86")])
def test_architecture_failures(project, monkeypatch, arch, text):
    monkeypatch.setenv("STUB_ARCH", arch)
    code, out, work = run(project)
    assert code == ExitCode.ARCH == 20
    assert (work / "result").read_text() == text + "\n"
    assert not (project / "image_done").exists()


def test_image_failure_shows_log_tail_and_skips_network(project, monkeypatch):
    monkeypatch.setenv("STUB_IMAGE_RC", "3")
    code, out, work = run(project)
    assert code == ExitCode.IMAGE == 30
    assert "makeImage.sh failed (exit 3); last lines of" in out
    assert "image boom" in out
    assert not (work / "ping").exists()       # makeNetwork never ran


def test_network_failure(project, monkeypatch):
    monkeypatch.setenv("STUB_NET_RC", "2")
    code, out, work = run(project)
    assert code == ExitCode.NETWORK == 40
    assert "network boom" in out
    assert not (work / "run_debug.sh").exists()


@pytest.mark.parametrize("brand", ["dlink", "auto"])     # auto: before the brand lookup
@pytest.mark.parametrize("host, port, tried", [
    (None, None, "172.17.0.1 port 5432"), ("", "", "172.17.0.1 port 5432"),
    ("host.docker.internal", "5433", "host.docker.internal port 5433")])
def test_docker_mode_database_check(project, monkeypatch, brand, host, port, tried):
    monkeypatch.setenv("FIRMAE_DOCKER", "true")
    monkeypatch.setenv("STUB_DB_RC", "1")
    monkeypatch.setenv("STUB_DB_WHY", "FATAL: password authentication failed" if port else "")
    monkeypatch.setenv("FIRMAE_DB_PASSWORD", "s3cret")
    for name, value in (("FIRMAE_DOCKER_DB_HOST", host), ("FIRMAE_DB_PORT", port)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    # firmae.config switches to the fixed /work/FirmAE paths in Docker mode; only
    # the early check matters here
    cfg = config.load(str(project))
    out = io.StringIO()
    code = Pipeline(cfg, "check", brand, Reporter(out=out, color=False)).run_firmware(fw(project, "a.zip"))
    assert code == ExitCode.DATABASE
    line = out.getvalue().splitlines()[1]        # docker-helper.py reads the second line
    why = "FATAL: password authentication failed" if port else "no reason given"
    assert "docker container failed to connect to the hosts' postgresql! Tried %s: %s (" % (tried, why) in line
    assert all(s in line for s in ("FIRMAE_DOCKER_DB_HOST", "host.docker.internal", "FIRMAE_DB_PORT",
                                   "FIRMAE_DB_PASSWORD"))
    assert "s3cret" not in out.getvalue()


def test_check_mode_skips_firmware_that_already_succeeded(project):
    work = project / "scratch" / IID
    work.mkdir(parents=True)
    (work / "result").write_text("true\n")
    code, out, _ = run(project)
    assert code == ExitCode.OK
    assert not (project / "image_done").exists()


def test_check_mode_skip_rewrites_the_result_for_docker_helper(project):
    """docker-helper.py ignores a result older than its run (mtime): the skip
    path must leave a fresh result with the same content."""
    work = project / "scratch" / IID
    work.mkdir(parents=True)
    (work / "result").write_text("true\n")
    os.utime(work / "result", (1000, 1000))
    t0 = time.time()
    code, _, _ = run(project)
    assert code == ExitCode.OK and not (project / "image_done").exists()
    assert (work / "result").read_text() == "true\n"
    assert os.path.getmtime(work / "result") >= t0 - 1


def test_unreadable_firmware_is_reported_as_such(project, tmp_path):
    missing = str(tmp_path / "no-such-firmware.bin")
    code, out, _ = run(project, firmware=missing, brand="auto")
    assert code == ExitCode.EXTRACTION
    assert "cannot read firmware %s" % missing in out
    assert "database" not in out
    assert not (project / "extractor_calls").exists()


def test_check_mode_reruns_after_a_failed_result(project):
    work = project / "scratch" / IID
    work.mkdir(parents=True)
    (work / "result").write_text("false\n")
    code, _, work = run(project)
    assert code == ExitCode.OK and (project / "image_done").exists()


def test_brand_auto_is_resolved_per_firmware_without_sticking(project):
    cfg = config.load(str(project))
    pipe = Pipeline(cfg, "check", "auto", Reporter(out=io.StringIO(), color=False))
    pipe.run_firmware(fw(project, "a.zip"))
    pipe.run_firmware(fw(project, "b.zip"))
    assert pipe.brand == "auto"               # the old script overwrote BRAND after the first file
    calls = (project / "extractor_calls").read_text().splitlines()
    assert all(c.startswith("-b dlink ") for c in calls)


# ---------------------------------------------------------------- command line

def test_usage(capsys):
    assert cli.main([]) == ExitCode.USAGE
    assert "Usage: ./run.sh [mode]... [brand] [firmware|firmware_directory]" in capsys.readouterr().out
    assert cli.main(["-x", "a", "b"]) == ExitCode.USAGE


def test_needs_root(project, monkeypatch, capsys):
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli.main(["-c", "dlink", "/x/a.zip"]) == ExitCode.PRIVILEGE
    assert "This script must run with 'root' privilege" in capsys.readouterr().out


def test_directory_processes_every_file_and_reports_the_first_failure(project, tmp_path, monkeypatch):
    fw = tmp_path / "fw"
    fw.mkdir()
    for name in ("a.bin", "b.bin", "c.bin"):
        (fw / name).write_text("x")
    # each file gets its own image id (987654..6); b.bin yields no rootfs tarball
    ids = {"a.bin": "987654", "b.bin": "987655", "c.bin": "987656"}
    (project / "scripts/util.py").write_text(
        '#!/bin/bash\ncase "$1" in get_iid) case "$2" in %s esac;; esac\n' %
        " ".join('*%s) echo -n %s;;' % kv for kv in ids.items()))
    (project / "sources/extractor/extractor.py").write_text("""#!/bin/bash
f="${@: -2:1}"
echo "$f" >> "$PROJECT/extractor_calls"
mkdir -p images
case "$f" in
  *a.bin) : > images/987654.tar.gz;;
  *c.bin) : > images/987656.tar.gz;;
esac
""")
    monkeypatch.chdir(project)
    # Simulate only the CLI privilege check; the stage stubs run as this user.
    monkeypatch.setattr(cli, "os", Mock(wraps=os, geteuid=lambda: 0))
    monkeypatch.setattr(cli.qemu, "check_guest_account", lambda: None)
    code = cli.main(["-c", "dlink", str(fw)])
    seen = [os.path.basename(l) for l in (project / "extractor_calls").read_text().splitlines()]
    assert seen == ["a.bin", "a.bin", "b.bin", "b.bin", "c.bin", "c.bin"]     # -nk and -nf for each
    results = {i: (project / "scratch" / i / "result").read_text().strip() for i in ids.values()}
    assert results == {"987654": "true", "987655": "extraction fail", "987656": "true"}
    assert code == ExitCode.EXTRACTION


@pytest.mark.parametrize("account,setpriv,message", [
    (None, None, "Missing firmae-qemu account"),
    ((0, 990), None, "both must be non-zero"),
    ((990, 0), None, "both must be non-zero"),
    ((990, 990), "/nonexistent/setpriv", "/nonexistent/setpriv is missing or not executable"),
])
def test_without_the_qemu_account_nothing_is_started(project, monkeypatch, capsys, account, setpriv, message):
    """A refused start was found only after the extraction and the image build."""
    import pwd
    from types import SimpleNamespace

    def getpwnam(name):
        assert name == "firmae-qemu"
        if account is None:
            raise KeyError(name)
        return SimpleNamespace(pw_uid=account[0], pw_gid=account[1])
    monkeypatch.chdir(project)
    monkeypatch.setattr(cli, "os", Mock(wraps=os, geteuid=lambda: 0))
    monkeypatch.setattr(pwd, "getpwnam", getpwnam)
    if setpriv:
        monkeypatch.setattr(cli.qemu, "SETPRIV", setpriv)
    assert cli.main(["-c", "dlink", fw(project)]) == ExitCode.PRIVILEGE == 3
    out = capsys.readouterr().out
    assert "[-] Error: " in out and message in out
    if not setpriv:           # names the fix
        assert "useradd --system" in out and "README.md" in out
    assert not (project / "extractor_calls").exists() and not (project / "scratch").exists()


def test_debug_mode_rejects_a_directory(project, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(project)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["-d", "dlink", str(tmp_path)]) == ExitCode.USAGE
    assert "select firmware file on debug mode!" in capsys.readouterr().out


# ---------------------------------------------------------------- config

def test_config_matches_firmae_config(project):
    cfg = config.load(str(project))
    assert (cfg.FIRMAE_NET, cfg.FIRMAE_BOOT, cfg.TIMEOUT, cfg.CHECK_TIMEOUT) == ("true", "true", 360, 360)
    assert cfg.SCRATCH_DIR == str(project / "scratch")
    assert cfg.PSQL_IP == "127.0.0.1"
    assert cfg.scratch(7) == str(project / "scratch" / "7")


def test_valid_archs_match_check_arch(repo_root):
    import subprocess
    for arch in config.VALID_ARCHS + ("x86", ""):
        rc = subprocess.run(["bash", "-c", 'source ./firmae.config && check_arch "$1"', "_", arch],
                            cwd=repo_root, capture_output=True).returncode
        assert (rc == 1) == (arch in config.VALID_ARCHS)     # check_arch returns 1 for VALID


# ------------------------------------------------- audit fixes (Phase 5 review)

def test_log_labels_do_not_carry_over_to_the_next_firmware(tmp_path):
    r = Reporter(out=io.StringIO(), color=False)
    r.bind("111", str(tmp_path / "a.log"))
    r.info("first firmware", "arch")
    r.close()
    r.info("second firmware started", "start")          # image id not known yet
    r.bind("222", str(tmp_path / "b.log"))
    r.close()
    first_line = (tmp_path / "b.log").read_text().splitlines()[0]
    assert "[iid=-][start] second firmware started" in first_line and "111" not in first_line


def test_unicode_digits_are_not_an_image_id(project, monkeypatch):
    monkeypatch.setenv("STUB_IID", "²")            # "²".isdigit() is True
    code, out, _ = run(project)
    assert code == ExitCode.IMAGE_ID
    assert not (project / "scratch" / IID).exists()


def test_a_hanging_helper_times_out_instead_of_hanging_forever(project, monkeypatch):
    from firmae import pipeline
    monkeypatch.setattr(pipeline, "CAPTURE_TIMEOUT", 1)
    (project / "scripts/util.py").write_text("#!/bin/bash\nsleep 30\n")
    code, out, _ = run(project)
    assert code == ExitCode.TIMEOUT == 124
    assert "util.py timed out after 1s" in out


# ------------------------------------------------- stage time limits

def test_a_hanging_stage_is_stopped_and_reports_timeout(project, monkeypatch):
    """makeImage.sh (and a child it started) hang: the whole process group is
    stopped at the limit and the firmware fails with exit 124."""
    from firmae import pipeline
    monkeypatch.setattr(pipeline, "STAGE_GRACE", 1)
    monkeypatch.setenv("FIRMAE_TIMEOUT_IMAGE", "1")
    (project / "scripts/makeImage.sh").write_text(
        '#!/bin/bash\necho "hanging now"\nsleep 300 &\necho $! > "$PROJECT/child_pid"\n'
        'trap "" INT\nwait\n')                                     # ignores SIGINT -> SIGKILL after the grace
    t0 = time.time()
    code, out, work = run(project)
    assert code == ExitCode.TIMEOUT == 124
    assert time.time() - t0 < 30
    assert "makeImage.sh timed out after 1s; last lines of" in out
    assert "hanging now" in out
    child = int((project / "child_pid").read_text())
    for _ in range(50):                                            # killed with its group
        if proc_gone(child):
            break
        time.sleep(0.1)
    else:
        pytest.fail("the stage's child survived the timeout")
    assert not (work / "ping").exists()                            # makeNetwork never ran


def test_stage_timeouts_default_and_override(project, monkeypatch):
    from firmae import pipeline
    monkeypatch.delenv("FIRMAE_TIMEOUT_NETWORK", raising=False)
    seen = {}
    real = pipeline.run_with_timeout

    def spy(argv, timeout, **kw):
        seen[os.path.basename(argv[2] if argv[0] == "python3" else argv[0])] = timeout
        return real(argv, timeout, **kw)
    monkeypatch.setattr(pipeline, "run_with_timeout", spy)
    (project / "scripts/makeImage.sh").write_text(
        '#!/bin/bash\nprintf "/sbin/rcS\\n/sbin/preinit\\n/firmadyne/preInit.sh\\n" > scratch/$1/init\n')
    code, _, _ = run(project)
    assert code == ExitCode.OK
    # 3 init candidates x (TIMEOUT 360 + CHECK_TIMEOUT 360 + margin) + base
    assert seen == {"tar2db.py": pipeline.TAR2DB_TIMEOUT, "makeImage.sh": pipeline.IMAGE_TIMEOUT,
                    "makeNetwork.py": pipeline.NETWORK_BASE_TIMEOUT + 3 * (720 + pipeline.NETWORK_PER_INIT_MARGIN),
                    "extractor.py": pipeline.EXTRACT_TIMEOUT}
    assert seen["makeNetwork.py"] > 3 * 420                        # measured: ~420 s per candidate
    monkeypatch.setenv("FIRMAE_TIMEOUT_NETWORK", "0")              # 0: no limit
    monkeypatch.setenv("FIRMAE_TIMEOUT_TAR2DB", "77")
    monkeypatch.setenv("FIRMAE_TIMEOUT_IMAGE", "junk")             # ignored
    shutil.rmtree(project / "scratch")
    assert run(project)[0] == ExitCode.OK
    assert (seen["makeNetwork.py"], seen["tar2db.py"], seen["makeImage.sh"]) == (None, 77, pipeline.IMAGE_TIMEOUT)


# ------------------------------------------------- helper exit codes

def test_database_error_on_image_id_lookup_is_not_no_image_id(project):
    (project / "scripts/util.py").write_text(
        '#!/bin/bash\ncase "$1" in get_iid) echo "util.py: get_iid failed: boom" >&2; exit 1;; esac\n')
    code, out, _ = run(project)
    assert code == ExitCode.DATABASE
    assert "image id lookup failed (util.py get_iid exit 1" in out
    assert "is the database reachable" not in out          # util.py's own message says why
    assert not (project / "scratch" / IID).exists()


def test_database_error_on_brand_lookup(project):
    (project / "scripts/util.py").write_text(
        '#!/bin/bash\ncase "$1" in get_brand) exit 1;; get_iid) echo -n %s;; esac\n' % IID)
    cfg = config.load(str(project))
    out = io.StringIO()
    code = Pipeline(cfg, "check", "auto", Reporter(out=out, color=False)).run_firmware(fw(project, "a.zip"))
    assert code == ExitCode.DATABASE
    assert "brand lookup failed" in out.getvalue()
    assert not (project / "extractor_calls").exists()


def test_unknown_brand_still_runs_without_brand_argument(project):
    (project / "scripts/util.py").write_text(
        '#!/bin/bash\ncase "$1" in get_brand) echo "";; get_iid) echo -n %s;; esac\n' % IID)
    cfg = config.load(str(project))
    code = Pipeline(cfg, "check", "auto", Reporter(out=io.StringIO(), color=False)).run_firmware(fw(project, "a.zip"))
    assert code == ExitCode.OK
    assert (project / "extractor_calls").read_text().splitlines()[0].startswith("-sql ")


@pytest.mark.parametrize("stdout,code,result", [("", ExitCode.ARCH, "get architecture fail\n"),
                                                 ("mipsel", ExitCode.DATABASE, None)])
def test_getarch_failure_exit_code_is_not_ignored(project, stdout, code, result):
    (project / "scripts/getArch.py").write_text('#!/bin/bash\necho -n "%s"\nexit 1\n' % stdout)
    got, out, work = run(project)
    assert got == code
    assert "getArch.py" in out
    if result is None:
        assert not (work / "result").exists()
    else:
        assert (work / "result").read_text() == result
    assert not (project / "image_done").exists()


def test_database_connect_timeout_is_set_for_helpers(project, monkeypatch):
    monkeypatch.delenv("PGCONNECT_TIMEOUT", raising=False)
    assert config.load(str(project)).env()["PGCONNECT_TIMEOUT"] == "30"
    monkeypatch.setenv("PGCONNECT_TIMEOUT", "5")                 # an explicit setting wins
    assert config.load(str(project)).env()["PGCONNECT_TIMEOUT"] == "5"


def test_many_firmwares_leak_neither_file_descriptors_nor_memory(project):
    """40 firmwares through one Pipeline: open fds and resident memory stay flat."""
    cfg = config.load(str(project))
    pipe = Pipeline(cfg, "check", "dlink", Reporter(out=io.StringIO(), color=False))
    fds = lambda: len(os.listdir("/proc/self/fd"))
    def rss():
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") // 1024

    def one(i):
        assert pipe.run_firmware(fw(project, "fw%d.zip" % i)) == ExitCode.OK
        shutil.rmtree(project / "scratch")

    for i in range(5):                   # warm-up (imports, caches)
        one(i)
    fd0, rss0 = fds(), rss()
    for i in range(40):
        one(i)
    assert fds() == fd0
    assert rss() - rss0 < 4096           # KB; the measured growth over 40 runs is 0


# ------------------------- FIRMAE_EXTRACT_USER (SECURITY.md S9, firmae/extractuser.py)

FAKE_SETPRIV = "/fake/setpriv"


class _NS:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _tiny_tgz(extra=()):
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w|gz") as tar:
        for name, kind in [(".", tarfile.DIRTYPE), ("./bin", tarfile.DIRTYPE)] + list(extra):
            t = tarfile.TarInfo(name)
            t.type, t.mode, t.uid, t.gid = kind, 0o755, 4242, 4242
            tar.addfile(t)
    return buf.getvalue()


@pytest.fixture
def as_user(project, monkeypatch, tmp_path):
    """FIRMAE_EXTRACT_USER set; the "user" is the current one and setpriv is
    never executed: the spy plays the extractor (writes into the out directory
    it was given) and records argv / env / cwd."""
    import pwd
    from firmae import extractuser, pipeline
    from scripts import util
    register = Mock(return_value=IID)
    recorded = Mock()
    monkeypatch.setattr(util, "register_image", register)
    monkeypatch.setattr(util, "record_extraction", recorded)
    me = pwd.getpwuid(os.getuid())
    monkeypatch.setenv("FIRMAE_EXTRACT_USER", me.pw_name)
    monkeypatch.setenv("FIRMAE_EXTRACT_TMP", str(tmp_path / "xbase"))
    monkeypatch.setenv("FIRMAE_DB_PASSWORD", "s3cret")
    monkeypatch.setenv("UNRELATED_SECRET", "no")
    monkeypatch.setattr(extractuser, "require_root", lambda: None)
    monkeypatch.setattr(extractuser, "find_setpriv", lambda: FAKE_SETPRIV)
    # Emulate only the kernel mount lifecycle in the rootless pipeline fixture.
    def mount_tool(name, *args):
        if name == "umount":
            for child in os.scandir(args[-1]):
                shutil.rmtree(child.path)
    monkeypatch.setattr(extractuser, "_mount_tool", mount_tool)
    calls = []
    events = []
    real = pipeline.run_with_timeout
    behaviour = {"rc": 0, "timeout": False, "tar": None, "extra": {}, "ignore_done": False,
                 "survivors": [], "pidns": []}
    # never the real kill: the "extract user" is the current user (kill_user refuses it anyway)
    monkeypatch.setattr(extractuser, "kill_user",
                        lambda uid: events.append(("kill", uid)) or list(behaviour["survivors"]))
    monkeypatch.setattr(extractuser, "pid_namespace_prefix", lambda: list(behaviour["pidns"]))

    def spy(argv, timeout, **kw):
        if FAKE_SETPRIV not in argv:
            return real(argv, timeout, **kw)
        events.append(("run",))
        prefix = argv[:argv.index(FAKE_SETPRIV)]
        rest = argv[len(prefix):]
        inner = rest[rest.index("--") + 1:]
        with open(inner[inner.index("--done-list") + 1]) as f:
            done = f.read().split()
        call = {"argv": rest, "prefix": prefix, "env": kw["env"], "cwd": kw["cwd"], "inner": inner,
                "done": done, "staged": [os.path.isfile(inner[1]), os.path.isfile(inner[-2])]}
        calls.append(call)
        out = inner[-1]
        if behaviour["rc"] or behaviour["timeout"]:
            return behaviour["rc"], behaviour["timeout"]
        if "--version-file" in inner and "version" in behaviour:
            with open(inner[inner.index("--version-file") + 1], "wb") as f:
                f.write(behaviour["version"])
        skip = set() if behaviour["ignore_done"] else set(done)
        if "-nk" in inner and IID + ".tar.gz" not in skip:
            with open(os.path.join(out, IID + ".tar.gz"), "wb") as f:
                f.write(behaviour["tar"] or _tiny_tgz())
        if "-nf" in inner and IID + ".kernel" not in skip:
            with open(os.path.join(out, IID + ".kernel"), "wb") as f:
                f.write(b"KERNEL")
        for name, data in behaviour["extra"].items():          # a compromised extractor's extras
            with open(os.path.join(out, name), "wb") as f:
                f.write(data)
        return 0, False
    monkeypatch.setattr(pipeline, "run_with_timeout", spy)
    return _NS(calls=calls, events=events, behaviour=behaviour, base=tmp_path / "xbase", user=me,
               register=register, recorded=recorded)


def test_extract_user_unset_runs_the_extractor_as_before(project, monkeypatch):
    from firmae import pipeline
    monkeypatch.delenv("FIRMAE_EXTRACT_USER", raising=False)
    seen = []
    real = pipeline.run_with_timeout

    def spy(argv, timeout, **kw):
        seen.append((argv, kw["cwd"], kw["env"]))
        return real(argv, timeout, **kw)
    monkeypatch.setattr(pipeline, "run_with_timeout", spy)
    assert run(project)[0] == ExitCode.OK
    ext = [(a, c) for a, c, _ in seen if "extractor" in a[0]]
    firmware = fw(project)
    assert ext == [(["./sources/extractor/extractor.py", "-b", "dlink", "-sql", "127.0.0.1", "-np", flag,
                     firmware, "images"], str(project)) for flag in ("-nk", "-nf")]
    assert all("PROJECT" in e for a, _, e in seen if "extractor" in a[0])     # full environment, as before


def test_extract_user_runs_setpriv_with_a_whitelisted_environment(project, as_user):
    code, out, work = run(project)
    assert code == ExitCode.OK, out
    assert len(as_user.calls) == 2
    u = as_user.user
    for call, flag in zip(as_user.calls, ("-nk", "-nf")):
        assert call["argv"][:6] == [FAKE_SETPRIV, "--reuid=%d" % u.pw_uid, "--regid=%d" % u.pw_gid,
                                    "--init-groups", "--no-new-privs", "--"]
        inner = call["inner"]
        assert os.path.basename(inner[0]).startswith("python3")
        ws = os.path.dirname(os.path.dirname(inner[1]))
        assert os.path.dirname(ws) == str(as_user.base / "worker-fs")
        assert inner[1] == os.path.join(ws, "bin", "extractor.py")
        assert inner[2:4] == ["--image-id", IID]
        assert "-sql" not in inner and flag in inner
        assert inner[-2] == os.path.join(ws, "in", "DIR-868L.zip")
        assert inner[-1] == os.path.join(ws, "out") and call["cwd"] == os.path.join(ws, "tmp")
        assert call["staged"] == [True, True]
        env = call["env"]
        assert "FIRMAE_DB_PASSWORD" not in env and "UNRELATED_SECRET" not in env
        assert "PROJECT" not in env and "STUB_IID" not in env
        assert env["HOME"] == os.path.join(ws, "home") and env["TMPDIR"] == os.path.join(ws, "tmp")
        assert set(env) <= {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "HOME", "TMPDIR", "USER", "LOGNAME"}
        assert "PGPASSFILE" not in env
    # the root side published the normalised output under the usual names
    import tarfile
    with tarfile.open(str(project / "images" / ("%s.tar.gz" % IID))) as tar:
        assert {(m.uid, m.gid, m.uname) for m in tar.getmembers()} == {(0, 0, "root")}
    assert (project / "images" / ("%s.kernel" % IID)).read_bytes() == b"KERNEL"
    assert os.listdir(str(as_user.base)) == []                     # workspaces removed
    assert not (project / "extractor_calls").exists()             # the root extractor never ran


def test_extract_user_done_list_reflects_images(project, as_user):
    (project / "images").mkdir()
    (project / "images" / ("%s.tar.gz" % IID)).write_bytes(_tiny_tgz())
    assert run(project)[0] == ExitCode.OK
    assert IID + ".tar.gz" in as_user.calls[0]["done"]


def test_extract_user_without_brand_passes_the_brand_the_extractor_would_derive(project, as_user):
    (project / "scripts/util.py").write_text(
        '#!/bin/bash\ncase "$1" in get_brand) echo "";; get_iid) echo -n %s;; esac\n' % IID)
    d = project / "netgear"
    d.mkdir()
    (d / "a.zip").write_text("a")
    cfg = config.load(str(project))
    code = Pipeline(cfg, "check", "auto", Reporter(out=io.StringIO(), color=False)).run_firmware(str(d / "a.zip"))
    assert code == ExitCode.OK
    assert as_user.register.call_args.args[1] == "netgear"


def test_extract_user_missing_is_an_extraction_error_never_root(project, as_user, monkeypatch):
    monkeypatch.setenv("FIRMAE_EXTRACT_USER", "no-such-user-firmae-xyz")
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION
    assert "no such user" in out and "not extracting as root" in out
    assert as_user.calls == [] and not (project / "extractor_calls").exists()
    assert not (project / "images").exists()


def test_extract_user_root_uid_is_refused(project, as_user, monkeypatch):
    monkeypatch.setenv("FIRMAE_EXTRACT_USER", "root")
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "uid 0" in out
    assert as_user.calls == [] and not (project / "extractor_calls").exists()


@pytest.mark.parametrize("rc, timeout, code, text", [(3, False, ExitCode.EXTRACTION, "failed with exit 3"),
                                                     (0, True, ExitCode.TIMEOUT, "timed out")])
def test_extract_user_failure_cleans_the_workspace(project, as_user, rc, timeout, code, text):
    as_user.behaviour.update(rc=rc, timeout=timeout)
    got, out, _ = run(project)
    assert got == code and text in out
    assert os.listdir(str(as_user.base)) == []
    assert not (project / "images").exists()


def test_extract_user_hostile_tarball_is_refused(project, as_user):
    import tarfile
    as_user.behaviour["tar"] = _tiny_tgz([("./dev/sda", tarfile.BLKTYPE)])
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "output refused" in out and "device" in out
    assert not (project / "images" / ("%s.tar.gz" % IID)).exists()
    assert os.listdir(str(as_user.base)) == []


def test_extract_user_output_of_another_firmware_is_ignored(project, as_user):
    """The extractor of this firmware also writes images of id 1 (another firmware)."""
    as_user.behaviour["extra"] = {"1.tar.gz": _tiny_tgz(), "1.kernel": b"EVIL"}
    assert run(project)[0] == ExitCode.OK
    assert sorted(os.listdir(str(project / "images"))) == [IID + ".kernel", IID + ".tar.gz"]
    assert (project / "images" / (IID + ".kernel")).read_bytes() == b"KERNEL"


def test_extract_user_nk_does_not_publish_a_kernel(project, as_user):
    as_user.behaviour["extra"] = {IID + ".kernel": b"from -nk"}
    cfg = config.load(str(project))
    p = Pipeline(cfg, "check", "dlink", Reporter(out=io.StringIO(), color=False))
    p._extract("-nk", fw(project), ["-b", "dlink"])
    assert sorted(os.listdir(str(project / "images"))) == [IID + ".tar.gz"]


def test_extract_user_existing_output_is_never_replaced(project, as_user):
    (project / "images").mkdir()
    (project / "images" / (IID + ".tar.gz")).write_bytes(b"published before")
    as_user.behaviour["ignore_done"] = True                # a hostile extractor writes it anyway
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "exists already" in out
    assert (project / "images" / (IID + ".tar.gz")).read_bytes() == b"published before"


def test_extract_user_database_failure_stops_before_worker(project, as_user):
    import psycopg2
    as_user.register.side_effect = psycopg2.OperationalError("database unavailable")
    code, out, _ = run(project)
    assert code == ExitCode.DATABASE and "database unavailable" in out
    assert as_user.calls == []


def test_extract_user_version_and_completion_recorded_by_parent(project, as_user):
    as_user.behaviour["version"] = b"Linux kernel version 4.1"
    assert run(project)[0] == ExitCode.OK
    assert [c.kwargs for c in as_user.recorded.call_args_list] == [
        {"completed": "-nk"}, {"version": "Linux kernel version 4.1"}, {"completed": "-nf"}]
    assert all(c.args == (IID, "127.0.0.1") for c in as_user.recorded.call_args_list)


def test_extract_user_retry_repairs_db_after_output_was_published(project, as_user):
    import psycopg2
    as_user.recorded.side_effect = psycopg2.OperationalError("connection interrupted")
    assert run(project)[0] == ExitCode.DATABASE
    image = project / "images" / (IID + ".tar.gz")
    published_inode = image.stat().st_ino
    as_user.recorded.reset_mock(side_effect=True)
    assert run(project)[0] == ExitCode.OK
    assert image.stat().st_ino == published_inode
    assert as_user.recorded.call_args_list[0].kwargs == {"completed": "-nk"}


@pytest.mark.parametrize("data", [b"x" * 4097, b"v\x00tail"])
def test_extract_user_invalid_version_is_refused_before_publication(project, as_user, data):
    as_user.behaviour["version"] = data
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "invalid kernel version" in out
    assert not (project / "images" / (IID + ".kernel")).exists()
    assert [c.kwargs for c in as_user.recorded.call_args_list] == [{"completed": "-nk"}]


def test_extract_user_kills_before_and_after_each_run(project, as_user):
    assert run(project)[0] == ExitCode.OK
    uid = as_user.user.pw_uid
    per_call = [("kill", uid), ("run",), ("kill", uid), ("kill", uid)]   # before, before collect, finally
    assert as_user.events == per_call * 2


def test_extract_user_survivors_are_an_error(project, as_user):
    as_user.behaviour["survivors"] = [4242]
    code, out, _ = run(project)
    assert code == ExitCode.EXTRACTION and "survive SIGKILL before" in out
    assert as_user.calls == []                             # never started next to a survivor
    assert os.listdir(str(as_user.base)) == []


def test_extract_user_runs_in_a_pid_namespace_when_available(project, as_user):
    as_user.behaviour["pidns"] = ["/usr/bin/unshare", "--pid", "--fork", "--kill-child", "--"]
    assert run(project)[0] == ExitCode.OK
    assert all(c["prefix"] == as_user.behaviour["pidns"] for c in as_user.calls)


def test_extract_user_waits_for_another_extraction(project, as_user, monkeypatch):
    from firmae import extractuser
    monkeypatch.setattr(extractuser, "LOCK_WAIT", 0)
    held = extractuser.lock_runs(str(as_user.base), wait=0)
    try:
        code, out, _ = run(project)
    finally:
        os.close(held)
    assert code == ExitCode.BUSY and "holds" in out
    assert as_user.calls == [] and as_user.events == []
