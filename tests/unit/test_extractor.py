"""sources/extractor/extractor.py: temp-dir cleanup and psql_check failure."""

import importlib.util
import os
import sys

import pytest

pytest.importorskip("magic")
pytest.importorskip("binwalk")
pytest.importorskip("psycopg2")


@pytest.fixture
def ext():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "sources", "extractor", "extractor.py")
    spec = importlib.util.spec_from_file_location("fw_extractor_t", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_item(ext, tmp_path):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    extractor = ext.Extractor(str(fw), None, numproc=False)
    item = ext.ExtractionItem(extractor, str(fw), 0)
    item._check_blacklist = lambda: False
    return item


def test_temp_removed_and_cwd_restored_on_normal_run(ext, tmp_path, monkeypatch):
    item = make_item(ext, tmp_path)
    seen = {}

    def fake(self):
        seen["temp"] = self.temp
        assert os.getcwd() == os.path.realpath(self.temp)
        return False
    monkeypatch.setattr(ext.ExtractionItem, "_extract_in_temp", fake)
    monkeypatch.chdir(tmp_path)
    item.extract()
    assert not os.path.exists(seen["temp"]) and item.temp is None
    assert os.getcwd() == str(tmp_path)


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit, RuntimeError])
def test_temp_removed_on_interrupt_or_error(ext, tmp_path, monkeypatch, exc):
    item = make_item(ext, tmp_path)
    seen = {}

    def fake(self):
        seen["temp"] = self.temp
        raise exc()
    monkeypatch.setattr(ext.ExtractionItem, "_extract_in_temp", fake)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(exc):
        item.extract()
    assert not os.path.exists(seen["temp"])
    assert os.getcwd() == str(tmp_path)


def test_psql_check_failure_reports_and_main_exits_nonzero(ext, monkeypatch, capsys, tmp_path):
    import psycopg2

    def boom(**kw):
        raise psycopg2.OperationalError("no server")
    monkeypatch.setattr(psycopg2, "connect", boom)
    assert ext.psql_check("1.2.3.4") is False
    assert "no server" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["extractor.py", "-sql", "1.2.3.4",
                                      str(tmp_path / "in"), str(tmp_path / "out")])
    assert ext.main() == 1


def test_psql_check_closes_connection(ext, monkeypatch):
    import psycopg2

    class C:
        closed = False

        def close(self):
            C.closed = True
    monkeypatch.setattr(psycopg2, "connect", lambda **kw: C())
    assert ext.psql_check("h") is True and C.closed


# ------------------------------- unprivileged extraction (FIRMAE_EXTRACT_USER, SECURITY.md S9)

def test_binwalk_refuses_root(ext, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(PermissionError):
        ext.binwalk_args()
    monkeypatch.setattr(os, "geteuid", lambda: 999)
    assert ext.binwalk_args() == ["--preserve-symlinks", "-e", "-r"]


@pytest.mark.linux
def test_offline_filter_applies_to_child_process(ext):
    import subprocess
    pytest.importorskip("seccomp")
    program = r"""
import runpy, subprocess, sys
f = runpy.run_path(sys.argv[1])
f['restrict_worker_connections']()
child = '''
import errno, socket
for family in (socket.AF_INET, socket.AF_UNIX):
    try:
        socket.socket(family)
    except OSError as e:
        assert e.errno == errno.EPERM
    else:
        raise AssertionError("unexpected socket access")
'''
subprocess.run([sys.executable, '-c', child], check=True)
"""
    subprocess.run([sys.executable, "-c", program, ext.__file__], check=True, timeout=15)


def test_binwalk_scan_gets_binwalk_args(ext, tmp_path, monkeypatch):
    item = make_item(ext, tmp_path)
    item.temp = str(tmp_path)
    seen = {}
    monkeypatch.setattr(ext, "binwalk_args", lambda: ["--marker"])

    def scan(*args, **kw):
        seen["args"] = args
        return []
    monkeypatch.setattr(ext.binwalk, "scan", scan)
    item._extract_in_temp()
    assert seen["args"] == (item.item, "--marker", "-C", str(tmp_path))


def test_disk_full_aborts_extraction(ext, tmp_path, monkeypatch):
    import errno
    item = make_item(ext, tmp_path)
    item.temp = str(tmp_path)
    monkeypatch.setattr(ext, "binwalk_args", lambda: [])

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(ext.binwalk, "scan", full)
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert exc.value.errno == errno.ENOSPC


# ------------------------- quota'd worker workspace (FIRMAE_EXTRACT_TMP_MIB)

GIB = 262144                    # 4 KiB blocks in the default 1024 MiB workspace; also its inode count


def space(bavail=GIB // 2, favail=GIB // 2, blocks=GIB, files=GIB):
    from types import SimpleNamespace
    return SimpleNamespace(f_bsize=4096, f_frsize=4096, f_blocks=blocks, f_bfree=bavail, f_bavail=bavail,
                           f_files=files, f_ffree=favail, f_favail=favail)


HEALTHY = space()


def worker_item(ext, tmp_path, monkeypatch):
    """An item of the unprivileged worker (--image-id) whose scan finds nothing."""
    item = make_item(ext, tmp_path)
    item.temp = str(tmp_path)
    item.extractor.image_id = "12"
    monkeypatch.setattr(ext, "binwalk_args", lambda: [])
    monkeypatch.setattr(ext.binwalk, "scan", lambda *a, **kw: [])
    return item


def assert_quota_error(exc):
    import errno
    assert exc.errno == errno.ENOSPC and "FIRMAE_EXTRACT_TMP_MIB" in str(exc)


@pytest.mark.parametrize("free, full", [
    (HEALTHY, False),
    (space(bavail=GIB // 100 + 1), False),            # 1 % of the blocks left: still usable
    (space(bavail=GIB // 100 - 1), True),             # nearly full, not zero (old check: == 0 only)
    (space(favail=GIB // 100 - 1), True),             # inodes nearly used up
    (space(bavail=255, blocks=3584, files=3584), True),   # 14 MiB quota: below the 1 MiB floor
    (space(bavail=300, blocks=3584, files=3584), False),
    (space(favail=63, blocks=3584, files=3584), True),    # below the 64 inode floor
    (space(bavail=0, favail=0, blocks=0, files=0), False),  # a filesystem without limits
    (space(bavail=256, favail=255, blocks=256, files=256), False),  # empty 1 MiB quota
    (space(bavail=25, favail=25, blocks=256, files=256), False),    # 1 MiB: the minimums are 10 %
    (space(bavail=24, favail=255, blocks=256, files=256), True),    # 1 MiB nearly out of blocks
    (space(bavail=256, favail=24, blocks=256, files=256), True),    # 1 MiB nearly out of inodes
    (space(bavail=3584, favail=3583, blocks=3584, files=3584), False),  # empty 14 MiB quota
    (space(bavail=256, favail=64, blocks=3584, files=3584), False),  # 14 MiB: both minimums met
    (space(bavail=GIB // 100, favail=GIB // 100), False),           # default: still exactly 1 %
])
def test_nearly_full_workspace_stops_the_worker(ext, tmp_path, monkeypatch, free, full):
    item = worker_item(ext, tmp_path, monkeypatch)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: free)
    if not full:
        assert item._extract_in_temp() is False
        return
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert_quota_error(exc.value)


def test_space_is_checked_before_binwalk_frees_the_carved_input(ext, tmp_path, monkeypatch):
    """An extraction utility fills the quota and fails; binwalk then deletes the
    carved input (-r), so the workspace looks healthy again after the scan."""
    from binwalk.modules.extractor import Extractor as utilities
    item = worker_item(ext, tmp_path, monkeypatch)
    state = {"free": HEALTHY}
    monkeypatch.setattr(ext.os, "statvfs", lambda path: state["free"])

    def unsquashfs(self, cmd, fname, codes=None):
        state["free"] = space(bavail=0)
        return False, cmd
    monkeypatch.setattr(utilities, "execute", unsquashfs)

    def scan(*args, **kw):
        try:
            utilities.execute(None, "unsquashfs", "1A0.squashfs")
        except Exception:
            pass                                      # binwalk keeps it in module.errors
        state["free"] = HEALTHY                       # --rm deleted the carved input
        return []
    monkeypatch.setattr(ext.binwalk, "scan", scan)
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert_quota_error(exc.value)
    assert utilities.execute is unsquashfs            # binwalk is left as it was


def wrapped_enospc(keep_context=True):
    """What binwalk's Extractor._dd raises when the carved file does not fit;
    without context: only the message is left (e.g. from another process)."""
    import errno
    if not keep_context:
        return Exception("Extractor.dd failed: [Errno 28] %s" % os.strerror(errno.ENOSPC))
    try:
        try:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        except OSError:
            raise Exception("Extractor.dd failed to extract data from 'fw' to '1A0'")
    except Exception as exc:
        return exc


@pytest.mark.parametrize("how", ["raised", "message-only", "module-error"])
def test_wrapped_enospc_is_the_quota_error(ext, tmp_path, monkeypatch, how):
    from types import SimpleNamespace
    item = worker_item(ext, tmp_path, monkeypatch)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: HEALTHY)
    error = wrapped_enospc(keep_context=how != "message-only")
    if how == "module-error":
        module = SimpleNamespace(errors=[SimpleNamespace(exception=error)], results=[],
                                 extractor=SimpleNamespace(directory=None))
        monkeypatch.setattr(ext.binwalk, "scan", lambda *a, **kw: [module])
    else:
        def scan(*a, **kw):
            raise error
        monkeypatch.setattr(ext.binwalk, "scan", scan)
    with pytest.raises(OSError) as exc:
        item._extract_in_temp()
    assert_quota_error(exc.value)


def test_other_errors_are_still_reported_and_skipped(ext, tmp_path, monkeypatch, capsys):
    item = worker_item(ext, tmp_path, monkeypatch)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: HEALTHY)

    def scan(*a, **kw):
        raise Exception("Extractor.dd failed: [Errno 5] Input/output error")
    monkeypatch.setattr(ext.binwalk, "scan", scan)
    assert item._extract_in_temp() is False
    assert "ERROR:" in capsys.readouterr().out


def worker_publisher(ext, tmp_path):
    item = make_item(ext, tmp_path)
    item.extractor.image_id = "12"
    out = tmp_path / "out"
    out.mkdir()
    item.output = str(out / "12")
    return item, out


def test_publish_rechecks_the_workspace_before_writing(ext, tmp_path, monkeypatch):
    item, out = worker_publisher(ext, tmp_path)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: space(favail=10))
    written = []
    with pytest.raises(OSError) as exc:
        item._publish(".tar.gz", written.append)
    assert_quota_error(exc.value)
    assert written == [] and os.listdir(out) == []
    assert not item._output_exists(item.get_rootfs_path())


def test_publish_refuses_an_archive_that_filled_the_workspace(ext, tmp_path, monkeypatch):
    """tarfile ignores short writes: an archive written into a full workspace
    can be truncated without an error."""
    item, out = worker_publisher(ext, tmp_path)
    state = {"free": HEALTHY}
    monkeypatch.setattr(ext.os, "statvfs", lambda path: state["free"])

    def archive(base):
        with open(base + ".tar.gz", "wb") as f:
            f.write(b"\x1f\x8b truncated")
        state["free"] = space(bavail=0)
    with pytest.raises(OSError) as exc:
        item._publish(".tar.gz", archive)
    assert_quota_error(exc.value)
    assert os.listdir(out) == []                      # staging directory removed, nothing published
    state["free"] = HEALTHY
    with pytest.raises(OSError):                      # and nothing later in this run either
        item._publish(".kernel", lambda base: open(base + ".kernel", "wb").close())
    assert os.listdir(out) == []


def test_publish_with_room_left(ext, tmp_path, monkeypatch):
    item, out = worker_publisher(ext, tmp_path)
    monkeypatch.setattr(ext.os, "statvfs", lambda path: HEALTHY)
    item._publish(".kernel", lambda base: open(base + ".kernel", "wb").close())
    assert os.listdir(out) == ["12.kernel"]


def test_main_reports_the_quota_and_fails(ext, tmp_path, monkeypatch, capsys):
    import errno
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)

    class E:
        def __init__(self, *a):
            pass

        def extract(self):
            raise ext.WorkspaceFull(errno.ENOSPC, "full")
    monkeypatch.setattr(ext, "Extractor", E)
    monkeypatch.setattr(ext, "restrict_worker_connections", lambda: None)
    monkeypatch.setattr(ext, "restrict_worker_writes", lambda path: None)
    monkeypatch.setattr(os, "geteuid", lambda: 999)
    monkeypatch.setattr(sys, "argv", ["extractor.py", "--image-id", "12", "-np", "-nf",
                                      str(fw), str(tmp_path / "out")])
    assert ext.main() == 1
    assert "FIRMAE_EXTRACT_TMP_MIB" in capsys.readouterr().err


@pytest.mark.linux
def test_worker_and_helpers_write_only_to_workspace(ext, tmp_path):
    import subprocess
    pytest.importorskip("seccomp")
    try:
        abi = ext.landlock_abi()                 # the probe restrict_worker_writes uses
    except OSError as exc:
        pytest.skip("this kernel has no usable Landlock: %s" % exc)
    if abi < 3:
        pytest.skip("this kernel has Landlock ABI %d; the worker needs 3 (truncate)" % abi)
    inside = tmp_path / "workspace"
    inside.mkdir()
    outside = tmp_path / "existing"
    outside.write_bytes(b"original")
    child = """
import errno, os, sys
from pathlib import Path
inside, outside = map(Path, sys.argv[1:])
(inside / 'allowed').write_bytes(b'ok')
for op in (lambda: outside.write_bytes(b'x'), lambda: os.truncate(outside, 1),
           lambda: (outside.parent / 'new').mkdir()):
    try:
        op()
    except PermissionError as exc:
        assert exc.errno == errno.EACCES
    else:
        raise AssertionError('unexpected write access')
"""
    parent = """
import runpy, subprocess, sys
worker = runpy.run_path(sys.argv[1])
worker['restrict_worker_writes'](sys.argv[2])
subprocess.run([sys.executable, '-c', sys.argv[4], *sys.argv[2:4]], check=True)
"""
    subprocess.run(["setpriv", "--no-new-privs", "--", sys.executable, "-c", parent,
                    ext.__file__, str(inside), str(outside), child], check=True, timeout=15)
    assert outside.read_bytes() == b"original"
    assert (inside / "allowed").read_bytes() == b"ok"


def make_tree(root):
    """A small rootfs as the unprivileged extractor leaves it: mode 000 file,
    unreadable directory, setuid file, symlinks, a hard link."""
    for d in ("bin", "etc", "lib", "usr/sbin"):
        os.makedirs(os.path.join(root, d))
    with open(os.path.join(root, "bin", "busybox"), "wb") as f:
        f.write(b"\x7fELF")
    os.chmod(os.path.join(root, "bin", "busybox"), 0o4755)
    os.symlink("busybox", os.path.join(root, "bin", "sh"))
    os.symlink("/var/run", os.path.join(root, "etc", "run"))
    os.link(os.path.join(root, "bin", "busybox"), os.path.join(root, "bin", "ash"))
    with open(os.path.join(root, "etc", "shadow"), "w") as f:
        f.write("root::0:0")
    os.chmod(os.path.join(root, "etc", "shadow"), 0)
    with open(os.path.join(root, "usr", "sbin", "httpd"), "w") as f:
        f.write("x")
    os.chmod(os.path.join(root, "usr", "sbin"), 0)          # unreadable directory


def members(path):
    import tarfile
    with tarfile.open(path) as tar:
        return [(m.name, m.type, m.mode, m.linkname, m.size) for m in tar.getmembers()]


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="the unprivileged path")
def test_archive_rootfs_unprivileged_keeps_modes_and_reads_unreadable_entries(ext, tmp_path):
    import shutil
    import tarfile
    root = str(tmp_path / "root")
    make_tree(root)
    try:
        check_archive(ext, tmp_path, root)
    finally:                                    # pytest must be able to remove the tree
        os.chmod(os.path.join(root, "usr", "sbin"), 0o755)


def check_archive(ext, tmp_path, root):
    import shutil
    import tarfile
    got = ext.archive_rootfs(str(tmp_path / "12"), root)
    assert got == str(tmp_path / "12.tar.gz")
    m = {name: (typ, mode, link, size) for name, typ, mode, link, size in members(got)}
    assert m["./etc/shadow"][1] == 0 and m["./etc/shadow"][3] == 9           # content was read
    assert m["./usr/sbin"][1] == 0 and "./usr/sbin/httpd" in m              # descended into it
    assert m["./bin/busybox"][1] == 0o4755
    assert m["./bin/sh"][0] == tarfile.SYMTYPE and m["./bin/sh"][2] == "busybox"
    assert m["./etc/run"][2] == "/var/run"
    assert {m["./bin/ash"][0], m["./bin/busybox"][0]} == {tarfile.LNKTYPE, tarfile.REGTYPE}
    # same members as shutil.make_archive of the (now readable) tree, modes aside
    ref = shutil.make_archive(str(tmp_path / "ref"), "gztar", root_dir=root)
    strip = lambda ms: [(n, t, l, s) for n, t, _, l, s in ms]
    assert strip(members(got)) == strip(members(ref))


def test_archive_rootfs_as_root_is_make_archive(ext, tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(ext.shutil, "make_archive",
                        lambda base, fmt, root_dir: seen.update(a=(base, fmt, root_dir)) or base + ".tar.gz")
    assert ext.archive_rootfs("/o/12", "/r") == "/o/12.tar.gz"
    assert seen["a"] == ("/o/12", "gztar", "/r")


def test_done_list_counts_as_extracted(ext, tmp_path):
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    out = tmp_path / "out"
    out.mkdir()
    e = ext.Extractor(str(fw), str(out), rootfs=True, kernel=False, numproc=False, done=["fw.bin_x.kernel"])
    item = ext.ExtractionItem(e, str(fw), 0)
    assert item.status == (True, False)                     # kernel not wanted; rootfs not done
    e2 = ext.Extractor(str(fw), str(out), rootfs=True, kernel=False, numproc=False,
                       done=[os.path.basename(item.get_rootfs_path())])
    assert ext.ExtractionItem(e2, str(fw), 0).status == (True, True)


def test_main_reads_the_done_list(ext, tmp_path, monkeypatch):
    lst = tmp_path / "done.list"
    lst.write_text("12.tar.gz\n\n12.kernel\n")
    seen = {}

    class E:
        def __init__(self, *a):
            seen["done"] = a[-1]

        def extract(self):
            pass
    monkeypatch.setattr(ext, "Extractor", E)
    monkeypatch.setattr(sys, "argv", ["extractor.py", "-d", "--done-list", str(lst),
                                      str(tmp_path / "in"), str(tmp_path / "out")])
    assert ext.main() == 0
    assert seen["done"] == ["12.tar.gz", "12.kernel"]


@pytest.mark.parametrize("euid, staging, umask", [(999, True, 0), (0, True, None), (999, False, None)])
def test_main_clears_the_umask_only_in_unprivileged_staging(ext, tmp_path, monkeypatch, euid, staging, umask):
    """Measured in phase 2: not as root the umask masked the image's modes (0775 ->
    0755). Cleared only in FIRMAE_EXTRACT_USER's staging mode (--done-list), not
    when a user runs the extractor directly into images/."""
    calls = []
    lst = tmp_path / "done.list"
    lst.write_text("")
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    monkeypatch.setattr(os, "umask", lambda m: calls.append(m) or 0o22)

    class E:
        def __init__(self, *a):
            pass

        def extract(self):
            pass
    monkeypatch.setattr(ext, "Extractor", E)
    extra = ["--done-list", str(lst)] if staging else []
    monkeypatch.setattr(sys, "argv", ["extractor.py", "-d"] + extra + [str(tmp_path / "in"), str(tmp_path / "out")])
    assert ext.main() == (1 if euid == 0 else 0)
    assert calls == ([] if umask is None else [umask])


def test_rootfs_search_stays_in_extracted_directories(ext, tmp_path):
    actual = tmp_path / "real"
    for name in ("bin", "usr", "etc", "lib"):
        (actual / name).mkdir(parents=True)
        (actual / name / "file").touch()
    wrapper = tmp_path / "wrapper"
    wrapper.mkdir()
    (wrapper / "alias").symlink_to(actual, target_is_directory=True)
    assert ext.Extractor.io_find_rootfs(str(wrapper)) == (False, str(wrapper))
    assert ext.Extractor.io_find_rootfs(str(actual)) == (True, str(actual))


def test_magic_handle_closed_when_lookup_fails(ext, tmp_path, monkeypatch):
    events = []
    class Handle:
        def load(self):
            pass

        def file(self, path):
            raise ext.magic.MagicException("lookup failed")

        def close(self):
            events.append("closed")
    monkeypatch.setattr(ext.magic, "open", lambda flags: Handle())
    assert ext.Extractor.magic(str(tmp_path)) is None
    assert events == ["closed"]


def test_interrupted_output_does_not_count_as_finished(ext, tmp_path):
    item = make_item(ext, tmp_path)
    item.output = str(tmp_path / "image")
    def interrupted(base):
        with open(base + ".kernel", "wb") as f:
            f.write(b"partial")
        raise OSError("write failed")
    with pytest.raises(OSError):
        item._publish(".kernel", interrupted)
    assert not item._output_exists(item.get_kernel_path())


def test_batch_skips_output_inside_input_and_links(ext, tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    image = firmware / "image.bin"
    image.touch()
    (firmware / "alias").symlink_to(image)
    out = firmware / "archives"
    out.mkdir()
    (out / "prior.tar.gz").touch()
    extractor = ext.Extractor(str(firmware), str(out), numproc=False)
    seen = []
    extractor._extract_item = seen.append
    extractor.extract()
    assert seen == [str(image)]
