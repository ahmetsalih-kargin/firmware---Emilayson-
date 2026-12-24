"""scripts/delete.sh and util/cleanup.sh only touch FirmAE's own resources
(REFACTORING_PLAN 2.8). System commands are stubs that record their arguments;
nothing is actually killed, unmounted or detached."""

import os
import shutil
import subprocess

import pytest

pytestmark = pytest.mark.linux


def stub(bindir, name, body):
    p = bindir / name
    p.write_text("#!/bin/bash\n" + body + "\n")
    p.chmod(0o755)


@pytest.fixture
def fake_system(repo_root, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "calls"
    rec = 'echo "$(basename "$0") $*" >> "%s"' % log
    # the Docker image's sudo. Its `exec` resolves through PATH, so builtins
    # such as `kill` hit the stubs below instead of the real shell builtin
    shutil.copy(repo_root / "core" / "sudo", bindir / "sudo")
    (bindir / "sudo").chmod(0o755)
    for name in ("kill", "umount", "rm", "psql"):
        stub(bindir, name, rec)
    for fw in ("iptables", "ip6tables"):          # delete.sh also removes firewall rules
        stub(bindir, fw, "exit 1")
    return bindir, log


def calls(log):
    return log.read_text().splitlines() if log.exists() else []


@pytest.mark.parametrize("cwd,script", [(".", "./scripts/delete.sh"), ("scripts", "./delete.sh")])
def test_delete_sh_targets_only_its_own_image(repo_root, tmp_path, fake_system, request, cwd, script):
    bindir, log = fake_system
    root = tmp_path / "FirmAE"
    (root / "scripts").mkdir(parents=True)
    (root / "scratch" / "1").mkdir(parents=True)
    shutil.copy(repo_root / "firmae.config", root)
    shutil.copy(repo_root / "scripts" / "delete.sh", root / "scripts")
    # Processes are found in /proc (scratch_pids): harmless sleepers whose
    # command line names this installation's image 1, another installation's
    # image 1 and image 11. `kill` is a stub: nothing is signalled.
    sleepers = {}
    for key, path in (("mine", root / "scratch/1/image.raw"),
                      ("other_install", tmp_path / "Other/FirmAE/scratch/1/image.raw"),
                      ("iid11", root / "scratch/11/image.raw")):
        sleepers[key] = subprocess.Popen(["python3", "-c", "import time; time.sleep(600)",
                                          "-drive", "if=ide,format=raw,file=%s" % path])
    request.addfinalizer(lambda: [p.kill() or p.wait() for p in sleepers.values()])
    stub(bindir, "mountpoint", "exit 1")
    stub(bindir, "losetup", 'echo "losetup $*" >> "%s"' % log)
    import hashlib
    prefix = "f" + hashlib.sha256(f"{root.resolve()}/1".encode()).hexdigest()[:8]
    stub(bindir, "ip", 'printf "%%s\\n" '
         f'"5: {prefix}0.2@{prefix}0: <UP>" "4: {prefix}0: <UP>" "6: tap11_0: <UP>" "7: {prefix}1: <UP>" "8: eth0: <UP>" '
         # names of versions before tap_prefix: this IID's, and near misses
         '"9: tap1_0: <UP>" "10: tap1_10.4094@tap1_10: <UP>" "11: tap1_10: <UP>" "12: xtap1_0: <UP>" '
         '"13: tap1_0x: <UP>" "14: tap1_: <UP>" "15: tap111_1: <UP>"; '
         'echo "ip $*" >> "%s"' % log)
    env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]))
    env.pop("FIRMAE_DOCKER", None)
    (root / "images").mkdir()
    (root / "images" / "1.tar.gz").write_text("")
    res = subprocess.run(["bash", script, "1"], cwd=root / cwd, env=env,
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    c = calls(log)
    mine = sleepers["mine"].pid
    assert [x for x in c if x.startswith("kill")] == ["kill %d" % mine, "kill -9 %d" % mine]
    deletes = [x for x in c if x.startswith("ip link delete")]
    assert deletes == [f"ip link delete {prefix}0.2", f"ip link delete {prefix}0", f"ip link delete {prefix}1",
                       "ip link delete tap1_10.4094", "ip link delete tap1_0", "ip link delete tap1_10"]
    assert [x for x in c if x.startswith("rm ")] == [
        "rm -f /tmp/qemu.1 /tmp/qemu.1.S1", "rm ./images/1.tar.gz", "rm -r ./scratch/1/"]
    assert any(x.startswith("psql ") and "id=1;" in x for x in c)


def test_cleanup_sh_targets_only_firmae(repo_root, tmp_path, fake_system):
    bindir, log = fake_system
    stub(bindir, "docker", 'echo "docker $*" >> "%s"; [ "$1" = ps ] && echo abc123' % log)
    stub(bindir, "xargs", 'read -r x; echo "xargs $* $x" >> "%s"' % log)
    stub(bindir, "findmnt", 'printf "%s\\n" / /home/u/FirmAE/scratch/3/image /mnt/usb /work/FirmAE/scratch/12/image')
    stub(bindir, "losetup", '[ "$1" = -l ] && printf "%%s\\n" '
         '"/dev/loop0 /var/lib/snapd/snaps/core.snap" "/dev/loop5 /home/u/FirmAE/scratch/3/image.raw" '
         '"/dev/loop6 /work/FirmAE/scratch/12/image.raw" "/dev/loop7 /home/u/vm.img"; '
         '[ "$1" = -d ] && echo "losetup $*" >> "%s"' % log)
    env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]))
    res = subprocess.run(["bash", str(repo_root / "util" / "cleanup.sh")], env=env,
                         capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    c = calls(log)
    assert "docker ps -aq --filter ancestor=fcore" in c
    assert "xargs -r docker rm -f abc123" in c
    assert [x for x in c if x.startswith("umount")] == [
        "umount /work/FirmAE/scratch/12/image", "umount /home/u/FirmAE/scratch/3/image"]
    assert [x for x in c if x.startswith("losetup -d")] == ["losetup -d /dev/loop5", "losetup -d /dev/loop6"]


@pytest.mark.parametrize("env_pw, expected", [(None, "firmadyne"), ("s3cret", "s3cret")])
def test_delete_sh_passes_the_db_password_to_psql_only(repo_root, tmp_path, fake_system, env_pw, expected):
    """pg_hba.conf is md5: psql needs PGPASSWORD (FIRMAE_DB_PASSWORD, default firmadyne),
    set in psql's own environment and nowhere else."""
    bindir, log = fake_system
    root = tmp_path / "FirmAE"
    (root / "scripts").mkdir(parents=True)
    shutil.copy(repo_root / "firmae.config", root)
    shutil.copy(repo_root / "scripts" / "delete.sh", root / "scripts")
    stub(bindir, "mountpoint", "exit 1")
    stub(bindir, "losetup", "exit 0")
    stub(bindir, "ip", "exit 0")
    stub(bindir, "psql", 'echo "psql PGPASSWORD=${PGPASSWORD-UNSET} $*" >> "%s"' % log)
    env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]))
    env.pop("FIRMAE_DOCKER", None)
    env.pop("PGPASSWORD", None)
    env.pop("FIRMAE_DB_PASSWORD", None)
    if env_pw:
        env["FIRMAE_DB_PASSWORD"] = env_pw
    res = subprocess.run(["bash", "./scripts/delete.sh", "7"], cwd=root, env=env,
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    psql = [x for x in calls(log) if x.startswith("psql ")]
    assert len(psql) == 1 and psql[0].startswith("psql PGPASSWORD=%s " % expected), psql
    assert "id=7;" in psql[0]
    if env_pw:
        assert env_pw not in res.stdout + res.stderr          # never echoed


def test_the_containers_sudo_runs_exactly_the_given_command(repo_root):
    """core/sudo was `$@`: unquoted, so `sudo bash -c '...' _ IID` was split."""
    sudo = str(repo_root / "core" / "sudo")
    res = subprocess.run([sudo, "bash", "-c", 'printf "<%s>" "$@"; exit 7', "_", "a b", "", "*", "$HOME"],
                         capture_output=True, text=True, timeout=30)
    assert (res.returncode, res.stdout) == (7, "<a b><><*><$HOME>"), res.stderr
