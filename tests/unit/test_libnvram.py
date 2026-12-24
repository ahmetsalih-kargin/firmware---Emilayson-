"""Host checks for the file-backed guest NVRAM implementation."""
import os
import shutil
import subprocess
import time

import pytest


@pytest.mark.linux
@pytest.mark.parametrize("defines", [[], ["-DNO_FTOK"]], ids=["semaphore", "no_ftok"])
def test_nvram_api(repo_root, tmp_path, defines):
    """no_ftok: a guest libc without ftok has no semaphore (sem_lock() is always
    -1); every function, the override directory included, works unlocked."""
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("requires gcc")
    exe = tmp_path / "nvram-test"
    subprocess.run([cc, "-std=gnu11", "-g", "-O1"] + defines +
                   [str(repo_root / "tests/unit/nvram_driver.c"), "-o", str(exe)], check=True)
    env = dict(os.environ, FIRMAE_NVRAM="false")
    seconds = 0 if defines else int(os.environ.get("FIRMAE_TEST_NVRAM_SOAK_SECONDS", "0"))
    if not seconds:
        subprocess.run([exe], cwd=tmp_path, env=env, check=True, timeout=15)
        return
    assert 2 <= seconds <= 7 * 86400
    deadline = time.monotonic() + seconds + 30
    rss = []
    fds = []
    # The guest library traces each key operation. A multi-day soak must not
    # accumulate or capture a proportional log on the host.
    with subprocess.Popen([exe, str(seconds)], cwd=tmp_path, env=env,
                          stderr=subprocess.DEVNULL) as child:
        try:
            while child.poll() is None:
                assert time.monotonic() < deadline, "NVRAM driver timed out"
                try:
                    child.wait(timeout=min(15, seconds / 4))
                except subprocess.TimeoutExpired:
                    try:
                        with open(f"/proc/{child.pid}/statm") as statm:
                            resident = int(statm.read().split()[1])
                        count = len(os.listdir(f"/proc/{child.pid}/fd"))
                    except FileNotFoundError:
                        if child.poll() is None:
                            raise
                        break
                    if resident and count:
                        rss.append(resident * os.sysconf("SC_PAGE_SIZE") // 1024)
                        fds.append(count)
            assert child.returncode == 0
        finally:
            if child.poll() is None:
                child.kill()
    assert len(rss) >= 2
    print(f"{len(rss)} samples: RSS {min(rss)}..{max(rss)} KiB, "
          f"file descriptors {min(fds)}..{max(fds)}")
    assert max(rss) - min(rss) <= 4096
    assert max(fds) - min(fds) <= 4
