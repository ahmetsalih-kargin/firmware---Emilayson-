"""Host checks for the file-backed guest NVRAM implementation."""
import os
import shutil
import subprocess

import pytest


@pytest.mark.linux
def test_nvram_api(repo_root, tmp_path):
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("requires gcc")
    exe = tmp_path / "nvram-test"
    subprocess.run([cc, "-std=gnu11", "-g", "-O1", str(repo_root / "tests/unit/nvram_driver.c"),
                    "-o", str(exe)], check=True)
    env = dict(os.environ, FIRMAE_NVRAM="false")
    subprocess.run([exe], cwd=tmp_path, env=env, check=True, timeout=15)
