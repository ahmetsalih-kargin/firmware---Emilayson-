"""firmae.config derives FIRMAE_DIR from its own location, not $(pwd)
(REFACTORING_PLAN 2.7): analyses_all.sh and nmap.sh source ../firmae.config
from analyses/, where $(pwd) used to yield analyses/scratch."""

import os
import subprocess

import pytest

pytestmark = pytest.mark.linux


@pytest.mark.parametrize("cwd,config", [(".", "./firmae.config"), ("analyses", "../firmae.config")])
def test_scratch_dir_is_independent_of_cwd(repo_root, cwd, config):
    env = dict(os.environ)
    env.pop("FIRMAE_DOCKER", None)
    res = subprocess.run(["bash", "-c", 'source %s && echo "$SCRATCH_DIR"' % config],
                         cwd=repo_root / cwd, env=env, capture_output=True, text=True, timeout=30)
    assert res.stdout.strip() == "%s/scratch" % repo_root


def test_docker_mode_keeps_fixed_path(repo_root):
    env = dict(os.environ, FIRMAE_DOCKER="true")
    res = subprocess.run(["bash", "-c", 'source ./firmae.config && echo "$SCRATCH_DIR $PSQL_IP"'],
                         cwd=repo_root, env=env, capture_output=True, text=True, timeout=30)
    assert res.stdout.strip() == "/work/FirmAE/scratch 172.17.0.1"


def source_config(repo_root, **env):
    base = {k: v for k, v in os.environ.items() if not k.startswith("FIRMAE_")}
    return subprocess.run(["bash", "-c", 'source ./firmae.config && echo "$PSQL_IP"'], cwd=repo_root,
                          env=dict(base, **env), capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("host", ["host.docker.internal", "10.1.2.3", "fd00::5"])
def test_docker_db_host_replaces_the_address_in_the_container_only(repo_root, host):
    for value, docker in (("", "172.17.0.1"), (host, host)):
        res = source_config(repo_root, FIRMAE_DOCKER="true", FIRMAE_DOCKER_DB_HOST=value)
        assert (res.returncode, res.stdout, res.stderr) == (0, docker + "\n", "")
        assert source_config(repo_root, FIRMAE_DOCKER_DB_HOST=value).stdout == "127.0.0.1\n"


@pytest.mark.parametrize("host", ["/var/run", "-h", ".a", "a,b", "a b", "a=b", "a'b", "a\nb", "$(id)", "a\n"])
def test_docker_db_host_is_checked_in_the_container_too(repo_root, host):
    res = source_config(repo_root, FIRMAE_DOCKER="true", FIRMAE_DOCKER_DB_HOST=host)
    assert res.returncode != 0 and res.stdout == ""
    assert res.stderr == "firmae.config: invalid FIRMAE_DOCKER_DB_HOST\n"
