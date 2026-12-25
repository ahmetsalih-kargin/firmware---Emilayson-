"""Process runner and live log streaming manager for FirmAE GUI.

Runs FirmAE either:
  - locally on Linux / WSL2 (`./run.sh` or `sudo -n ./run.sh`),
  - via WSL2 from Windows (`wsl.exe -u root --exec ...`),
  - or via Docker (`python3 docker-helper.py ...`).

All invocations use argument lists (shell=False) and clean process-group teardown.
wsl.exe gets `--exec`, never `--`: it hands what follows `--` to the distribution's
shell, which would run a `$(...)` in a firmware name and fail on `(1)`.
"""

import collections
import os
import platform
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

from firmae.dbhost import is_db_host
from .security import (
    DOCKER_MODES,
    MAX_STAGE_TIMEOUT,
    VALID_MODES,
    VALID_RUNNERS,
    is_valid_brand,
    resolve_within,
)

MAX_LOG_LINES = 5000
MAX_JOBS_KEPT = 50
STOP_GRACE = 10             # seconds between SIGTERM and SIGKILL when a job is stopped
# docker-helper.py removes its container on SIGTERM: up to STOP_GRACE_SECONDS (20)
# polls for the pipeline, the loop device, then `docker stop` (10 s). A SIGKILL
# before that leaves the container, its QEMU and the loop device behind.
DOCKER_STOP_GRACE = 60

# Mirror of firmae/errors.py ExitCode so GUI never breaks if firmae imports Linux-only modules
EXIT_CODE_INFO = {
    0: ("OK", "Başarılı", "Success"),
    1: ("INTERNAL", "Beklenmeyen iç hata", "Unexpected internal error"),
    2: ("USAGE", "Geçersiz parametre kullanımı", "Invalid usage / arguments"),
    3: ("PRIVILEGE", "Root yetkisi, firmae.config veya firmae-qemu hizmet hesabı eksik",
        "Root privilege, firmae.config or the firmae-qemu service account missing"),
    10: ("EXTRACTION", "Rootfs çıkarılamadı", "Rootfs extraction failed"),
    11: ("IMAGE_ID", "Veritabanı image ID döndürmedi", "Database returned no image ID"),
    12: ("DATABASE", "PostgreSQL veritabanına ulaşılamıyor", "PostgreSQL database unreachable"),
    20: ("ARCH", "Mimari tespit edilemedi / desteklenmiyor", "Architecture not found or unsupported"),
    30: ("IMAGE", "QEMU imajı oluşturulamadı", "QEMU image build failed"),
    40: ("NETWORK", "Ağ çıkarımı (network inference) başarısız", "Network inference failed"),
    50: ("UNREACHABLE", "Emülasyon çalıştı ancak web servisine ulaşılamadı", "Emulation ran, but web service unreachable"),
    60: ("ANALYSIS", "Zafiyet analizi aşaması başarısız", "Vulnerability analysis failed"),
    75: ("BUSY", "Aynı firmware/imaj başka bir FirmAE işlemi tarafından kilitli", "Firmware/image locked by another FirmAE run"),
    124: ("TIMEOUT", "Aşama zaman aşımına uğradı", "Stage timed out"),
    129: ("SIGHUP", "İşlem sonlandırıldı (SIGHUP)", "Terminated (SIGHUP)"),
    130: ("SIGINT", "Kullanıcı tarafından durduruldu (SIGINT)", "Interrupted (SIGINT)"),
    143: ("SIGTERM", "Durduruldu (SIGTERM)", "Stopped (SIGTERM)"),
}

MODE_FLAGS = {
    "check": "-c",
    "analyze": "-a",
    "run": "-r",
    "debug": "-d",
    "boot": "-b",
}

DOCKER_MODE_FLAGS = {
    "check": "-ec",
    "analyze": "-ea",
    "run": "-er",
    "debug": "-ed",
}

_STAGE_PATTERNS = [
    ("extract", re.compile(r"extract|extractor\.py|tar2db|\[-\]\s*extract", re.I)),
    ("arch", re.compile(r"getArch|architecture|arch\s*[:=]", re.I)),
    ("image", re.compile(r"makeImage|fixImage|image\.raw|Creating\s+image", re.I)),
    ("hwprofile", re.compile(r"\[hw\]|hwprofile|hw_profile\.json", re.I)),
    ("network", re.compile(r"makeNetwork|inferNetwork|Network\s+start|qemu\.initial", re.I)),
    ("check", re.compile(r"check_emulation|web\s*[:=]|ping\s*[:=]|hostfwd|\[!\]\s*Network\s+reachable", re.I)),
    ("analyze", re.compile(r"analyses_all|routersploit|fuzzer|nmap\.sh|analyze\s+mode", re.I)),
    ("debug", re.compile(r"debug\.py|socat|telnet|gdbserver|boot\s+debug", re.I)),
]

_IID_PATTERNS = [
    re.compile(r"\bIID\s*[:=]\s*([1-9][0-9]{0,17})\b"),
    re.compile(r"scratch/([1-9][0-9]{0,17})(?:/|\b)"),
    re.compile(r"images/([1-9][0-9]{0,17})\.tar\.gz"),
]


def is_wsl():
    if os.name != "posix":
        return False
    try:
        with open("/proc/version", "r", encoding="utf-8", errors="ignore") as f:
            ver = f.read().lower()
        return "microsoft" in ver or "wsl" in ver
    except OSError:
        return False


def windows_to_wsl_path(path):
    """Convert `C:\\foo\\bar` -> `/mnt/c/foo/bar` for wsl.exe invocations."""
    abs_p = os.path.abspath(path)
    try:
        abs_p.encode("utf-8")
    except UnicodeEncodeError:
        # NTFS allows half a surrogate pair; wsl.exe would pass U+FFFD, i.e. another name
        raise ValueError("The file or folder name contains invalid Unicode and cannot be passed to WSL; "
                         "rename it") from None
    drive, rest = os.path.splitdrive(abs_p)
    if drive and len(drive) >= 2 and drive[1] == ":":
        letter = drive[0].lower()
        unix_rest = rest.replace("\\", "/")
        if not unix_rest.startswith("/"):
            unix_rest = "/" + unix_rest
        return f"/mnt/{letter}{unix_rest}"
    return abs_p.replace("\\", "/")


def detect_environment(root):
    """Inspect host OS, root/sudo capability, WSL availability, and Python runtime."""
    sys_name = platform.system()
    on_windows = os.name == "nt"
    in_wsl = is_wsl()
    is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
    has_sudo = shutil.which("sudo") is not None
    has_wsl = shutil.which("wsl") is not None if on_windows else False
    wsl_distros = []
    if has_wsl:
        try:
            res = subprocess.run(
                ["wsl", "-l", "-q"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if res.returncode == 0:
                # wsl -l outputs UTF-16LE on Windows
                raw = res.stdout.replace(b"\x00", b"").decode("utf-8", errors="ignore")
                wsl_distros = [line.strip() for line in raw.splitlines() if line.strip()]
        except (OSError, subprocess.TimeoutExpired):
            pass

    sudo_nopasswd = False
    if not on_windows and not is_root and has_sudo:
        try:
            res = subprocess.run(
                ["sudo", "-n", "true"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
            sudo_nopasswd = res.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass

    return {
        "os": sys_name,
        "is_windows": on_windows,
        "is_wsl": in_wsl,
        "is_root": is_root,
        "has_sudo": has_sudo,
        "sudo_nopasswd": sudo_nopasswd,
        "has_wsl": has_wsl,
        "wsl_distros": wsl_distros,
        "python": platform.python_version(),
        "root": root,
    }


def _parse_optional_timeout(val):
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        raise ValueError("Timeout cannot be boolean")
    s = str(val).strip()
    if not s.isdigit():
        raise ValueError(f"Invalid timeout value: {val}")
    n = int(s)
    if n < 0 or n > MAX_STAGE_TIMEOUT:
        raise ValueError(f"Timeout out of range (0..{MAX_STAGE_TIMEOUT})")
    return str(n)


def describe_exit_code(code):
    if code is None:
        return None
    entry = EXIT_CODE_INFO.get(int(code))
    if entry:
        return {"code": int(code), "name": entry[0], "tr": entry[1], "en": entry[2]}
    return {
        "code": int(code),
        "name": f"EXIT_{code}",
        "tr": f"Çıkış kodu {code}",
        "en": f"Exit code {code}",
    }


class Job:
    def __init__(self, job_id, kind, label, mode, runner, brand, firmware_rel, cmd, env_overrides):
        self.id = job_id
        self.kind = kind            # "emulation" | "docker_build"
        self.label = label
        self.mode = mode
        self.runner = runner
        self.brand = brand
        self.firmware = firmware_rel
        self.cmd = list(cmd)
        self.env_overrides = dict(env_overrides)
        self.status = "running"     # running | succeeded | failed | stopped
        self.stage = "starting"
        self.stages_seen = ["starting"]
        self.iid = None
        self.exit_code = None
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.finished_at = None
        self.started_ts = time.monotonic()
        self.duration_s = 0.0
        self.process = None

        self._lock = threading.Lock()
        self._lines = collections.deque(maxlen=MAX_LOG_LINES)
        self._line_seq = 0
        self._subscribers = []

    def append_line(self, text, stream="stdout"):
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        with self._lock:
            self._line_seq += 1
            entry = {
                "seq": self._line_seq,
                "ts": ts,
                "stream": stream,
                "text": text,
            }
            self._lines.append(entry)

            # Detect stage transitions and IID
            for st_name, rx in _STAGE_PATTERNS:
                if rx.search(text):
                    self.stage = st_name
                    if st_name not in self.stages_seen:
                        self.stages_seen.append(st_name)
                    break

            if self.iid is None:
                for rx in _IID_PATTERNS:
                    m = rx.search(text)
                    if m:
                        try:
                            self.iid = int(m.group(1))
                        except ValueError:
                            pass
                        break

            subs = list(self._subscribers)

        for q in subs:
            try:
                q.put_nowait(("log", entry))
            except queue.Full:
                pass

    def mark_finished(self, exit_code, stopped=False):
        with self._lock:
            self.exit_code = exit_code
            self.finished_at = datetime.now(timezone.utc).isoformat()
            self.duration_s = round(time.monotonic() - self.started_ts, 2)
            if stopped:
                self.status = "stopped"
            elif exit_code == 0:
                self.status = "succeeded"
                self.stage = "done"
            else:
                self.status = "failed"
            subs = list(self._subscribers)
            summary = self._summary_unlocked()

        for q in subs:
            try:
                q.put_nowait(("done", summary))
            except queue.Full:
                pass

    def subscribe(self, from_seq=0):
        q = queue.Queue(maxsize=1000)
        with self._lock:
            backlog = [line for line in self._lines if line["seq"] > from_seq]
            done = self.status != "running"
            summary = self._summary_unlocked()
            if not done:
                self._subscribers.append(q)
        return backlog, q, done, summary

    def unsubscribe(self, q):
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def get_logs(self):
        with self._lock:
            return list(self._lines)

    def _summary_unlocked(self):
        dur = self.duration_s if self.finished_at else round(time.monotonic() - self.started_ts, 2)
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "mode": self.mode,
            "runner": self.runner,
            "brand": self.brand,
            "firmware": self.firmware,
            "cmd_preview": " ".join(self.cmd),
            "status": self.status,
            "stage": self.stage,
            "stages_seen": list(self.stages_seen),
            "iid": self.iid,
            "exit_code": self.exit_code,
            "exit_info": describe_exit_code(self.exit_code),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": dur,
            "line_count": self._line_seq,
        }

    def summary(self):
        with self._lock:
            return self._summary_unlocked()


class JobManager:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self._lock = threading.Lock()
        self._jobs = collections.OrderedDict()
        self._stopped_ids = set()

    def list_jobs(self):
        with self._lock:
            return [j.summary() for j in reversed(self._jobs.values())]

    def get_job(self, job_id):
        with self._lock:
            return self._jobs.get(job_id)

    def active_count(self):
        with self._lock:
            return sum(1 for j in self._jobs.values() if j.status == "running")

    def build_emulation_command(self, payload):
        """Validate payload and build (cmd_list, env_overrides, metadata) safely."""
        if not isinstance(payload, dict):
            raise ValueError("Invalid request body")

        runner = str(payload.get("runner", "local")).strip().lower()
        if runner not in VALID_RUNNERS:
            raise ValueError(f"Unsupported runner: {runner}")

        mode = str(payload.get("mode", "check")).strip().lower()
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode}")
        if runner == "docker" and mode not in DOCKER_MODES:
            raise ValueError("Boot debug (-b) is only available in local/WSL mode")

        brand = str(payload.get("brand", "auto")).strip() or "auto"
        if not is_valid_brand(brand):
            raise ValueError("Invalid brand name (allowed: letters, digits, '.', '_', '-')")

        fw_rel = str(payload.get("firmware", "")).strip()
        fw_root = os.path.join(self.root, "firmwares")
        fw_abs = resolve_within(fw_root, fw_rel, allow_symlink=False)
        if not fw_abs or not os.path.isfile(fw_abs):
            raise ValueError("Selected firmware file does not exist inside firmwares/")

        # Environment overrides (strictly allowlisted)
        env_overrides = {}
        hwprofile = payload.get("hwprofile")
        if hwprofile is False or str(hwprofile) == "0":
            env_overrides["FIRMAE_HWPROFILE"] = "0"
        elif hwprofile is True or str(hwprofile) == "1":
            env_overrides["FIRMAE_HWPROFILE"] = "1"

        hwmock = payload.get("hwmock")
        if hwmock is True or str(hwmock) == "1":
            env_overrides["FIRMAE_HWMOCK"] = "1"
            hwmock_conf = str(payload.get("hwmock_conf", "")).strip()
            if hwmock_conf:
                conf_abs = resolve_within(self.root, hwmock_conf, allow_symlink=False)
                if not conf_abs or not os.path.isfile(conf_abs):
                    raise ValueError("Selected FIRMAE_HWMOCK_CONF file is outside repo or missing")
                env_overrides["FIRMAE_HWMOCK_CONF"] = (
                    windows_to_wsl_path(conf_abs) if os.name == "nt" and runner == "local" else conf_abs
                )

        for key in ("tar2db", "image", "network", "hwprofile"):
            t_key = f"timeout_{key}"
            if t_key in payload and payload[t_key] not in (None, ""):
                val = _parse_optional_timeout(payload[t_key])
                if val is not None:
                    env_overrides[f"FIRMAE_TIMEOUT_{key.upper()}"] = val

        if runner == "docker":
            if payload.get("docker_privileged"):
                raise ValueError("Privileged Docker mode is disabled")
            if payload.get("docker_apparmor_unconfined"):
                env_overrides["FIRMAE_DOCKER_APPARMOR"] = "unconfined"
            db_host = payload.get("docker_db_host")
            if db_host not in (None, ""):
                s_host = db_host.strip() if isinstance(db_host, str) else ""
                if not is_db_host(s_host):
                    raise ValueError("Invalid FIRMAE_DOCKER_DB_HOST")
                env_overrides["FIRMAE_DOCKER_DB_HOST"] = s_host

        db_port = payload.get("db_port")
        if db_port not in (None, ""):
            s_port = str(db_port).strip()
            if not s_port.isdigit() or not (1 <= int(s_port) <= 65535):
                raise ValueError("Invalid FIRMAE_DB_PORT")
            env_overrides["FIRMAE_DB_PORT"] = s_port

        # Build argument list without shell interpolation
        on_windows = os.name == "nt"
        if runner == "docker":
            flag = DOCKER_MODE_FLAGS[mode]
            if on_windows and shutil.which("wsl"):
                # Run docker-helper.py inside WSL2 if WSL is present (works with Docker Desktop WSL integration)
                use_wsl = bool(payload.get("use_wsl", True))
            else:
                use_wsl = False

            if use_wsl:
                wsl_root = windows_to_wsl_path(self.root)
                wsl_fw = windows_to_wsl_path(fw_abs)
                distro = str(payload.get("wsl_distro", "")).strip()
                prefix = ["wsl"]
                if distro and is_valid_brand(distro):
                    prefix += ["-d", distro]
                prefix += ["--cd", wsl_root, "--exec", "env"]
                for k, v in env_overrides.items():
                    prefix.append(f"{k}={v}")
                if flag in ("-ec", "-ea"):
                    cmd = prefix + ["python3", "docker-helper.py", flag, brand, wsl_fw]
                else:
                    cmd = prefix + ["python3", "docker-helper.py", flag, wsl_fw]
            else:
                py = sys.executable or "python3"
                if flag in ("-ec", "-ea"):
                    cmd = [py, "docker-helper.py", flag, brand, fw_abs]
                else:
                    cmd = [py, "docker-helper.py", flag, fw_abs]
        else:
            flag = MODE_FLAGS[mode]
            if on_windows:
                if not shutil.which("wsl"):
                    raise ValueError(
                        "Local mode on Windows requires WSL2 (wsl.exe not found). Use Docker mode or launch from WSL2."
                    )
                wsl_root = windows_to_wsl_path(self.root)
                wsl_fw = windows_to_wsl_path(fw_abs)
                distro = str(payload.get("wsl_distro", "")).strip()
                cmd = ["wsl"]
                if distro and is_valid_brand(distro):
                    cmd += ["-d", distro]
                cmd += ["-u", "root", "--cd", wsl_root, "--exec", "env"]
                for k, v in env_overrides.items():
                    cmd.append(f"{k}={v}")
                cmd += ["./run.sh", flag, brand, wsl_fw]
            else:
                is_root = hasattr(os, "geteuid") and os.geteuid() == 0
                if is_root:
                    cmd = ["./run.sh", flag, brand, fw_abs]
                else:
                    # Preserve allowed FIRMAE_* environment variables safely across sudo -n
                    sudo_cmd = ["sudo", "-n"]
                    for k, v in env_overrides.items():
                        sudo_cmd.append(f"{k}={v}")
                    cmd = sudo_cmd + ["./run.sh", flag, brand, fw_abs]

        label = f"{mode.upper()} ({runner}) — {brand} / {os.path.basename(fw_rel)}"
        return cmd, env_overrides, {
            "label": label,
            "mode": mode,
            "runner": runner,
            "brand": brand,
            "firmware": fw_rel,
        }

    def start_emulation(self, payload):
        cmd, env_overrides, meta = self.build_emulation_command(payload)
        return self._spawn_job(
            kind="emulation",
            label=meta["label"],
            mode=meta["mode"],
            runner=meta["runner"],
            brand=meta["brand"],
            firmware_rel=meta["firmware"],
            cmd=cmd,
            env_overrides=env_overrides,
        )

    def start_docker_build(self, payload=None):
        payload = payload or {}
        if os.name == "nt" and shutil.which("wsl") and bool(payload.get("use_wsl", True)):
            wsl_root = windows_to_wsl_path(self.root)
            cmd = ["wsl", "--cd", wsl_root, "--exec", "bash", "./docker-init.sh"]
        else:
            cmd = ["bash", "./docker-init.sh"]
        return self._spawn_job(
            kind="docker_build",
            label="Docker Image Build (fcore:24.04)",
            mode="build",
            runner="docker",
            brand="-",
            firmware_rel="core/Dockerfile",
            cmd=cmd,
            env_overrides={},
        )

    def _spawn_job(self, kind, label, mode, runner, brand, firmware_rel, cmd, env_overrides):
        job_id = uuid.uuid4().hex[:12]
        job = Job(job_id, kind, label, mode, runner, brand, firmware_rel, cmd, env_overrides)

        env = dict(os.environ)
        env.update(env_overrides)
        env["PYTHONUNBUFFERED"] = "1"

        popen_kwargs = {
            "cwd": self.root,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "bufsize": 0,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except OSError as e:
            raise ValueError(f"Failed to launch process: {e}") from e

        job.process = proc
        job.append_line(f"[gui] Started: {' '.join(cmd)}", stream="system")

        with self._lock:
            self._jobs[job_id] = job
            while len(self._jobs) > MAX_JOBS_KEPT:
                oldest_id, oldest = next(iter(self._jobs.items()))
                if oldest.status == "running":
                    break
                del self._jobs[oldest_id]

        t = threading.Thread(target=self._pump_output, args=(job,), daemon=True)
        t.start()
        return job.summary()

    def _pump_output(self, job):
        proc = job.process
        try:
            assert proc.stdout is not None
            for raw_line in iter(proc.stdout.readline, b""):
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                job.append_line(text, stream="stdout")
        except Exception as e:
            job.append_line(f"[gui] Output reader error: {e}", stream="stderr")
        finally:
            try:
                if proc.stdout:
                    proc.stdout.close()
            except OSError:
                pass
            rc = proc.wait()
            stopped = job.id in self._stopped_ids
            self._stopped_ids.discard(job.id)
            info = describe_exit_code(rc)
            job.append_line(
                f"[gui] Process exited with code {rc} ({info['name'] if info else rc})",
                stream="system",
            )
            job.mark_finished(rc, stopped=stopped)

    def stop_job(self, job_id):
        job = self.get_job(job_id)
        if not job:
            return False, "Job not found"
        if job.status != "running" or job.process is None:
            return False, "Job is not running"

        self._stopped_ids.add(job_id)
        docker = job.runner == "docker" and job.kind == "emulation"
        grace = DOCKER_STOP_GRACE if docker else STOP_GRACE
        job.append_line("[gui] Stop requested — sending termination signal...", stream="system")
        proc = job.process
        try:
            if os.name == "nt":
                proc.terminate()
            else:
                os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass

        def _escalate():
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                job.append_line(f"[gui] Process did not exit after {grace}s — forcing SIGKILL", stream="system")
                try:
                    if os.name == "nt":
                        proc.kill()
                    else:
                        os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass

        threading.Thread(target=_escalate, daemon=True).start()
        return True, "Termination signal sent"

    def shutdown_all(self):
        with self._lock:
            running = [j.id for j in self._jobs.values() if j.status == "running"]
        for jid in running:
            self.stop_job(jid)
