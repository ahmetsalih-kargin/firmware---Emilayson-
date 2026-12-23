"""Security and validation helpers for the FirmAE Web GUI.

Mirrors the defensive conventions of the FirmAE fork (SECURITY.md / hwreport.py):
- Untrusted firmware/guest files are read with O_NOFOLLOW, S_ISREG and size caps.
- Paths are confined to their allowed directories after realpath resolution.
- Inputs passed to subprocess argument lists are strictly validated (no shell).
"""

import os
import re
import secrets
import stat

# Canonical positive integer IID (same rule as firmae/hwreport.py)
IID_RE = re.compile(r"^[1-9][0-9]{0,17}$")

# Brand name: printable safe token (no shell metachars, no slashes, no whitespace)
BRAND_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Safe single filename component (uploads, log names, etc.)
FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,180}$")

# Docker container ID or name
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

# Valid FirmAE run modes
VALID_MODES = ("check", "analyze", "run", "debug", "boot")
DOCKER_MODES = ("check", "analyze", "run", "debug")
VALID_RUNNERS = ("local", "docker")

# Environment timeout cap (same 7-day cap as firmae/pipeline.py)
MAX_STAGE_TIMEOUT = 7 * 24 * 3600

# Upload cap (512 MiB)
MAX_UPLOAD_BYTES = 512 * 1024 * 1024

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def generate_csrf_token():
    """Per-process random hex token required on state-changing API requests."""
    return secrets.token_hex(32)


def is_valid_iid(value):
    return isinstance(value, str) and bool(IID_RE.fullmatch(value))


def is_valid_brand(value):
    return isinstance(value, str) and bool(BRAND_RE.fullmatch(value))


def is_valid_container(value):
    return isinstance(value, str) and bool(CONTAINER_RE.fullmatch(value))


def sanitize_filename(name):
    """Turn an arbitrary upload filename into a safe single filename component."""
    if not isinstance(name, str):
        return ""
    base = os.path.basename(name.replace("\\", "/")).strip()
    if not base or base in (".", ".."):
        return ""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    cleaned = cleaned.lstrip(".")
    if not cleaned:
        return ""
    return cleaned[:180]


def resolve_within(base_dir, rel_path, allow_symlink=False):
    """Resolve `rel_path` strictly inside `base_dir`, returning absolute path or None."""
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        return None
    norm_rel = rel_path.replace("\\", "/").lstrip("/")
    if not norm_rel:
        return None
    parts = norm_rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None

    base_real = os.path.realpath(base_dir)
    candidate = os.path.join(base_real, *parts)
    if not allow_symlink:
        # Check every intermediate component inside base_dir is not a symlink
        cur = base_real
        for part in parts:
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                return None

    cand_real = os.path.realpath(candidate)
    try:
        common = os.path.commonpath([base_real, cand_real])
    except ValueError:
        return None
    if common != base_real or cand_real == base_real:
        return None
    return cand_real


def read_regular_file_capped(path, max_bytes):
    """Read at most `max_bytes` from a regular non-symlink file.

    Returns (status, data_bytes, truncated) where status is 'ok', 'missing', or 'invalid'.
    """
    if os.path.islink(path):
        return "invalid", b"", False
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return "missing", b"", False
    except OSError:
        return "invalid", b"", False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "invalid", b"", False
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            block = os.read(fd, min(remaining, 65536))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
    except OSError:
        return "invalid", b"", False
    finally:
        os.close(fd)

    truncated = len(raw) > max_bytes
    if truncated:
        raw = raw[:max_bytes]
    return "ok", raw, truncated


def read_tail_file_capped(path, max_bytes):
    """Read up to the last `max_bytes` from a regular non-symlink file (useful for large serial logs).

    Returns (status, data_bytes, total_size, truncated).
    """
    if os.path.islink(path):
        return "invalid", b"", 0, False
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return "missing", b"", 0, False
    except OSError:
        return "invalid", b"", 0, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "invalid", b"", 0, False
        size = st.st_size
        truncated = size > max_bytes
        if truncated:
            os.lseek(fd, size - max_bytes, os.SEEK_SET)
        chunks = []
        remaining = max_bytes
        while remaining > 0:
            block = os.read(fd, min(remaining, 65536))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
    except OSError:
        return "invalid", b"", 0, False
    finally:
        os.close(fd)
    return "ok", raw, size, truncated


def sanitize_text(raw_bytes, max_len=256):
    """Decode bytes into single-line printable UTF-8/ASCII safe text."""
    text = raw_bytes.decode("utf-8", errors="replace")
    text = text.replace("\r", " ").replace("\n", " ").replace("\x00", "")
    text = "".join(ch if (ch >= " " or ch == "\t") else "?" for ch in text)
    return text.strip()[:max_len]


def is_loopback_host(host):
    return host in ("127.0.0.1", "localhost", "::1")


def check_origin(origin_header, host_header):
    """Verify Origin header matches the Host header when Origin is present."""
    if not origin_header:
        return True
    if not host_header:
        return False
    allowed = (
        f"http://{host_header}",
        f"https://{host_header}",
    )
    return origin_header in allowed
