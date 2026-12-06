"""Read-only inspection of FirmAE workspace assets:
- firmwares/ directory listing
- scratch/<IID>/ emulation records, hostfwd mappings, logs, and hw_profile.json
- aggregate hardware report across scratch/<IID>/
- binaries/ & libhwmock availability
"""

import ipaddress
import json
import os
import re
from datetime import datetime, timezone

from .security import (
    is_valid_iid,
    read_regular_file_capped,
    read_tail_file_capped,
    resolve_within,
    sanitize_text,
)

PERIPHERALS = ("gpio", "watchdog", "nvram", "i2c", "spi", "led", "mtd", "uart", "wlan", "other")
KNOWN_HW_STATUSES = ("not-referenced", "referenced", "failing", "covered", "unsupported", "mocked")
VALID_ARCHS = ("armel", "mipseb", "mipsel")

MAX_SMALL_FILE = 4096
MAX_PROFILE_BYTES = 2 * 1024 * 1024
MAX_LOG_VIEW_BYTES = 256 * 1024
HOSTFWD_LINE_RE = re.compile(rb"^(tcp|udp) ([0-9]{1,5}) ([0-9]{1,5})$")

# Common log files inside scratch/<IID>/
PREFERRED_LOGS = (
    "qemu.final.serial.log",
    "qemu.initial.serial.log",
    "hwprofile.log",
    "result",
    "run.sh",
    "hostfwd",
    "ip",
    "init",
    "web_check",
    "ping_check",
)


def _read_small_text(iid_dir, filename, max_len=160):
    status, raw, _ = read_regular_file_capped(os.path.join(iid_dir, filename), MAX_SMALL_FILE)
    if status != "ok":
        return ""
    first_line = raw.split(b"\n", 1)[0]
    return sanitize_text(first_line, max_len=max_len)


def _read_bool(iid_dir, filename):
    status, raw, _ = read_regular_file_capped(os.path.join(iid_dir, filename), MAX_SMALL_FILE)
    if status != "ok":
        return None
    val = raw.strip().lower()
    if val == b"true":
        return True
    if val == b"false":
        return False
    return None


def _read_hostfwd(iid_dir):
    """Parse scratch/<IID>/hostfwd safely -> list of {proto, guest_port, host_port, url}."""
    status, raw, _ = read_regular_file_capped(os.path.join(iid_dir, "hostfwd"), MAX_SMALL_FILE)
    if status != "ok":
        return []
    raw = raw.replace(b"\x00", b"").strip()
    if not raw:
        return []
    entries = []
    for line in raw.splitlines()[:64]:
        m = HOSTFWD_LINE_RE.fullmatch(line.strip())
        if not m:
            continue
        proto = m.group(1).decode("ascii")
        guest = int(m.group(2))
        host = int(m.group(3))
        if not (1 <= guest <= 65535 and 10000 <= host <= 19999):
            continue
        url = None
        if proto == "tcp":
            if guest == 80:
                url = f"http://127.0.0.1:{host}"
            elif guest == 443:
                url = f"https://127.0.0.1:{host}"
        entries.append({
            "proto": proto,
            "guest_port": guest,
            "host_port": host,
            "url": url,
        })
    return entries


def _read_hw_profile(iid_dir, include_full=False):
    """Read scratch/<IID>/hw_profile.json safely."""
    status, raw, truncated = read_regular_file_capped(
        os.path.join(iid_dir, "hw_profile.json"), MAX_PROFILE_BYTES
    )
    if status == "missing":
        return {"state": "missing", "peripherals": {}, "summary": {}}
    if status != "ok" or truncated:
        return {"state": "invalid", "peripherals": {}, "summary": {}}

    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return {"state": "invalid", "peripherals": {}, "summary": {}}

    if not isinstance(data, dict) or not isinstance(data.get("peripherals"), dict):
        return {"state": "invalid", "peripherals": {}, "summary": {}}

    periph_raw = data["peripherals"]
    periph_summary = {}
    counts = {s: 0 for s in KNOWN_HW_STATUSES}
    failing = []
    unsupported = []
    mocked = []

    for kind in PERIPHERALS:
        entry = periph_raw.get(kind)
        st = entry.get("status") if isinstance(entry, dict) else None
        if st not in KNOWN_HW_STATUSES:
            st = "not-referenced"
        periph_summary[kind] = st
        counts[st] = counts.get(st, 0) + 1
        if st == "failing":
            failing.append(kind)
        elif st == "unsupported":
            unsupported.append(kind)
        elif st == "mocked":
            mocked.append(kind)

    out = {
        "state": "ok",
        "has_dynamic": isinstance(data.get("dynamic"), dict),
        "truncated": bool(data.get("truncated", False)),
        "limits_hit": data.get("limits_hit", []) if isinstance(data.get("limits_hit"), list) else [],
        "statuses": periph_summary,
        "counts": counts,
        "failing": failing,
        "unsupported": unsupported,
        "mocked": mocked,
    }
    if include_full:
        out["peripherals"] = periph_raw
        out["static"] = data.get("static") if isinstance(data.get("static"), dict) else {}
        out["dynamic"] = data.get("dynamic") if isinstance(data.get("dynamic"), dict) else {}
        out["meta"] = {
            k: data.get(k)
            for k in ("schema_version", "tarball", "generated_at", "serial_logs")
            if k in data
        }
    return out


def _list_iid_logs(iid_dir):
    """List viewable text/log files directly inside scratch/<IID>/."""
    logs = []
    try:
        entries = sorted(os.listdir(iid_dir))
    except OSError:
        return logs

    seen = set()
    ordered = [n for n in PREFERRED_LOGS if n in entries] + [n for n in entries if n not in PREFERRED_LOGS]

    for name in ordered:
        if name in seen or name.startswith("."):
            continue
        seen.add(name)
        full = os.path.join(iid_dir, name)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        # Skip raw disk images and huge binary blobs
        lower = name.lower()
        if lower.endswith((".raw", ".img", ".tar", ".gz", ".bin", ".qcow2", ".iso")):
            continue
        try:
            st = os.stat(full)
        except OSError:
            continue
        logs.append({
            "name": name,
            "size": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        })
    return logs


def read_scratch_item(root, iid, include_full=False):
    """Inspect a single scratch/<IID>/ directory safely."""
    if not is_valid_iid(str(iid)):
        return None
    scratch_root = os.path.join(root, "scratch")
    iid_dir = resolve_within(scratch_root, str(iid), allow_symlink=False)
    if not iid_dir or not os.path.isdir(iid_dir):
        return None

    try:
        st = os.stat(iid_dir)
        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
    except OSError:
        mtime = ""

    arch = _read_small_text(iid_dir, "architecture", 32)
    if arch and arch not in VALID_ARCHS:
        arch = f"other ({arch})"

    ip_addr = _read_small_text(iid_dir, "ip", 64)
    hostfwd = _read_hostfwd(iid_dir)
    result_text = _read_small_text(iid_dir, "result", 120)
    ping_ok = _read_bool(iid_dir, "ping")
    web_ok = _read_bool(iid_dir, "web")
    hwmock_enabled = os.path.isfile(os.path.join(iid_dir, "hwmock_enabled"))

    # Determine web URLs (strictly validated IPs / loopback hostfwd ports only)
    web_urls = []
    if hostfwd:
        for h in hostfwd:
            if h["url"]:
                web_urls.append(h["url"])
    elif ip_addr and ip_addr != "127.0.0.1" and web_ok:
        try:
            parsed_ip = ipaddress.ip_address(ip_addr)
            host_part = f"[{parsed_ip}]" if parsed_ip.version == 6 else str(parsed_ip)
            web_urls.append(f"http://{host_part}")
        except ValueError:
            pass

    # Collect timing files (time_extract, time_image, time_network, time_web, etc.)
    timings = {}
    try:
        for fname in sorted(os.listdir(iid_dir)):
            if fname.startswith("time_"):
                val = _read_small_text(iid_dir, fname, 32)
                if val:
                    timings[fname[5:]] = val
    except OSError:
        pass

    item = {
        "iid": int(iid),
        "brand": _read_small_text(iid_dir, "brand", 64),
        "name": _read_small_text(iid_dir, "name", 128),
        "architecture": arch or "unknown",
        "ip": ip_addr,
        "ping": ping_ok,
        "web": web_ok,
        "result": result_text,
        "hostfwd": hostfwd,
        "web_urls": web_urls,
        "hwmock_enabled": hwmock_enabled,
        "timings": timings,
        "mtime": mtime,
        "hw_profile": _read_hw_profile(iid_dir, include_full=include_full),
    }
    if include_full:
        item["logs"] = _list_iid_logs(iid_dir)
    return item


def list_scratch(root):
    """Return summary rows for all valid scratch/<IID>/ directories (newest/highest IID first)."""
    scratch_root = os.path.join(root, "scratch")
    if not os.path.isdir(scratch_root):
        return []
    iids = []
    try:
        for entry in os.listdir(scratch_root):
            if is_valid_iid(entry):
                full = os.path.join(scratch_root, entry)
                if not os.path.islink(full) and os.path.isdir(full):
                    iids.append(int(entry))
    except OSError:
        return []

    items = []
    for iid in sorted(iids, reverse=True):
        row = read_scratch_item(root, str(iid), include_full=False)
        if row:
            items.append(row)
    return items


def read_scratch_log(root, iid, filename, tail_bytes=MAX_LOG_VIEW_BYTES):
    """Read a log file safely from scratch/<IID>/<filename>."""
    if not is_valid_iid(str(iid)):
        return None
    if not isinstance(filename, str) or "/" in filename or "\\" in filename or filename in ("", ".", ".."):
        return None
    scratch_root = os.path.join(root, "scratch")
    iid_dir = resolve_within(scratch_root, str(iid), allow_symlink=False)
    if not iid_dir or not os.path.isdir(iid_dir):
        return None
    target = resolve_within(iid_dir, filename, allow_symlink=False)
    if not target:
        return None

    cap = min(max(int(tail_bytes), 1024), 1024 * 1024)
    status, raw, total_size, truncated = read_tail_file_capped(target, cap)
    if status != "ok":
        return None

    return {
        "iid": int(iid),
        "filename": filename,
        "size": total_size,
        "truncated": truncated,
        "content": raw.decode("utf-8", errors="replace"),
    }


def build_aggregate_hw_report(root):
    """Aggregate hardware profile stats across all scratch/<IID>/ runs."""
    items = list_scratch(root)
    matrix = {kind: {st: 0 for st in KNOWN_HW_STATUSES} for kind in PERIPHERALS}
    profile_ok = 0
    profile_missing = 0
    profile_invalid = 0
    web_reachable = 0
    ping_reachable = 0

    for item in items:
        if item.get("web"):
            web_reachable += 1
        if item.get("ping"):
            ping_reachable += 1
        hp = item.get("hw_profile", {})
        st = hp.get("state")
        if st == "ok":
            profile_ok += 1
            statuses = hp.get("statuses", {})
            for kind in PERIPHERALS:
                val = statuses.get(kind, "not-referenced")
                if val in matrix[kind]:
                    matrix[kind][val] += 1
        elif st == "invalid":
            profile_invalid += 1
        else:
            profile_missing += 1

    return {
        "total_runs": len(items),
        "web_reachable": web_reachable,
        "ping_reachable": ping_reachable,
        "profile_ok": profile_ok,
        "profile_missing": profile_missing,
        "profile_invalid": profile_invalid,
        "peripherals": list(PERIPHERALS),
        "statuses": list(KNOWN_HW_STATUSES),
        "matrix": matrix,
        "items": items,
    }


def list_firmwares(root):
    """List firmware files under firmwares/ (excluding README.md and hidden files)."""
    fw_root = os.path.join(root, "firmwares")
    if not os.path.isdir(fw_root):
        return []
    files = []
    for dirpath, dirnames, filenames in os.walk(fw_root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for fname in sorted(filenames):
            if fname.startswith(".") or fname.lower() == "readme.md":
                continue
            full = os.path.join(dirpath, fname)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, fw_root).replace(os.sep, "/")
            try:
                st = os.stat(full)
                size = st.st_size
                mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
            except OSError:
                continue
            # Guess brand from first subdirectory if nested (e.g. firmwares/dlink/DIR-868L.zip)
            parts = rel.split("/")
            guessed_brand = parts[0] if len(parts) > 1 else ""
            files.append({
                "path": rel,
                "name": fname,
                "size": size,
                "mtime": mtime,
                "guessed_brand": guessed_brand,
                "is_list": fname.endswith(".list"),
            })
    return files


def list_hwmock_configs(root):
    """List candidate hwmock .conf files inside the repo (for FIRMAE_HWMOCK_CONF)."""
    configs = []
    for sub in ("examples", "firmwares", "sources/libhwmock"):
        base = os.path.join(root, sub)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            for fname in sorted(filenames):
                if fname.endswith((".conf", ".hwmock")):
                    full = os.path.join(dirpath, fname)
                    if os.path.islink(full) or not os.path.isfile(full):
                        continue
                    rel = os.path.relpath(full, root).replace(os.sep, "/")
                    configs.append(rel)
    return sorted(set(configs))


def check_binaries_status(root):
    """Check whether required FirmAE binaries and optional libhwmock libraries are present."""
    bin_dir = os.path.join(root, "binaries")
    if not os.path.isdir(bin_dir):
        return {"exists": False, "count": 0, "has_kernels": False, "has_hwmock": False, "hwmock_archs": []}
    try:
        entries = os.listdir(bin_dir)
    except OSError:
        return {"exists": False, "count": 0, "has_kernels": False, "has_hwmock": False, "hwmock_archs": []}

    kernels = [n for n in entries if n.startswith(("vmlinux.", "zImage."))]
    hwmock = [n for n in entries if n.startswith("libhwmock.so.")]
    return {
        "exists": True,
        "count": len(entries),
        "has_kernels": len(kernels) > 0,
        "has_hwmock": len(hwmock) > 0,
        "hwmock_archs": [n.replace("libhwmock.so.", "") for n in sorted(hwmock)],
    }
