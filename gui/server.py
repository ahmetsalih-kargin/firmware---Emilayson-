"""HTTP server and REST + SSE API for the FirmAE Web GUI (pure Python stdlib)."""

import json
import mimetypes
import os
import queue
import re
import socket
import tempfile
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, config_io, docker_mgr, inspector
from .runner import JobManager, detect_environment
from .upload import MultipartReader, chunks
from .security import (
    MAX_UPLOAD_BYTES,
    check_origin,
    generate_csrf_token,
    is_valid_iid,
    is_loopback_host,
    resolve_within,
    sanitize_filename,
)

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


class FirmAEHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, root, csrf_token=None):
        host, port = server_address
        if not is_loopback_host(host):
            raise ValueError("FirmAE GUI requires a loopback address")
        if host == "::1":
            self.address_family = socket.AF_INET6
        if host == "localhost":
            server_address = ("127.0.0.1", port)
        self.firmae_root = os.path.abspath(root)
        self.csrf_token = csrf_token or generate_csrf_token()
        self.jobs = JobManager(self.firmae_root)
        super().__init__(server_address, FirmAEHandler)


class FirmAEHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def parse_request(self):
        if not super().parse_request():
            return False
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or not re.fullmatch(
            r"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", hosts[0], re.I
        ):
            self.send_error(HTTPStatus.BAD_REQUEST, "Local Host header required")
            return False
        return True

    def log_message(self, format, *args):
        # Quiet normal polling requests; keep errors visible on stderr
        if args and len(args) >= 2 and str(args[1]).startswith(("4", "5")):
            super().log_message(format, *args)

    # ------------------------------------------------------------------ helpers

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';",
        )

    def _send_json(self, data, status=HTTPStatus.OK):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status, message):
        self._send_json({"error": message}, status=status)

    def _read_json_body(self, max_bytes=1 << 20):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid Content-Length")
        if length < 0 or length > max_bytes:
            raise ValueError("Request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError as e:
            raise ValueError(f"Invalid JSON: {e}") from e

    def _require_csrf(self):
        origin = self.headers.get("Origin", "")
        host = self.headers.get("Host", "")
        if not check_origin(origin, host):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Cross-origin request rejected")
            return False
        token = self.headers.get("X-FirmAE-Token", "")
        if not token or token != self.server.csrf_token:
            self._send_error_json(HTTPStatus.FORBIDDEN, "Missing or invalid CSRF token")
            return False
        return True

    # ------------------------------------------------------------------ GET

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/api/"):
            self._handle_api_get(path, qs)
            return
        self._serve_static(path)

    def _serve_static(self, url_path):
        rel = "index.html" if url_path in ("/", "") else url_path.lstrip("/")
        target = resolve_within(STATIC_DIR, rel, allow_symlink=False)
        if not target or not os.path.isfile(target):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Not found")
            return

        with open(target, "rb") as f:
            data = f.read()

        if os.path.basename(target) == "index.html":
            # Inject per-process CSRF token into meta tag (safe hex string)
            text = data.decode("utf-8").replace("__FIRMAE_CSRF_TOKEN__", self.server.csrf_token)
            data = text.encode("utf-8")

        ctype, _ = mimetypes.guess_type(target)
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"

        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle_api_get(self, path, qs):
        root = self.server.firmae_root

        if path == "/api/status":
            env = detect_environment(root)
            binaries = inspector.check_binaries_status(root)
            fws = inspector.list_firmwares(root)
            scratch = inspector.list_scratch(root)
            docker_st = docker_mgr.get_docker_status()
            self._send_json({
                "version": __version__,
                "env": env,
                "binaries": binaries,
                "docker": docker_st,
                "counts": {
                    "firmwares": len(fws),
                    "scratch": len(scratch),
                    "web_reachable": sum(1 for s in scratch if s.get("web")),
                    "active_jobs": self.server.jobs.active_count(),
                },
            })
            return

        if path == "/api/firmwares":
            self._send_json({
                "firmwares": inspector.list_firmwares(root),
                "hwmock_configs": inspector.list_hwmock_configs(root),
            })
            return

        if path == "/api/config":
            try:
                cfg = config_io.read_config(root)
                self._send_json({"config": cfg})
            except OSError as e:
                self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(e))
            return

        if path == "/api/scratch":
            self._send_json({"items": inspector.list_scratch(root)})
            return

        if path == "/api/hwreport":
            self._send_json(inspector.build_aggregate_hw_report(root))
            return

        # /api/scratch/<iid> or /api/scratch/<iid>/logs/<filename>
        m_log = re.fullmatch(r"/api/scratch/([1-9][0-9]{0,17})/logs/([^/]+)", path)
        if m_log:
            iid, fname = m_log.group(1), urllib.parse.unquote(m_log.group(2))
            tail = qs.get("tail", ["262144"])[0]
            try:
                tail_n = int(tail)
            except ValueError:
                tail_n = 262144
            res = inspector.read_scratch_log(root, iid, fname, tail_bytes=tail_n)
            if not res:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Log file not found or unreadable")
                return
            self._send_json(res)
            return

        m_iid = re.fullmatch(r"/api/scratch/([1-9][0-9]{0,17})", path)
        if m_iid:
            iid = m_iid.group(1)
            item = inspector.read_scratch_item(root, iid, include_full=True)
            if not item:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Scratch IID not found")
                return
            self._send_json({"item": item})
            return

        if path == "/api/jobs":
            self._send_json({"jobs": self.server.jobs.list_jobs()})
            return

        m_stream = re.fullmatch(r"/api/jobs/([a-f0-9]{12})/stream", path)
        if m_stream:
            self._stream_job_sse(m_stream.group(1), qs)
            return

        m_job = re.fullmatch(r"/api/jobs/([a-f0-9]{12})", path)
        if m_job:
            job = self.server.jobs.get_job(m_job.group(1))
            if not job:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Job not found")
                return
            self._send_json({"job": job.summary(), "logs": job.get_logs()})
            return

        if path == "/api/docker":
            self._send_json({"docker": docker_mgr.get_docker_status()})
            return

        m_dlog = re.fullmatch(r"/api/docker/containers/([^/]+)/logs", path)
        if m_dlog:
            cid = urllib.parse.unquote(m_dlog.group(1))
            tail = qs.get("tail", ["200"])[0]
            try:
                tail_n = int(tail)
            except ValueError:
                tail_n = 200
            logs, err = docker_mgr.container_logs(cid, tail=tail_n)
            if logs is None:
                self._send_error_json(HTTPStatus.BAD_REQUEST, err)
                return
            self._send_json({"container": cid, "logs": logs})
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def _stream_job_sse(self, job_id, qs):
        job = self.server.jobs.get_job(job_id)
        if not job:
            self._send_error_json(HTTPStatus.NOT_FOUND, "Job not found")
            return

        from_seq = 0
        try:
            from_seq = int(qs.get("from", ["0"])[0])
        except ValueError:
            from_seq = 0

        backlog, q, done, summary = job.subscribe(from_seq=from_seq)

        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True

        def write_event(ev_type, payload):
            chunk = f"event: {ev_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
            self.wfile.write(chunk)
            self.wfile.flush()

        try:
            write_event("status", summary)
            for line in backlog:
                write_event("log", line)
            if done:
                write_event("done", summary)
                return

            while True:
                try:
                    ev_type, payload = q.get(timeout=15)
                    write_event(ev_type, payload)
                    if ev_type == "done":
                        break
                except queue.Empty:
                    # Keepalive comment + fresh status snapshot
                    write_event("status", job.summary())
                    if job.status != "running":
                        write_event("done", job.summary())
                        break
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            job.unsubscribe(q)

    # ------------------------------------------------------------------ POST / PUT / DELETE

    def do_POST(self):
        if not self._require_csrf():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/api/firmwares/upload":
            self._handle_firmware_upload()
            return

        if path == "/api/jobs":
            try:
                body = self._read_json_body()
                summary = self.server.jobs.start_emulation(body)
                self._send_json({"job": summary}, status=HTTPStatus.CREATED)
            except ValueError as e:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return

        m_stop = re.fullmatch(r"/api/jobs/([a-f0-9]{12})/stop", path)
        if m_stop:
            ok, msg = self.server.jobs.stop_job(m_stop.group(1))
            if not ok:
                self._send_error_json(HTTPStatus.BAD_REQUEST, msg)
                return
            self._send_json({"ok": True, "message": msg})
            return

        if path == "/api/docker/build":
            try:
                body = self._read_json_body()
                summary = self.server.jobs.start_docker_build(body)
                self._send_json({"job": summary}, status=HTTPStatus.CREATED)
            except ValueError as e:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return

        m_cact = re.fullmatch(r"/api/docker/containers/([^/]+)/(stop|remove|restart)", path)
        if m_cact:
            cid = urllib.parse.unquote(m_cact.group(1))
            action = m_cact.group(2)
            ok, msg = docker_mgr.container_action(cid, action)
            if not ok:
                self._send_error_json(HTTPStatus.BAD_REQUEST, msg)
                return
            self._send_json({"ok": True, "message": msg})
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def do_PUT(self):
        if not self._require_csrf():
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/api/config":
            try:
                body = self._read_json_body()
                updated = config_io.update_config(self.server.firmae_root, body)
                self._send_json({"config": updated})
            except (ValueError, OSError) as e:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def do_DELETE(self):
        if not self._require_csrf():
            return
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/api/firmwares":
            rel = qs.get("path", [""])[0]
            fw_root = os.path.join(self.server.firmae_root, "firmwares")
            target = resolve_within(fw_root, rel, allow_symlink=False)
            if not target or not os.path.isfile(target) or os.path.basename(target).lower() == "readme.md":
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Firmware file not found or cannot be deleted")
                return
            try:
                os.unlink(target)
                self._send_json({"ok": True, "deleted": rel})
            except OSError as e:
                self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(e))
            return
        self._send_error_json(HTTPStatus.NOT_FOUND, "Unknown API endpoint")

    def _handle_firmware_upload(self):
        """Stream a raw or multipart firmware upload safely into firmwares/."""
        self.close_connection = True
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or "Transfer-Encoding" in self.headers:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Expected one Content-Length")
            return
        try:
            length = int(lengths[0])
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            return
        if length <= 0 or length > MAX_UPLOAD_BYTES:
            self._send_error_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"File size must be between 1 byte and {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB",
            )
            return

        multipart = self.headers.get_content_type() == "multipart/form-data"
        fw_root = os.path.join(self.server.firmae_root, "firmwares")
        brand = "" if multipart else sanitize_filename(self.headers.get("X-Firmware-Brand", ""))
        parent = resolve_within(fw_root, brand) if brand else fw_root
        try:
            if not parent:
                raise ValueError("Invalid brand folder")
            reader = None
            if multipart:
                reader = MultipartReader(self.rfile, length, self.headers.get_boundary())
            else:
                filename = sanitize_filename(urllib.parse.unquote(self.headers.get("X-Firmware-Filename", "")))
                if not filename or filename.lower() == "readme.md":
                    raise ValueError("Invalid filename")
            os.makedirs(parent, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=parent, prefix=".upload-") as staging:
                partial = os.path.join(staging, "firmware")
                with open(partial, "xb") as out:
                    if reader is not None:
                        filename = sanitize_filename(reader.save_first_file(out))
                    else:
                        for block in chunks(self.rfile, length):
                            out.write(block)
                    written = out.tell()
                if not filename or filename.lower() == "readme.md" or not written:
                    raise ValueError("Invalid filename or empty firmware")
                rel = f"{brand}/{filename}" if brand else filename
                dest = resolve_within(fw_root, rel)
                if not dest:
                    raise ValueError("Invalid upload path")
                os.replace(partial, dest)
        except ValueError as e:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(e))
            return
        except OSError as e:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"Upload failed: {e}")
            return
        self._send_json({"ok": True, "path": rel, "name": filename, "size": written},
                        status=HTTPStatus.CREATED)
