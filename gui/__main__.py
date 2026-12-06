"""CLI entry point for the FirmAE Web GUI.

Usage:
    python3 -m gui [--host 127.0.0.1] [--port 5000] [--no-browser] [--root DIR]
"""

import argparse
import os
import sys
import threading
import webbrowser

from . import __version__
from .security import is_loopback_host
from .server import FirmAEHTTPServer


def find_firmae_root(explicit=None):
    candidates = []
    if explicit:
        candidates.append(os.path.abspath(explicit))
    cwd = os.path.abspath(os.getcwd())
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates.extend([cwd, os.path.dirname(cwd), pkg_parent])
    for cand in candidates:
        if os.path.isfile(os.path.join(cand, "firmae.config")):
            return cand
    raise FileNotFoundError("Could not locate 'firmae.config'. Run from the FirmAE project directory or pass --root.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="FirmAE Web Graphical Interface")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="TCP port (default: 5000)")
    parser.add_argument("--root", default=None, help="Path to FirmAE repository root")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the web browser")
    args = parser.parse_args(argv)

    try:
        root = find_firmae_root(args.root)
    except FileNotFoundError as e:
        sys.stderr.write(f"Error: {e}\n")
        return 2

    if not is_loopback_host(args.host):
        parser.error("--host must be 127.0.0.1, localhost or ::1")

    server = FirmAEHTTPServer((args.host, args.port), root=root)
    bound_host, bound_port = server.server_address[:2]
    url_host = f"[{bound_host}]" if ":" in bound_host else bound_host
    url = f"http://{url_host}:{bound_port}"

    print(f"FirmAE Web GUI v{__version__}")
    print(f"  Workspace : {root}")
    print(f"  URL       : {url}")
    print("  Press Ctrl+C to stop.\n", flush=True)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down FirmAE Web GUI...", flush=True)
    finally:
        server.jobs.shutdown_all()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
