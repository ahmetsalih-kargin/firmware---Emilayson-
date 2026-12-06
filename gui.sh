#!/bin/bash
# Launch the FirmAE Web GUI (zero third-party Python dependencies).
# Usage:
#   ./gui.sh [--host 127.0.0.1] [--port 5000] [--no-browser]
#   sudo ./gui.sh   # recommended on Linux/WSL2 for passwordless local ./run.sh execution
FIRMAE_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${FIRMAE_HOME}${PYTHONPATH:+:${PYTHONPATH}}"
exec python3 -m gui "$@"
