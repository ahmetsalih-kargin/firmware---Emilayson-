#!/bin/sh
set -e
docker build -t fcore -t fcore:24.04 -f core/Dockerfile .
echo "[*] Completed initializing core docker"
