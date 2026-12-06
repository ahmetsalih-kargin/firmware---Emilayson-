#!/usr/bin/env python3

import os
from pathlib import Path
import subprocess
import sys
import tempfile


def infer_kernel(kernel, workdir):
    # Kernel command lines are small. Discard entire oversized printable runs,
    # including their continuation, without buffering a firmware-sized string.
    max_line = 64 * 1024
    with tempfile.TemporaryDirectory(dir=workdir) as stage:
        staged = Path(stage)
        with (staged / "kernelVersion").open("w") as versions, \
                (staged / "kernelCmd").open("w") as commands, \
                (staged / "kernelInit").open("w") as inits, \
                subprocess.Popen(["strings", kernel], stdout=subprocess.PIPE) as proc:
            with proc.stdout as output:
                while raw := output.readline(max_line + 1):
                    if len(raw) > max_line:
                        while raw and not raw.endswith(b"\n"):
                            raw = output.readline(max_line + 1)
                        continue
                    line = raw.rstrip(b"\n").decode(errors="replace")
                    if "Linux version" in line:
                        versions.write(line + "\n")
                    if "init=/" in line:
                        cmd = line.removeprefix('"').removesuffix('"')
                        commands.write(cmd + "\n")
                        for item in cmd.split(" "):
                            if "init=/" in item:
                                inits.write(item + "\n")
            if proc.wait():
                raise subprocess.CalledProcessError(proc.returncode, proc.args)
        for path in staged.iterdir():
            os.replace(path, workdir / path.name)


if __name__ == "__main__":
    if len(sys.argv) != 2 or not (sys.argv[1].isascii() and sys.argv[1].isdigit()):
        sys.exit("usage: inferKernel.py <numeric image id>")
    iid = sys.argv[1]
    infer_kernel(Path("images") / (iid + ".kernel"), Path("scratch") / iid)
