#!/usr/bin/env python3
"""Connect exclusively to the private QEMU serial socket for one image."""

import os
import re
import shutil
import stat
import subprocess
import sys


def main(args):
    if len(args) != 1 or not re.fullmatch(r"[0-9]{1,20}", args[0]):
        print("usage: debug.py <image number>", file=sys.stderr)
        return 2
    path = "./scratch/%d/run/serial1.sock" % int(args[0])
    try:
        for directory in ("scratch", os.path.dirname(os.path.dirname(path)), os.path.dirname(path)):
            info = os.lstat(directory)
            if not stat.S_ISDIR(info.st_mode):
                raise OSError("invalid serial socket directory")
        if info.st_uid != os.geteuid() and os.geteuid() != 0:
            raise OSError("root is needed (sudo ./debug.py %s)" % args[0])
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise OSError("serial socket directory must be private")
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            raise OSError("expected a local serial socket")
        if not shutil.which("socat"):
            raise OSError("socat is not installed (sudo apt install socat)")
        return subprocess.call(["socat", "-", "UNIX-CONNECT:" + path])
    except KeyboardInterrupt:
        return 130               # Ctrl-C ends the console (socat gets it too)
    except OSError as error:
        print("Serial console unavailable: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
