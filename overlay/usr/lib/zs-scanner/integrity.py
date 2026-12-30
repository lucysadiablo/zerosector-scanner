# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Checks before every scan that the ClamAV engine and the virus database were not changed.

Engine: SHA-256 of its programs and libraries, compared with the values from the build, or
from the packages whose Debian signature was verified when the engine was updated.
Database: the digital signature of the ClamAV project on every database file.
"""
import glob
import hashlib
import os
import subprocess

FILES = ("usr/sbin/clamd", "usr/bin/freshclam", "usr/bin/sigtool", "usr/bin/clamconf", "usr/bin/clamdscan",
         "usr/lib/x86_64-linux-gnu/libclam*.so*", "usr/lib/x86_64-linux-gnu/libfreshclam.so*")
BUILT = "/usr/share/zs-scanner/engine.sha256"
UPDATED = "/run/zs-scanner/engine.sha256"


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def measure(root="/"):
    """path -> SHA-256 of every engine file below root."""
    found = sorted({p for pattern in FILES for p in glob.glob(os.path.join(root, pattern))})
    return {os.path.relpath(p, root): sha256(p) for p in found if os.path.isfile(p)}


def record(root, path):
    values = measure(root)
    with open(path, "w", encoding="ascii") as f:
        f.writelines(f"{digest}  {name}\n" for name, digest in values.items())
    return len(values)


def engine_problem():
    """Empty string if every engine file is exactly as expected."""
    source = UPDATED if os.path.exists(UPDATED) else BUILT
    try:
        with open(source, encoding="ascii") as f:
            wanted = dict(reversed(line.rstrip("\n").split("  ", 1)) for line in f)
    except (OSError, ValueError):
        return "the list of engine checksums is missing"
    if "usr/sbin/clamd" not in wanted:
        return "the list of engine checksums is incomplete"
    real = measure()
    wrong = [n for n in wanted if real.get(n) != wanted[n]] + [n for n in real if n not in wanted and source == BUILT]
    return "these files were changed: " + ", ".join(wrong[:4]) if wrong else ""


def database_signed(path):
    """True if ClamAV's digital signature on a database file is valid."""
    try:
        run = subprocess.run(["sigtool", "--info", path], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return run.returncode == 0 and b"Verification OK" in run.stdout


if __name__ == "__main__":      # during the build: integrity.py ROOT OUTPUT
    import sys
    print(f"Recorded the checksums of {record(sys.argv[1], sys.argv[2])} engine files")
