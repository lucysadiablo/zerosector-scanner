#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""The administrator password of the user "zero". Only its hash is kept on the stick."""
import os
import re
import subprocess
import sys

USER = "zero"
KEPT = "/run/zs-scanner/quarantine/system/password"
HASH = re.compile(r"\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{0,86}\$[./A-Za-z0-9]{43}")


def current():
    with open("/etc/shadow", encoding="ascii") as f:
        return next(line.split(":")[1] for line in f if line.startswith(USER + ":"))


def is_set():
    return bool(HASH.fullmatch(current()))


def change(password):
    """Empty string on success, else the reason."""
    if len(password) < 8:
        return "Use at least 8 characters."
    if any(ord(c) < 32 for c in password):
        return "This password has characters that cannot be used."
    run = subprocess.run(["chpasswd"], input=f"{USER}:{password}\n".encode(), capture_output=True, timeout=30)
    if run.returncode or not is_set():
        return "The password could not be set."
    if not os.path.ismount("/run/zs-scanner/quarantine"):
        return "The password works until the restart. It could not be saved, because the stick has no space for it."
    os.makedirs(os.path.dirname(KEPT), exist_ok=True)
    with open(KEPT, "w", encoding="ascii") as f:
        f.write(current())
        f.flush()
        os.fsync(f.fileno())
    return ""


def matches(password):
    """True if this is the administrator password."""
    if not is_set() or "\n" in password:
        return False
    run = subprocess.run(["runuser", "-u", USER, "--", "sudo", "-S", "-k", "-p", "", "true"], input=password.encode() + b"\n", capture_output=True, timeout=30)
    return run.returncode == 0


def load():
    try:
        with open(KEPT, encoding="ascii") as f:
            text = f.read().strip()
    except (OSError, ValueError):
        return
    if HASH.fullmatch(text):
        subprocess.run(["chpasswd", "-e"], input=f"{USER}:{text}\n".encode(), check=False, timeout=30)


if __name__ == "__main__" and sys.argv[1:] == ["load"]:
    load()
