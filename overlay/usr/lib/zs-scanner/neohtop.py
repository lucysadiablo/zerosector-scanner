#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Updates the task manager NeoHtop from its releases on GitHub, and uses the saved version at start-up.

The releases are not signed. The download is checked against the checksum that GitHub publishes
over a secure connection. Only the program file is taken, and it runs with the limited rights of
the desktop user and without network access.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request

LATEST = "https://api.github.com/repos/Abdenasser/neohtop/releases/latest"
BUILT = "/usr/share/zs-scanner/neohtop-version"
USED = "/run/zs-scanner/neohtop-version"
PLACE = "/run/zs-scanner/quarantine"
STORE = PLACE + "/Programs-other/neohtop"
WORK = "/run/zs-scanner/neohtop-update"
TARGET = "/usr/local/bin/NeoHtop"


def number(text):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", text.strip())
    if not match:
        raise ValueError("unexpected version " + text[:20])
    return tuple(int(x) for x in match.groups())


def current():
    for path in (USED, BUILT):
        try:
            with open(path, encoding="ascii") as f:
                return f.read().strip()
        except OSError:
            pass
    return "0.0.0"


def get(url, most):
    if not url.startswith("https://"):
        raise ValueError("not a secure address")
    request = urllib.request.Request(url, headers={"User-Agent": "ZeroSector", "Accept": "application/vnd.github+json, application/octet-stream"})
    with urllib.request.urlopen(request, timeout=60) as reply:
        data = reply.read(most + 1)
    if len(data) > most:
        raise ValueError("the download is too large")
    return data


def install(deb):
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    try:
        subprocess.run(["dpkg-deb", "-x", deb, WORK], check=True, capture_output=True, timeout=120)
        program = WORK + "/usr/bin/NeoHtop"
        if os.path.islink(program) or not os.path.isfile(program):
            raise ValueError("the package does not contain NeoHtop")
        os.makedirs(os.path.dirname(TARGET), exist_ok=True)
        shutil.copyfile(program, TARGET + ".new")
        os.chmod(TARGET + ".new", 0o755)
        os.replace(TARGET + ".new", TARGET)
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


def newest():
    return json.loads(get(LATEST, 4 << 20))["tag_name"].lstrip("v")


def update():
    """Message about the result. Call only after the user asked for it."""
    release = json.loads(get(LATEST, 4 << 20))
    version = release["tag_name"].lstrip("v")
    if number(version) <= number(current()):
        return f"NeoHtop is already the newest version ({current()})."
    asset = next((a for a in release["assets"] if re.fullmatch(r"NeoHtop_[\d.]+_x86_64\.deb", a["name"])), None)
    digest = (asset or {}).get("digest") or ""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        return f"NeoHtop {version} is available, but without a checksum, so it was not installed."
    data = get(asset["browser_download_url"], 200 << 20)
    if hashlib.sha256(data).hexdigest() != digest[7:]:
        return "The download of NeoHtop was damaged and was not used."
    kept = os.path.ismount(PLACE)
    folder = STORE if kept else "/run/zs-scanner"
    os.makedirs(folder, exist_ok=True)
    with open(folder + "/neohtop.deb.new", "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    install(folder + "/neohtop.deb.new")
    os.replace(folder + "/neohtop.deb.new", folder + "/neohtop.deb")
    with open(folder + "/neohtop.txt", "w", encoding="ascii") as f:
        f.write(f"{version} {digest[7:]}\n")
    with open(USED, "w", encoding="ascii") as f:
        f.write(version)
    return f"NeoHtop {version} was installed." + ("" if kept else " It could not be saved on the stick.")


def apply():
    try:
        with open(STORE + "/neohtop.txt", encoding="ascii") as f:
            version, digest = f.read().split()
        if number(version) <= number(current()):
            return
        with open(STORE + "/neohtop.deb", "rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                return                          # damaged: the built-in version is used
        install(STORE + "/neohtop.deb")
        with open(USED, "w", encoding="ascii") as f:
            f.write(version)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass


if __name__ == "__main__":
    if sys.argv[1:] == ["apply"]:
        apply()
    else:
        print(update())
