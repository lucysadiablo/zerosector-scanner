#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Keeps programs that the user installed on the USB stick, and sets them up again at every start.

  programs.py save      after an installation: copy the packages to the stick
  programs.py restore   at start-up: check Debian's signature on each package, then install them

Packages that belong to the start-up of the system are left out. They change only with a new
version of ZeroSector Scanner, so that a bad update cannot stop the stick from starting.
"""
import fcntl
import glob
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clock  # noqa: E402
import engineupdate  # noqa: E402

BASE = "/usr/share/zs-scanner/built-in-packages"
PLACE = "/run/zs-scanner/quarantine"
STORE = PLACE + "/Programs"
STATUS = "/run/zs-scanner/programs-status"
MENU = "/usr/share/zs-scanner/programs.menu"       # not writable for the desktop user
MARK = "# Installed by you\n"
FIXED = re.compile(r"^(linux-(image|headers|base|modules)|initramfs-tools|live-boot|live-config|systemd|udev|libsystemd|libudev|grub|shim|syslinux|"
                   r"clamav|clamdscan|libclamav|dpkg$|apt$|libapt|base-files|nftables|libnftables)")


def say(text):
    with open(STATUS, "a", encoding="utf-8") as f:
        f.write(time.strftime("%H:%M:%S ") + text + "\n")


def present():
    out = engineupdate.run("dpkg-query", "-W", "-f", "${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\n")[1]
    rows = [line.split("\t") for line in out.splitlines()]
    return {(p, a): v for s, p, a, v in (r for r in rows if len(r) == 4) if s == "installed"}


def built_in():
    with open(BASE, encoding="utf-8") as f:
        return {(p, a): v for p, a, v in (line.rstrip("\n").split("\t") for line in f)}


def file_name(name, arch, version):
    return f"{name}_{version.replace(':', '%3a')}_{arch}.deb"


def save():
    """Make the store match what is installed beyond the built-in packages."""
    if not os.path.ismount(PLACE):
        say("not saved: the stick has no space for programs")
        return
    base = built_in()
    extra = {k: v for k, v in present().items() if base.get(k) != v and not FIXED.match(k[0])}
    debs, lists = STORE + "/debs", STORE + "/lists"
    os.makedirs(debs, exist_ok=True)
    os.makedirs(lists, exist_ok=True)
    wanted = set()
    for (name, arch), version in extra.items():
        deb = file_name(name, arch, version)
        stored = deb.replace("%3a", "_")            # no special characters on the stick
        wanted.add(stored)
        if os.path.exists(f"{debs}/{stored}"):
            continue
        source = f"/var/cache/apt/archives/{deb}"
        if not os.path.exists(source):
            engineupdate.run("apt-get", "download", f"{name}:{arch}={version}" if arch != "all" else f"{name}={version}", cwd="/var/cache/apt/archives")
        if not os.path.exists(source):
            say(f"{name} could not be saved")
            continue
        if os.path.getsize(source) + (64 << 20) > shutil.disk_usage(PLACE).free:
            say("not everything was saved: the stick is full")
            break
        shutil.copyfile(source, f"{debs}/new.tmp")
        os.replace(f"{debs}/new.tmp", f"{debs}/{stored}")
    for old in os.listdir(debs):
        if old not in wanted:
            os.unlink(f"{debs}/{old}")
    if wanted:                                      # Debian's signed lists, to check the packages later
        fresh = [p for p in glob.glob("/var/lib/apt/lists/*") if re.search(r"_InRelease$|_main_binary-amd64_Packages(\.\w+)?$", p)]
        if fresh:
            for old in os.listdir(lists):
                os.unlink(f"{lists}/{old}")
            for path in fresh:
                shutil.copyfile(path, f"{lists}/{os.path.basename(path)}")
    clock.remember(STORE + "/time")
    os.sync()
    say(f"{len(wanted)} package(s) are kept on the stick")
    offer_icons(menu())


def restore():
    found = glob.glob(STORE + "/debs/*.deb")
    if not found:
        return
    clock.not_before(STORE + "/time")
    digests = {deb: engineupdate.sha256(deb) for deb in found}
    trusted = engineupdate.trusted_packages(STORE + "/lists", digests.values())
    good = []
    base = {k[0]: v for k, v in built_in().items()}
    for deb, digest in digests.items():
        if digest not in trusted:
            say(f"{os.path.basename(deb)} is not a genuine Debian package and was not installed")
            continue
        name, version = trusted[digest]
        if FIXED.match(name) or (name in base and not engineupdate.newer(version, base[name])):
            continue
        good.append(deb)
    if good:
        code, out, err = engineupdate.run("dpkg", "--force-confdef", "--force-confold", "-i", *good, timeout=900)
        if code:
            engineupdate.run("dpkg", "--configure", "-a")
            say("some programs could not be set up: " + (err or out).strip()[-300:])
        say(f"{len(good)} package(s) set up from the stick")
    menu()


def offer_icons(paths):
    """Ask once per program whether it should get a desktop icon."""
    asked = STORE + "/asked.txt"
    try:
        with open(asked, encoding="utf-8") as f:
            known = set(f.read().splitlines())
    except OSError:
        known = set()
    new = [p for p in paths if p not in known]
    with open(asked, "w", encoding="utf-8") as f:
        f.writelines(p + "\n" for p in sorted(set(paths)))      # asks again if it is installed again later
    if new:
        # On its own, because this program ends before the user has answered
        engineupdate.run("systemd-run", "--quiet", "--collect", "--uid=zero", "--gid=zero", "--setenv=DISPLAY=:0", "--setenv=HOME=/home/zero",
                         "--setenv=XDG_RUNTIME_DIR=/run/zs-user", "/usr/bin/python3", "/usr/lib/zs-scanner/add-icons.py", *new)


def menu():
    """List programs with a window in the start menu. Returns their .desktop files."""
    base = {k[0] for k in built_in()}
    entries, paths = [], []
    for name, _ in present():
        if name in base:
            continue
        for path in engineupdate.run("dpkg", "-L", name)[1].splitlines():
            if re.fullmatch(r"/usr/share/applications/[^/]+\.desktop", path) and os.path.exists(path):
                with open(path, encoding="utf-8", errors="replace") as f:
                    main = f.read().split("\n[")[0]
                fields = dict(re.findall(r"^(Name|Exec|Icon|Terminal|NoDisplay)=(.*)$", main, re.M))
                if "Exec" not in fields or fields.get("NoDisplay") == "true":
                    continue
                command = re.sub(r"\s*%[a-zA-Z]", "", fields["Exec"])
                if fields.get("Terminal") == "true":
                    command = f"lxterminal -e {command}"
                title = re.sub(r'["\\]', "", fields.get("Name", name))[:40]
                icon = re.sub(r"[^\w./+-]", "", fields.get("Icon", "")) or "-"
                entries.append(f'prog "{title}" {icon} {command}\n')
                paths.append(path)
    with open(MENU, encoding="utf-8") as f:
        text = f.read().split(MARK)[0]
    if entries:
        text += MARK + "separator\n" + "".join(sorted(set(entries), key=str.lower))
    with open(MENU, "w", encoding="utf-8") as f:
        f.write(text)
    return paths


if __name__ == "__main__":
    os.makedirs("/run/zs-scanner", exist_ok=True)
    with open("/run/zs-scanner/programs.lock", "w", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            {"save": save, "restore": restore}[sys.argv[1]]()
        except (engineupdate.Problem, OSError, ValueError, subprocess.TimeoutExpired) as err:
            say(f"{sys.argv[1]} failed: {err}")
            sys.exit(1)
