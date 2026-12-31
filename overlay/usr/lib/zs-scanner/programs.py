#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Keeps programs that the user installed on the USB stick, and sets them up again at every start.

  programs.py save      after an installation: copy the packages to the stick
  programs.py restore   at start-up: check Debian's signature on each package, then install them
  programs.py reset     remove all programs that the user installed

All or nothing: a list of the complete set is written last. Packages without it, for example
because the computer was turned off while they were being saved, are never installed.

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
SET = STORE + "/complete-set.txt"        # SHA-256 and name of every package that belongs together
MOVING = "/run/zs-scanner/moving"           # restarting waits while this exists
MANY = 40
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


def notice(title, text):
    engineupdate.run("systemd-run", "--quiet", "--collect", "--uid=zero", "--gid=zero", "--setenv=DISPLAY=:0", "--setenv=HOME=/home/zero",
                     "--setenv=XDG_RUNTIME_DIR=/run/zs-user", "/usr/bin/python3", "/usr/lib/zs-scanner/notice.py", title, text)


def extras():
    base = built_in()
    return {k: v for k, v in present().items() if base.get(k) != v and not FIXED.match(k[0])}


def fits_together(files):
    """Empty string if these packages can be installed as they are, else apt's explanation."""
    code, out, err = engineupdate.run("apt-get", "-s", "--no-download", "-o", "Dir::Etc::sourcelist=/dev/null", "-o", "Dir::Etc::sourceparts=/dev/null",
                                      "-o", "Dir::State::lists=/run/zs-scanner/no-lists", "install", *files)
    if code or re.search(r"^Remv ", out, re.M):
        return (err or "it would remove parts of the system").strip()[-300:]
    return ""


def save():
    """Make the store match what is installed beyond the built-in packages."""
    if not os.path.ismount(PLACE):
        say("not saved: the stick has no space for programs")
        return
    extra = extras()
    debs, lists = STORE + "/debs", STORE + "/lists"
    os.makedirs(debs, exist_ok=True)
    os.makedirs(lists, exist_ok=True)
    many = len([1 for (n, a), v in extra.items() if not os.path.exists(f"{debs}/{file_name(n, a, v).replace('%3a', '_')}")]) > MANY
    open(MOVING, "w", encoding="ascii").close()
    # Writing every block at once is safe but slow. Here the list at the end makes it safe.
    engineupdate.run("mount", "-o", "remount,async", PLACE)
    try:
        if many:
            notice("Saving programs on the USB stick", f"{len(extra)} packages are being saved. Please do not turn off the computer or remove the stick. "
                   "You will see a message when it is finished.")
        problem = _copy(extra, debs, lists)
    finally:
        os.sync()
        engineupdate.run("mount", "-o", "remount,sync", PLACE)
        if os.path.exists(MOVING):
            os.unlink(MOVING)
    if problem:
        say("not saved: " + problem)
        notice("The new programs were not saved", f"They work until the next restart. {problem}")
        return
    say(f"{len(extra)} package(s) are kept on the stick")
    if many:
        notice("The programs are saved", "They will be there after a restart.")
    offer_icons(menu())


def _copy(extra, debs, lists):
    """Copies what is missing, then replaces the list of the complete set. Returns the problem."""
    wanted = {}
    for (name, arch), version in extra.items():
        deb = file_name(name, arch, version)
        stored = deb.replace("%3a", "_")            # no special characters on the stick
        source = f"/var/cache/apt/archives/{deb}"
        if not os.path.exists(f"{debs}/{stored}"):
            if not os.path.exists(source):
                engineupdate.run("apt-get", "download", f"{name}:{arch}={version}" if arch != "all" else f"{name}={version}", cwd="/var/cache/apt/archives")
            if not os.path.exists(source):
                return f"The package {name} could not be found."
            if os.path.getsize(source) + (64 << 20) > shutil.disk_usage(PLACE).free:
                return "The stick is full."
            shutil.copyfile(source, f"{debs}/new.tmp")
            os.replace(f"{debs}/new.tmp", f"{debs}/{stored}")
        wanted[stored] = engineupdate.sha256(f"{debs}/{stored}")
    fresh = [p for p in glob.glob("/var/lib/apt/lists/*") if re.search(r"_InRelease$|_main_binary-amd64_Packages(\.\w+)?$", p)]
    if wanted and fresh:                            # Debian's signed lists, to check the packages later
        for old in os.listdir(lists):
            os.unlink(f"{lists}/{old}")
        for path in fresh:
            shutil.copyfile(path, f"{lists}/{os.path.basename(path)}")
    clock.remember(STORE + "/time")
    os.sync()
    with open(SET + ".new", "w", encoding="utf-8") as f:
        f.writelines(f"{digest}  {name}\n" for name, digest in sorted(wanted.items()))
        f.flush()
        os.fsync(f.fileno())
    os.replace(SET + ".new", SET)                   # from here on, the new set counts
    for old in os.listdir(debs):
        if old not in wanted:
            os.unlink(f"{debs}/{old}")
    return ""


def restore():
    try:
        with open(SET, encoding="utf-8") as f:
            chosen = dict(reversed(line.rstrip("\n").split("  ", 1)) for line in f if line.strip())
    except FileNotFoundError:
        if os.path.isdir(STORE + "/debs") and os.listdir(STORE + "/debs"):
            say("incomplete set, nothing was installed")
            notice("Your installed programs were not set up", "They were not saved completely, probably because the computer was turned off too early. "
                   "The system itself is fine. Please install them again.")
        return
    if not chosen:
        return
    problem = _install(chosen)
    if problem:
        say("nothing was installed: " + problem)
        notice("Your installed programs were not set up", f"{problem}\n\nThe system itself is fine. Install the programs again, or choose "
               "'Remove installed programs' in the menu.")
    menu()


def _install(chosen):
    """Installs the whole set or nothing. Returns the problem."""
    clock.not_before(STORE + "/time")
    files = {}
    for name, digest in chosen.items():
        path = f"{STORE}/debs/{name}"
        if "/" in name or not os.path.isfile(path) or engineupdate.sha256(path) != digest:
            return f"The package {name[:60]} is missing or damaged."
        files[path] = digest
    trusted = engineupdate.trusted_packages(STORE + "/lists", files.values())
    base = {k[0]: v for k, v in built_in().items()}
    good = []
    for path, digest in files.items():
        if digest not in trusted:
            return f"{os.path.basename(path)} is not a genuine Debian package."
        name, version = trusted[digest]
        if not FIXED.match(name) and (name not in base or engineupdate.newer(version, base[name])):
            good.append(path)
    if not good:
        return ""
    problem = fits_together(good)
    if problem:
        return "The packages do not fit together: " + problem
    code, out, err = engineupdate.run("dpkg", "--force-confdef", "--force-confold", "-i", *good, timeout=1800)
    if code:
        engineupdate.run("dpkg", "--configure", "-a", timeout=1800)
        return "Some packages could not be set up. Restart to get a clean system. " + (err or out).strip()[-200:]
    say(f"{len(good)} package(s) set up from the stick")
    return ""


def reset():
    """Asked for with 'Remove installed programs' in the menu."""
    shutil.rmtree(STORE, ignore_errors=True)
    os.sync()
    say("all installed programs were removed from the stick")
    notice("Installed programs removed", "They are gone from the USB stick. Restart to get the original system.")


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
            {"save": save, "restore": restore, "reset": reset}[sys.argv[1]]()
        except (engineupdate.Problem, OSError, ValueError, subprocess.TimeoutExpired) as err:
            say(f"{sys.argv[1]} failed: {err}")
            sys.exit(1)
