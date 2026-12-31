# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Finds everything that can be updated, so that the user is asked only once."""
import re
import subprocess
import time
import urllib.error

import clock
import engineupdate
import neohtop
import programs
import selfupdate

SELF, ENGINE, TASKS, DEBIAN = "self", "engine", "tasks", "debian"


def find():
    """([(key, title, explanation)], [problems]). Only looks, changes nothing on the stick."""
    found, problems = [], []
    clock.fix()
    try:
        info = selfupdate.latest()
        if info:
            find.release = info
            found.append((SELF, f"ZeroSector Scanner {info['version']}", f"{info['size'] / 1e6:.0f} MB. " + str(info.get("notes", ""))[:600]))
    except (selfupdate.Problem, OSError, ValueError, KeyError) as err:
        problems.append(f"ZeroSector Scanner: {err}")
    try:
        if neohtop.number(neohtop.newest()) > neohtop.number(neohtop.current()):
            found.append((TASKS, f"Task manager NeoHtop {neohtop.newest()}", f"You have {neohtop.current()}."))
    except (OSError, ValueError, KeyError) as err:
        problems.append(f"NeoHtop: {err}")
    for _ in range(300):                # packages kept on the stick are still being set up again
        if engineupdate.run("pgrep", "-f", "programs.py restore")[0]:
            break
        time.sleep(2)
    code, _, err = engineupdate.run("apt-get", "update", "-o", "APT::Update::Error-Mode=any")
    if code:
        problems.append("Debian: " + err.strip()[-200:])
        return found, problems
    policy = re.search(r"Candidate: (\S+)", engineupdate.run("apt-cache", "policy", "clamav-daemon")[1])
    if policy and engineupdate.newer(policy[1], engineupdate.current()):
        found.append((ENGINE, f"ClamAV engine {policy[1].partition('+')[0]}", f"You have {engineupdate.current().partition('+')[0]}."))
    names = debian()
    if names:
        found.append((DEBIAN, f"{len(names)} Debian package(s)", ", ".join(names[:12]) + (" and more" if len(names) > 12 else "") + ". They are set up again at every start."))
    return found, problems


def debian():
    """Built-in and installed packages with a newer version, without those needed for starting."""
    out = engineupdate.run("apt-get", "-s", "upgrade")[1]
    return [n for n in re.findall(r"^Inst (\S+) \[", out, re.M) if not programs.FIXED.match(n)]


def install(chosen, engine):
    """Texts about the results. engine: the running scanner engine, for messages and the stick."""
    results = []

    def step(name, job):
        try:
            results.append(job())
        except (selfupdate.Problem, engineupdate.Problem, OSError, ValueError, KeyError, subprocess.SubprocessError, urllib.error.URLError) as err:
            results.append(f"{name} was NOT updated: {err}")
    if ENGINE in chosen:
        engine.message = "Updating the ClamAV engine..."
        step("The ClamAV engine", lambda: engineupdate.update(engine._on_usb)[1])
    if TASKS in chosen:
        engine.message = "Updating NeoHtop..."
        step("NeoHtop", neohtop.update)
    if SELF in chosen:
        step("ZeroSector Scanner", lambda: _self(engine))
        if DEBIAN in chosen:            # a new version has newer packages itself
            results.append("The Debian packages were left alone. If the new version needs any, it offers them after the restart.")
    elif DEBIAN in chosen:
        engine.message = "Updating Debian packages..."
        step("Debian", _debian)
    return results


def _debian():
    names = debian()
    code, _, err = engineupdate.run("apt-get", "install", "-y", "--only-upgrade", "-o", "Dpkg::Options::=--force-confdef",
                                    "-o", "Dpkg::Options::=--force-confold", *names, timeout=1800)
    return "The Debian packages were NOT all updated: " + err.strip()[-200:] if code else f"{len(names)} Debian package(s) were updated."


def _self(engine):
    info = find.release
    engine._flag("moving", True)
    try:
        def show(what):
            def progress(part):
                engine.message = f"{what} ZeroSector Scanner {info['version']}: {part * 100:.0f}%. Please do not turn off the computer."
            return progress
        engineupdate.run("mount", "-o", "remount,async", selfupdate.PLACE)
        path = selfupdate.download(info, show("Downloading"))
        problem = []

        def put():
            try:
                selfupdate.apply(path, progress=show("Installing"))
            except (selfupdate.Problem, OSError, ValueError, KeyError) as err:
                problem.append(str(err))
        if not engine._on_usb(put) and not problem:
            problem.append("the stick could not be written")
        if problem:
            raise selfupdate.Problem(problem[0])
        return f"ZeroSector Scanner {info['version']} is installed. Restart to use it. If it does not work, choose 'Previous version' in the start menu."
    finally:
        selfupdate.clean()
        engineupdate.run("mount", "-o", "remount,sync", selfupdate.PLACE)
        engine._flag("moving", False)
