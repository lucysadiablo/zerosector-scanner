#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Sets the right time while ZeroSector Scanner runs. The clock of the computer is not changed.

Windows keeps that clock in local time, which Linux takes for universal time. Signatures made
in the last few hours then seem to come from the future, and updates are refused.
"""
import email.utils
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

BUILT = "/usr/share/zs-scanner/build-date"
SOURCES = ("https://deb.debian.org/", "https://www.debian.org/", "https://www.cloudflare.com/")


def remember(path):
    """Note the time next to packages whose signatures were just checked."""
    with open(path, "w", encoding="ascii") as f:
        f.write(str(int(time.time())))


def not_before(path):
    """Without a network the clock can be hours behind the packages on the stick. Move it up to
    the time they were saved, but never far, so that a changed file cannot do much."""
    try:
        with open(path, encoding="ascii") as f:
            saved = int(f.read(20))
    except (OSError, ValueError):
        return
    if 0 < saved - time.time() < 2 * 86400:
        subprocess.run(["date", "-s", f"@{saved + 60}"], capture_output=True, timeout=10)


def fix():
    """Seconds the clock was corrected by, or None if no trustworthy time was found."""
    try:                                # an empty clock battery: at least start at the build date
        with open(BUILT, encoding="ascii") as f:
            built = int(f.read())
        if time.time() < built - 86400:
            subprocess.run(["date", "-s", f"@{built}"], capture_output=True, timeout=10)
    except (OSError, ValueError):
        pass
    for url in SOURCES:                 # the certificate proves that the time comes from this site
        try:
            request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ZeroSector"})
            try:
                with urllib.request.urlopen(request, timeout=8, context=ssl.create_default_context()) as reply:
                    text = reply.headers["Date"]
            except urllib.error.HTTPError as answer:
                text = answer.headers["Date"]
            true = email.utils.parsedate_to_datetime(text).timestamp()
        except (OSError, ValueError, TypeError):
            continue
        off = time.time() - true
        if abs(off) > 90:
            subprocess.run(["date", "-s", f"@{int(true)}"], capture_output=True, timeout=10)
            hours = round(off / 3600)
            if abs(off - hours * 3600) < 600 and -12 <= hours <= 14:     # show the user's local time
                zone = f"/usr/share/zoneinfo/Etc/GMT{-hours:+d}" if hours else "/usr/share/zoneinfo/UTC"
                if os.path.exists(zone):
                    if os.path.lexists("/etc/localtime.new"):
                        os.unlink("/etc/localtime.new")
                    os.symlink(zone, "/etc/localtime.new")
                    os.replace("/etc/localtime.new", "/etc/localtime")
        time.tzset()
        return -off if abs(off) > 90 else 0
    return None


if __name__ == "__main__":
    sys.exit(fix() is None)
