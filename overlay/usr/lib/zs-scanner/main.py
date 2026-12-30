#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Starts ZeroSector Scanner, with its window or, with --headless, without."""
import os
import signal
import subprocess
import sys

signal.signal(signal.SIGUSR1, signal.SIG_IGN)     # until the window can answer it
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as core  # noqa: E402


def headless(options):
    def say(text):
        with open("/dev/console", "w", encoding="utf-8") as f:
            f.write(text + "\n")
    e = core.Engine()
    e.discover()
    e.load_signatures()
    problem = e.prepare_quarantine()
    say("ZS-SCANNER: quarantine " + (problem or "ready"))
    e.update_signatures()
    if not e.scan(e.volumes, quarantine="zs.quarantine=1" in options):
        say("ZS-SCANNER: " + e.message)
    else:
        name, text, saved = e.last_report
        for line in text.splitlines():
            say("ZS-REPORT: " + line)
        say(f"ZS-SCANNER: saved reports/{name}" if saved else "ZS-SCANNER: report NOT saved")
    if "zs.poweroff=1" in options:
        e.close()
        subprocess.run(["systemctl", "poweroff"], check=False)


with open("/proc/cmdline", encoding="ascii", errors="replace") as f:
    options = f.read().split()
if "--prepare" in sys.argv:
    print(core.Engine().prepare_quarantine() or "ready")
elif "--check" in sys.argv:
    print(core.Engine().check_integrity())
elif "--headless" in sys.argv:
    headless(options)
else:
    import gui
    gui.main(core.Engine(), "zs.auto=1" in options)
