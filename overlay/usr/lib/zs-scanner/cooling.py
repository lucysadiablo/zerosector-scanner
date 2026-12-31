# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Keeps the processor cool during a scan: fewer threads, no turbo speed, and a pause when it gets hot."""
import glob
import os
import signal
import subprocess
import threading

QUIET, BALANCED, MAXIMUM = 0, 1, 2
SHARE = {QUIET: 0.25, BALANCED: 0.5, MAXIMUM: 1.0}
COOLER = 8                      # degrees below the limit before work goes on
SENSORS = {"coretemp", "k10temp", "zenpower", "cpu_thermal"}
TURBO = (("/sys/devices/system/cpu/intel_pstate/no_turbo", "1", "0"), ("/sys/devices/system/cpu/cpufreq/boost", "0", "1"))


def threads(level):
    return max(1, int((os.cpu_count() or 1) * SHARE.get(level, 0.5)))


def temperature(root="/sys"):
    """Hottest processor sensor in degrees Celsius, or None if the computer has none that can be read."""
    values = []
    for folder in glob.glob(root + "/class/hwmon/hwmon*"):
        try:
            with open(folder + "/name", encoding="ascii") as f:
                if f.read().strip() not in SENSORS:
                    continue
        except OSError:
            continue
        values += glob.glob(folder + "/temp*_input")
    if not values:
        for folder in glob.glob(root + "/class/thermal/thermal_zone*"):
            try:
                with open(folder + "/type", encoding="ascii") as f:
                    if f.read().strip() == "x86_pkg_temp":
                        values.append(folder + "/temp")
            except OSError:
                pass
    found = []
    for path in values:
        try:
            with open(path, encoding="ascii") as f:
                degrees = int(f.read()) / 1000
            if 0 < degrees < 130:       # broken sensors report nonsense
                found.append(degrees)
        except (OSError, ValueError):
            pass
    return max(found) if found else None


class Cooling:
    def __init__(self, root="/sys", engine="clamd"):
        self.root, self.engine = root, engine
        self.go, self.ending = threading.Event(), threading.Event()
        self.go.set()
        self.now, self.highest, self.pauses, self.worker, self.turbo = None, None, 0, None, []

    def _signal(self, number):
        subprocess.run(["pkill", f"-{int(number)}", "-x", self.engine], capture_output=True, check=False, timeout=10)

    def begin(self, level, limit):
        self.highest, self.pauses = None, 0
        self.ending.clear()
        self.go.set()
        if level != MAXIMUM:
            for path, off, _ in TURBO:
                path = path.replace("/sys", self.root, 1)
                try:
                    with open(path, "r+", encoding="ascii") as f:
                        before = f.read().strip()
                        f.seek(0)
                        f.write(off)
                    self.turbo.append((path, before))
                except OSError:
                    pass                # not this kind of processor
        self.worker = threading.Thread(target=self._watch, args=(limit,), daemon=True)
        self.worker.start()

    def _watch(self, limit):
        while not self.ending.wait(0.5):
            self.now = temperature(self.root)
            if self.now is None:
                continue
            self.highest = max(self.highest or 0, self.now)
            if self.go.is_set() and self.now >= limit:
                self.go.clear()
                self.pauses += 1
                self._signal(signal.SIGSTOP)
            elif not self.go.is_set() and self.now <= limit - COOLER:
                self._signal(signal.SIGCONT)
                self.go.set()

    def end(self):
        self.ending.set()
        if self.worker:
            self.worker.join(5)
        self._signal(signal.SIGCONT)        # never leave the engine frozen
        self.go.set()
        for path, before in self.turbo:
            try:
                with open(path, "w", encoding="ascii") as f:
                    f.write(before)
            except OSError:
                pass
        self.turbo = []

    def describe(self):
        if self.highest is None:
            return "this computer has no temperature sensor that can be read"
        return f"at most {self.highest:.0f} °C" + (f", paused {self.pauses} time(s) to cool down" if self.pauses else "")
