# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Temperature control with made-up sensors and a real process that gets paused."""
import os, shutil, subprocess, sys, tempfile, time
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/../overlay/usr/lib/zs-scanner")
import cooling as c
bad = 0
def check(ok, text):
    global bad
    bad += not ok; print("PASS" if ok else "FAIL", "cooling:", text)
r = tempfile.mkdtemp()
def put(path, text):
    os.makedirs(os.path.dirname(r + path), exist_ok=True); open(r + path, "w").write(text)
check(c.temperature(r) is None, "no sensor is no problem")
put("/class/hwmon/hwmon0/name", "nvme\n"); put("/class/hwmon/hwmon0/temp1_input", "99000\n")
put("/class/hwmon/hwmon1/name", "coretemp\n"); put("/class/hwmon/hwmon1/temp1_input", "51000\n"); put("/class/hwmon/hwmon1/temp2_input", "64000\n"); put("/class/hwmon/hwmon1/temp3_input", "255000\n")
check(c.temperature(r) == 64, "hottest processor sensor, not the disk, no nonsense values")
put("/devices/system/cpu/intel_pstate/no_turbo", "0\n")
shutil.copy("/usr/bin/sleep", r + "/zsfake"); p = subprocess.Popen([r + "/zsfake", "60"]); time.sleep(0.5)
state = lambda: open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()[0]
k = c.Cooling(r, "zsfake"); k.begin(c.BALANCED, 85); time.sleep(1.2)
check(open(r + "/devices/system/cpu/intel_pstate/no_turbo").read().strip() == "1", "no turbo speed in balanced use")
check(k.go.is_set() and state() == "S", "runs while it is cool")
put("/class/hwmon/hwmon1/temp2_input", "88000\n"); time.sleep(1.3); check(not k.go.is_set() and state() == "T", "pauses the engine when it is hot")
put("/class/hwmon/hwmon1/temp2_input", "80000\n"); time.sleep(1.3); check(not k.go.is_set(), "waits until it is clearly cooler")
put("/class/hwmon/hwmon1/temp2_input", "70000\n"); time.sleep(1.3); check(k.go.is_set() and state() == "S", "goes on when it is cool again")
put("/class/hwmon/hwmon1/temp2_input", "95000\n"); time.sleep(1.3); frozen = state(); k.end(); time.sleep(0.5); check(frozen == "T" and state() == "S" and k.go.is_set(), "never leaves the engine frozen")
check(open(r + "/devices/system/cpu/intel_pstate/no_turbo").read().strip() == "0", "turbo setting is put back"); check("95" in k.describe() and "2 time" in k.describe(), "report: " + k.describe())
p.kill(); n = os.cpu_count(); check(c.threads(c.QUIET) <= c.threads(c.BALANCED) <= n // 2 + 1 and c.threads(c.MAXIMUM) == n, "a quarter, half or all of the processor")
sys.exit(bad > 0)
